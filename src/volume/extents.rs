//! A fork's extents: the eight in its catalog record, and the rest in the
//! Extents B-tree.
//!
//! Every change goes through one shape: read the whole list, edit it, and store
//! it back. The first eight descriptors live in the record and each overflow
//! record holds the next eight, keyed by the blocks described before it.
//!
//! Mining reference: `core/FileExtentMapping.c` (`ExtendFileC`,
//! `TruncateFileC`) and `core/hfs_extents.c`.

use super::{Tree, WritableVolume};
use crate::blockdev::BlockDeviceMut;
use crate::btree::header::{FIRST_LEAF_OFFSET, TOTAL_NODES_OFFSET};
use crate::btree::key::{split_extent_record, ExtentKey};
use crate::error::{Error, Result};
use crate::format::extents::{ExtentDescriptor, ExtentRecord};
use crate::format::fork::ForkData;

const PER_RECORD: usize = 8;

impl<D: BlockDeviceMut + Sync + ?Sized> WritableVolume<'_, D> {
    /// The overflow records of one fork, in key order.
    fn overflow_records(&mut self, cnid: u32, fork_type: u8) -> Result<Vec<Vec<u8>>> {
        if self.header.extents_file.logical_size == 0 {
            return Ok(Vec::new());
        }
        self.in_tree(Tree::Extents, |v| {
            let total = v.btree_header_u32(TOTAL_NODES_OFFSET)?;
            let mut num = v.btree_header_u32(FIRST_LEAF_OFFSET)?;
            let mut out = Vec::new();
            for _ in 0..total {
                if num == 0 || num >= total {
                    break;
                }
                let node = v.read_catalog_node(num)?;
                for i in 0..usize::from(crate::btree::node::num_records(&node)?) {
                    let record = Self::record_at(&node, i)?;
                    let key = ExtentKey::from_record(&record)?;
                    if key.file_id == cnid && key.fork_type == fork_type {
                        out.push(record);
                    }
                }
                num = u32::from_be_bytes([node[0], node[1], node[2], node[3]]);
            }
            Ok(out)
        })
    }

    /// Every extent of a fork, in logical order.
    pub(super) fn fork_extents(
        &mut self,
        cnid: u32,
        fork_type: u8,
        fork: &ForkData,
    ) -> Result<Vec<ExtentDescriptor>> {
        let mut out: Vec<ExtentDescriptor> = fork
            .extents
            .iter()
            .take_while(|e| e.block_count > 0)
            .copied()
            .collect();
        let mut described: u64 = out.iter().map(|e| u64::from(e.block_count)).sum();
        if described < u64::from(fork.total_blocks) {
            for record in self.overflow_records(cnid, fork_type)? {
                let (key, body) = split_extent_record(&record)
                    .ok_or_else(|| Error::invalid("extents", "unreadable overflow record"))?;
                if u64::from(key.start_block) != described {
                    return Err(Error::invalid(
                        "extents",
                        format!("CNID {cnid} has a gap in its overflow records"),
                    ));
                }
                let group = ExtentRecord::from_bytes(body)?;
                for extent in group.iter().take_while(|e| e.block_count > 0) {
                    described += u64::from(extent.block_count);
                    out.push(*extent);
                }
            }
        }
        if described != u64::from(fork.total_blocks) {
            return Err(Error::invalid(
                "extents",
                format!(
                    "CNID {cnid} claims {} blocks but its extents describe {described}",
                    fork.total_blocks
                ),
            ));
        }
        Ok(out)
    }

    /// Make `extents` the fork's extents: update `fork` and the overflow tree.
    fn store_fork_extents(
        &mut self,
        cnid: u32,
        fork_type: u8,
        fork: &mut ForkData,
        extents: &[ExtentDescriptor],
    ) -> Result<()> {
        let mut inline = ExtentRecord::EMPTY;
        let mut described = 0u32;
        for (slot, extent) in extents.iter().take(PER_RECORD).enumerate() {
            inline.set(slot, *extent)?;
            described += extent.block_count;
        }

        let mut wanted = Vec::new();
        for group in extents
            .get(PER_RECORD..)
            .unwrap_or_default()
            .chunks(PER_RECORD)
        {
            let mut record = ExtentKey {
                fork_type,
                file_id: cnid,
                start_block: described,
            }
            .to_record()
            .to_vec();
            let mut body = [0u8; PER_RECORD * 8];
            for (slot, extent) in group.iter().enumerate() {
                extent.write_to(&mut body[slot * 8..slot * 8 + 8])?;
                described += extent.block_count;
            }
            record.extend_from_slice(&body);
            wanted.push(record);
        }

        let had_overflow = u64::from(fork.total_blocks) > fork.inline_blocks();
        if had_overflow || !wanted.is_empty() {
            let old = self.overflow_records(cnid, fork_type)?;
            self.in_tree(Tree::Extents, |v| {
                for record in old.iter().filter(|r| !wanted.contains(r)) {
                    v.remove_tree_record(record)?;
                }
                for record in wanted.iter().filter(|r| !old.contains(r)) {
                    v.insert_tree_record(record)?;
                }
                Ok(())
            })?;
        }

        fork.extents = inline;
        fork.total_blocks = described;
        Ok(())
    }

    /// Give a fork `extra` more blocks, in as few extents as free space allows.
    pub(super) fn grow_fork_of(
        &mut self,
        cnid: u32,
        fork_type: u8,
        fork: &mut ForkData,
        extra: usize,
    ) -> Result<()> {
        let mut map = self.load_allocation_map()?;

        // The header's count must agree with the bitmap before either is used.
        let declared = self.header.free_blocks;
        let counted = self
            .header
            .total_blocks
            .saturating_sub(map.count_allocated().min(u64::from(u32::MAX)) as u32);
        if counted != declared {
            return Err(Error::invalid(
                "volume_header.freeBlocks",
                format!(
                    "the header says {declared} free block(s) but the allocation \
                     bitmap has {counted}; refusing to allocate on a volume whose \
                     free count and bitmap disagree"
                ),
            ));
        }
        let extra = u32::try_from(extra).map_err(|_| Error::overflow("fork block count"))?;
        if extra > declared {
            return Err(Error::no_space(extra, u64::from(declared)));
        }

        let mut extents = self.fork_extents(cnid, fork_type, fork)?;
        let mut claimed: Vec<(u32, u32)> = Vec::new();
        let mut needed = extra;
        let mut want = extra;
        while needed > 0 {
            // Next to the last extent, so a growing file stays in one piece.
            let hint = extents
                .last()
                .map_or(self.header.next_allocation.max(1), |e| {
                    e.start_block + e.block_count
                });
            let start = match map.reserve(hint, want) {
                Ok(start) => start,
                Err(Error::NoSpace { .. }) if want > 1 => {
                    want /= 2;
                    continue;
                }
                Err(e) => return Err(e),
            };
            claimed.push((start, want));
            match extents.last_mut() {
                Some(last) if last.start_block + last.block_count == start => {
                    last.block_count += want;
                }
                _ => extents.push(ExtentDescriptor {
                    start_block: start,
                    block_count: want,
                }),
            }
            needed -= want;
            want = want.min(needed);
        }

        // Bitmap before anything points at the blocks.
        self.write_allocation_bitmap(&map, declared - extra)?;
        if let Some((start, _)) = claimed.last() {
            self.advance_next_allocation(*start)?;
        }
        if let Err(e) = self.store_fork_extents(cnid, fork_type, fork, &extents) {
            // Nothing will refer to the blocks, so give them back.
            let mut map = self.load_allocation_map()?;
            for (start, count) in claimed {
                map.release(start, count)?;
            }
            let free = self.header.free_blocks + extra;
            self.write_allocation_bitmap(&map, free)?;
            return Err(e);
        }
        Ok(())
    }

    /// Cut a fork down to its first `keep` blocks, and free the rest.
    pub(super) fn shrink_fork(
        &mut self,
        cnid: u32,
        fork_type: u8,
        fork: &mut ForkData,
        keep: u32,
    ) -> Result<()> {
        if keep >= fork.total_blocks {
            return Ok(());
        }
        let mut extents = self.fork_extents(cnid, fork_type, fork)?;
        let mut freed: Vec<(u32, u32)> = Vec::new();
        let mut kept = 0u32;
        for extent in &mut extents {
            let here = (keep - kept).min(extent.block_count);
            if here < extent.block_count {
                freed.push((extent.start_block + here, extent.block_count - here));
                extent.block_count = here;
            }
            kept += here;
        }
        extents.retain(|e| e.block_count > 0);
        self.store_fork_extents(cnid, fork_type, fork, &extents)?;

        let mut map = self.load_allocation_map()?;
        let mut next = self.header.next_allocation;
        let mut count_freed = 0u32;
        for (start, count) in freed {
            map.release(start, count)?;
            count_freed += count;
            // As Apple's `BlockDeallocate`: the hint moves back only when the
            // freed range ends exactly at it.
            if start.checked_add(count) == Some(next) {
                next = next.saturating_sub(count);
            }
        }
        let free = self
            .header
            .free_blocks
            .checked_add(count_freed)
            .ok_or_else(|| Error::overflow("volume_header.freeBlocks"))?;
        self.write_allocation_bitmap(&map, free)?;
        if next != self.header.next_allocation {
            self.header.next_allocation = next;
            self.write_header_u32(52, next)?;
        }
        Ok(())
    }
}
