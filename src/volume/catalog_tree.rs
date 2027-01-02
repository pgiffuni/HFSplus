//! Insertion and removal in the catalog and attributes B-trees, at any depth.
//!
//! Both trees share this code; `WritableVolume::tree` says which one the
//! node-level helpers (named for the catalog) are working on.
//!
//! One routine, `splice`, edits a node on the path from the root and passes the
//! consequences (split, changed first key, emptied node) on to the parent, as
//! Apple's `BTInsertRecord` and `BTDeleteRecord` do.

use super::{Tree, WritableVolume};
use crate::attributes::key::AttrKey;
use crate::blockdev::BlockDeviceMut;
use crate::btree::header::{
    allocate_node, FIRST_LEAF_OFFSET, FREE_NODES_OFFSET, LAST_LEAF_OFFSET, LEAF_RECORDS_OFFSET,
    ROOT_NODE_OFFSET, TOTAL_NODES_OFFSET, TREE_DEPTH_OFFSET,
};
use crate::catalog::key::CatalogKey;
use crate::error::{Error, Result};
use crate::unicode::Ordering;

const LEAF: u8 = 0xFF;
const INDEX: u8 = 0x00;

/// A node on the path from the root, and where its child sits within it.
struct Step {
    node: u32,
    child_at: usize,
}

fn link(node: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([node[at], node[at + 1], node[at + 2], node[at + 3]])
}

fn records_of(node: &[u8]) -> Result<Vec<Vec<u8>>> {
    (0..usize::from(crate::btree::node::num_records(node)?))
        .map(|i| WritableVolume::<crate::blockdev::FileDevice>::record_at(node, i))
        .collect()
}

/// Bytes a node needs to hold `records`: descriptor, records and offsets.
fn space(records: &[Vec<u8>]) -> usize {
    crate::btree::node::NODE_DESCRIPTOR_SIZE
        + records.iter().map(|r| r.len() + 2).sum::<usize>()
        + 2
}

/// The position of `key` among `records`, which are in order.
fn search<K>(
    records: &[Vec<u8>],
    key: &K,
    parse: impl Fn(&[u8]) -> Result<K>,
    compare: impl Fn(&K, &K) -> std::cmp::Ordering,
) -> Result<(usize, bool)> {
    for (i, record) in records.iter().enumerate() {
        match compare(&parse(record)?, key) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => return Ok((i, true)),
            std::cmp::Ordering::Greater => return Ok((i, false)),
        }
    }
    Ok((records.len(), false))
}

impl<D: BlockDeviceMut + Sync + ?Sized> WritableVolume<'_, D> {
    pub(super) fn insert_catalog_record(&mut self, record: &[u8]) -> Result<()> {
        self.insert_tree_record(record)
    }

    pub(super) fn remove_catalog_record(&mut self, key: &CatalogKey) -> Result<()> {
        self.remove_tree_record(&key.to_record())
    }

    /// Insert `record`, whose key must not be present, into the current tree.
    pub(super) fn insert_tree_record(&mut self, record: &[u8]) -> Result<()> {
        self.reserve_catalog_nodes()?;
        let count = self.btree_header_leaf_records()? + 1;

        // An empty attributes tree has no nodes at all.
        if self.btree_header_u16(TREE_DEPTH_OFFSET)? == 0 {
            let root = self.take_catalog_node()?;
            let node_size = self.catalog_node_size()?;
            let leaf = Self::build_node(node_size, LEAF, 1, 0, 0, &[record.to_vec()])?;
            self.write_catalog_node(root, &leaf)?;
            self.write_btree_header_u16(TREE_DEPTH_OFFSET, 1)?;
            self.write_btree_header_u32(ROOT_NODE_OFFSET, root)?;
            self.write_btree_header_u32(FIRST_LEAF_OFFSET, root)?;
            self.write_btree_header_u32(LAST_LEAF_OFFSET, root)?;
            return self.write_btree_header_u32(LEAF_RECORDS_OFFSET, count);
        }

        let (path, leaf) = self.tree_path(record)?;
        let records = records_of(&self.read_catalog_node(leaf)?)?;
        let (at, found) = self.position(&records, record)?;
        if found {
            let message = match CatalogKey::from_record(record, 516) {
                Ok(key) if self.tree == Tree::Catalog => format!(
                    "CNID {} already has a child named {:?}",
                    key.parent_id.0,
                    key.name_string()
                ),
                _ => "the key already exists".to_string(),
            };
            return Err(Error::invalid("B-tree", message));
        }
        self.write_btree_header_u32(LEAF_RECORDS_OFFSET, count)?;
        self.splice(&path, leaf, at, 0, vec![record.to_vec()])
    }

    /// Remove the record whose key is that of `key` from the current tree.
    pub(super) fn remove_tree_record(&mut self, key: &[u8]) -> Result<()> {
        // A new first key can be longer than the old one and split a parent.
        // On a full volume that is unlikely enough not to block the removal.
        match self.reserve_catalog_nodes() {
            Err(Error::NoSpace { .. }) | Ok(()) => {}
            Err(e) => return Err(e),
        }
        let (path, leaf) = self.tree_path(key)?;
        let records = records_of(&self.read_catalog_node(leaf)?)?;
        let (at, found) = self.position(&records, key)?;
        if !found {
            return Err(Error::NotFound {
                what: "B-tree record to remove",
            });
        }
        let count = self.btree_header_leaf_records()?;
        let count = count.checked_sub(1).ok_or_else(|| {
            Error::invalid("BTHeaderRec.leafRecords", "a remove took it below zero")
        })?;
        self.write_btree_header_u32(LEAF_RECORDS_OFFSET, count)?;
        self.splice(&path, leaf, at, 1, Vec::new())
    }

    /// Replace `remove` records at `at` in node `num` with `add`.
    fn splice(
        &mut self,
        path: &[Step],
        num: u32,
        at: usize,
        remove: usize,
        add: Vec<Vec<u8>>,
    ) -> Result<()> {
        let node = self.read_catalog_node(num)?;
        let (f_link, b_link, kind, height) = (link(&node, 0), link(&node, 4), node[8], node[9]);
        let mut records = records_of(&node)?;
        let old_first = records.first().cloned();
        records.splice(at..at + remove, add);
        let node_size = self.catalog_node_size()?;

        if records.is_empty() {
            let Some((parent, above)) = path.split_last() else {
                // An empty attributes tree has no root; an empty catalog, which
                // never happens on a sound volume, is a single empty leaf.
                if self.tree != Tree::Catalog {
                    self.write_btree_header_u16(TREE_DEPTH_OFFSET, 0)?;
                    self.write_btree_header_u32(ROOT_NODE_OFFSET, 0)?;
                    self.write_btree_header_u32(FIRST_LEAF_OFFSET, 0)?;
                    self.write_btree_header_u32(LAST_LEAF_OFFSET, 0)?;
                    return self.release_catalog_node(num);
                }
                let empty = Self::build_node(node_size, LEAF, 1, 0, 0, &[])?;
                self.write_catalog_node(num, &empty)?;
                self.write_btree_header_u16(TREE_DEPTH_OFFSET, 1)?;
                self.write_btree_header_u32(FIRST_LEAF_OFFSET, num)?;
                return self.write_btree_header_u32(LAST_LEAF_OFFSET, num);
            };
            if f_link != 0 {
                self.set_link(f_link, 4, b_link)?;
            }
            if b_link != 0 {
                self.set_link(b_link, 0, f_link)?;
            }
            if kind == LEAF {
                if self.btree_header_u32(FIRST_LEAF_OFFSET)? == num {
                    self.write_btree_header_u32(FIRST_LEAF_OFFSET, f_link)?;
                }
                if self.btree_header_u32(LAST_LEAF_OFFSET)? == num {
                    self.write_btree_header_u32(LAST_LEAF_OFFSET, b_link)?;
                }
            }
            self.release_catalog_node(num)?;
            return self.splice(above, parent.node, parent.child_at, 1, Vec::new());
        }

        if space(&records) <= node_size {
            // A root index with one child is a level that says nothing.
            if path.is_empty() && kind == INDEX && records.len() == 1 {
                let child = link(&records[0], records[0].len() - 4);
                self.write_btree_header_u32(ROOT_NODE_OFFSET, child)?;
                self.write_btree_header_u16(TREE_DEPTH_OFFSET, u16::from(height) - 1)?;
                return self.release_catalog_node(num);
            }
            let packed = Self::build_node(node_size, kind, height, f_link, b_link, &records)?;
            self.write_catalog_node(num, &packed)?;
            // The parent's key for this node is a copy of its first key.
            if let Some((parent, above)) = path.split_last() {
                if old_first.as_ref() != records.first() {
                    let separator = Self::index_record(&records[0], num)?;
                    return self.splice(above, parent.node, parent.child_at, 1, vec![separator]);
                }
            }
            return Ok(());
        }

        // Split where the two halves are closest in size.
        let split = (1..records.len())
            .filter(|&i| space(&records[..i]) <= node_size && space(&records[i..]) <= node_size)
            .min_by_key(|&i| space(&records[..i]).abs_diff(space(&records[i..])))
            .ok_or_else(|| Error::no_space(space(&records) as u32, node_size as u64))?;
        let upper = records.split_off(split);
        let right = self.take_catalog_node()?;
        let packed = Self::build_node(node_size, kind, height, f_link, num, &upper)?;
        self.write_catalog_node(right, &packed)?;
        let packed = Self::build_node(node_size, kind, height, right, b_link, &records)?;
        self.write_catalog_node(num, &packed)?;
        if f_link != 0 {
            self.set_link(f_link, 4, right)?;
        }
        if kind == LEAF && self.btree_header_u32(LAST_LEAF_OFFSET)? == num {
            self.write_btree_header_u32(LAST_LEAF_OFFSET, right)?;
        }

        let separators = vec![
            Self::index_record(&records[0], num)?,
            Self::index_record(&upper[0], right)?,
        ];
        match path.split_last() {
            Some((parent, above)) => {
                self.splice(above, parent.node, parent.child_at, 1, separators)
            }
            None => {
                let root = self.take_catalog_node()?;
                let packed = Self::build_node(node_size, INDEX, height + 1, 0, 0, &separators)?;
                self.write_catalog_node(root, &packed)?;
                self.write_btree_header_u16(TREE_DEPTH_OFFSET, u16::from(height) + 1)?;
                self.write_btree_header_u32(ROOT_NODE_OFFSET, root)
            }
        }
    }

    /// The index nodes from the root down, and the leaf that `key` belongs in.
    fn tree_path(&self, key: &[u8]) -> Result<(Vec<Step>, u32)> {
        let depth = self.btree_header_u16(TREE_DEPTH_OFFSET)?;
        let mut num = self.btree_header_u32(ROOT_NODE_OFFSET)?;
        let mut path = Vec::new();
        for _ in 1..depth {
            let node = self.read_catalog_node(num)?;
            let records = records_of(&node)?;
            if node[8] != INDEX || records.is_empty() {
                return Err(Error::invalid(
                    "B-tree index",
                    format!("node {num} is not a usable index node"),
                ));
            }
            // The last child whose key does not exceed `key`, else the first.
            let (before, found) = self.position(&records, key)?;
            let child_at = if found {
                before
            } else {
                before.saturating_sub(1)
            };
            path.push(Step {
                node: num,
                child_at,
            });
            let record = &records[child_at];
            num = link(record, record.len() - 4);
        }
        Ok((path, num))
    }

    /// Hand `keep` each leaf record of the current tree from `key` on, in order,
    /// until it returns `false`.
    pub(super) fn records_from(
        &self,
        key: &[u8],
        mut keep: impl FnMut(Vec<u8>) -> Result<bool>,
    ) -> Result<()> {
        if self.btree_header_u16(TREE_DEPTH_OFFSET)? == 0 {
            return Ok(());
        }
        let total = self.btree_header_u32(TOTAL_NODES_OFFSET)?;
        let (_, mut num) = self.tree_path(key)?;
        let mut node = self.read_catalog_node(num)?;
        let mut skip = self.position(&records_of(&node)?, key)?.0;
        for _ in 0..total {
            for record in records_of(&node)?.into_iter().skip(skip) {
                if !keep(record)? {
                    return Ok(());
                }
            }
            skip = 0;
            num = link(&node, 0);
            if num == 0 || num >= total {
                break;
            }
            node = self.read_catalog_node(num)?;
        }
        Ok(())
    }

    /// How many of `records` sort before `key`, and whether the next equals it.
    fn position(&self, records: &[Vec<u8>], key: &[u8]) -> Result<(usize, bool)> {
        match self.tree {
            Tree::Catalog => {
                let catalog = crate::catalog::lookup::Catalog::open(
                    &*self.device,
                    &self.header.catalog_file,
                    self.header.block_size,
                    self.header.is_hfsx(),
                )?;
                let parse = |record: &[u8]| {
                    // `maxKeyLength` of the HFS+ catalog (TN1150).
                    CatalogKey::from_record(record, 516)
                        .map_err(|e| Error::invalid("catalog key", e.to_string()))
                };
                search(records, &parse(key)?, parse, |a, b| {
                    match catalog.compare_keys(a, b) {
                        Ordering::Less => std::cmp::Ordering::Less,
                        Ordering::Equal => std::cmp::Ordering::Equal,
                        Ordering::Greater => std::cmp::Ordering::Greater,
                    }
                })
            }
            Tree::Extents => {
                let parse = |record: &[u8]| crate::btree::key::ExtentKey::from_record(record);
                search(records, &parse(key)?, parse, |a, b| a.cmp_key(b))
            }
            Tree::Attributes => {
                // `maxKeyLength` of the attributes tree.
                let parse = |record: &[u8]| AttrKey::from_record(record, 266);
                search(records, &parse(key)?, parse, AttrKey::compare)
            }
        }
    }

    fn set_link(&mut self, num: u32, at: usize, value: u32) -> Result<()> {
        let mut node = self.read_catalog_node(num)?;
        node[at..at + 4].copy_from_slice(&value.to_be_bytes());
        self.write_catalog_node(num, &node)
    }

    /// Have enough free nodes, before anything changes, for a split at every
    /// level plus a new root.
    fn reserve_catalog_nodes(&mut self) -> Result<()> {
        let needed = u32::from(self.btree_header_u16(TREE_DEPTH_OFFSET)?) + 1;
        let free = self.btree_header_u32(FREE_NODES_OFFSET)?;
        if free >= needed {
            return Ok(());
        }
        let total = self.btree_header_u32(TOTAL_NODES_OFFSET)?;
        // Grow by as much as is in use, so that growth stays infrequent.
        self.grow_catalog((total - free).saturating_add(total).saturating_add(needed))?;
        let free = self.btree_header_u32(FREE_NODES_OFFSET)?;
        if free < needed {
            return Err(Error::no_space(needed, u64::from(free)));
        }
        Ok(())
    }

    fn take_catalog_node(&mut self) -> Result<u32> {
        let total = self.btree_header_u32(TOTAL_NODES_OFFSET)?;
        let mut free = self.btree_header_u32(FREE_NODES_OFFSET)?;
        let mut header = self.read_catalog_node(0)?;
        let node = allocate_node(&mut header, total, &mut free)?;
        self.write_catalog_node(0, &header)?;
        self.write_btree_header_u32(FREE_NODES_OFFSET, free)?;
        Ok(node)
    }
}
