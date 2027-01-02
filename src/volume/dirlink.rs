//! Directory hard links, laid out as Apple's `hfs_makelink` lays them out.
//!
//! The directory itself moves into the private folder
//! [`DIR_HARDLINKS_FOLDER`] as `dir_<CNID>`. Every name it is known by,
//! including the one it had, is a *file* record: a Finder alias of type
//! `fdrp`/`MACS` whose `special` field holds the directory's CNID. The links
//! form a list through `prevLinkID`/`nextLinkID`, and the directory records
//! the head of that list in the `com.apple.system.hfs.firstlink` attribute.
//!
//! Mining reference: `core/hfs_link.c` (`hfs_makelink`, `hfs_unlink`,
//! `createindirectlink`, `hfs_privatedir_init`) and `core/hfs_catalog.c`
//! (`cat_createlink`, `cat_makealias`, `cat_check_link_ancestry`,
//! `cat_set_childlinkbit`).

use super::*;
use crate::catalog::key::CatalogKey;
use crate::catalog::record::{
    FileRecord, FolderRecord, K_HFS_HAS_ATTRIBUTES_MASK, K_HFS_HAS_CHILD_LINK_MASK,
    K_HFS_HAS_FOLDER_COUNT_MASK, K_HFS_HAS_LINK_CHAIN_MASK, K_HFS_PLUS_FOLDER_THREAD_RECORD,
    S_IFDIR,
};

const FIRST_LINK: &str = crate::attributes::names::FIRST_LINK_NAME;

/// `kIsAlias`, `kIsInvisible` and `kNameLocked` Finder flags.
const IS_ALIAS: u16 = 0x8000;
const IS_INVISIBLE: u16 = 0x4000;
const NAME_LOCKED: u16 = 0x1000;

const ALIAS_SIZE: usize = 0x1d0;

/// The non-zero runs of `hfs_dirlink_alias_rsrc`, the resource fork every
/// directory link carries so that older systems see an alias.
const ALIAS_TEMPLATE: &[(usize, &[u8])] = &[
    (
        0x002,
        &[
            0x01, 0x00, 0x00, 0x00, 0x01, 0x9e, 0x00, 0x00, 0x00, 0x9e, 0x00, 0x00, 0x00, 0x32,
        ],
    ),
    (0x103, &[0x9a]),
    (0x109, &[0x9a, 0x00, 0x02, 0x00, 0x01]),
    (0x12e, &[0x48, 0x2b]),
    (0x186, &[0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x09]),
    (0x19a, &[0xff, 0xff]),
    (
        0x1a0,
        &[
            0x01, 0x00, 0x00, 0x00, 0x01, 0x9e, 0x00, 0x00, 0x00, 0x9e, 0x00, 0x00, 0x00, 0x32,
        ],
    ),
    (
        0x1b7,
        &[
            0x1c, 0x00, 0x32, 0x00, 0x00, 0x61, 0x6c, 0x69, 0x73, 0x00, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0xff, 0xff,
        ],
    ),
];

/// The alias resource fork for a link to the inode `target`.
fn alias_resource(volume_created: u32, private_folder: u32, target: u32) -> Vec<u8> {
    let mut data = vec![0u8; ALIAS_SIZE];
    for (at, run) in ALIAS_TEMPLATE {
        data[*at..*at + run.len()].copy_from_slice(run);
    }
    data[0x12a..0x12e].copy_from_slice(&volume_created.to_be_bytes());
    data[0x132..0x136].copy_from_slice(&private_folder.to_be_bytes());
    data[0x176..0x17a].copy_from_slice(&target.to_be_bytes());
    data
}

impl<D: BlockDeviceMut + Sync + ?Sized> WritableVolume<'_, D> {
    fn dir_link_private_folder(&self) -> Result<Option<u32>> {
        let name: Vec<u16> = DIR_HARDLINKS_FOLDER.encode_utf16().collect();
        let key = CatalogKey::for_child(ROOT_FOLDER_ID, &name);
        let Some(bytes) = self.catalog_record_bytes(&key)? else {
            return Ok(None);
        };
        let body = Self::record_body_slice(&bytes)
            .ok_or_else(|| Error::invalid("link", "short catalog record"))?;
        Ok(Some(FolderRecord::parse(body)?.folder_id.0))
    }

    /// Find or create the folder that holds linked directories.
    fn ensure_dir_hardlinks_folder(&mut self) -> Result<u32> {
        if let Some(found) = self.dir_link_private_folder()? {
            return Ok(found);
        }
        let name: Vec<u16> = DIR_HARDLINKS_FOLDER.encode_utf16().collect();
        let cnid = self.create_folder_inner(ROOT_FOLDER_ID.0, &name)?;
        let mut folder = self.read_folder_record(cnid)?;
        folder.bsd_info.file_mode = S_IFDIR | 0o1555;
        folder.bsd_info.owner_flags = UF_IMMUTABLE;
        folder.bsd_info.special = 1;
        // `frFlags`, then `frLocation`.
        folder.user_info[8..10].copy_from_slice(&(IS_INVISIBLE | NAME_LOCKED).to_be_bytes());
        folder.user_info[10..12].copy_from_slice(&16384u16.to_be_bytes());
        folder.user_info[12..14].copy_from_slice(&16384u16.to_be_bytes());
        if self.header.is_hfsx() {
            folder.flags |= K_HFS_HAS_FOLDER_COUNT_MASK;
        }
        self.replace_catalog_body(cnid, &folder.to_bytes())?;
        Ok(cnid)
    }

    /// Keep an HFSX folder's sub-folder count, which includes directory links.
    pub(super) fn adjust_subfolder_count(&mut self, cnid: u32, delta: i64) -> Result<()> {
        let mut folder = self.read_folder_record(cnid)?;
        if folder.flags & K_HFS_HAS_FOLDER_COUNT_MASK == 0 {
            return Ok(());
        }
        folder.folder_count = u32::try_from(i64::from(folder.folder_count) + delta)
            .map_err(|_| Error::overflow("folder sub-folder count"))?;
        self.replace_catalog_body(cnid, &folder.to_bytes())
    }

    /// Whether a link may live in `folder`: neither it nor any folder above it
    /// is `target`, and none of them is itself a linked directory. Without
    /// both, the tree could be made to contain itself.
    pub(super) fn check_link_ancestry(&self, folder: u32, target: u32) -> Result<()> {
        let mut cursor = folder;
        let mut budget = self.header.folder_count.saturating_add(2);
        while cursor != ROOT_PARENT_ID.0 {
            if cursor == target {
                return Err(Error::invalid(
                    "link",
                    "a directory cannot be linked or moved inside itself",
                ));
            }
            if self.read_folder_record(cursor)?.is_hard_link() {
                return Err(Error::invalid(
                    "link",
                    "a directory link cannot be placed inside a linked directory",
                ));
            }
            budget = budget
                .checked_sub(1)
                .ok_or_else(|| Error::invalid("link", "the folder hierarchy has a cycle"))?;
            cursor = self.inode_location(cursor)?.0;
        }
        Ok(())
    }

    /// Mark `folder` and everything above it as containing a directory link.
    pub(super) fn set_child_link_bit(&mut self, folder: u32) -> Result<()> {
        let mut cursor = folder;
        let mut budget = self.header.folder_count.saturating_add(2);
        while cursor != ROOT_FOLDER_ID.0 && cursor != ROOT_PARENT_ID.0 && budget > 0 {
            budget -= 1;
            let mut record = self.read_folder_record(cursor)?;
            if record.flags & K_HFS_HAS_CHILD_LINK_MASK == 0 {
                record.flags |= K_HFS_HAS_CHILD_LINK_MASK;
                self.replace_catalog_body(cursor, &record.to_bytes())?;
            }
            cursor = self.inode_location(cursor)?.0;
        }
        Ok(())
    }

    /// The head of a linked directory's chain.
    fn first_link(&mut self, inode: u32) -> Result<u32> {
        use crate::attributes::record::AttrRecord;

        for (key, record) in self.attribute_records(inode)? {
            if key.name != FIRST_LINK {
                continue;
            }
            let Some((_, body)) = crate::attributes::split_attr_record(&record) else {
                break;
            };
            if let Ok(AttrRecord::Inline { value, .. }) = AttrRecord::from_record(body) {
                let digits: String = value
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .map(|b| char::from(*b))
                    .collect();
                if let Ok(first) = digits.parse() {
                    return Ok(first);
                }
            }
            break;
        }
        Err(Error::invalid(
            "link",
            format!("directory {inode} has no readable first-link attribute"),
        ))
    }

    fn set_first_link(&mut self, inode: u32, first: u32) -> Result<()> {
        self.setxattr_inner(inode, FIRST_LINK, format!("{first}\0").as_bytes())
    }

    /// Add one name for the linked directory `inode`, at the head of its chain.
    fn add_dir_link(&mut self, parent: u32, name: &[u16], inode: u32, next: u32) -> Result<u32> {
        let file_private = self.ensure_file_hardlinks_folder()?;
        let dir_private = self.ensure_dir_hardlinks_folder()?;
        let cnid = self.insert_link_record(parent, name, inode, 0, file_private)?;

        let mut link = self.read_file_record(cnid)?;
        link.user_info[0..4].copy_from_slice(&K_ALIAS_FILE_TYPE.to_be_bytes());
        link.user_info[4..8].copy_from_slice(&K_ALIAS_CREATOR.to_be_bytes());
        link.user_info[8..10].copy_from_slice(&IS_ALIAS.to_be_bytes());
        link.bsd_info.group_id = next;
        self.replace_catalog_record(cnid, &link)?;

        let alias = alias_resource(self.header.create_date, dir_private, inode);
        self.write_resource_fork_inner(cnid, &alias)?;

        if next != 0 {
            let mut old_head = self.read_file_record(next)?;
            old_head.bsd_info.owner_id = cnid;
            self.replace_catalog_record(next, &old_head)?;
        }
        self.adjust_subfolder_count(parent, 1)?;
        self.set_child_link_bit(parent)?;
        Ok(cnid)
    }

    /// Give the directory `target` another name, `name` in `parent`.
    pub(super) fn create_dir_hard_link_inner(
        &mut self,
        parent: u32,
        name: &[u16],
        target: u32,
    ) -> Result<u32> {
        self.read_folder_record(parent)?;
        let original = self.read_folder_record(target)?;
        if target <= ROOT_FOLDER_ID.0 {
            return Err(Error::invalid("link", "the root folder cannot be linked"));
        }
        let key = CatalogKey::for_child(Cnid(parent), name);
        if self.catalog_record_bytes_folded(&key)?.is_some() {
            return Err(Error::invalid("link", "the name already exists"));
        }
        // `hfs_vnop_link`'s rules for where a directory link may be.
        let (old_parent, old_name) = self.inode_location(target)?;
        if parent == ROOT_FOLDER_ID.0 {
            return Err(Error::invalid(
                "link",
                "a directory link is not permitted in the root folder",
            ));
        }
        if !original.is_hard_link() {
            if old_parent == ROOT_FOLDER_ID.0 {
                return Err(Error::invalid(
                    "link",
                    "a folder directly under the root cannot be linked",
                ));
            }
            if old_parent == parent {
                return Err(Error::invalid(
                    "link",
                    "the link must be in a different folder from the original",
                ));
            }
        }
        for private in [self.private_file_folder()?, self.dir_link_private_folder()?]
            .into_iter()
            .flatten()
        {
            if parent == private || (old_parent == private && !original.is_hard_link()) {
                return Err(Error::invalid("link", "the private folders are off limits"));
            }
        }
        self.check_link_ancestry(parent, target)?;
        // Two alias blocks, and room for the catalog and attributes to grow.
        let alias_blocks = ALIAS_SIZE.div_ceil(self.header.block_size as usize) as u32;
        if self.header.free_blocks < 2 * alias_blocks + 4 {
            return Err(Error::invalid("link", "not enough free space"));
        }
        if self.header.attributes_file.logical_size == 0 {
            return Err(Error::unsupported(
                "directory links need an attributes file, which this volume lacks",
            ));
        }

        if !original.is_hard_link() {
            self.promote_directory(target, old_parent, &old_name)?;
        }

        let head = self.first_link(target)?;
        let cnid = self.add_dir_link(parent, name, target, head)?;
        self.set_first_link(target, cnid)?;
        let mut inode = self.read_folder_record(target)?;
        inode.bsd_info.special = inode.link_count() + 1;
        self.replace_catalog_body(target, &inode.to_bytes())?;
        Ok(cnid)
    }

    /// Move `target` into the private folder as `dir_<CNID>` and leave its
    /// first link where it was.
    fn promote_directory(&mut self, target: u32, old_parent: u32, old_name: &[u16]) -> Result<()> {
        let private = self.ensure_dir_hardlinks_folder()?;
        let inode_name: Vec<u16> = format!("{DIR_INODE_NAME_PREFIX}{target}")
            .encode_utf16()
            .collect();
        let mut inode = self.read_folder_record(target)?;
        inode.flags |= K_HFS_HAS_LINK_CHAIN_MASK | K_HFS_HAS_ATTRIBUTES_MASK;
        inode.bsd_info.special = 1;

        let mut record = CatalogKey::for_child(Cnid(private), &inode_name).to_record();
        record.extend_from_slice(&inode.to_bytes());
        let thread_key = CatalogKey::for_child(Cnid(target), &[]);
        let mut thread = thread_key.to_record();
        thread.extend_from_slice(&thread_body(
            K_HFS_PLUS_FOLDER_THREAD_RECORD,
            private,
            &inode_name,
        ));

        self.insert_catalog_record(&record)?;
        self.remove_catalog_record(&CatalogKey::for_child(Cnid(old_parent), old_name))?;
        self.remove_catalog_record(&thread_key)?;
        self.insert_catalog_record(&thread)?;
        self.change_folder_valence(private, 1)?;
        self.change_folder_valence(old_parent, -1)?;
        self.adjust_subfolder_count(private, 1)?;
        self.adjust_subfolder_count(old_parent, -1)?;

        let first = self.add_dir_link(old_parent, old_name, target, 0)?;
        self.set_first_link(target, first)
    }

    /// Remove one name of a linked directory, and the directory with it when
    /// that was the last, which needs it to be empty.
    pub(super) fn remove_dir_link(
        &mut self,
        parent: u32,
        name: &[u16],
        mut link: FileRecord,
    ) -> Result<u32> {
        let cnid = link.file_id.0;
        let target = link.bsd_info.special;
        let mut inode = self.read_folder_record(target)?;
        let last = inode.link_count() <= 1;
        if last && inode.valence > 0 {
            return Err(Error::invalid("remove", "the folder is not empty"));
        }
        let (prev, next) = (link.bsd_info.owner_id, link.bsd_info.group_id);

        self.release_resource_fork_blocks(&mut link, cnid)?;
        self.remove_catalog_record(&CatalogKey::for_child(Cnid(parent), name))?;
        self.remove_catalog_record(&CatalogKey::for_child(Cnid(cnid), &[]))?;
        self.change_folder_valence(parent, -1)?;
        self.adjust_subfolder_count(parent, -1)?;
        let files = self.header.file_count.saturating_sub(1);
        self.write_header_u32(32, files)?;
        self.header.file_count = files;

        if last {
            let (private, inode_name) = self.inode_location(target)?;
            self.delete_all_attributes(target)?;
            self.remove_catalog_record(&CatalogKey::for_child(Cnid(private), &inode_name))?;
            self.remove_catalog_record(&CatalogKey::for_child(Cnid(target), &[]))?;
            self.change_folder_valence(private, -1)?;
            self.adjust_subfolder_count(private, -1)?;
            let folders = self.header.folder_count.saturating_sub(1);
            self.write_header_u32(36, folders)?;
            self.header.folder_count = folders;
            return Ok(target);
        }

        if prev != 0 {
            let mut record = self.read_file_record(prev)?;
            record.bsd_info.group_id = next;
            self.replace_catalog_record(prev, &record)?;
        } else {
            self.set_first_link(target, next)?;
            inode = self.read_folder_record(target)?;
        }
        if next != 0 {
            let mut record = self.read_file_record(next)?;
            record.bsd_info.owner_id = prev;
            self.replace_catalog_record(next, &record)?;
        }
        inode.bsd_info.special = inode.link_count() - 1;
        self.replace_catalog_body(target, &inode.to_bytes())?;
        Ok(cnid)
    }

    /// The file record at `(parent, name)`, if it is a directory link.
    pub(super) fn dir_link_at(&self, parent: u32, name: &[u16]) -> Result<Option<FileRecord>> {
        let key = CatalogKey::for_child(Cnid(parent), name);
        let Some(bytes) = self.catalog_record_bytes(&key)? else {
            return Ok(None);
        };
        let body = Self::record_body_slice(&bytes)
            .ok_or_else(|| Error::invalid("link", "short catalog record"))?;
        if body.len() != crate::catalog::record::FILE_RECORD_SIZE {
            return Ok(None);
        }
        let record = FileRecord::parse(body)?;
        Ok(record.is_dir_link().then_some(record))
    }
}
