// SPDX-License-Identifier: BSD-2-Clause

//! The FUSE filesystem implementation.
//!
//! Each callback follows the pattern: validate/convert arguments → call the
//! `hfsplus` library → convert the result → reply. No B-tree, extent, catalog,
//! journal, or compression logic lives here.
//!
//! # Thread safety
//!
//! `fuser` requires `Filesystem + Send + Sync + 'static`. The read volume is
//! held in an `Arc` behind an `RwLock` for lazy initialization and
//! invalidation after writes. Write operations open a fresh `WritableVolume`
//! from a newly-opened `FileDevice`, then invalidate the cached read volume.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::mem::ManuallyDrop;
use std::os::unix::ffi::OsStrExt;
use std::ptr::NonNull;
use std::sync::RwLock;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fuser::Errno;
use fuser::{AccessFlags, FileHandle, INodeNo, OpenFlags, Request};
use fuser::{
    CopyFileRangeFlags, FileType, Filesystem, Generation, Mode, Owner, ReplyBmap,
    ReplyCopyFileRange, SecurityContext, SetAttr, Whence,
};
use fuser::{
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry,
    ReplyLseek, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr,
};

use hfsplus::blockdev::FileDevice;
use hfsplus::catalog::lookup::DirCursor;
use hfsplus::catalog::record::{
    S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};
use hfsplus::catalog::Cnid;
use hfsplus::volume::{
    Object, Volume, WritableVolume, DIR_HARDLINKS_FOLDER, FILE_HARDLINKS_FOLDER,
};
use hfsplus::Error as HfsError;

use crate::attr::{
    cnid_to_inode, dir_attrs_to_file_attr, file_attrs_to_file_attr, file_kind, inode_to_cnid,
};
use crate::error::errno_of;
use crate::handles::{HandleTable, OpenCounts, OpenDir, OpenFile};

/// Attribute cache TTL for the initial implementation.
const TTL: Duration = Duration::from_secs(1);

/// Holds a `FileDevice` and the `Volume` that borrows it.
///
/// The device lives in its own heap allocation, so its address does not change
/// when the holder moves. `Drop` releases the volume before the device.
pub struct VolumeHolder {
    volume: ManuallyDrop<Volume<'static, FileDevice>>,
    device: NonNull<FileDevice>,
}

// SAFETY: `device` is uniquely owned by the holder and only ever read through
// shared references, so these follow from `FileDevice` and `Volume` themselves.
unsafe impl Send for VolumeHolder where FileDevice: Send + Sync {}
unsafe impl Sync for VolumeHolder where FileDevice: Sync {}

impl Drop for VolumeHolder {
    fn drop(&mut self) {
        // SAFETY: the borrower goes first, then the allocation it borrowed,
        // which came from `Box::new` in `VolumeHolder::open`.
        unsafe {
            ManuallyDrop::drop(&mut self.volume);
            drop(Box::from_raw(self.device.as_ptr()));
        }
    }
}

impl VolumeHolder {
    fn open(image_path: &str) -> hfsplus::Result<Self> {
        let device = NonNull::from(Box::leak(Box::new(FileDevice::open(image_path)?)));
        // SAFETY: the allocation lives until `Drop`, after the volume is gone.
        match Volume::open(unsafe { &*device.as_ptr() }) {
            Ok(volume) => Ok(Self {
                volume: ManuallyDrop::new(volume),
                device,
            }),
            Err(e) => {
                // SAFETY: nothing borrows the device: opening the volume failed.
                drop(unsafe { Box::from_raw(device.as_ptr()) });
                Err(e)
            }
        }
    }

    /// The cached read-only volume.
    #[doc(hidden)]
    pub fn volume(&self) -> &Volume<'static, FileDevice> {
        &self.volume
    }
}

/// Open `image_path` read-only and check that it can be served.
fn make_holder(image_path: &str) -> hfsplus::Result<(VolumeHolder, bool)> {
    let holder = VolumeHolder::open(image_path)?;
    let volume = holder.volume();

    // Refuse volumes marked with kHFSContentProtectionMask (bit 30). This flag
    // indicates the volume *may* contain content-protected files whose data
    // forks are encrypted. Since per-file decryption is not implemented
    // (see docs/encryption.md), mounting such a volume would risk serving
    // ciphertext as file contents. See docs/encryption.md section 1.
    if volume.header().attribute_flags().has_content_protection() {
        return Err(hfsplus::error::Error::unsupported(
            "content protection: volume has per-file encryption (bit 30 set); \
             this build does not implement decryption — see docs/encryption.md",
        ));
    }

    let expanded = volume.header().has_expanded_times();
    Ok((holder, expanded))
}

/// The FUSE filesystem object.
///
/// Stores the image path and a lazily-initialized, cached read volume behind an
/// `RwLock`. Write operations open a fresh `WritableVolume`, perform the
/// mutation, and then invalidate the cache so subsequent reads observe the new
/// on-disk state.
/// Lock mode held by a specific owner.
#[derive(Clone, Copy, Debug, PartialEq)]
enum LockMode {
    Shared,
    Exclusive,
}

/// Per-inode lock state, tracking all owners' lock modes.
struct InodeLockState {
    /// Map from owner token to the owner's lock mode.
    owners: HashMap<u64, LockMode>,
}

pub struct HfsPlusFilesystem {
    image_path: String,
    /// Cached read volume. Set to `None` after a write so the next read
    /// re-opens from disk.
    volume: RwLock<Option<Arc<VolumeHolder>>>,
    expanded_times: bool,
    handles: HandleTable,
    open_files: OpenCounts,
    /// Per-inode lock state, keyed by CNID. Each entry tracks all owners
    /// and their lock modes for that inode.
    inode_locks: Mutex<HashMap<Cnid, InodeLockState>>,
}

impl HfsPlusFilesystem {
    /// Mount `image_path` as a read-only FUSE filesystem.
    pub fn open(image_path: &str) -> hfsplus::Result<Self> {
        let (holder, expanded) = make_holder(image_path)?;
        Ok(Self {
            image_path: image_path.to_string(),
            volume: RwLock::new(Some(Arc::new(holder))),
            expanded_times: expanded,
            handles: HandleTable::default(),
            open_files: OpenCounts::default(),
            inode_locks: Mutex::new(HashMap::new()),
        })
    }

    /// Mount `image_path` as a writable FUSE filesystem.
    ///
    /// Validates that the image can be opened read-write and that the volume
    /// is sound. The read volume is cached until invalidated by a write
    /// operation.
    pub fn open_writable(image_path: &str) -> hfsplus::Result<Self> {
        // Validate writability by opening the device read-write.
        let mut probe = FileDevice::open_writable(image_path)?;
        // Nothing is open yet, so any open-unlinked file is a leftover.
        WritableVolume::open(&mut probe)?.remove_orphans()?;
        drop(probe);

        let (holder, expanded) = make_holder(image_path)?;
        Ok(Self {
            image_path: image_path.to_string(),
            volume: RwLock::new(Some(Arc::new(holder))),
            expanded_times: expanded,
            handles: HandleTable::default(),
            open_files: OpenCounts::default(),
            inode_locks: Mutex::new(HashMap::new()),
        })
    }

    /// Lazily get a reference to the cached read volume.
    ///
    /// Returns a clone of the `Arc<VolumeHolder>` so the caller can access the
    /// volume without holding the lock. On first access (or after invalidation),
    /// the volume is opened from the image path.
    #[doc(hidden)]
    pub fn get_read_volume(&self) -> hfsplus::Result<Arc<VolumeHolder>> {
        // Fast path: check if the volume is cached.
        {
            let guard = self.volume.read().unwrap();
            if let Some(holder) = guard.as_ref() {
                return Ok(Arc::clone(holder));
            }
        }

        // Slow path: need to initialize. Upgrade to write lock.
        let mut guard = self.volume.write().unwrap();
        if guard.is_none() {
            let (holder, _) = make_holder(&self.image_path)?;
            *guard = Some(Arc::new(holder));
        }
        Ok(Arc::clone(guard.as_ref().unwrap()))
    }

    /// Open a fresh writable volume, run `f`, then invalidate the read cache.
    ///
    /// Each write operation gets its own `FileDevice` opened read-write. After
    /// the closure returns, the cached read volume is set to `None` so the next
    /// read re-opens from disk and sees the mutation.
    #[doc(hidden)]
    pub fn with_writable<R>(
        &self,
        f: impl FnOnce(&mut WritableVolume<FileDevice>) -> hfsplus::Result<R>,
    ) -> hfsplus::Result<R> {
        let mut device = FileDevice::open_writable(&self.image_path)?;
        let result = {
            let mut wvol = WritableVolume::open(&mut device)?;
            f(&mut wvol)
        };

        // Invalidate the cached read volume.
        let mut guard = self.volume.write().unwrap();
        *guard = None;

        result
    }

    /// Attributes of `object`, counting no links for an open-unlinked file.
    fn attr_of(&self, object: &Object, volume: &Volume<'_, FileDevice>) -> fuser::FileAttr {
        let mut attr = object_to_attr(object, volume, self.expanded_times);
        if self.open_files.is_unlinked(object.cnid().0) {
            attr.nlink = 0;
        }
        attr
    }

    /// The inode of the open file that `name` in `parent` leads to, if any.
    fn open_file_at(&self, parent: Cnid, name: &[u16]) -> hfsplus::Result<Option<u32>> {
        let holder = self.get_read_volume()?;
        let object = holder
            .volume
            .lookup(parent, name)?
            .map(|o| holder.volume.resolve_link(o))
            .transpose()?;
        Ok(match object {
            Some(Object::File(file)) if self.open_files.is_open(file.cnid.0) => Some(file.cnid.0),
            _ => None,
        })
    }

    /// Write `data` into the file `cnid` at `offset`.
    #[doc(hidden)]
    pub fn write_range(&self, cnid: u32, offset: u64, data: &[u8]) -> hfsplus::Result<()> {
        self.with_writable(|wvol| wvol.write_at(cnid, offset, data))
    }

    /// Look up an object by CNID from the cached volume.
    ///
    /// Look up an object by CNID from the cached volume.
    ///
    /// Convenience for callbacks that need both the object and the volume.
    #[doc(hidden)]
    pub fn lookup_cnid(&self, cnid: Cnid) -> hfsplus::Result<Option<Object>> {
        let holder = self.get_read_volume()?;
        holder.volume.lookup_cnid(cnid)
    }

    /// Whether `name` in `parent` is a directory with entries.
    fn is_non_empty_dir(&self, parent: Cnid, name: &[u16]) -> hfsplus::Result<bool> {
        let holder = self.get_read_volume()?;
        let Some(entry) = holder.volume.lookup(parent, name)? else {
            return Ok(false);
        };
        Ok(match entry {
            Object::Directory(d) => d.valence > 0,
            // A directory link can go while the directory has other names.
            Object::File(f) if f.record.is_dir_link() => matches!(
                holder.volume.resolve_link(Object::File(f))?,
                Object::Directory(d) if d.valence > 0 && d.bsd_info.special <= 1
            ),
            Object::File(_) => false,
        })
    }

    /// All visible children of a directory. The hard-link metadata folders in
    /// the root are hidden.
    fn list_dir(&self, ino: INodeNo) -> hfsplus::Result<(Arc<VolumeHolder>, Vec<Object>)> {
        let holder = self.get_read_volume()?;
        let cnid = inode_to_cnid(ino);
        let (mut entries, _) = holder
            .volume
            .read_dir_plus(cnid, DirCursor::start(), usize::MAX)?;
        if ino == INodeNo::ROOT {
            entries.retain(|e| {
                let name = String::from_utf16_lossy(e.name());
                ![
                    FILE_HARDLINKS_FOLDER,
                    DIR_HARDLINKS_FOLDER,
                    ".journal",
                    ".journal_info_block",
                ]
                .contains(&name.as_str())
            });
        }
        let entries = entries
            .into_iter()
            .map(|e| holder.volume.resolve_link(e))
            .collect::<hfsplus::Result<Vec<_>>>()?;
        Ok((holder, entries))
    }

    /// Give a just-created object the caller's ownership and requested mode,
    /// then return its attributes as stored on disk.
    fn finish_create(
        &self,
        req: &Request,
        parent: Cnid,
        cnid: u32,
        mode: Option<u32>,
    ) -> hfsplus::Result<fuser::FileAttr> {
        let parent_info = match self.lookup_cnid(parent)? {
            Some(Object::Directory(d)) => Some((d.bsd_info.file_mode, d.bsd_info.group_id)),
            _ => None,
        };
        // BSD always inherits the directory's group; Linux only under setgid.
        let gid = match parent_info {
            Some((m, g)) if cfg!(not(target_os = "linux")) || m & 0o2000 != 0 => Some(g),
            _ => req.gid(),
        };
        let changes = hfsplus::volume::FileMetadataChanges {
            mode,
            uid: req.uid(),
            gid,
            atime: None,
            mtime: None,
            ctime: None,
            birthtime: None,
            finder_info: None,
        };
        self.with_writable(|wvol| wvol.modify_file_metadata(cnid, changes))?;

        let holder = self.get_read_volume()?;
        let object = holder
            .volume
            .lookup_cnid(Cnid(cnid))?
            .ok_or(HfsError::NotFound { what: "inode" })?;
        Ok(object_to_attr(
            &object,
            holder.volume(),
            self.expanded_times,
        ))
    }

    /// Invalidate the cached read volume so the next read sees fresh data.
    #[doc(hidden)]
    pub fn invalidate_volume(&self) {
        let mut guard = self.volume.write().unwrap();
        *guard = None;
    }
}

/// Internal helper: convert an `hfsplus::Error` to a FUSE `Errno`.
fn fuse_errno(e: &hfsplus::Error) -> Errno {
    errno_of(e)
}

/// Internal helper: the full POSIX mode (type and permission bits) of an object,
/// as stored in the catalog record's BSD info.
fn object_mode(object: &Object) -> u32 {
    match object {
        Object::Directory(dir) => u32::from(dir.bsd_info.file_mode),
        Object::File(file) => u32::from(file.bsd_info.file_mode),
    }
}

/// Internal helper: a `SetAttr` `SystemTime` to Unix seconds (0 if pre-epoch).
fn system_time_to_unix_secs(t: std::time::SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Internal helper: a `SetAttr` time to Unix seconds, treating `Now` as the
/// current time. Absent attributes are handled by the caller.
fn time_to_unix_secs(t: fuser::TimeOrNow) -> i64 {
    match t {
        fuser::TimeOrNow::SpecificTime(t) => system_time_to_unix_secs(t),
        fuser::TimeOrNow::Now => system_time_to_unix_secs(std::time::SystemTime::now()),
    }
}

/// Convert a FUSE name (bytes) to UTF-16 for HFS+.
fn name_to_utf16(name: &OsStr) -> Result<Vec<u16>, Errno> {
    let name = std::str::from_utf8(name.as_bytes()).map_err(|_| Errno::EILSEQ)?;
    let utf16: Vec<u16> = name.encode_utf16().collect();
    if utf16.len() > 255 {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(utf16)
}

/// Internal helper: convert an `Object` to a `fuser::FileAttr`.
fn object_to_attr<D: hfsplus::blockdev::BlockDevice + ?Sized>(
    object: &Object,
    vol: &hfsplus::volume::Volume<'_, D>,
    expanded: bool,
) -> fuser::FileAttr {
    match object {
        Object::Directory(dir) => dir_attrs_to_file_attr(dir, expanded),
        Object::File(file) => file_attrs_to_file_attr(file, vol, expanded),
    }
}

/// Map an HFS+ object to a FUSE file type.
fn entry_file_type(object: &Object) -> FileType {
    match object {
        Object::Directory(_) => FileType::Directory,
        Object::File(file) => file_kind(file),
    }
}

/// Convert a UTF-16 name back to bytes for FUSE directory entries.
fn utf16_to_bytes(name: &[u16]) -> Vec<u8> {
    let s = String::from_utf16_lossy(name);
    s.into_bytes()
}

impl Filesystem for HfsPlusFilesystem {
    fn init(
        &mut self,
        _req: &Request,
        _config: &mut fuser::KernelConfig,
    ) -> Result<(), std::io::Error> {
        Ok(())
    }

    fn destroy(&self) {
        let mut guard = self.volume.write().unwrap();
        *guard = None;
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let utf16 = match name_to_utf16(name) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };
        let parent_cnid = inode_to_cnid(parent);

        match self.get_read_volume() {
            Ok(holder) => match holder
                .volume
                .lookup(parent_cnid, &utf16)
                .and_then(|o| o.map(|o| holder.volume.resolve_link(o)).transpose())
            {
                Ok(Some(object)) => {
                    let attr = object_to_attr(&object, holder.volume(), self.expanded_times);
                    reply.entry(&TTL, &attr, Generation(0));
                }
                Ok(None) => reply.error(Errno::ENOENT),
                Err(e) => reply.error(fuse_errno(&e)),
            },
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn forget(&self, _req: &Request, _ino: INodeNo, _nlookup: u64) {}

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let holder = match self.get_read_volume() {
            Ok(h) => h,
            Err(e) => {
                reply.error(fuse_errno(&e));
                return;
            }
        };
        match holder.volume.lookup_cnid(inode_to_cnid(ino)) {
            Ok(Some(object)) => {
                reply.attr(&TTL, &self.attr_of(&object, holder.volume()));
            }
            Ok(None) => reply.error(Errno::ENOENT),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        match self.lookup_cnid(inode_to_cnid(ino)) {
            Ok(Some(object)) => match self.get_read_volume() {
                Ok(holder) => match holder.volume.read_link(&object) {
                    Ok(target) => reply.data(target.as_bytes()),
                    Err(e) => reply.error(fuse_errno(&e)),
                },
                Err(e) => reply.error(fuse_errno(&e)),
            },
            Ok(None) => reply.error(Errno::ENOENT),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn lseek(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        whence: Whence,
        reply: ReplyLseek,
    ) {
        let cnid = inode_to_cnid(ino);
        let result = match self.get_read_volume() {
            Ok(holder) => match self.lookup_cnid(cnid) {
                Ok(Some(object)) if !object.is_dir() => match whence {
                    Whence::Data => match holder.volume.seek_data(&object, offset) {
                        Ok(Some(pos)) => Ok(pos),
                        Ok(None) => Err(Errno::ENXIO),
                        Err(e) => Err(fuse_errno(&e)),
                    },
                    Whence::Hole => match holder.volume.seek_hole(&object, offset) {
                        Ok(Some(pos)) => Ok(pos),
                        Ok(None) => Err(Errno::ENXIO),
                        Err(e) => Err(fuse_errno(&e)),
                    },
                },
                Ok(Some(_)) => Err(Errno::EISDIR),
                Ok(None) => Err(Errno::ENOENT),
                Err(e) => Err(fuse_errno(&e)),
            },
            Err(e) => Err(fuse_errno(&e)),
        };
        match result {
            Ok(pos) => reply.offset(pos),
            Err(e) => reply.error(e),
        }
    }

    fn bmap(&self, _req: &Request, ino: INodeNo, _blocksize: u32, idx: u64, reply: ReplyBmap) {
        // FUSE passes the logical block index; the block size is the FUSE-level
        // block size (the volume allocation block size). Translate the index to a
        // byte offset and ask the library for the physical device byte offset.
        let holder = match self.get_read_volume() {
            Ok(h) => h,
            Err(e) => {
                reply.error(fuse_errno(&e));
                return;
            }
        };
        let cnid = inode_to_cnid(ino);
        match holder.volume.lookup_cnid(cnid) {
            Ok(Some(object)) => {
                if object.is_dir() {
                    reply.error(Errno::EISDIR);
                    return;
                }
                let block_size = u64::from(holder.volume.header().block_size);
                let offset = idx * block_size;
                match holder.volume.bmap(&object, offset) {
                    Ok(phys) => reply.bmap(phys / block_size),
                    Err(e) => reply.error(fuse_errno(&e)),
                }
            }
            Ok(None) => reply.error(Errno::ENOENT),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        match self.lookup_cnid(inode_to_cnid(ino)) {
            Ok(Some(object)) if !object.is_dir() => {
                self.open_files.opened(inode_to_cnid(ino).0);
                let fh = self
                    .handles
                    .insert_file(OpenFile::new_file(inode_to_cnid(ino)));
                reply.opened(FileHandle(fh), fuser::FopenFlags::empty());
            }
            Ok(Some(_)) => reply.error(Errno::EISDIR),
            Ok(None) => reply.error(Errno::ENOENT),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        let cnid = inode_to_cnid(ino);
        match self.get_read_volume() {
            Ok(holder) => match holder.volume.lookup_cnid(cnid) {
                Ok(Some(object)) => match holder.volume.read(&object, offset, size as usize) {
                    Ok(data) => reply.data(&data),
                    Err(e) => reply.error(fuse_errno(&e)),
                },
                Ok(None) => reply.error(Errno::ENOENT),
                Err(e) => reply.error(fuse_errno(&e)),
            },
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.handles.remove(fh.0);
        let cnid_raw = inode_to_cnid(ino).0;

        // Remove this owner's lock from the inode's lock state.
        let mut inode_guard = self.inode_locks.lock().unwrap();
        if let Some(inode_state) = inode_guard.get_mut(&Cnid(cnid_raw)) {
            inode_state.owners.remove(&fh.0);
        }

        if self.open_files.closed(cnid_raw) {
            if let Err(e) = self.with_writable(|wvol| wvol.remove_orphan(cnid_raw)) {
                // The next writable mount removes it.
                eprintln!("hfsplus-fuse: deleting closed file {cnid_raw}: {e}");
            }
        }
        reply.ok();
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        match self.lookup_cnid(inode_to_cnid(ino)) {
            Ok(Some(object)) if object.is_dir() => {
                let cursor = DirCursor::start();
                let fh = self.handles.insert_dir(OpenDir {
                    cnid: inode_to_cnid(ino),
                    cursor,
                });
                reply.opened(FileHandle(fh), fuser::FopenFlags::empty());
            }
            Ok(Some(_)) => reply.error(Errno::ENOTDIR),
            Ok(None) => reply.error(Errno::ENOENT),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        match self.list_dir(ino) {
            Ok((_, entries)) => {
                // The offset handed back with an entry is where the *next*
                // call resumes, hence `index + 1`.
                let dots =
                    [".", ".."].map(|n| (ino, FileType::Directory, OsStr::new(n).to_owned()));
                let children = entries.iter().map(|e| {
                    (
                        INodeNo(cnid_to_inode(e.cnid())),
                        entry_file_type(e),
                        OsStr::from_bytes(&utf16_to_bytes(e.name())).to_owned(),
                    )
                });
                let all = dots.into_iter().chain(children);
                for (index, (ino, kind, name)) in (0_u64..).zip(all).skip(offset as usize) {
                    if reply.add(ino, index + 1, kind, &name) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.handles.remove(fh.0);
        reply.ok();
    }

    fn readdirplus(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        match self.list_dir(ino) {
            Ok((holder, entries)) => {
                for (index, entry) in (1_u64..).zip(entries.iter()).skip(offset as usize) {
                    let attr = object_to_attr(entry, holder.volume(), self.expanded_times);
                    let name = utf16_to_bytes(entry.name());
                    let name = OsStr::from_bytes(&name);
                    if reply.add(index, name, &TTL, &attr, Generation(0)) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        match self.get_read_volume() {
            Ok(holder) => match holder.volume.statfs() {
                Ok(stat) => {
                    reply.statfs(
                        stat.total_blocks as u64,
                        stat.free_blocks as u64,
                        stat.free_blocks as u64,
                        stat.file_count as u64 + stat.folder_count as u64,
                        0,
                        stat.block_size,
                        stat.max_name_len,
                        stat.block_size,
                    );
                }
                Err(e) => reply.error(fuse_errno(&e)),
            },
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn access(&self, _req: &Request, _ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        reply.ok();
    }

    // =========================================================================
    // Writable operations
    // =========================================================================

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        umask: Mode,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let utf16 = match name_to_utf16(name) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };

        let parent_cnid = inode_to_cnid(parent);
        // `Mode` carries permission bits only; `create` always makes a regular
        // file, so the file-type bits are supplied here.
        let mode = u32::from(S_IFREG) | (mode.bits() & !umask.bits() & 0o7777) as u32;
        let made = self
            .with_writable(|wvol| wvol.create_file(parent_cnid.0, &utf16))
            .and_then(|cnid| {
                let attr = self.finish_create(req, parent_cnid, cnid, Some(mode))?;
                Ok((cnid, attr))
            });
        match made {
            Ok((cnid, attr)) => {
                self.open_files.opened(cnid);
                let fh = self.handles.insert_file(OpenFile::new_file(Cnid(cnid)));
                reply.created(
                    &TTL,
                    &attr,
                    Generation(0),
                    FileHandle(fh),
                    fuser::FopenFlags::empty(),
                );
            }
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn mknod(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        kind: FileType,
        mode: Mode,
        umask: Mode,
        rdev: u32,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let utf16 = match name_to_utf16(name) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        let parent_cnid = inode_to_cnid(parent);
        // `Mode` carries permission bits only; the file-type bits come from the
        // separate `kind` argument. The kernel may already have applied the
        // umask, but applying it again is idempotent against a umask of zero
        // bits and matches the previous behaviour when it had not.
        let perms = mode.bits() & !umask.bits() & 0o7777;
        let file_mode = match kind {
            FileType::RegularFile => S_IFREG,
            FileType::Directory => S_IFDIR,
            FileType::Symlink => S_IFLNK,
            FileType::CharDevice => S_IFCHR,
            FileType::BlockDevice => S_IFBLK,
            FileType::NamedPipe => S_IFIFO,
            FileType::Socket => S_IFSOCK,
        };
        let mode = u32::from(file_mode) | u32::from(perms);
        // The kernel has already refused device nodes from unprivileged callers.
        let made = self
            .with_writable(|wvol| {
                if kind == FileType::RegularFile {
                    wvol.create_file(parent_cnid.0, &utf16)
                } else {
                    wvol.create_special(parent_cnid.0, &utf16, mode as u16, rdev)
                }
            })
            .and_then(|cnid| self.finish_create(req, parent_cnid, cnid, Some(mode)));
        match made {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: Mode,
        umask: Mode,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let utf16 = match name_to_utf16(name) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };

        let parent_cnid = inode_to_cnid(parent);
        // `Mode` is permission bits only; a directory is always S_IFDIR.
        let mode = u32::from(S_IFDIR) | (mode.bits() & !umask.bits() & 0o7777) as u32;
        let made = self
            .with_writable(|wvol| wvol.create_folder(parent_cnid.0, &utf16))
            .and_then(|cnid| self.finish_create(req, parent_cnid, cnid, Some(mode)));
        match made {
            Ok(attr) => {
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let utf16 = match name_to_utf16(name) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };

        let parent_cnid = inode_to_cnid(parent);
        let removed = self
            .open_file_at(parent_cnid, &utf16)
            .and_then(|open| match open {
                Some(cnid) => {
                    if self.with_writable(|wvol| wvol.unlink_open(parent_cnid.0, &utf16))? {
                        self.open_files.unlinked(cnid);
                    }
                    Ok(())
                }
                None => self
                    .with_writable(|wvol| wvol.unlink(parent_cnid.0, &utf16))
                    .map(|_| ()),
            });
        match removed {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let utf16 = match name_to_utf16(name) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };

        let parent_cnid = inode_to_cnid(parent);
        match self.is_non_empty_dir(parent_cnid, &utf16) {
            Ok(false) => {}
            Ok(true) => return reply.error(Errno::ENOTEMPTY),
            Err(e) => return reply.error(fuse_errno(&e)),
        }
        match self.with_writable(|wvol| wvol.unlink(parent_cnid.0, &utf16)) {
            Ok(_) => reply.ok(),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn link(
        &self,
        _req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        let utf16 = match name_to_utf16(newname) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };

        let parent_cnid = inode_to_cnid(newparent).0;
        let target_cnid = inode_to_cnid(ino).0;
        match self.with_writable(|wvol| wvol.create_hard_link(parent_cnid, &utf16, target_cnid)) {
            Ok(cnid) => {
                self.invalidate_volume();
                match self.get_read_volume() {
                    Ok(holder) => match holder
                        .volume
                        .lookup_cnid(Cnid(cnid))
                        .and_then(|o| o.map(|o| holder.volume.resolve_link(o)).transpose())
                    {
                        Ok(Some(object)) => {
                            let attr =
                                object_to_attr(&object, holder.volume(), self.expanded_times);
                            reply.entry(&TTL, &attr, Generation(0));
                        }
                        _ => reply.error(Errno::ENOENT),
                    },
                    Err(e) => reply.error(fuse_errno(&e)),
                }
            }
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: fuser::RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let from_name = match name_to_utf16(name) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };
        let to_name = match name_to_utf16(newname) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };

        // Exchange and whiteout are not implemented, and neither is
        // RENAME_NOREPLACE at the FUSE level: a no-replace attempt that would
        // hit an existing destination is rejected below as EEXIST. The
        // underlying constant is Linux-only in fuser, so the permitted-flag
        // check is gated on Linux and every other platform simply rejects any
        // non-zero flag.
        #[cfg(target_os = "linux")]
        let unsupported = flags.bits() & !fuser::RenameFlags::RENAME_NOREPLACE.bits() != 0;
        #[cfg(not(target_os = "linux"))]
        let unsupported = flags.bits() != 0;
        if unsupported {
            return reply.error(Errno::EINVAL);
        }

        let from_parent = inode_to_cnid(parent);
        let to_parent = inode_to_cnid(newparent);
        // A destination with the source's own CNID is a case-only rename.
        let replaces = self.get_read_volume().and_then(|holder| {
            let from = holder.volume.lookup(from_parent, &from_name)?;
            let to = holder.volume.lookup(to_parent, &to_name)?;
            Ok(matches!((from, to), (Some(f), Some(t)) if f.cnid() != t.cnid()))
        });
        let replaces = match replaces {
            Ok(r) => r,
            Err(e) => return reply.error(fuse_errno(&e)),
        };
        // A destination that is still open outlives its name, as in `unlink`.
        let open_destination = match replaces.then(|| self.open_file_at(to_parent, &to_name)) {
            Some(Ok(open)) => open,
            Some(Err(e)) => return reply.error(fuse_errno(&e)),
            None => None,
        };
        if replaces {
            if flags.bits() != 0 {
                return reply.error(Errno::EEXIST);
            }
            match self.is_non_empty_dir(to_parent, &to_name) {
                Ok(false) => {}
                Ok(true) => return reply.error(Errno::ENOTEMPTY),
                Err(e) => return reply.error(fuse_errno(&e)),
            }
        }
        if let Some(cnid) = open_destination {
            return match self.with_writable(|wvol| {
                wvol.rename_replace_open(from_parent.0, &from_name, to_parent.0, &to_name)
            }) {
                Ok(kept) => {
                    if kept {
                        self.open_files.unlinked(cnid);
                    }
                    reply.ok()
                }
                Err(e) => reply.error(fuse_errno(&e)),
            };
        }
        let renamed = self.with_writable(|wvol| {
            let op = if replaces {
                WritableVolume::rename_replace
            } else {
                WritableVolume::rename
            };
            op(wvol, from_parent.0, &from_name, to_parent.0, &to_name)
        });
        match renamed {
            Ok(_) => reply.ok(),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: fuser::WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        let cnid = inode_to_cnid(ino).0;
        match self.write_range(cnid, offset, data) {
            Ok(()) => reply.written(data.len() as u32),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        _fh: Option<FileHandle>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let cnid = inode_to_cnid(ino).0;

        // `Mode` holds permission bits only; chmod leaves the file type alone,
        // so re-attach the type currently on the inode. An absent attribute is
        // left absent (None), never defaulted to zero.
        let mode_u32 = match changes.mode {
            Some(mode) => match self.get_read_volume() {
                Ok(holder) => match holder.volume.lookup_cnid(Cnid(cnid)) {
                    Ok(Some(object)) => {
                        let current_type = object_mode(&object) & u32::from(S_IFMT);
                        Some(current_type | mode.bits() as u32)
                    }
                    Ok(None) => return reply.error(Errno::ENOENT),
                    Err(e) => return reply.error(fuse_errno(&e)),
                },
                Err(e) => return reply.error(fuse_errno(&e)),
            },
            None => None,
        };

        if let Some(new_size) = changes.size {
            // `truncate_file` refuses a no-op, which POSIX (and O_TRUNC on an
            // empty file) expects to succeed.
            let unchanged = self.get_read_volume().and_then(|holder| {
                Ok(holder
                    .volume
                    .lookup_cnid(Cnid(cnid))?
                    .is_some_and(|o| o.posix_size(holder.volume()) == new_size))
            });
            let truncated = match unchanged {
                Ok(true) => Ok(()),
                Ok(false) => self.with_writable(|wvol| wvol.truncate_file(cnid, new_size)),
                Err(e) => Err(e),
            };
            match truncated {
                Ok(_) => {}
                Err(e) => {
                    reply.error(fuse_errno(&e));
                    return;
                }
            }
        }

        let has_meta_changes = mode_u32.is_some()
            || changes.uid.is_some()
            || changes.gid.is_some()
            || changes.atime.is_some()
            || changes.mtime.is_some()
            || changes.crtime.is_some();
        if has_meta_changes {
            let changes_meta = hfsplus::volume::FileMetadataChanges {
                mode: mode_u32,
                uid: changes.uid,
                gid: changes.gid,
                atime: changes.atime.map(time_to_unix_secs),
                mtime: changes.mtime.map(time_to_unix_secs),
                // Linux does not send a ctime with chmod or chown.
                ctime: Some(system_time_to_unix_secs(
                    changes.ctime.unwrap_or_else(std::time::SystemTime::now),
                )),
                birthtime: changes.crtime.map(system_time_to_unix_secs),
                finder_info: None,
            };
            match self.with_writable(|wvol| wvol.modify_file_metadata(cnid, changes_meta)) {
                Ok(_) => {}
                Err(e) => {
                    reply.error(fuse_errno(&e));
                    return;
                }
            }
        }

        // Report the (possibly updated) attributes from a fresh read.
        match self.get_read_volume() {
            Ok(holder) => match holder.volume.lookup_cnid(Cnid(cnid)) {
                Ok(Some(object)) => {
                    reply.attr(&TTL, &self.attr_of(&object, holder.volume()));
                }
                Ok(None) => reply.error(Errno::ENOENT),
                Err(e) => reply.error(fuse_errno(&e)),
            },
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn symlink(
        &self,
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &std::path::Path,
        _owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        let utf16 = match name_to_utf16(link_name) {
            Ok(n) => n,
            Err(e) => {
                reply.error(e);
                return;
            }
        };

        let parent_cnid = inode_to_cnid(parent).0;
        let target = target.to_string_lossy();
        let target_bytes = target.as_bytes();
        let made = self
            .with_writable(|wvol| wvol.create_symlink(parent_cnid, &utf16, target_bytes))
            .and_then(|cnid| self.finish_create(req, Cnid(parent_cnid), cnid, None));
        match made {
            Ok(attr) => {
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn setxattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        flags: fuser::XattrFlags,
        _position: u32,
        _kill_sgid: bool,
        reply: ReplyEmpty,
    ) {
        let cnid = inode_to_cnid(ino).0;
        let name_str = match std::str::from_utf8(name.as_bytes()) {
            Ok(s) => s,
            Err(_) => {
                reply.error(Errno::EINVAL);
                return;
            }
        };

        // Block writes to internal system-managed attributes. These carry
        // filesystem bookkeeping (content protection, decmpfs compression, hard
        // link chains, resource fork) and cannot be safely set or removed by
        // userspace. See docs/encryption.md section 2.
        if hfsplus::attributes::names::is_system_attribute(name_str) {
            reply.error(Errno::EPERM);
            return;
        }

        // Honour the setxattr(2) create/replace flags where the platform's
        // `XattrFlags` defines them (Linux, macOS and the BSDs that expose them).
        // The library's `setxattr` always inserts, so check existence first to
        // express the semantics the kernel expects: CREATE fails with EEXIST when
        // the name exists, REPLACE fails with ENODATA when it does not. `position`
        // is not meaningful for xattrs and is ignored. `kill_sgid` is only
        // meaningful with FUSE_SETXATTR_EXT, which the HFS+ attribute model does
        // not use.
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = flags;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let exists = match self.get_read_volume() {
            Ok(holder) => match holder.volume.lookup_cnid(Cnid(cnid)) {
                Ok(Some(object)) => holder
                    .volume
                    .getxattr(&object, name_str)
                    .is_ok_and(|v| v.is_some()),
                _ => false,
            },
            Err(_) => false,
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if flags.contains(fuser::XattrFlags::XATTR_CREATE) && exists {
                reply.error(Errno::EEXIST);
                return;
            }
            if flags.contains(fuser::XattrFlags::XATTR_REPLACE) && !exists {
                reply.error(Errno::NO_XATTR);
                return;
            }
        }

        match self.with_writable(|wvol| wvol.setxattr(cnid, name_str, value)) {
            Ok(_) => reply.ok(),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn removexattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let cnid = inode_to_cnid(ino).0;
        let name_str = match std::str::from_utf8(name.as_bytes()) {
            Ok(s) => s,
            Err(_) => {
                reply.error(Errno::EINVAL);
                return;
            }
        };

        // Block removal of internal system-managed attributes. See setxattr.
        if hfsplus::attributes::names::is_system_attribute(name_str) {
            reply.error(Errno::EPERM);
            return;
        }

        match self.with_writable(|wvol| wvol.removexattr(cnid, name_str)) {
            Ok(_) => reply.ok(),
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let cnid = inode_to_cnid(ino);
        let name_str = match std::str::from_utf8(name.as_bytes()) {
            Ok(s) => s,
            Err(_) => {
                reply.error(Errno::EINVAL);
                return;
            }
        };

        // Filter internal system-managed attribute names from the public
        // getxattr interface. `com.apple.decmpfs` is hidden by Apple's own
        // xattr interface, and `com.apple.system.cprotect` is internal
        // encryption metadata that must not be exposed as ordinary data.
        // See docs/encryption.md section 2.
        if name_str == hfsplus::attributes::names::DECOMPRESSION_NAME
            || name_str == hfsplus::attributes::names::CONTENT_PROTECTION_NAME
        {
            reply.error(Errno::NO_XATTR);
            return;
        }

        match self.get_read_volume() {
            Ok(holder) => match holder.volume.lookup_cnid(cnid) {
                Ok(Some(object)) => match holder.volume.getxattr(&object, name_str) {
                    Ok(Some(value)) => {
                        if size == 0 {
                            reply.size(value.len() as u32);
                        } else if value.len() <= size as usize {
                            reply.data(&value);
                        } else {
                            reply.error(Errno::ERANGE);
                        }
                    }
                    Ok(None) => reply.error(Errno::NO_XATTR),
                    Err(e) => reply.error(fuse_errno(&e)),
                },
                Ok(None) => reply.error(Errno::ENOENT),
                Err(e) => reply.error(fuse_errno(&e)),
            },
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let cnid = inode_to_cnid(ino);
        match self.get_read_volume() {
            Ok(holder) => match holder.volume.lookup_cnid(cnid) {
                Ok(Some(object)) => match holder.volume.listxattr(&object) {
                    Ok(names) => {
                        // FUSE expects a NUL-separated list of attribute names.
                        // Filter out internal system-managed names that are
                        // hidden from the public xattr interface. See getxattr
                        // comment for the justification.
                        let hidden = [
                            hfsplus::attributes::names::DECOMPRESSION_NAME,
                            hfsplus::attributes::names::CONTENT_PROTECTION_NAME,
                        ];
                        let mut buf = Vec::new();
                        for n in &names {
                            if hidden.iter().any(|h| *h == n) {
                                continue;
                            }
                            buf.extend_from_slice(n.as_bytes());
                            buf.push(0);
                        }
                        if size == 0 {
                            reply.size(buf.len() as u32);
                        } else if buf.len() <= size as usize {
                            reply.data(&buf);
                        } else {
                            reply.error(Errno::ERANGE);
                        }
                    }
                    Err(e) => reply.error(fuse_errno(&e)),
                },
                Ok(None) => reply.error(Errno::ENOENT),
                Err(e) => reply.error(fuse_errno(&e)),
            },
            Err(e) => reply.error(fuse_errno(&e)),
        }
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // In the writable implementation, each write operation commits its own
        // journal transaction before returning. There is nothing to flush here.
        reply.ok();
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        // Transactions are committed atomically on each write, so flush is a no-op.
        reply.ok();
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // Each directory-modifying operation (create, mkdir, unlink, rmdir,
        // rename) commits a journal transaction before returning, so there is
        // nothing to flush on directory sync.
        reply.ok();
    }

    fn fallocate(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        length: u64,
        mode: fuser::FallocateFlags,
        reply: ReplyEmpty,
    ) {
        let cnid = inode_to_cnid(ino).0;

        // `FALLOC_FL_PUNCH_HOLE`/`FALLOC_FL_KEEP_SIZE` are defined by fuser only
        // on the platforms whose fallocate(2) uses them (Linux, macOS). Elsewhere
        // the kernel does not send them and a fallocate is an allocation, so the
        // platform gate collapses every request to the allocate path.
        #[cfg(target_os = "linux")]
        let punch_hole = mode.contains(fuser::FallocateFlags::FALLOC_FL_PUNCH_HOLE);
        #[cfg(target_os = "linux")]
        let keep_size = mode.contains(fuser::FallocateFlags::FALLOC_FL_KEEP_SIZE);
        #[cfg(not(target_os = "linux"))]
        let (punch_hole, keep_size) = (false, true);

        if punch_hole {
            // Requires KEEP_SIZE per POSIX.
            match self.with_writable(|wvol| wvol.punch_hole(cnid, offset, length)) {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(fuse_errno(&e)),
            }
        } else if keep_size || mode.is_empty() {
            // Default: allocate space (possibly extending the file). HFS+
            // allocates on write, so we zero-extend to ensure the blocks exist.
            // The library's truncate_file handles both growth (allocate + zero)
            // and shrink.
            let target = offset.saturating_add(length);
            match self.with_writable(|wvol| wvol.truncate_file(cnid, target)) {
                Ok(_) => reply.ok(),
                Err(e) => reply.error(fuse_errno(&e)),
            }
        } else {
            reply.error(Errno::EOPNOTSUPP);
        }
    }

    fn copy_file_range(
        &self,
        _req: &Request,
        ino_in: INodeNo,
        _fh_in: FileHandle,
        offset_in: u64,
        ino_out: INodeNo,
        _fh_out: FileHandle,
        offset_out: u64,
        len: u64,
        _flags: CopyFileRangeFlags,
        reply: ReplyCopyFileRange,
    ) {
        let cnid_in = inode_to_cnid(ino_in);
        let cnid_out = inode_to_cnid(ino_out);

        // Read source data.
        let holder = match self.get_read_volume() {
            Ok(h) => h,
            Err(e) => {
                reply.error(fuse_errno(&e));
                return;
            }
        };

        let data = match holder.volume.lookup_cnid(cnid_in) {
            Ok(Some(object)) if !object.is_dir() => {
                match holder.volume.read(&object, offset_in, len as usize) {
                    Ok(d) => d,
                    Err(e) => {
                        reply.error(fuse_errno(&e));
                        return;
                    }
                }
            }
            Ok(Some(_)) => {
                reply.error(Errno::EISDIR);
                return;
            }
            Ok(None) => {
                reply.error(Errno::ENOENT);
                return;
            }
            Err(e) => {
                reply.error(fuse_errno(&e));
                return;
            }
        };

        drop(holder);

        // A source offset at or past EOF copies nothing and must not grow the
        // destination.
        if data.is_empty() {
            reply.copied(0);
            return;
        }

        // The reply is the number of bytes copied; the kernel fails the call
        // with `EIO` if that exceeds what it asked for.
        if let Err(e) = self.write_range(cnid_out.0, offset_out, &data) {
            reply.error(fuse_errno(&e));
            return;
        }

        reply.copied(data.len() as u64);
    }

    fn flock(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        lock_type: fuser::LockType,
        _pid: u32,
        _sleep: bool,
        reply: ReplyEmpty,
    ) {
        use fuser::LockType::*;
        let handle_token = fh.0;
        let cnid = inode_to_cnid(ino);

        // Look up (or create) the inode's lock state.
        let mut inode_guard = self.inode_locks.lock().unwrap();
        let inode_state = inode_guard.entry(cnid).or_insert_with(|| InodeLockState {
            owners: HashMap::new(),
        });

        let result = match lock_type {
            Read => {
                // Acquire shared lock (LOCK_SH) or convert from exclusive (LOCK_EX → LOCK_SH).
                // Owner-aware: conversion succeeds only if the requesting owner currently holds
                // the expected lock mode and no other owner holds a conflicting lock.
                let requesting_has_shared =
                    inode_state.owners.get(&handle_token) == Some(&LockMode::Shared);
                let requesting_has_exclusive =
                    inode_state.owners.get(&handle_token) == Some(&LockMode::Exclusive);
                let any_other_owner = inode_state.owners.keys().any(|&k| k != handle_token);

                // LOCK_SH → LOCK_EX: requesting owner must currently have Shared
                if lock_type == Write && requesting_has_shared {
                    if any_other_owner {
                        drop(inode_guard);
                        return reply.error(Errno::EWOULDBLOCK);
                    }
                    // Upgrade: remove Shared, insert Exclusive
                    inode_state.owners.retain(|&k, _| k != handle_token);
                    inode_state.owners.insert(handle_token, LockMode::Exclusive);
                    Ok(())
                // LOCK_EX → LOCK_SH: requesting owner must currently have Exclusive
                } else if lock_type == Read && requesting_has_exclusive {
                    if any_other_owner {
                        drop(inode_guard);
                        return reply.error(Errno::EWOULDBLOCK);
                    }
                    // Downgrade: remove Exclusive, insert Shared
                    inode_state.owners.retain(|&k, _| k != handle_token);
                    inode_state.owners.insert(handle_token, LockMode::Shared);
                    Ok(())
                // Plain shared acquisition (no prior lock by this owner)
                } else if lock_type == Read && !requesting_has_shared && !requesting_has_exclusive {
                    if any_other_owner
                        || inode_state
                            .owners
                            .values()
                            .any(|&m| m == LockMode::Exclusive)
                    {
                        drop(inode_guard);
                        return reply.error(Errno::EWOULDBLOCK);
                    }
                    // New shared lock
                    inode_state.owners.insert(handle_token, LockMode::Shared);
                    Ok(())
                // Plain exclusive acquisition (no prior lock by this owner)
                } else if lock_type == Write && !requesting_has_shared && !requesting_has_exclusive
                {
                    if any_other_owner
                        || inode_state
                            .owners
                            .values()
                            .any(|&m| m == LockMode::Exclusive)
                    {
                        drop(inode_guard);
                        return reply.error(Errno::EWOULDBLOCK);
                    }
                    // New exclusive lock
                    inode_state.owners.retain(|&k, _| k != handle_token);
                    inode_state.owners.insert(handle_token, LockMode::Exclusive);
                    Ok(())
                // Conversion from Shared to Exclusive when owner doesn't have Shared
                // or from Exclusive to Shared when owner doesn't have Exclusive
                } else {
                    drop(inode_guard);
                    return reply.error(Errno::EWOULDBLOCK);
                }
            }
            Write => {
                // Acquire exclusive lock (LOCK_EX).
                // Conversion from Shared (LOCK_SH → LOCK_EX) or Exclusive (LOCK_EX → LOCK_SH)
                // is owner-aware: succeeds only if the requesting owner currently holds the
                // expected lock mode and no other owner holds a conflicting lock.
                let requesting_has_shared =
                    inode_state.owners.get(&handle_token) == Some(&LockMode::Shared);
                let requesting_has_exclusive =
                    inode_state.owners.get(&handle_token) == Some(&LockMode::Exclusive);
                let any_other_owner = inode_state.owners.keys().any(|&k| k != handle_token);

                // LOCK_SH → LOCK_EX: requesting owner must currently have Shared
                if lock_type == Write && requesting_has_shared {
                    if any_other_owner {
                        drop(inode_guard);
                        return reply.error(Errno::EWOULDBLOCK);
                    }
                    // Upgrade: remove Shared, insert Exclusive
                    inode_state.owners.retain(|&k, _| k != handle_token);
                    inode_state.owners.insert(handle_token, LockMode::Exclusive);
                    Ok(())
                // LOCK_EX → LOCK_SH: requesting owner must currently have Exclusive
                } else if lock_type == Read && requesting_has_exclusive {
                    if any_other_owner {
                        drop(inode_guard);
                        return reply.error(Errno::EWOULDBLOCK);
                    }
                    // Downgrade: remove Exclusive, insert Shared
                    inode_state.owners.retain(|&k, _| k != handle_token);
                    inode_state.owners.insert(handle_token, LockMode::Shared);
                    Ok(())
                // Plain exclusive acquisition (no prior lock by this owner)
                } else if lock_type == Write && !requesting_has_shared && !requesting_has_exclusive
                {
                    if any_other_owner
                        || inode_state
                            .owners
                            .values()
                            .any(|&m| m == LockMode::Exclusive)
                    {
                        drop(inode_guard);
                        return reply.error(Errno::EWOULDBLOCK);
                    }
                    // New exclusive lock
                    inode_state.owners.retain(|&k, _| k != handle_token);
                    inode_state.owners.insert(handle_token, LockMode::Exclusive);
                    Ok(())
                // Plain shared acquisition (no prior lock by this owner)
                } else if lock_type == Read && !requesting_has_shared && !requesting_has_exclusive {
                    if any_other_owner
                        || inode_state
                            .owners
                            .values()
                            .any(|&m| m == LockMode::Exclusive)
                    {
                        drop(inode_guard);
                        return reply.error(Errno::EWOULDBLOCK);
                    }
                    // New shared lock
                    inode_state.owners.insert(handle_token, LockMode::Shared);
                    Ok(())
                // Conversion from Shared to Exclusive when owner doesn't have Shared
                // or from Exclusive to Shared when owner doesn't have Exclusive
                } else {
                    drop(inode_guard);
                    return reply.error(Errno::EWOULDBLOCK);
                }
            }
            Unlock => {
                // Release this owner's lock: remove only this owner's entry.
                inode_state.owners.remove(&handle_token);
                // If no owners remain, the entry becomes empty but is harmless.
                Ok(())
            }
        };

        drop(inode_guard);

        match result {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }
}
