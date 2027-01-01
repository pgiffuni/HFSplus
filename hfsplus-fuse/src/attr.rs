// SPDX-License-Identifier: BSD-2-Clause

//! Attribute conversion from HFS+ objects to FUSE `FileAttr`.
//!
//! This module is the single place where HFS+ timestamps, modes, and sizes are
//! translated into the `fuser::FileAttr` structure expected by the FUSE layer.
//! No other module should construct a `FileAttr`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hfsplus::catalog::cnid::ROOT_FOLDER_ID;
use hfsplus::catalog::record::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFMT, S_IFREG, S_IFSOCK};
use hfsplus::catalog::Cnid;
use hfsplus::timestamp::to_bsd_time;
use hfsplus::volume::{DirAttrs, FileAttrs, Object, Times};

/// Convert an HFS+ timestamp to a `SystemTime`.
///
/// HFS+ timestamps are either Mac OS epoch seconds (classic mode) or Unix
/// seconds (expanded-times mode). This function delegates to the library's
/// `to_bsd_time`, which handles both modes, the clamp-to-zero rule for
/// pre-epoch values, and the expanded-times epoch. Zero in classic mode
/// represents "never set" and is mapped to the Unix epoch (1970-01-01).
pub fn hfs_time_to_systemtime(raw: u32, expanded: bool) -> SystemTime {
    let secs = to_bsd_time(raw, expanded);
    UNIX_EPOCH + Duration::from_secs(secs as u64)
}

/// Convert the five timestamps of an HFS+ object into FUSE attribute fields.
pub fn times_to_fileattr(
    times: &Times,
    expanded: bool,
) -> (SystemTime, SystemTime, SystemTime, SystemTime) {
    let atime = hfs_time_to_systemtime(times.accessed.raw, expanded);
    let mtime = hfs_time_to_systemtime(times.modified.raw, expanded);
    let ctime = hfs_time_to_systemtime(times.attribute_modified.raw, expanded);
    // Birth time: if the created timestamp is the classic "unset" sentinel
    // (zero), fall back to the Unix epoch rather than a fabricated date.
    let crtime = if times.created.is_unset() {
        UNIX_EPOCH
    } else {
        hfs_time_to_systemtime(times.created.raw, expanded)
    };
    (atime, mtime, ctime, crtime)
}

/// Compute the POSIX mode for a directory.
fn dir_mode(dir: &DirAttrs) -> u32 {
    // A zero mode means the BSD fields were never set (TN1150).
    let perms = match dir.bsd_info.file_mode {
        0 => 0o755,
        m => u32::from(m),
    };
    perms | (S_IFDIR as u32)
}

/// Compute the POSIX mode for a file.
fn file_mode(file: &FileAttrs) -> u32 {
    let perms = match file.bsd_info.file_mode {
        0 => 0o644,
        m => u32::from(m),
    };
    if perms & u32::from(S_IFMT) != 0 {
        perms
    } else {
        perms | u32::from(S_IFREG)
    }
}

/// Build a `fuser::FileAttr` from a directory's attributes.
pub fn dir_attrs_to_file_attr(dir: &DirAttrs, expanded: bool) -> fuser::FileAttr {
    let mode = dir_mode(dir);
    // As Apple's `hfs_vnop_getattr` does without a sub-folder count: the number
    // of entries, plus `.` and the name in the parent. It counts files too, but
    // erring high is safe, whereas a constant 2 tells tools such as `find` that
    // there is nothing to descend into.
    let nlink = dir.valence.saturating_add(2);
    let (atime, mtime, ctime, crtime) = times_to_fileattr(&dir.times, expanded);

    fuser::FileAttr {
        ino: fuser::INodeNo(cnid_to_inode(dir.cnid)),
        size: 0,
        blocks: 0,
        atime,
        mtime,
        ctime,
        crtime,
        kind: fuser::FileType::Directory,
        perm: (mode & 0o7777) as u16,
        nlink,
        uid: dir.bsd_info.owner_id,
        gid: dir.bsd_info.group_id,
        rdev: 0,
        blksize: 0,
        flags: 0,
    }
}

/// The FUSE type of a non-directory, from the type bits of its mode.
pub fn file_kind(file: &FileAttrs) -> fuser::FileType {
    match file.bsd_info.file_mode & S_IFMT {
        _ if file.record.is_symlink() => fuser::FileType::Symlink,
        S_IFIFO => fuser::FileType::NamedPipe,
        S_IFSOCK => fuser::FileType::Socket,
        S_IFCHR => fuser::FileType::CharDevice,
        S_IFBLK => fuser::FileType::BlockDevice,
        _ => fuser::FileType::RegularFile,
    }
}

/// Build a `fuser::FileAttr` from a file's attributes.
///
/// `vol` is used to look up the `com.apple.decmpfs` attribute and report the
/// decompressed size for compressed files.
pub fn file_attrs_to_file_attr<D: hfsplus::blockdev::BlockDevice + ?Sized>(
    file: &FileAttrs,
    vol: &hfsplus::volume::Volume<'_, D>,
    expanded: bool,
) -> fuser::FileAttr {
    let mode = file_mode(file);
    // `special` is a link count only on a hard-link inode; on a device node it
    // is the device number.
    let nlink = if file.record.has_link_chain() {
        file.link_count
    } else {
        1
    };
    let size = {
        let obj = Object::File(file.clone());
        obj.posix_size(vol)
    };
    let (atime, mtime, ctime, crtime) = times_to_fileattr(&file.times, expanded);
    let kind = file_kind(file);
    let rdev = match kind {
        fuser::FileType::CharDevice | fuser::FileType::BlockDevice => file.bsd_info.special,
        _ => 0,
    };

    fuser::FileAttr {
        ino: fuser::INodeNo(file.cnid.0 as u64),
        size,
        blocks: size / 512,
        atime,
        mtime,
        ctime,
        crtime,
        kind,
        perm: (mode & 0o7777) as u16,
        nlink,
        uid: file.bsd_info.owner_id,
        gid: file.bsd_info.group_id,
        rdev,
        blksize: 0,
        flags: 0,
    }
}

/// Convert an `hfsplus::Cnid` to a FUSE inode number.
///
/// FUSE fixes the root inode at 1, while the HFS+ root folder is CNID 2.
/// CNID 1 (the root's parent) is never a real object, so only the root needs
/// translating; every other CNID is used unchanged.
pub fn cnid_to_inode(cnid: Cnid) -> u64 {
    if cnid == ROOT_FOLDER_ID {
        fuser::INodeNo::ROOT.0
    } else {
        u64::from(cnid.0)
    }
}

/// Convert a FUSE inode number back to a CNID; the inverse of [`cnid_to_inode`].
pub fn inode_to_cnid(ino: fuser::INodeNo) -> Cnid {
    if ino == fuser::INodeNo::ROOT {
        ROOT_FOLDER_ID
    } else {
        Cnid(ino.0 as u32)
    }
}
