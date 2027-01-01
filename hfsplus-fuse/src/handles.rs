// SPDX-License-Identifier: BSD-2-Clause

//! Internal file handle table for the FUSE adapter.
//!
//! FUSE assigns an opaque 64-bit file handle to each `OPEN` or `OPENDIR`
//! request. Rather than encoding a raw pointer into that handle (which would
//! be unsafe and fragile), we maintain a small internal table. A FUSE
//! file-handle token indexes into this table and resolves to an [`OpenFile`]
//! or [`OpenDir`], which wraps the HFS+ object state needed across multiple
//! callbacks (`READ`, `RELEASE`, `FLUSH`, etc.).

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use hfsplus::catalog::lookup::DirCursor;
use hfsplus::catalog::Cnid;

/// The next file handle token to issue.
static NEXT_FH: AtomicU64 = AtomicU64::new(1);

/// A file handle entry: the HFS+ CNID of the open file and whether it is a
/// directory handle.
pub struct OpenFile {
    /// The HFS+ Catalog Node ID of the open file.
    pub cnid: Cnid,
    /// Whether this handle was opened as a directory.
    pub is_dir: bool,
}

impl OpenFile {
    /// Create a handle for a regular file.
    pub fn new_file(cnid: Cnid) -> Self {
        Self {
            cnid,
            is_dir: false,
        }
    }

    /// Create a handle for a directory.
    pub fn new_dir(cnid: Cnid) -> Self {
        Self { cnid, is_dir: true }
    }
}

/// A directory handle: stores the cursor so `READDIR` can resume.
pub struct OpenDir {
    /// The HFS+ Catalog Node ID of the open directory.
    pub cnid: Cnid,
    /// The resumable cursor for the next `READDIR` call.
    pub cursor: DirCursor,
}

/// The single table mapping FUSE file-handle tokens to internal state.
///
/// `HandleTable` is `Sync` to satisfy `fuser`'s `Filesystem + Send + Sync`
/// `+ 'static` requirement. Access is guarded by a `Mutex` rather than a global
/// lock on the volume, so lookups and reads can proceed concurrently.
#[derive(Default)]
pub struct HandleTable {
    /// Maps a FUSE file-handle value to either an open file or directory.
    entries: Mutex<HashMap<u64, HandleEntry>>,
}

/// What the handle table stores for each open handle.
pub enum HandleEntry {
    File(Arc<OpenFile>),
    Dir(Arc<OpenDir>),
}

impl HandleTable {
    /// Allocate a new handle for an open file, returning the FUSE token.
    pub fn insert_file(&self, file: OpenFile) -> u64 {
        let token = NEXT_FH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.entries
            .lock()
            .unwrap()
            .insert(token, HandleEntry::File(Arc::new(file)));
        token
    }

    /// Allocate a new handle for an open directory, returning the FUSE token.
    pub fn insert_dir(&self, dir: OpenDir) -> u64 {
        let token = NEXT_FH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.entries
            .lock()
            .unwrap()
            .insert(token, HandleEntry::Dir(Arc::new(dir)));
        token
    }

    /// Retrieve the file handle for `token`, if any.
    pub fn get_file(&self, token: u64) -> Option<Arc<OpenFile>> {
        match self.entries.lock().unwrap().get(&token) {
            Some(HandleEntry::File(arc)) => Some(Arc::clone(arc)),
            _ => None,
        }
    }

    /// Retrieve the directory handle for `token`, if any.
    pub fn get_dir(&self, token: u64) -> Option<Arc<OpenDir>> {
        match self.entries.lock().unwrap().get(&token) {
            Some(HandleEntry::Dir(arc)) => Some(Arc::clone(arc)),
            _ => None,
        }
    }

    /// Remove a handle, returning the entry that was stored.
    pub fn remove(&self, token: u64) -> Option<HandleEntry> {
        self.entries.lock().unwrap().remove(&token)
    }
}

/// Which files are open, by CNID, and which of those have lost their last name.
#[derive(Debug, Default)]
pub struct OpenCounts {
    files: Mutex<HashMap<u32, (u32, bool)>>,
}

impl OpenCounts {
    /// Record one more open of `cnid`.
    pub fn opened(&self, cnid: u32) {
        self.files.lock().unwrap().entry(cnid).or_default().0 += 1;
    }

    /// Record a close. Returns `true` if the file is now due for deletion.
    pub fn closed(&self, cnid: u32) -> bool {
        let mut files = self.files.lock().unwrap();
        let Some(entry) = files.get_mut(&cnid) else {
            return false;
        };
        entry.0 -= 1;
        if entry.0 > 0 {
            return false;
        }
        files.remove(&cnid).is_some_and(|(_, unlinked)| unlinked)
    }

    /// Whether `cnid` is open.
    pub fn is_open(&self, cnid: u32) -> bool {
        self.files.lock().unwrap().contains_key(&cnid)
    }

    /// Record that the open file `cnid` has no name left.
    pub fn unlinked(&self, cnid: u32) {
        if let Some(entry) = self.files.lock().unwrap().get_mut(&cnid) {
            entry.1 = true;
        }
    }

    /// Whether `cnid` is open with no name left.
    pub fn is_unlinked(&self, cnid: u32) -> bool {
        self.files.lock().unwrap().get(&cnid).is_some_and(|e| e.1)
    }
}
