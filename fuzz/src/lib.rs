//! What the fuzz targets share: fresh volumes to start from, and a walk over
//! everything a volume holds.

use std::sync::OnceLock;

use hfsplus::blockdev::{BlockDeviceMut, MemoryDevice};
use hfsplus::catalog::cnid::Cnid;
use hfsplus::format::writer::format_volume;
use hfsplus::volume::{Object, Volume, WritableVolume};

const SIZE: u64 = 2 << 20;

/// A freshly formatted volume: plain, journaled or case-sensitive.
pub fn pristine(kind: u8) -> &'static [u8] {
    static IMAGES: [OnceLock<Vec<u8>>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
    let kind = usize::from(kind) % IMAGES.len();
    IMAGES[kind].get_or_init(|| {
        let mut device = MemoryDevice::zeroed(SIZE as usize);
        format_volume(
            &mut device,
            "Fuzz",
            SIZE,
            4096,
            4096,
            kind == 2,
            kind == 1,
            Some(256 << 10),
            0,
            0,
            0o022,
        )
        .expect("format");
        // Something to read and to damage.
        {
            let mut w = WritableVolume::open(&mut device).expect("open");
            let dir = w.create_folder(2, &units("dir")).expect("mkdir");
            let file = w.create_file(dir, &units("file")).expect("create");
            w.write_at(file, 0, &[0x5a; 9000]).expect("write");
            w.setxattr(file, "user.note", b"value").expect("setxattr");
            w.create_symlink(2, &units("link"), b"dir/file")
                .expect("symlink");
            w.create_hard_link(2, &units("hard"), file).expect("link");
        }
        device.sync().expect("sync");
        device.into_vec()
    })
}

pub fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Read everything reachable from the root. Errors are fine; panics, hangs and
/// runaway allocations are what the fuzzer is after.
pub fn walk<D: hfsplus::blockdev::BlockDevice + Sync>(volume: &Volume<'_, D>) {
    const LIMIT: usize = 1 << 20;
    let mut pending = vec![volume.root_cnid()];
    let mut budget = 256;
    while let Some(dir) = pending.pop() {
        let Ok(entries) = volume.read_dir(dir) else {
            continue;
        };
        for entry in entries {
            if budget == 0 {
                return;
            }
            budget -= 1;
            let _ = volume.listxattr(&entry).map(|names| {
                for name in names.iter().take(16) {
                    let _ = volume.getxattr(&entry, name);
                }
            });
            let Ok(object) = volume.resolve_link(entry) else {
                continue;
            };
            match &object {
                Object::Directory(d) => pending.push(Cnid(d.cnid.0)),
                Object::File(_) => {
                    let _ = volume.read_file(&object, LIMIT);
                    let _ = volume.read_resource(&object, 0, 4096);
                    let _ = volume.read_link(&object);
                }
            }
        }
    }
    let _ = volume.journal();
}

/// Names the operations draw from, so that they often collide.
const NAMES: [&str; 8] = ["a", "b", "c", "A", "dir", "file", "link", "hard"];

/// Apply a fuzzer-chosen series of operations, four bytes each. Refusals are
/// expected: most random operations make no sense.
pub fn operate<D: BlockDeviceMut + Sync>(w: &mut WritableVolume<'_, D>, script: &[u8]) {
    let mut dirs = vec![2u32];
    let mut files = Vec::new();
    for step in script.chunks_exact(4).take(64) {
        let [op, x, y, z] = [step[0], step[1], step[2], step[3]];
        let pick = |v: &[u32], i: u8| v.get(usize::from(i) % v.len().max(1)).copied();
        let name = units(NAMES[usize::from(y) % NAMES.len()]);
        let parent = pick(&dirs, x).unwrap_or(2);
        let file = pick(&files, x);
        // Up to a few blocks past what fits inline in one record.
        let size = u64::from(z) * 701;
        match op % 13 {
            0 => {
                if let Ok(id) = w.create_file(parent, &name) {
                    files.push(id);
                }
            }
            1 => {
                if let Ok(id) = w.create_folder(parent, &name) {
                    dirs.push(id);
                }
            }
            2 => {
                if let Some(f) = file {
                    let _ = w.write_at(f, size, &vec![z; usize::from(y) * 97]);
                }
            }
            3 => {
                if let Some(f) = file {
                    let _ = w.truncate_file(f, size);
                }
            }
            4 => {
                let _ = w.unlink(parent, &name);
            }
            5 => {
                let _ = w.remove_orphans();
            }
            6 => {
                let to = pick(&dirs, z).unwrap_or(2);
                let other = units(NAMES[usize::from(z) % NAMES.len()]);
                let _ = w.rename(parent, &name, to, &other);
            }
            7 => {
                let to = pick(&dirs, z).unwrap_or(2);
                let other = units(NAMES[usize::from(z) % NAMES.len()]);
                let _ = w.rename_replace(parent, &name, to, &other);
            }
            8 => {
                if let Some(f) = pick(&files, z) {
                    let _ = w.create_hard_link(parent, &name, f);
                }
            }
            9 => {
                let _ = w.create_symlink(parent, &name, &vec![b'x'; usize::from(z)]);
            }
            10 => {
                if let Some(f) = file {
                    let attr = format!("user.{}", y % 8);
                    let _ = w.setxattr(f, &attr, &vec![z; usize::from(z) * 31]);
                }
            }
            11 => {
                if let Some(f) = file {
                    let _ = w.removexattr(f, &format!("user.{}", y % 8));
                }
            }
            _ => {
                if let Some(d) = pick(&dirs, z) {
                    let _ = w.create_hard_link(parent, &name, d);
                }
            }
        }
    }
}
