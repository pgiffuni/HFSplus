//! Files with far more than eight extents, on freshly formatted volumes whose
//! Extents B-tree starts out empty.

mod common;

use std::path::Path;
use std::process::Command;

use hfsplus::blockdev::{BlockDeviceMut, FileDevice};
use hfsplus::volume::{Volume, WritableVolume};

const ROOT: u32 = 2;
const BLOCK: usize = 4096;

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn pattern(blocks: usize, seed: u8) -> Vec<u8> {
    (0..blocks * BLOCK)
        .map(|i| (i / BLOCK) as u8 ^ seed)
        .collect()
}

fn edit<T>(path: &Path, f: impl FnOnce(&mut WritableVolume<'_, FileDevice>) -> T) -> T {
    let mut dev = FileDevice::open_writable(path).expect("open writable");
    let out = {
        let mut w = WritableVolume::open(&mut dev).expect("open for mutation");
        f(&mut w)
    };
    dev.sync().expect("flush");
    out
}

fn contents(path: &Path, name: &str) -> Vec<u8> {
    let dev = FileDevice::open(path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let file = vol
        .lookup(vol.root_cnid(), &units(name))
        .expect("lookup")
        .expect("exists");
    vol.read_file(&file, 16 << 20).expect("read")
}

fn check(path: &Path) {
    let dev = FileDevice::open(path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    let Some(fsck) = common::fsck_available() else {
        return;
    };
    let copy = path.with_extension("fsck");
    std::fs::copy(path, &copy).expect("copy");
    let out = Command::new(fsck)
        .args(["-f", "-n"])
        .arg(&copy)
        .output()
        .expect("run fsck");
    let _ = std::fs::remove_file(&copy);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("appears to be OK"), "fsck:\n{text}");
}

#[test]
fn hundreds_of_extents_grow_shrink_and_free() {
    let path = std::env::temp_dir().join(format!("fragmentation-{}.img", std::process::id()));
    std::fs::File::create(&path)
        .and_then(|f| f.set_len(64 << 20))
        .expect("image");
    let status = Command::new(env!("CARGO_BIN_EXE_hnewfs"))
        .args(["-J", "-v", "Fragments"])
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run hnewfs");
    assert!(status.success());
    let free = |path: &Path| {
        let dev = FileDevice::open(path).expect("open");
        let free = Volume::open(&dev).expect("mount").header().free_blocks;
        free
    };
    let free_at_start = free(&path);

    // Two files growing by turns: every block of each is its own extent, which
    // is enough overflow records to need more than one B-tree leaf.
    const BLOCKS: usize = 300;
    let (a, b) = (pattern(BLOCKS, 0), pattern(BLOCKS, 0x5a));
    let first = edit(&path, |w| {
        let first = w.create_file(ROOT, &units("first")).expect("first");
        let second = w.create_file(ROOT, &units("second")).expect("second");
        for n in 1..=BLOCKS {
            w.write_file_contents(first, &a[..n * BLOCK])
                .expect("first");
            w.write_file_contents(second, &b[..n * BLOCK])
                .expect("second");
        }
        first
    });
    assert!(contents(&path, "first") == a);
    assert!(contents(&path, "second") == b);
    check(&path);

    // Cut inside an overflow record, then inside the catalog record.
    for keep in [151, 20, 9, 8, 3] {
        edit(&path, |w| {
            w.truncate_file(first, (keep * BLOCK) as u64)
                .expect("shrink")
        });
        assert!(contents(&path, "first") == a[..keep * BLOCK], "keep {keep}");
        assert!(contents(&path, "second") == b, "keep {keep}");
        check(&path);
    }

    edit(&path, |w| {
        w.unlink(ROOT, &units("first")).expect("first");
        w.unlink(ROOT, &units("second")).expect("second");
    });
    check(&path);
    // Only what the trees themselves grew by is still in use.
    assert!(free_at_start - free(&path) < 64);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn positioned_writes_are_not_limited_by_the_journal() {
    let path = std::env::temp_dir().join(format!("write-at-{}.img", std::process::id()));
    std::fs::File::create(&path)
        .and_then(|f| f.set_len(64 << 20))
        .expect("image");
    let status = Command::new(env!("CARGO_BIN_EXE_hnewfs"))
        .args(["-J", "-v", "Positioned"])
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run hnewfs");
    assert!(status.success());

    // Each of these is larger than the 8 MiB journal.
    let mut expected = pattern(3072, 0x21);
    let file = edit(&path, |w| {
        let file = w.create_file(ROOT, &units("big")).expect("create");
        w.write_at(file, 0, &expected).expect("write");
        file
    });

    // Overwrite across block boundaries, then write past the end.
    let patch = vec![0xeeu8; 3 * BLOCK];
    let beyond = expected.len() + 5 * BLOCK + 123;
    edit(&path, |w| {
        w.write_at(file, 1000, &patch).expect("overwrite");
        w.write_at(file, beyond as u64, b"tail").expect("extend");
        w.write_at(file, 0, b"").expect("empty");
    });
    expected[1000..1000 + patch.len()].copy_from_slice(&patch);
    expected.resize(beyond, 0);
    expected.extend_from_slice(b"tail");
    assert!(contents(&path, "big") == expected);
    check(&path);

    // Shrinking and growing again must not bring old bytes back.
    edit(&path, |w| {
        w.truncate_file(file, 500).expect("shrink");
        w.truncate_file(file, 12 << 20).expect("grow");
    });
    expected.truncate(500);
    expected.resize(12 << 20, 0);
    assert!(contents(&path, "big") == expected);
    check(&path);
    let _ = std::fs::remove_file(&path);
}

/// A file moved into a folder made after it: its thread record, keyed by its
/// own CNID, then sorts ahead of its file record, keyed by the folder's.
#[test]
fn a_file_moved_into_a_newer_folder_can_still_be_written() {
    let path = std::env::temp_dir().join(format!("by-cnid-{}.img", std::process::id()));
    std::fs::File::create(&path)
        .and_then(|f| f.set_len(16 << 20))
        .expect("image");
    let status = Command::new(env!("CARGO_BIN_EXE_hnewfs"))
        .args(["-J", "-v", "ByCnid"])
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run hnewfs");
    assert!(status.success());

    let file = edit(&path, |w| {
        let file = w.create_file(ROOT, &units("moved")).expect("create");
        let newer = w.create_folder(ROOT, &units("newer")).expect("mkdir");
        assert!(newer > file);
        w.rename(ROOT, &units("moved"), newer, &units("moved"))
            .expect("rename");
        file
    });
    edit(&path, |w| {
        w.write_at(file, 0, b"still here").expect("write")
    });
    check(&path);
    let _ = std::fs::remove_file(&path);
}
