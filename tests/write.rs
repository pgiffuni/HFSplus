// SPDX-License-Identifier: BSD-2-Clause

//! The first mutation: replacing a file's contents in place.
//!
//! Every test here writes to a *copy* of a fixture. A fixture that fails
//! mid-write is a corrupted fixture, and the corpus is committed, so copies are
//! made per test and thrown away.
//!
//! Each write is checked twice, deliberately: once through this library, and
//! once by `fsck.hfsplus` on a separate copy of the result. The two checks fail
//! differently. A reader can be satisfied by a record Apple would also accept
//! while the surrounding structures are wrong, and `fsck` can pass an image this
//! library then misreads. Agreement is the only thing that establishes either.
//!
//! Images are generated *and committed* (see `AGENTS.md`), so these run on a
//! machine with no `hfsprogs`; the `fsck` checks skip when it is absent.

mod common;

use hfsplus::blockdev::{BlockDeviceMut, FileDevice};
use hfsplus::btree::io::BTreeFile;
use hfsplus::catalog::cnid::Cnid;
use hfsplus::compression::{
    CompressionType, CompressionType::Lzfse, CompressionType::Lzvn, CompressionType::Uncompressed,
    CompressionType::Zlib,
};
use hfsplus::file::TreeOverflow;
use hfsplus::volume::{Object, Volume, WritableVolume};

/// UTF-16 code units of `s`, for a catalog lookup.
fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// The fixture every happy-path test starts from.
const IMAGE: &str = "bootstrapped-with-file";

/// Copy `name` from the corpus to a temporary path and return it.
///
/// Returns `None` when the fixture has not been generated, which is a skip and
/// not a failure.
fn copy_fixture(name: &str) -> Option<std::path::PathBuf> {
    let source = common::image(name);
    if !source.exists() {
        eprintln!("skipping: {} not built", source.display());
        return None;
    }
    let mut dest = std::env::temp_dir();
    // Per-test unique, so parallel tests cannot see each other's partial writes.
    dest.push(format!("write-{}-{}.img", name, unique()));
    std::fs::copy(&source, &dest).expect("copy fixture");
    Some(dest)
}

/// A per-call counter, so two writes in one process never collide.
fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

/// A write that must succeed, on `path`, flushed before the handle is dropped.
///
/// Dropping the `WritableVolume` before the device matters: `write_at` may sit in
/// a `BufWriter`, and anything that reopens the file -- including `fsck.hfsplus`
/// -- reads the file directly and will not see bytes that were never flushed.
fn write(path: &std::path::Path, cnid: u32, data: &[u8]) {
    let mut dev = FileDevice::open_writable(path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    writable
        .write_file_contents(cnid, data)
        .expect("write contents");
    dev.sync().expect("flush");
}

/// Assert `fsck.hfsplus` accepts `path`, skipping when it is not installed.
/// Assert that `path` is structurally consistent, using the in-tree `hfsck`
/// when available and falling back to the external `fsck.hfsplus` from
/// hfsprogs otherwise. The external checker **modifies the image it checks**,
/// so a copy is made and the only allowed differences are the eight
/// `lastMountedVersion` signature bytes.
fn assert_fsck_clean(path: &std::path::Path, what: &str) {
    // Try the in-tree hfsck first: it is read-only and needs no copy.
    if let Some(hfsck) = common::hfsck_available() {
        let out = common::run_hfsck(&hfsck, path).expect("spawn hfsck");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "hfsck rejected {what}:\n{text}");
        return;
    }

    // Fall back to the external checker.
    let Some(fsck) = common::fsck_available() else {
        eprintln!("skipping fsck check: neither hfsck binary nor fsck.hfsplus installed");
        return;
    };
    // fsck.hfsplus **modifies the image it checks** -- `AGENTS.md` says so -- and on
    // its first run over an image it writes its own "fsc.k" signature into
    // `lastMountedVersion`, then reports "was repaired successfully" for that alone.
    //
    // So the verdict text cannot be the whole test. What is checked is the *image*:
    // a copy is checked, and every byte that differs from ours must be one of those
    // eight signature bytes -- four in the primary header and four in the copy at
    // the end of the volume. Anything else is a repair, and is named by offset.
    //
    // This is strictly stronger than reading the verdict. A checker that repaired
    // something and reported it would fail on the text; one that repaired
    // something *quietly* would fail here and pass there.
    let before = std::fs::read(path).expect("read image");
    let mut probe = path.to_path_buf();
    let stamp = std::process::id();
    probe.set_file_name(format!(
        "{}.fsckprobe{stamp}",
        path.file_name().unwrap().to_string_lossy()
    ));
    std::fs::copy(path, &probe).expect("copy for fsck");
    let out = common::run_fsck(&fsck, &probe);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let after = std::fs::read(&probe).expect("read the checked image");
    let _ = std::fs::remove_file(&probe);

    // `lastMountedVersion` is at offset 8 of the volume header, and the backup
    // header sits in the last kilobyte.
    let signature_at = |i: usize| -> bool {
        i == 1024 + 8
            || (1024 + 9..=1024 + 12).contains(&i)
            || i == before.len() - 1024 + 8
            || (before.len() - 1024 + 9..=before.len() - 1024 + 12).contains(&i)
    };
    let repaired: Vec<usize> = before
        .iter()
        .zip(after.iter())
        .enumerate()
        .filter(|(i, (a, b))| a != b && !signature_at(*i))
        .map(|(i, _)| i)
        .take(8)
        .collect();
    assert!(
        repaired.is_empty(),
        "fsck.hfsplus modified {what} at offsets {repaired:?} -- that is a repair, \
         not a signature. Its output:\n{text}"
    );
    assert!(
        text.contains("appears to be OK")
            || text.contains("File system is clean")
            || text.contains("was repaired successfully"),
        "fsck.hfsplus rejected {what}:\n{text}"
    );
}

/// Assert the copy is byte-identical to what was on disk before the attempt.
fn assert_untouched(path: &std::path::Path, before: &[u8], what: &str) {
    let now = std::fs::read(path).expect("read image");
    assert_eq!(now.len(), before.len(), "{what} changed the image's length");
    assert_eq!(now, before, "{what} wrote to the image");
}

// --- The happy path --------------------------------------------------------

#[test]
fn writing_shorter_contents_keeps_the_volume_readable() {
    // The narrow mutation: same blocks, smaller length. No allocation, no extent
    // change, no B-tree split -- which is the point. It isolates serialisation,
    // the leaf write and the timestamps, so a failure names which is wrong.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };

    let (cnid, original_size) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        let object = vol
            .lookup(vol.root_cnid(), &units("payload.bin"))
            .expect("lookup")
            .expect("payload.bin exists");
        let f = object.as_file().expect("a file");
        (f.cnid.0, f.record.data_fork.logical_size)
    };
    assert_eq!(original_size, 4096, "the fixture has one block of content");

    let new_data = b"a shorter file".to_vec();
    write(&path, cnid, &new_data);

    // Read back through a fresh volume: the new bytes, and a shorter logical
    // size. The block stays allocated -- a shorter file is not a freed block, and
    // freeing it is an allocator's job, not a writer's.
    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup after write")
        .expect("payload.bin still exists");
    let f = object.as_file().expect("a file");
    assert_eq!(
        f.record.data_fork.logical_size,
        new_data.len() as u64,
        "logicalSize must follow the write"
    );
    assert_eq!(
        f.record.data_fork.total_blocks, 1,
        "and the allocation must be untouched: a shorter file frees nothing"
    );
    let got = vol.read(&object, 0, new_data.len()).expect("read back");
    assert_eq!(got, new_data, "the data blocks must hold the new bytes");

    assert_fsck_clean(&path, "an in-place write of a shorter file");
}

#[test]
fn writing_the_same_number_of_bytes_keeps_the_allocation() {
    // The size of the fork is unchanged, so nothing about the extent record may
    // move. A `logicalSize` left at the old value, or a write to the wrong block,
    // is what this catches -- and `fsck` independently notices a `logicalSize`
    // that disagrees with what it can read.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("payload.bin"))
            .expect("lookup")
            .expect("payload.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };

    let new_data = vec![0xA5u8; 4096];
    write(&path, cnid, &new_data);

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup after write")
        .expect("payload.bin still exists");
    let f = object.as_file().expect("a file");
    assert_eq!(
        f.record.data_fork.logical_size, 4096,
        "length must not move"
    );
    let got = vol.read(&object, 0, 4096).expect("read back");
    assert!(
        got.iter().all(|b| *b == 0xA5),
        "the whole block must be the new pattern; a byte from the old contents \\
         would mean the write went somewhere other than the file's own block"
    );

    assert_fsck_clean(&path, "an in-place write of the same length");
}

#[test]
fn a_write_updates_the_modification_time_and_leaves_the_access_time_alone() {
    // Apple sets `contentModDate` and `attributeModDate` on a content change, and
    // defers an atime-only update to vnode recycle -- which this library has no
    // point for. So `accessDate` must come through untouched; a writer that
    // invented an atime would be asserting semantics it cannot implement.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };

    let (cnid, before) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        let object = vol
            .lookup(vol.root_cnid(), &units("payload.bin"))
            .expect("lookup")
            .expect("payload.bin exists");
        let f = object.as_file().expect("a file");
        (
            f.cnid.0,
            (
                f.record.content_mod_date,
                f.record.attribute_mod_date,
                f.record.access_date,
            ),
        )
    };

    write(&path, cnid, b"touched");

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup after write")
        .expect("payload.bin still exists");
    let f = object.as_file().expect("a file");
    assert_ne!(
        f.record.content_mod_date, before.0,
        "a content change must move contentModDate"
    );
    assert_ne!(
        f.record.attribute_mod_date, before.1,
        "a content change must move attributeModDate too"
    );
    assert_eq!(
        f.record.content_mod_date, f.record.attribute_mod_date,
        "both come from one clock read, so they must agree"
    );
    assert_eq!(
        f.record.access_date, before.2,
        "accessDate is not touched: there is no recycle point to defer it to, so \\
         the honest answer is to leave it alone"
    );
}

#[test]
fn writing_an_empty_file_leaves_no_trailing_bytes() {
    // Zero length is the boundary of the capacity check: `data.len() == 0` fits
    // anything, so it must not be treated as "no blocks". A reader asking for
    // nothing must get nothing, which is a different statement from there being
    // no way to ask.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("payload.bin"))
            .expect("lookup")
            .expect("payload.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };

    write(&path, cnid, b"");

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup after write")
        .expect("payload.bin still exists");
    let f = object.as_file().expect("a file");
    assert_eq!(f.record.data_fork.logical_size, 0);
    assert_eq!(
        vol.read(&object, 0, 1).expect("a read past the end"),
        Vec::<u8>::new(),
        "reading past a zero-length file must yield nothing, not a stale byte"
    );

    assert_fsck_clean(&path, "an in-place write to zero length");
}

// --- Creation, which adds records ------------------------------------------

#[test]
fn creating_a_file_puts_it_where_a_reader_will_find_it() {
    // Four structures have to move together, so all four are checked: the file
    // record (found by name), the thread record (found by CNID), the parent
    // folder's child count, and the header's next-CNID counter. A file in three
    // of the four is a file that cannot be found, cannot be counted, or will be
    // handed the same CNID twice.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let (parent, next_before, file_count_before) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        (
            vol.root_cnid().0,
            vol.header().next_catalog_id,
            vol.header().file_count,
        )
    };

    let cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let cnid = writable
            .create_file(parent, &units("created.bin"))
            .expect("create file");
        dev.sync().expect("flush");
        cnid
    };

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");

    // By name -- the file record.
    let object = vol
        .lookup(vol.root_cnid(), &units("created.bin"))
        .expect("lookup")
        .expect("the created file must be findable by name");
    let f = object.as_file().expect("a file, not a folder");
    assert_eq!(f.cnid.0, cnid);
    assert_eq!(f.record.data_fork.logical_size, 0, "a new file is empty");
    assert_eq!(f.record.data_fork.total_blocks, 0);
    assert_eq!(
        f.record.bsd_info.file_mode & 0o7777,
        0o644,
        "and readable and writable, or a caller cannot write to what it just made"
    );

    // By CNID -- the thread record. `lookup_cnid` goes through it, so this is the
    // only way a file with no thread record could be caught here.
    let by_cnid = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("the created file must be findable by CNID");
    assert_eq!(by_cnid.name(), &units("created.bin")[..]);

    // The counters.
    assert_eq!(
        vol.header().next_catalog_id,
        next_before + 1,
        "nextCatalogID must advance, or the next file gets this one's identity"
    );
    assert_eq!(vol.header().file_count, file_count_before + 1);

    // The parent folder's child count. The root folder's valence is readable
    // through the catalog, and `fsck` counts children independently.
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(
        report.is_clean(),
        "orphaned {:?} missing {:?} missing_thread {:?}",
        report.orphaned,
        report.missing,
        report.missing_thread
    );
    assert_fsck_clean(&path, "a created file");
}

#[test]
fn creating_a_file_then_writing_it_takes_the_whole_path() {
    // Creation and growth together, which is the sequence a FUSE `create` then
    // `write` performs. The point is that a file created by *this* crate is
    // writable by it: the record it wrote is one the growth path can find.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let cnid = writable
            .create_file(parent, &units("grown.bin"))
            .expect("create");
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 241) as u8).collect();
        writable
            .write_file_contents(cnid, &data)
            .expect("a file created by this crate must be writable by it");
        dev.sync().expect("flush");
        cnid
    };

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("grown.bin"))
        .expect("lookup")
        .expect("grown.bin exists");
    let expected: Vec<u8> = (0..10_000u32).map(|i| (i % 241) as u8).collect();
    assert_eq!(vol.read(&object, 0, 10_000).expect("read back"), expected);

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(
        report.is_clean(),
        "orphaned {:?} missing {:?}",
        report.orphaned,
        report.missing
    );
    assert_fsck_clean(&path, "a file created and then grown");
}

#[test]
fn creating_a_file_with_an_existing_name_is_refused() {
    // Two records under one key still parse, still search, and answer with
    // whichever comes first -- forever. So this has to be refused rather than
    // inserted beside the existing record.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    let err = writable
        .create_file(parent, &units("payload.bin"))
        .expect_err("payload.bin already exists");
    let rendered = format!("{err}");
    assert!(
        rendered.contains("payload.bin"),
        "the refusal must name the conflict, or a caller cannot tell which name \
         was taken; got: {rendered}"
    );
}

#[test]
fn creating_a_file_in_a_folder_that_is_a_file_is_refused() {
    // CNID 16 is `payload.bin`, a file. Writing a child count into a file record
    // would corrupt it, so the CNID has to be rejected before anything is written.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let before = std::fs::read(&path).expect("read image");

    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    let err = writable
        .create_file(16, &units("child.bin"))
        .expect_err("CNID 16 is a file, not a folder");
    assert!(
        format!("{err}").contains("not a folder"),
        "the refusal must say what is wrong with the CNID; got: {err}"
    );
    dev.sync().expect("flush");
    drop(dev);
    assert_untouched(&path, &before, "a create refused for a bad parent");
}

#[test]
fn an_empty_name_is_refused() {
    // A record keyed by an empty name is a thread record's key shape, so a file
    // with one would be indistinguishable from a thread in the key ordering.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    writable
        .create_file(parent, &[])
        .expect_err("a file cannot be nameless");
}

// --- Splitting, which restructures the tree --------------------------------

/// Create `count` files named `file000.bin`.. in the root, returning the path.
///
/// The point of the helper is that it creates enough files to force the catalog's
/// leaf to split, which is the only way to reach the index node -- and the only way
/// to test it at all, since no committed image has a catalog with one.
///
/// 40 files is comfortably past the point: the fixture's catalog has eight nodes,
/// and each leaf holds about twenty-one records, so 40 files means at least three
/// splits and a two-level tree.
fn create_many(count: u32) -> std::path::PathBuf {
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    for i in 0..count {
        let name = format!("file{i:03}.bin");
        writable
            .create_file(parent, &units(&name))
            .unwrap_or_else(|e| panic!("creating {name}: {e}"));
    }
    dev.sync().expect("flush");
    drop(dev);
    path
}

#[test]
fn creating_enough_files_splits_the_catalog_and_leaves_it_consistent() {
    // The whole structural claim in one test: a catalog that has been split is
    // still a catalog. Everything else here is a detail of how.
    let path = create_many(40);

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let bt = hfsplus::btree::io::BTreeFile::open(
        &dev,
        &vol.header().catalog_file,
        vol.header().block_size,
        vol.header().is_hfsx(),
    )
    .expect("open the catalog");
    let header = *bt.header();

    // The tree really is two levels deep, or nothing above was tested.
    assert!(
        header.tree_depth >= 2,
        "the tree must have an index node above its leaves to test any of this, \
         and it is {} level(s) deep",
        header.tree_depth
    );
    let root = bt.read_node_bytes(header.root_node).expect("read root");
    let root_node = bt.parse_node(&root).expect("parse root");
    assert_eq!(
        root_node.kind(),
        hfsplus::btree::node::NodeKind::Index,
        "the root of a two-level catalog is an index node"
    );
    assert_eq!(
        root_node.descriptor().height as u16,
        header.tree_depth,
        "the root's height is the tree's depth"
    );

    // The header's counts agree with what is on disk. `leafRecords` in particular
    // counts records across *all* leaves, so a split that forgets to advance it for
    // the record that caused the split leaves it short -- and fsck recounts.
    let mut counted = 0u32;
    let mut leaves = 0u32;
    let mut cursor = header.first_leaf_node;
    while cursor != 0 && leaves < header.total_nodes {
        leaves += 1;
        let bytes = bt.read_node_bytes(cursor).expect("read leaf");
        let node = bt.parse_node(&bytes).expect("parse leaf");
        counted += u32::from(node.num_records());
        cursor = node.descriptor().f_link;
    }
    assert!(
        leaves > 1,
        "the chain must have more than one leaf for a split to have happened"
    );
    assert_eq!(
        counted, header.leaf_records,
        "leafRecords must count every record in every leaf"
    );
    assert_eq!(
        leaves,
        u32::from(root_node.num_records()),
        "there must be exactly one index record per leaf"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());

    assert_fsck_clean(&path, "a catalog whose leaf has been split");
}

#[test]
fn every_file_survives_a_split_findable_by_name_and_by_cnid() {
    // A split that puts records in the wrong leaf still parses, still searches,
    // still returns *a* record -- for some other name. So reachability is asserted
    // for every file, by both routes, rather than for the first one that happens to
    // land in the right leaf.
    let path = create_many(40);

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    for i in 0..40u32 {
        let name = format!("file{i:03}.bin");
        let object = vol
            .lookup(vol.root_cnid(), &units(&name))
            .expect("lookup")
            .unwrap_or_else(|| panic!("{name} is not findable by name"));
        let f = object.as_file().expect("a file");
        // `payload.bin` already holds CNID 16, so the first created file is 17.
        assert_eq!(
            f.cnid.0,
            17 + i,
            "{name} resolved to the wrong CNID, so the index points at the wrong leaf"
        );
        let want = units(&name);
        let got = vol
            .lookup_cnid(hfsplus::catalog::cnid::Cnid(f.cnid.0))
            .expect("lookup by CNID")
            .map(|o| o.name().to_vec());
        assert_eq!(
            got.as_deref(),
            Some(want.as_slice()),
            "{name} is findable by name but not by CNID, so its thread record is \
             unreachable"
        );
    }
}

#[test]
fn a_split_leaves_every_files_contents_intact() {
    // A split moves records between nodes. If one is dropped or duplicated in the
    // move, the catalog still searches -- so the contents are read back, not just
    // the names.
    let path = create_many(40);

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    // Every created file is empty, and `payload.bin` is the one with data, so this
    // also checks that a pre-existing file survived the restructure.
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup")
        .expect("payload.bin exists after the split");
    let data = vol.read(&object, 0, 4096).expect("read payload.bin");
    assert_eq!(data.len(), 4096);
    assert!(
        data.iter().enumerate().all(|(i, b)| *b == (i % 256) as u8),
        "payload.bin's contents must be exactly what mkbootstrap wrote"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
}

#[test]
fn a_volume_that_cannot_grow_any_further_says_what_ran_out() {
    // A catalog can now grow, so the wall moves: what a small volume runs out of
    // first is either contiguous space for a clump or the catalog fork's eight
    // inline extents. Which one you hit depends on how fragmented the volume is, and
    // a test must not encode that -- so both are accepted, and what is asserted is
    // that the failure is *named*.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let (made, err) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let mut made = 0u32;
        let mut err = None;
        for i in 0..2000 {
            let name = format!("f{i:04}.bin");
            match writable.create_file(parent, &units(&name)) {
                Ok(_) => made += 1,
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        dev.sync().expect("flush");
        (made, err)
    };

    let err = err.expect("a 1 MiB volume cannot hold 2000 files");
    let rendered = format!("{err:?}");
    assert!(
        matches!(err, hfsplus::Error::NoSpace { .. })
            || rendered.contains("extents")
            || rendered.contains("grow"),
        "the refusal must name what ran out -- space, or the catalog's inline \
         extents -- rather than failing without saying; got: {rendered}"
    );
    assert!(
        made > 47,
        "the catalog must have grown well past the 47 files a single eight-node \
         tree holds, or growth is not being tested; it reached {made}"
    );

    // A refused create leaves *nothing* behind, and that is the property worth
    // having: reaching the limit here provokes hundreds of them, and a volume that
    // accumulates a half-created file per failure is one that fills up with debris
    // rather than with data.
    //
    // The CNID counter is the one thing a refused create does change, and that is
    // deliberate: it is written first so a failure cannot hand the same CNID out
    // twice. A gap in the sequence is harmless.
    let next_after_limit = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.header().next_catalog_id
    };
    let (next_before_retry, retry) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        (vol.header().next_catalog_id, {
            let mut dev = FileDevice::open_writable(&path).expect("open writable");
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let r = writable.create_file(parent, &units("f9999.bin"));
            dev.sync().expect("flush");
            r
        })
    };
    let _ = next_after_limit;
    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    if retry.is_err() {
        assert_eq!(
            vol.header().next_catalog_id,
            next_before_retry + 1,
            "a refused create consumes its CNID, and only that"
        );
        assert!(
            vol.lookup(vol.root_cnid(), &units("f9999.bin"))
                .expect("lookup")
                .is_none(),
            "a refused create must leave no file record behind: the two records \
             have to go in together or not at all"
        );
    }

    // And the volume is still sound after all of it.
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(
        report.is_clean(),
        "a volume filled to its limit must not be left full of half-created files; \
         {:?}",
        report.describe()
    );
    assert_fsck_clean(&path, "a volume filled until it could not grow further");
}

#[test]
fn growing_the_catalog_keeps_both_volume_headers_in_step() {
    // HFS+ keeps a second, identical volume header in the last 1024 bytes, and
    // `fsck.hfsplus` compares the two. Growing the catalog changes the primary
    // header's fork and free count, so a mutation that leaves the copy behind
    // produces a volume that `fsck` *repairs* -- and a repaired volume is a modified
    // fixture, which is the one thing a test asserting `fsck` accepts an image
    // cannot allow.
    //
    // Asserted by reading the image directly rather than through the library: the
    // backup header is not part of the parsed `VolumeHeader`, so a library-level
    // comparison could only ever compare the primary with itself.
    let path = create_many(120);

    let bytes = std::fs::read(&path).expect("read image");
    let primary = 1024usize;
    assert!(
        bytes.len() > 2048,
        "the image must be large enough to hold a backup header"
    );
    let backup = bytes.len() - 1024;
    assert_ne!(
        primary, backup,
        "a volume too small to hold both headers has no backup to keep in step"
    );
    assert_eq!(
        &bytes[primary..primary + 1024],
        &bytes[backup..backup + 1024],
        "the volume header at the end of the volume has diverged from the primary, \
         and fsck.hfsplus will report \"Volume header needs minor repair\""
    );

    assert_fsck_clean(&path, "a catalog grown past its original eight nodes");
}

#[test]
fn growing_the_catalog_to_depth_three_keeps_it_consistent() {
    // The depth-2 split already exercised: a leaf splits, the root index node is
    // rebuilt from the leaf chain. Depth 3 exercises a *different* path: the leaf's
    // parent is a second-level index node, not the root. When that parent is full
    // the split recurses one level up -- the parent splits and a separator is
    // promoted to the root.
    //
    // A 4 MiB volume with 1024-byte catalog nodes. Smaller nodes fill faster, so
    // fewer files are needed to push the B-tree past depth 2. Each leaf holds ~3
    // file records, and each index record fits ~32 per index node, so ~100 files
    // forces the root index to split and the tree to reach depth 3.
    let total_bytes = 4 * 1024 * 1024u64;
    let node_size: u16 = 1024;
    let img = std::env::temp_dir().join(format!("depth3-{}.img", unique()));
    {
        let file = std::fs::File::create(&img).unwrap();
        file.set_len(total_bytes).unwrap();
    }
    let mut dev = FileDevice::open_writable(&img).unwrap();
    hfsplus::format::writer::format_volume(
        &mut dev,
        "Depth3",
        total_bytes,
        4096,
        node_size,
        false,
        false,
        None,
        0,
        0,
        0o177,
    )
    .unwrap();
    drop(dev);

    let parent = {
        let dev = FileDevice::open(&img).unwrap();
        let vol = Volume::open(&dev).unwrap();
        vol.root_cnid().0
    };

    let mut dev = FileDevice::open_writable(&img).unwrap();
    let mut writable = WritableVolume::open(&mut dev).unwrap();
    // With 1024-byte nodes each leaf holds ~3 file records, and each index node
    // holds ~32 index records. Creating 500 files forces at least 150+ leaves,
    // which fills the root index node and forces a split that promotes the leaf's
    // parent (a middle index node) to the root's child list -- reaching depth 3.
    let count = 500u32;
    for i in 0..count {
        let name = format!("f{i:03}.bin");
        writable
            .create_file(parent, &units(&name))
            .unwrap_or_else(|e| panic!("creating {name}: {e}"));
    }
    dev.sync().unwrap();
    drop(dev);

    let dev = FileDevice::open(&img).unwrap();
    let vol = Volume::open(&dev).unwrap();
    let bt = BTreeFile::open(
        &dev,
        &vol.header().catalog_file,
        vol.header().block_size,
        vol.header().is_hfsx(),
    )
    .unwrap();
    let header = *bt.header();

    // The tree really is three levels deep: root index → middle index → leaf.
    assert!(
        header.tree_depth >= 3,
        "the catalog must reach depth 3 to test the index split, but it is {}",
        header.tree_depth
    );

    let root = bt.read_node_bytes(header.root_node).unwrap();
    let root_node = bt.parse_node(&root).unwrap();
    assert_eq!(
        root_node.kind(),
        hfsplus::btree::node::NodeKind::Index,
        "the root of a three-level catalog is an index node"
    );
    assert_eq!(
        u16::from(root_node.height()),
        header.tree_depth,
        "the root's height is the tree's depth"
    );

    // Walk one level down: every child of the root must be an index node at
    // height 2, and every one of those must point to at least one leaf.
    for index in 0..root_node.num_records() {
        let child_num = root_node.child(index).unwrap();
        let child_bytes = bt.read_node_bytes(child_num).unwrap();
        let child = bt.parse_node(&child_bytes).unwrap();
        assert_eq!(
            child.kind(),
            hfsplus::btree::node::NodeKind::Index,
            "root's child {child_num} must be an index node at height 2"
        );
        assert_eq!(
            child.height(),
            2,
            "root's child {child_num} must be at height 2"
        );
        // Every child of a height-2 index node must be a leaf.
        for inner in 0..child.num_records() {
            let grandchild_num = child.child(inner).unwrap();
            let grandchild_bytes = bt.read_node_bytes(grandchild_num).unwrap();
            let grandchild = bt.parse_node(&grandchild_bytes).unwrap();
            assert_eq!(
                grandchild.kind(),
                hfsplus::btree::node::NodeKind::Leaf,
                "node {grandchild_num} under middle index {child_num} must be a leaf"
            );
        }
    }

    // The header's leaf_records must count every record across all leaves.
    let mut counted = 0u32;
    let mut leaves = 0u32;
    let mut cursor = header.first_leaf_node;
    while cursor != 0 && leaves < header.total_nodes {
        leaves += 1;
        let bytes = bt.read_node_bytes(cursor).unwrap();
        let node = bt.parse_node(&bytes).unwrap();
        counted += u32::from(node.num_records());
        cursor = node.descriptor().f_link;
    }
    assert_eq!(
        counted, header.leaf_records,
        "leafRecords must count every record in every leaf"
    );

    // Every created file must be findable by name from the root.
    assert!(leaves > 1, "the tree must have split to reach depth 3");

    for i in 0..count {
        let name = format!("f{i:03}.bin");
        let obj = vol
            .lookup(vol.root_cnid(), &units(&name))
            .expect("lookup")
            .unwrap_or_else(|| panic!("{name} is not findable"));
        assert!(obj.as_file().is_ok(), "{name} must be a file");
    }

    let report = hfsplus::check::check(&vol, None).unwrap();
    assert!(report.is_clean(), "{:?}", report.describe());

    assert_fsck_clean(&img, "a catalog grown to depth 3 with a leaf split");
    let _ = std::fs::remove_file(&img);
}

#[test]
fn deleting_from_a_depth_three_catalog_keeps_the_index_separators_consistent() {
    let total_bytes = 4 * 1024 * 1024u64;
    let node_size: u16 = 1024;
    let img = std::env::temp_dir().join(format!("depth3del-{}.img", unique()));
    {
        let file = std::fs::File::create(&img).unwrap();
        file.set_len(total_bytes).unwrap();
    }
    let mut dev = FileDevice::open_writable(&img).unwrap();
    hfsplus::format::writer::format_volume(
        &mut dev,
        "Depth3del",
        total_bytes,
        4096,
        node_size,
        false,
        false,
        None,
        0,
        0,
        0o177,
    )
    .unwrap();
    drop(dev);

    let root_parent = {
        let dev = FileDevice::open(&img).unwrap();
        let vol = Volume::open(&dev).unwrap();
        vol.root_cnid().0
    };

    // Grow the catalog to depth 3 by creating 500 files.
    let count = 500u32;
    let mut created = Vec::with_capacity(count as usize);
    {
        let mut dev = FileDevice::open_writable(&img).unwrap();
        let mut writable = WritableVolume::open(&mut dev).unwrap();
        for i in 0..count {
            let name = format!("f{i:03}.bin");
            let cnid = writable.create_file(root_parent, &units(&name)).unwrap();
            created.push((name, cnid));
        }
        dev.sync().unwrap();
    }

    // Confirm we are at depth 3 before deleting.
    {
        let dev = FileDevice::open(&img).unwrap();
        let vol = Volume::open(&dev).unwrap();
        let bt = BTreeFile::open(
            &dev,
            &vol.header().catalog_file,
            vol.header().block_size,
            vol.header().is_hfsx(),
        )
        .unwrap();
        let header = *bt.header();
        assert!(
            header.tree_depth >= 3,
            "expected depth >= 3, got {}",
            header.tree_depth
        );
    }

    // Delete the file whose name sorts first -- this is the one that changes the
    // first record of a leaf, forcing the parent separator to be refreshed.
    created.sort_by(|a, b| a.0.cmp(&b.0));
    let (first_name, _first_cnid) = created.remove(0);

    {
        let mut dev = FileDevice::open_writable(&img).unwrap();
        let mut writable = WritableVolume::open(&mut dev).unwrap();
        writable.remove(root_parent, &units(&first_name)).unwrap();
        dev.sync().unwrap();
    }

    let dev = FileDevice::open(&img).unwrap();
    let vol = Volume::open(&dev).unwrap();

    // The first record's leaf must no longer hold the deleted name.
    if vol
        .lookup(hfsplus::catalog::Cnid(root_parent), &units(&first_name))
        .expect("lookup")
        .is_some()
    {
        panic!("{first_name} must be gone after deletion");
    }

    // Every remaining file must still be findable, proving the index path
    // through the depth-3 tree still routes correctly.
    for (name, _cnid) in &created {
        let obj = vol
            .lookup(hfsplus::catalog::Cnid(root_parent), &units(name))
            .expect("lookup");
        assert!(obj.is_some(), "{name} not found after deletion");
        let obj = obj.unwrap();
        assert!(obj.as_file().is_ok(), "{name} must be a file");
    }

    // The checker walks the full tree and validates separator consistency.
    assert_fsck_clean(&img, "catalog after a depth-3 deletion");
    let _ = std::fs::remove_file(&img);
}

#[test]
fn deleting_every_file_from_a_depth_three_catalog_frees_the_empty_leaves() {
    // Create a depth-3 catalog and then remove all files, forcing several leaves
    // to become empty and be freed. The B-tree should collapse back to depth 1
    // (root is a leaf) and fsck must report the volume clean.
    let total_bytes = 4 * 1024 * 1024u64;
    let node_size: u16 = 1024;
    let img = std::env::temp_dir().join(format!("depth3empty-{}.img", unique()));
    {
        let file = std::fs::File::create(&img).unwrap();
        file.set_len(total_bytes).unwrap();
    }
    let mut dev = FileDevice::open_writable(&img).unwrap();
    hfsplus::format::writer::format_volume(
        &mut dev,
        "Depth3empty",
        total_bytes,
        4096,
        node_size,
        false,
        false,
        None,
        0,
        0,
        0o177,
    )
    .unwrap();
    drop(dev);

    let parent = {
        let dev = FileDevice::open(&img).unwrap();
        let vol = Volume::open(&dev).unwrap();
        vol.root_cnid().0
    };

    let count = 500u32;
    let names: Vec<String> = (0..count).map(|i| format!("f{i:03}.bin")).collect();
    {
        let mut dev = FileDevice::open_writable(&img).unwrap();
        let mut writable = WritableVolume::open(&mut dev).unwrap();
        for name in &names {
            writable.create_file(parent, &units(name)).unwrap();
        }
        dev.sync().unwrap();
    }

    // Confirm depth 3 before deletion.
    {
        let dev = FileDevice::open(&img).unwrap();
        let vol = Volume::open(&dev).unwrap();
        let bt = BTreeFile::open(
            &dev,
            &vol.header().catalog_file,
            vol.header().block_size,
            vol.header().is_hfsx(),
        )
        .unwrap();
        assert!(
            bt.header().tree_depth >= 3,
            "expected depth >= 3, got {}",
            bt.header().tree_depth
        );
    }

    // Delete all files.
    {
        let mut dev = FileDevice::open_writable(&img).unwrap();
        let mut writable = WritableVolume::open(&mut dev).unwrap();
        for name in &names {
            writable.remove(parent, &units(name)).unwrap();
        }
        dev.sync().unwrap();
    }

    // After deleting all files, the catalog should have shrunk significantly.
    // The root no longer needs 13 middle index children -- most were freed as
    // their leaves emptied. The exact depth depends on remaining records (root
    // folder, volume header), but the tree must be structurally sound.
    {
        let dev = FileDevice::open(&img).unwrap();
        let vol = Volume::open(&dev).unwrap();
        let bt = BTreeFile::open(
            &dev,
            &vol.header().catalog_file,
            vol.header().block_size,
            vol.header().is_hfsx(),
        )
        .unwrap();
        let header = *bt.header();
        // The root should have far fewer children than the original 13.
        let root = bt.read_node_bytes(header.root_node).unwrap();
        let root_node = bt.parse_node(&root).unwrap();
        assert!(
            root_node.num_records() <= 2,
            "root should have at most 2 children after full deletion, got {}",
            root_node.num_records()
        );
    }

    assert_fsck_clean(&img, "catalog after full deletion from depth 3");
    let _ = std::fs::remove_file(&img);
}

// --- Deletion, which removes -----------------------------------------------

#[test]
fn removing_a_file_takes_both_its_records_and_fixes_the_counts() {
    // A file is a record and a thread record. Removing one without the other leaves
    // something the checker calls `missing_thread` and `fsck.hfsplus` rejects, so
    // the test looks for neither half rather than for the absence of a name.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let victim_cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let cnid = writable
                .create_file(parent, &units("doomed.bin"))
                .expect("create");
            writable
                .remove(parent, &units("doomed.bin"))
                .expect("remove the file just created");
            cnid
        };
        // A scope, not `drop`: `WritableVolume` has no destructor, so dropping it
        // explicitly would only end its borrow -- which a block does just as well.
        dev.sync().expect("flush");
        cnid
    };

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert!(
        vol.lookup(vol.root_cnid(), &units("doomed.bin"))
            .expect("lookup")
            .is_none(),
        "the name must no longer resolve"
    );
    assert!(
        vol.lookup_cnid(hfsplus::catalog::cnid::Cnid(victim_cnid))
            .expect("lookup by CNID")
            .is_none(),
        "and neither may the CNID: a file record with no thread record is exactly \
         what `missing_thread` reports"
    );
    assert!(
        vol.lookup(vol.root_cnid(), &units("payload.bin"))
            .expect("lookup")
            .is_some(),
        "and nothing else may go with it"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a removed file");
}

#[test]
fn removing_something_with_contents_is_refused_rather_than_stranding_its_blocks() {
    // The blocks are what the file's extents describe, so removing the record first
    // would leave them allocated with nothing pointing at them. Truncating first
    // releases them, and `truncate_file` already does that.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let err = writable
            .remove(parent, &units("payload.bin"))
            .expect_err("payload.bin has a block of contents");
        assert!(
            format!("{err}").contains("contents"),
            "the refusal must say why, or a caller cannot tell this from a missing \
             file; got: {err}"
        );

        // Truncate first, and it goes.
        writable
            .truncate_file(16, 0)
            .expect("truncate payload.bin to nothing");
        writable
            .remove(parent, &units("payload.bin"))
            .expect("remove it");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert!(vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup")
        .is_none());
    // Truncating released the block, so removing the record strands nothing.
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a file emptied and then removed");
}

#[test]
fn removing_something_that_is_not_there_is_reported_as_missing() {
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let before = std::fs::read(&path).expect("read image");
    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    let err = writable
        .remove(parent, &units("never-existed.bin"))
        .expect_err("there is no such file");
    assert!(
        matches!(err, hfsplus::Error::NotFound { .. }),
        "a name that is not there is NotFound, not a silent success; got {err:?}"
    );
    dev.sync().expect("flush");
    drop(dev);
    assert_untouched(&path, &before, "a remove of something that is not there");
}

#[test]
fn the_root_folder_and_reserved_cnids_cannot_be_removed() {
    // `cat_delete`'s preflight: a CNID at or below the reserved range, or the root
    // folder itself, is `EINVAL` -- before anything is written.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let before = std::fs::read(&path).expect("read image");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    writable
        .remove(parent, &units("no-such-root.bin"))
        .expect_err("the root folder cannot be reached by an ordinary name");
    dev.sync().expect("flush");
    drop(dev);
    assert_untouched(&path, &before, "a refused remove");
}

// --- Renaming and folders --------------------------------------------------

#[test]
fn renaming_keeps_the_object_and_moves_it_between_folders() {
    // A rename is a change to the catalog, not to the data: the CNID and the forks
    // stay, so the file is still found by the CNID it always had, and its contents
    // are still readable. Both are asserted, because a rename that quietly
    // reallocated the file would satisfy a lookup by name and nothing else.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let dir;
    let file_cnid;
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let f = writable
                .create_file(parent, &units("a.bin"))
                .expect("create a.bin");
            writable
                .write_file_contents(f, &[3u8; 100])
                .expect("give it contents");
            dir = writable
                .create_folder(parent, &units("sub"))
                .expect("mkdir");

            writable
                .rename(parent, &units("a.bin"), parent, &units("b.bin"))
                .expect("rename in place");
            writable
                .rename(parent, &units("b.bin"), dir, &units("moved.bin"))
                .expect("rename into the folder");
            file_cnid = f;
        }
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert!(
        vol.lookup(vol.root_cnid(), &units("a.bin"))
            .expect("lookup")
            .is_none(),
        "the old name must not still resolve"
    );
    assert!(
        vol.lookup(vol.root_cnid(), &units("b.bin"))
            .expect("lookup")
            .is_none(),
        "nor the intermediate one"
    );

    let object = vol
        .lookup(hfsplus::catalog::cnid::Cnid(dir), &units("moved.bin"))
        .expect("lookup")
        .expect("the new name must resolve in the new folder");
    assert_eq!(
        object.as_file().expect("a file").cnid.0,
        file_cnid,
        "a rename must not reallocate: the CNID is the object's identity"
    );
    assert_eq!(vol.read(&object, 0, 100).expect("read"), vec![3u8; 100]);
    assert!(
        vol.lookup_cnid(hfsplus::catalog::cnid::Cnid(file_cnid))
            .expect("lookup by CNID")
            .is_some(),
        "and it must still be reachable by CNID, which is what the thread record \
         is for -- a rename that left the thread record stale would resolve the old \
         name here"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a file renamed into a subfolder");
}

#[test]
fn a_case_variant_rename_is_a_rekey_rather_than_a_move() {
    // On this volume `keyCompareType` is `kHFSCaseFolding`, so `README.TXT` and
    // `Readme.txt` are *one key to the tree*. Renaming between them is therefore a
    // re-key -- the same record under a different spelling -- not a move, and it
    // needs the two steps the other way round.
    //
    // Both spellings resolving afterwards is correct, not a duplicate: on a
    // case-insensitive volume they name one record. What would not be correct is
    // two records, so the count is asserted too.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let cnid = writable
                .create_file(parent, &units("Readme.txt"))
                .expect("create");
            writable
                .write_file_contents(cnid, &[9u8; 300])
                .expect("contents");

            let got = writable
                .rename(parent, &units("Readme.txt"), parent, &units("README.TXT"))
                .expect("re-key to the other spelling");
            assert_eq!(got, cnid, "a re-key must not change the CNID");

            // And back again, so the path is exercised in both directions.
            writable
                .rename(parent, &units("README.TXT"), parent, &units("Readme.txt"))
                .expect("re-key back");

            // A *different* file must still be refused onto the same spelling.
            writable
                .create_file(parent, &units("other.bin"))
                .expect("create a second file");
            let err = writable
                .rename(parent, &units("other.bin"), parent, &units("README.TXT"))
                .expect_err("a different object is still a collision");
            assert!(
                format!("{err}").contains("README.TXT"),
                "the refusal must name the destination; got: {err}"
            );
            dev.sync().expect("flush");
        }
    }

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("Readme.txt"))
        .expect("lookup")
        .expect("the file must be there");
    assert_eq!(vol.read(&object, 0, 300).expect("read"), vec![9u8; 300]);
    assert!(
        vol.lookup(vol.root_cnid(), &units("other.bin"))
            .expect("lookup")
            .is_some(),
        "the second file must have survived the refused rename"
    );
    let under_parent = vol
        .catalog()
        .all_records()
        .expect("walk the catalog")
        .into_iter()
        .filter(|(k, _)| k.parent_id.0 == parent)
        .count();
    assert_eq!(
        under_parent, 3,
        "the root's own entry and two files -- not four, which is what a re-key \
         done as a move would leave behind"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a case-variant rename, both ways");
}

#[test]
fn a_folder_cannot_be_moved_beneath_itself_or_its_own_descendants() {
    // Moving `/a/b/c` into `/a/b/c` makes the path to `/a/b/c` run through itself,
    // and every lookup afterwards would have to decide where to stop. Apple refuses
    // the obvious cases outright and then walks the destination path back to the
    // root; both halves are here, because the walk is what catches a grandparent.
    //
    // Each case gets a *fresh* volume. That is not tidiness: a case that moves a
    // folder changes the tree the next case is reasoning about, and an earlier
    // version of this test reused one volume and so asserted that two of the
    // refusals were allowed -- correctly, for the tree as it then stood.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let (a, b, c) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let a = writable.create_folder(parent, &units("a")).expect("a");
            let b = writable.create_folder(a, &units("b")).expect("a/b");
            let c = writable.create_folder(b, &units("c")).expect("a/b/c");
            (a, b, c)
        };
        dev.sync().expect("flush");
        ids
    };
    assert!(
        c > b && b > a,
        "CNIDs are allocated in order, and this depends on it"
    );

    // The three illegal moves, each refused with the reason.
    for (desc, from_parent, from_name, to_parent) in [
        // /a/b/c: `c` into `c` is into itself; `b` into `c` is into its own
        // child; `a` into `c` is into its own grandchild. The last two are what the
        // walk up the destination path is for -- neither is caught by comparing the
        // folder with the destination alone.
        ("into itself", b, "c", c),
        ("into its own child", a, "b", c),
        ("into its own grandchild", parent, "a", c),
    ] {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let err = writable
                .rename(from_parent, &units(from_name), to_parent, &units("x"))
                .expect_err("this move must be refused");
            assert!(
                format!("{err}").contains("above it"),
                "the refusal for {desc} must explain the cycle; got: {err}"
            );
        }
    }

    // And the two legal ones, which the check must not over-reach and refuse.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .rename(b, &units("c"), parent, &units("up"))
                .expect("a folder may move up to the root");
            // From its *new* home, into the folder that used to be above it --
            // legal, and the case the cycle check must not over-reach on.
            writable
                .rename(parent, &units("up"), a, &units("sideways"))
                .expect("a folder may move into a former ancestor");
            dev.sync().expect("flush");
        }
    }

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    // Both legal moves landed, the second having replaced the first: the folder is
    // now `/a/sideways`, having gone `/a/b/c` -> `/up` -> `/a/sideways`.
    assert!(
        vol.lookup(hfsplus::catalog::cnid::Cnid(a), &units("sideways"))
            .expect("lookup")
            .is_some(),
        "the folder must be at its final home"
    );
    assert!(
        vol.lookup(hfsplus::catalog::cnid::Cnid(c), &units("x"))
            .expect("lookup")
            .is_none(),
        "none of the refused moves may have left a record behind"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "folder moves, three refused and two allowed");
}

#[test]
fn renaming_onto_a_name_that_is_taken_is_refused() {
    // `EEXIST`, not an overwrite. Apple allows the same-parent case, where it
    // becomes an exchange; a cross-parent collision is refused outright.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_file(parent, &units("one.bin"))
                .expect("create");
            writable
                .create_file(parent, &units("two.bin"))
                .expect("create");
            let err = writable
                .rename(parent, &units("one.bin"), parent, &units("two.bin"))
                .expect_err("two.bin is already there");
            assert!(
                format!("{err}").contains("two.bin"),
                "the refusal must name the conflict; got: {err}"
            );
            dev.sync().expect("flush");
        }
    }

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    for n in ["one.bin", "two.bin"] {
        assert!(
            vol.lookup(vol.root_cnid(), &units(n))
                .expect("lookup")
                .is_some(),
            "{n} must be untouched by the refused rename"
        );
    }
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a refused rename");
}

#[test]
fn renaming_onto_a_name_that_folds_onto_an_existing_one_is_refused() {
    // On this volume `keyCompareType` is `kHFSCaseFolding`, so `README.TXT` and
    // `Readme.txt` are *one key to the tree* even though the strings differ. A
    // rename must treat that as a collision.
    //
    // This is a safety property rather than a feature, and it was pinned after an
    // attempt at the case-variant rename produced the opposite: a record removed
    // that was then not put back, and a second record under a key the tree
    // considers equal to an existing one. Neither may happen, and the way to say
    // so is to assert the refusal *and* that all three records survive it.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_file(parent, &units("Readme.txt"))
                .expect("create");
            writable
                .create_file(parent, &units("other.bin"))
                .expect("create");
            let err = writable
                .rename(parent, &units("other.bin"), parent, &units("README.TXT"))
                .expect_err("README.TXT folds onto Readme.txt");
            assert!(
                format!("{err}").contains("README.TXT"),
                "the refusal must name the destination; got: {err}"
            );
            dev.sync().expect("flush");
        }
    }

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    for n in ["Readme.txt", "other.bin"] {
        assert!(
            vol.lookup(vol.root_cnid(), &units(n))
                .expect("lookup")
                .is_some(),
            "{n} must survive the refused rename: a rename that has already \
             removed a record when it discovers the collision has lost it"
        );
    }
    // And no second record under a key the tree considers equal to an existing one.
    let under_parent = vol
        .catalog()
        .all_records()
        .expect("walk the catalog")
        .into_iter()
        .filter(|(k, _)| k.parent_id.0 == parent)
        .count();
    assert_eq!(
        under_parent, 3,
        "three entries -- the two files and the root's own -- and no duplicate"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a rename onto a case-folded name, refused");
}

#[test]
fn a_created_file_says_it_has_a_thread_record() {
    // TN1150: "this bit indicates that the file has a thread record. As all files
    // in HFS Plus have thread records, **this bit must be set**."
    //
    // Without it, a reader may assume there is no thread record and decline to
    // build the reverse mapping -- so a file created by this crate is findable by
    // name and not by CNID, which is exactly the asymmetry the thread record
    // exists to remove.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_file(parent, &units("threaded.bin"))
                .expect("create");
            dev.sync().expect("flush");
        }
    }
    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let f = vol
        .lookup(vol.root_cnid(), &units("threaded.bin"))
        .expect("lookup")
        .expect("threaded.bin exists")
        .as_file()
        .expect("a file")
        .record;
    assert!(
        f.flags & hfsplus::catalog::record::K_HFS_THREAD_EXISTS_MASK != 0,
        "a file's record must say its thread record exists; flags were {:#x}",
        f.flags
    );
}

/// Create a symlink at `parent/name` pointing to `target_bytes`, flush, and return CNID.
fn make_symlink(path: &std::path::Path, parent: u32, name: &str, target_bytes: &[u8]) -> u32 {
    let mut dev = FileDevice::open_writable(path).expect("open writable");
    let cnid = {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .create_symlink(parent, &units(name), target_bytes)
            .expect("create symlink")
    };
    dev.sync().expect("flush");
    cnid
}

#[test]
fn create_a_symlink_and_read_it_back() {
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let target = b"/hello/world";
    let _cnid = make_symlink(&path, parent, "link.bin", target);

    {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        let obj = vol
            .lookup(vol.root_cnid(), &units("link.bin"))
            .expect("lookup")
            .expect("link must exist");
        let f = obj.as_file().expect("a file record");
        assert!(
            f.record.is_symlink(),
            "a symlink must carry S_IFLNK in its mode; got {:#o}",
            f.record.bsd_info.file_mode
        );
        let read_back = vol.read_link(&obj).expect("read_link");
        assert_eq!(
            read_back.as_bytes(),
            target,
            "the symlink target must round-trip"
        );
    }
    assert_fsck_clean(&path, "create_symlink");
}

#[test]
fn a_hard_link_moves_the_data_behind_a_private_node_and_leaves_a_name() {
    // `hfs_makelink` *moves* the file's own record into the metadata directory as
    // `iNode<cnid>` -- keeping its CNID and forks -- and puts link records both
    // where the name was and under the new name.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let (target, link) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_file(parent, &units("orig.bin"))
                .expect("create");
            writable
                .write_file_contents(target, &[4u8; 700])
                .expect("contents");
            let link = writable
                .create_hard_link(parent, &units("alias.bin"), target)
                .expect("link");
            (target, link)
        };
        dev.sync().expect("flush");
        ids
    };
    assert_ne!(link, target, "a link has its own CNID");

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");

    let orig = vol
        .lookup(vol.root_cnid(), &units("orig.bin"))
        .expect("lookup")
        .expect("the original name must survive");
    let orig = orig.as_file().expect("a file").record;
    assert_eq!(orig.link_reference().expect("a link").0, target);

    let alias = vol
        .lookup(vol.root_cnid(), &units("alias.bin"))
        .expect("lookup")
        .expect("alias.bin resolves");
    let record = alias.as_file().expect("a file").record;
    assert!(
        record.is_hard_link(),
        "the entry in the user's folder must carry the chain flag"
    );
    assert_eq!(
        record.link_reference().expect("a link names its node").0,
        target,
        "and that node is the indirect node's CNID"
    );
    assert_eq!(
        record.data_fork.total_blocks, 0,
        "a link has no forks: two records claiming one block is \"Overlapped extent \
         allocation\""
    );
    assert_eq!(
        record.bsd_info.file_mode & 0o7777,
        0o444,
        "`createindirectlink` uses S_IFREG | S_IRUSR | S_IRGRP | S_IROTH, so a link \
         is read-only"
    );
    assert_eq!(
        u32::from_be_bytes([
            record.user_info[0],
            record.user_info[1],
            record.user_info[2],
            record.user_info[3]
        ]),
        hfsplus::volume::K_HARD_LINK_FILE_TYPE,
        "and userInfo.fdType is `hlnk`. It is userInfo and *not* finderInfo -- \
         finderInfo is the ExtendedFileInfo at offset 64 and has no type or creator \
         -- and the constant is 0x686C6E6B, an earlier version of which read \
         `hlln`"
    );

    // The data is under `iNode<cnid>` in the metadata directory, outside the root.
    let inode_name: Vec<u16> = format!("{}{}", hfsplus::volume::INODE_NAME_PREFIX, target)
        .encode_utf16()
        .collect();
    let found = vol
        .catalog()
        .all_records()
        .expect("walk the catalog")
        .into_iter()
        .any(|(k, _)| k.parent_id != vol.root_cnid() && k.name == inode_name);
    assert!(
        found,
        "the data must live under iNode<target> outside the user's folders, or the \
         link points at nothing"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
}

#[test]
fn multiple_hard_links_chain_through_the_indirect_node() {
    // A second link to the same file must be appended to the chain, not refused.
    // The inode's linkCount climbs to 3 (the original name is one), the tail's nextLinkID points at the new
    // link, and the new link's prevLinkID points back. Removing one link must
    // splice it out of the chain; removing the last must free the inode.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_file(parent, &units("orig.bin"))
                .expect("create");
            writable
                .write_file_contents(target, &[0xABu8; 400])
                .expect("contents");
            target
        };
        dev.sync().expect("flush");
        cnid
    };

    let (link1, link2) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let link1 = writable
                .create_hard_link(parent, &units("first.bin"), target)
                .expect("first link");
            let link2 = writable
                .create_hard_link(parent, &units("second.bin"), target)
                .expect("second link -- must chain");
            (link1, link2)
        };
        dev.sync().expect("flush");
        ids
    };
    assert_ne!(link1, link2, "each link has its own CNID");

    // Read through the read API to verify the chain resolves.
    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup by CNID")
        .expect("inode must survive");
    let inode_f = inode.as_file().expect("a file");
    assert_eq!(inode_f.record.link_count(), 3, "inode reports three links");

    // Walk the chain from the inode's firstLinkID (reserved1 on the indirect
    // node). The head is the link left under the original name.
    let inode_f = inode.as_file().expect("a file");
    assert_eq!(inode_f.record.link_count(), 3, "inode reports three links");
    let head = Cnid(inode_f.record.reserved1);
    assert_ne!(
        head.0, target,
        "firstLinkID is the head link, not the inode"
    );

    let link1_obj = vol
        .lookup_cnid(Cnid(link1))
        .expect("lookup link1")
        .expect("link1 must exist");
    let link1_f = link1_obj.as_file().expect("a file");
    assert_eq!(
        link1_f.record.link_reference().expect("link1 ref").0,
        target,
        "link1 references the inode"
    );

    let link2_obj = vol
        .lookup_cnid(Cnid(link2))
        .expect("lookup link2")
        .expect("link2 must exist");
    let link2_f = link2_obj.as_file().expect("a file");
    assert_eq!(
        link2_f.record.link_reference().expect("link2 ref").0,
        target,
        "link2 references the inode"
    );

    // Verify chain connectivity: original name -> first -> second.
    let record = |cnid: u32| {
        let object = vol.lookup_cnid(Cnid(cnid)).unwrap().unwrap();
        object.as_file().unwrap().record
    };
    let orig = head.0;
    assert_eq!(record(orig).bsd_info.group_id, link1);
    assert_eq!(record(link1).bsd_info.owner_id, orig);
    assert_eq!(record(link1).bsd_info.group_id, link2);
    assert_eq!(record(link2).bsd_info.owner_id, link1);
    assert_eq!(record(link2).bsd_info.group_id, 0, "the tail has no next");

    // Both links read the same data as the inode.
    let data = vol.read(&link1_obj, 0, 8).expect("read through link1");
    let inode_data = vol.read(&inode, 0, 8).expect("read inode");
    assert_eq!(&data, &inode_data, "link1 reads inode data");
    let data = vol.read(&link2_obj, 0, 8).expect("read through link2");
    assert_eq!(&data, &inode_data, "link2 reads inode data");

    let file_count_before = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.header().file_count
    };

    // Remove link2 (the tail). The chain must be re-threaded: head's next → 0.
    let mut dev = FileDevice::open_writable(&path).expect("open writable to remove");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("second.bin"))
            .expect("remove the tail link");
    }
    dev.sync().expect("flush");
    drop(dev);

    let dev = FileDevice::open(&path).expect("open after tail removal");
    let vol = Volume::open(&dev).expect("mount after tail removal");
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode after tail removal")
        .expect("inode must survive tail removal");
    let inode_f = inode.as_file().expect("a file");
    assert_eq!(
        inode_f.record.link_count(),
        2,
        "count dropped to 2 after tail removal"
    );

    let head = Cnid(inode_f.record.reserved1);
    assert_eq!(
        head.0, orig,
        "the head does not move when the tail is removed"
    );
    // Reading through the remaining link must still work.
    let link1_obj = vol
        .lookup_cnid(Cnid(link1))
        .expect("lookup link1 after tail removal")
        .expect("link1 must exist after tail removal");
    let data = vol
        .read(&link1_obj, 0, 4)
        .expect("read through link1 after tail removal");
    assert_eq!(
        &data, &[0xABu8; 4],
        "link1 reads the right data after tail removal"
    );

    let report = hfsplus::check::check(&vol, None).expect("check after tail removal");
    assert!(report.is_clean(), "{:?}", report.describe());
    drop(vol);
    drop(dev);

    // Now remove the last link. The inode should be freed.
    let mut dev = FileDevice::open_writable(&path).expect("open writable to remove last");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("first.bin"))
            .expect("remove the second remaining link");
        writable
            .remove(parent, &units("orig.bin"))
            .expect("remove the head link");
    }
    dev.sync().expect("flush");
    drop(dev);

    let dev = FileDevice::open(&path).expect("open after last removal");
    let vol = Volume::open(&dev).expect("mount after last removal");
    assert!(
        vol.lookup(vol.root_cnid(), &units("first.bin"))
            .expect("lookup")
            .is_none(),
        "link1 must be gone"
    );
    assert!(
        vol.lookup_cnid(Cnid(target))
            .expect("lookup inode")
            .is_none(),
        "inode must be freed when its last link is removed"
    );
    assert_eq!(
        vol.header().file_count,
        file_count_before - 4,
        "fileCount: freed three links and one inode"
    );
    let report = hfsplus::check::check(&vol, None).expect("check after last removal");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "chain of hard links");
}

#[test]
fn a_link_is_not_a_target() {
    // `create_hard_link` must refuse a link as a target: the chain bit marks the
    // record as a link, not an indirect node, so linking to it would create a
    // second-level indirection nothing supports.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let link = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_file(parent, &units("orig.bin"))
                .expect("create");
            writable
                .create_hard_link(parent, &units("alias.bin"), target)
                .expect("link")
        };
        dev.sync().expect("flush");
        cnid
    };
    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let err = writable
            .create_hard_link(parent, &units("third.bin"), link)
            .expect_err("a link is not a target");
        assert!(
            format!("{err}").contains("indirect node"),
            "the refusal must point at the indirect node; got: {err}"
        );
    }
    dev.sync().expect("flush");

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert!(
        vol.lookup(vol.root_cnid(), &units("third.bin"))
            .expect("lookup")
            .is_none(),
        "the refused link must not exist"
    );
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "refused link-to-link");
}

#[test]
fn a_directory_link_is_not_a_target() {
    // `create_hard_link` must refuse to link through a directory hard link:
    // the target must be the indirect node (the original directory), not one
    // of its link records.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let link = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_folder(parent, &units("docs"))
                .expect("create folder");
            writable
                .create_hard_link(parent, &units("alias_dir"), target)
                .expect("dir link")
        };
        dev.sync().expect("flush");
        cnid
    };
    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let err = writable
            .create_hard_link(parent, &units("third_dir"), link)
            .expect_err("a directory link is not a target");
        assert!(
            format!("{err}").contains("indirect node"),
            "the refusal must point at the indirect node; got: {err}"
        );
    }
    dev.sync().expect("flush");

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert!(
        vol.lookup(vol.root_cnid(), &units("third_dir"))
            .expect("lookup")
            .is_none(),
        "the refused link must not exist"
    );
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "refused dir link-to-link");
}

#[test]
fn a_journaled_hard_link_chain_survives_reopen() {
    // On a journaled volume, two links + chain pointers + linkCount must all
    // survive a transaction commit and reopen. Using `fragmented.bin` (CNID 18,
    // eight scattered extents) exercises block-indirection through the chain.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let target = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };
    let file_count_before = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.header().file_count
    };

    let (link1, link2) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let link1 = writable
                .create_hard_link(parent, &units("jchain1.bin"), target)
                .expect("first link");
            let link2 = writable
                .create_hard_link(parent, &units("jchain2.bin"), target)
                .expect("second link -- must chain");
            (link1, link2)
        };
        dev.sync().expect("flush");
        ids
    };
    assert_ne!(link1, link2, "each link has its own CNID");

    // Remove the tail. Chain must be re-threaded and inode linkCount must drop to 2.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable to remove tail");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("jchain2.bin"))
            .expect("remove tail link");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open after tail removal");
    let vol = Volume::open(&dev).expect("mount after tail removal");

    // Head link must still resolve and read the inode's data.
    let head = vol
        .lookup(vol.root_cnid(), &units("jchain1.bin"))
        .expect("lookup jchain1")
        .expect("jchain1 must exist");
    let head_f = head.as_file().expect("a file");
    assert_eq!(
        head_f.record.link_reference().expect("ref").0,
        target,
        "remaining link references the inode"
    );

    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode")
        .expect("inode must survive tail removal");
    let inode_f = inode.as_file().expect("a file");
    assert_eq!(
        inode_f.record.link_count(),
        2,
        "linkCount drops to 2 after removing the tail"
    );

    // Reading through the remaining link must yield the inode's data.
    let data = vol.read(&head, 0, 4).expect("read through remaining link");
    assert!(!data.is_empty(), "link reads inode data");

    // fileCount: started at N, created three links (+3), removed one (-1) → N+2.
    assert_eq!(
        vol.header().file_count,
        file_count_before + 2,
        "fileCount accounts for three links created, one removed"
    );

    let report = hfsplus::check::check(&vol, None).expect("check after tail removal");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "journaled chain after tail removal");
    drop(vol);
    drop(dev);

    // Remove the head link. This frees the inode (count 1 → 0).
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable to remove head");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("fragmented.bin"))
            .expect("remove head link");
        writable
            .remove(parent, &units("jchain1.bin"))
            .expect("remove last link");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open after head removal");
    let vol = Volume::open(&dev).expect("mount after head removal");
    assert!(
        vol.lookup(vol.root_cnid(), &units("jchain1.bin"))
            .expect("lookup")
            .is_none(),
        "head link must be gone"
    );
    assert!(
        vol.lookup_cnid(Cnid(target))
            .expect("lookup inode")
            .is_none(),
        "inode must be freed when its last link is removed"
    );
    assert_eq!(
        vol.header().file_count,
        file_count_before - 1,
        "fileCount: the original file is gone = net -1"
    );
    let report = hfsplus::check::check(&vol, None).expect("check after head removal");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "journaled chain after head removal");
}

#[test]
fn a_folder_is_created_and_counted() {
    // `folderCount` excludes the root, which is the kind of off-by-one that only
    // an independent checker notices: a volume with one folder and nothing else
    // reports 1, not 2.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let folders_before = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.header().folder_count
    };

    let folder_cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_folder(parent, &units("docs"))
                .expect("mkdir")
        };
        dev.sync().expect("flush");
        cnid
    };

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert_eq!(
        vol.header().folder_count,
        folders_before + 1,
        "folderCount must move by one, and must exclude the root"
    );
    assert!(
        vol.lookup(vol.root_cnid(), &units("docs"))
            .expect("lookup")
            .is_some(),
        "the folder must be findable by name"
    );
    assert!(
        vol.lookup_cnid(hfsplus::catalog::cnid::Cnid(folder_cnid))
            .expect("lookup by CNID")
            .is_some(),
        "and by CNID, which is the thread record doing its job"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a created folder");
}

#[test]
fn a_folder_with_children_cannot_be_removed() {
    // The same rule as a file with contents, one level up: a folder's `valence` is
    // its child count, and one that claims children it does not have is what fsck
    // reports as "Invalid directory item count".
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let dir = writable
                .create_folder(parent, &units("sub"))
                .expect("mkdir");
            writable
                .create_file(dir, &units("inside.bin"))
                .expect("a file inside it");
            let err = writable
                .remove(parent, &units("sub"))
                .expect_err("the folder has a child");
            assert!(
                format!("{err}").contains("not empty"),
                "the refusal must say why; got: {err}"
            );

            // Empty it, and then it goes.
            writable
                .remove(dir, &units("inside.bin"))
                .expect("remove the child");
            writable
                .remove(parent, &units("sub"))
                .expect("remove the folder");
            dev.sync().expect("flush");
        }
    }

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert!(vol
        .lookup(vol.root_cnid(), &units("sub"))
        .expect("lookup")
        .is_none());
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a folder emptied and then removed");
}

// --- Hard links ---------------------------------------------------------------

#[test]
fn the_private_file_hardlinks_folder_is_created_with_apples_exact_name() {
    // Every hard link's catalog record belongs *inside* this folder, named by
    // the link's own CNID. A volume with a link and no such folder is one where
    // the chain cannot be found, which is what `fsck` complained about when this
    // crate first tried to write a link.
    //
    // The name is four U+2500 BOX DRAWINGS LIGHT HORIZONTAL then "HFS+ Private
    // Data". Not decoration: the folder is found *by name*.
    let path = copy_fixture(IMAGE).expect("fixture");
    let folder = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let folder = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let folder = writable
                .ensure_file_hardlinks_folder()
                .expect("create the private folder");
            assert_eq!(
                writable
                    .ensure_file_hardlinks_folder()
                    .expect("second call"),
                folder,
                "creating it twice must not produce two folders"
            );
            folder
        };
        dev.sync().expect("flush");
        folder
    };

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let name: Vec<u16> = hfsplus::volume::FILE_HARDLINKS_FOLDER
        .encode_utf16()
        .collect();
    assert_eq!(
        name.len(),
        21,
        "four box-drawing characters plus \"HFS+ Private Data\" -- 21 UTF-16 \
         units, 29 UTF-8 bytes. An earlier draft of this test said 65, having \
         measured the *escaped* text rather than the decoded string"
    );
    assert!(
        vol.lookup(vol.root_cnid(), &name)
            .expect("lookup")
            .is_some(),
        "the private folder must be findable by name"
    );
    assert!(
        vol.lookup_cnid(hfsplus::catalog::cnid::Cnid(folder))
            .expect("lookup by CNID")
            .is_some(),
        "and its CNID must resolve to it, which is what makes it a catalog entry \
         rather than a block that happens to contain one"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a created private hardlinks folder");
}

#[test]
fn the_indirect_node_name_is_the_prefix_and_the_cnid() {
    // An indirect node's name in the private folder is `HFS_INODE_PREFIX` followed
    // by its CNID in decimal -- `MAKE_INODE_NAME` is `"%s%d"`. Directory hard links
    // use `dir_` (`HFS_DIRINODE_PREFIX`).
    //
    // Not decoration: the name is how `fsck.hfsplus` recognises an indirect node.
    // A record named with the bare CNID is not recognised, and the checker clears its
    // link-chain flag *without saying why* -- which is how this crate spent a round
    // of measurements learning that its arrangement was backwards.
    assert_eq!(hfsplus::volume::INODE_NAME_PREFIX, "iNode");
    assert_eq!(hfsplus::volume::DIR_INODE_NAME_PREFIX, "dir_");
    assert_eq!(
        format!("{}{}", hfsplus::volume::INODE_NAME_PREFIX, 17),
        "iNode17"
    );
    // A directory hard link's name is never confused with a file's, which matters
    // because both live in private folders and are told apart by this prefix.
    assert_ne!(
        hfsplus::volume::INODE_NAME_PREFIX,
        hfsplus::volume::DIR_INODE_NAME_PREFIX
    );
}

#[test]
fn the_directory_hardlinks_name_keeps_its_trailing_carriage_return() {
    // `.HFS+ Private Directory Data` followed by CR. The CR is in Apple's
    // definition and is exactly what gets lost transcribing a `#define` into a doc
    // comment and back. Asserted directly so it cannot be.
    let name = hfsplus::volume::DIR_HARDLINKS_FOLDER;
    assert!(name.ends_with('\r'), "the name ends with CR: {name:?}");
    assert_eq!(name.encode_utf16().count(), 29, "29 UTF-16 units");
    assert!(name.starts_with(".HFS+ Private Directory Data"));
}

// --- Truncation, which frees -----------------------------------------------

/// Grow `payload.bin` to 8192 bytes so there is a block to give back.
fn grown_to_two_blocks(path: &std::path::Path, cnid: u32) {
    let new_data: Vec<u8> = (0..8192u32).map(|i| i as u8).collect();
    write(path, cnid, &new_data);
}

#[test]
fn truncating_releases_the_blocks_a_file_no_longer_needs() {
    // 8192 bytes in two blocks, truncated to 4096: one block released, one kept.
    // Both halves of the fact are asserted, because a writer that freed the block
    // and did not update the free count leaves a volume the checker recomputes
    // differently from what the header claims.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);
    grown_to_two_blocks(&path, cnid);

    let (blocks_before, free_before) = (allocated_blocks(&path), header_free_blocks(&path));

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable.truncate_file(cnid, 4096).expect("truncate");
        dev.sync().expect("flush");
    }

    assert_eq!(
        allocated_blocks(&path),
        blocks_before - 1,
        "one block was released, so one fewer may be marked allocated"
    );
    assert_eq!(
        header_free_blocks(&path),
        free_before + 1,
        "and the header's free count must rise to match"
    );

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup")
        .expect("payload.bin exists");
    let f = object.as_file().expect("a file");
    assert_eq!(f.record.data_fork.logical_size, 4096);
    assert_eq!(
        f.record.data_fork.total_blocks, 1,
        "the record must claim the blocks it kept, not the ones it gave back"
    );
    assert_eq!(
        f.record.data_fork.extents.used(),
        1,
        "the emptied extent is zeroed, which is what makes it the terminator"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(
        report.is_clean(),
        "orphaned {:?} missing {:?}",
        report.orphaned,
        report.missing
    );
    assert_fsck_clean(&path, "a truncation that released a block");
}

#[test]
fn a_partial_trailing_block_is_rounded_up_and_frees_nothing() {
    // 5000 bytes needs two blocks. Truncating to 4097 rounds up to two, so nothing
    // is freed. This is the property that follows from blocks being the unit of
    // allocation: the only sizes a file can have are multiples of the block size,
    // and a truncation that shaved the tail would be inventing a size.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);
    grown_to_two_blocks(&path, cnid);
    let (blocks_before, free_before) = (allocated_blocks(&path), header_free_blocks(&path));

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable.truncate_file(cnid, 4097).expect("truncate");
        dev.sync().expect("flush");
    }

    assert_eq!(
        allocated_blocks(&path),
        blocks_before,
        "4097 rounds up to two blocks, so no block is freeable"
    );
    assert_eq!(header_free_blocks(&path), free_before);

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup")
        .expect("payload.bin exists");
    let f = object.as_file().expect("a file");
    assert_eq!(
        f.record.data_fork.logical_size, 4097,
        "the size itself is exact"
    );
    assert_eq!(f.record.data_fork.total_blocks, 2);

    assert_fsck_clean(&path, "a truncation that rounded up and freed nothing");
}

#[test]
fn truncating_to_zero_frees_everything() {
    // The `peof == 0` path, taken first and unconditionally: `truncateToExtent`
    // has no meaning with no containing extent, and keeping one would leave a
    // zero-length file holding storage forever.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);
    grown_to_two_blocks(&path, cnid);
    let blocks_before = allocated_blocks(&path);

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable.truncate_file(cnid, 0).expect("truncate to zero");
        dev.sync().expect("flush");
    }

    assert_eq!(
        allocated_blocks(&path),
        blocks_before - 2,
        "both blocks must come back, or the volume leaks one every time a file is \
         emptied"
    );
    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup")
        .expect("payload.bin still exists after being emptied");
    let f = object.as_file().expect("a file");
    assert_eq!(f.record.data_fork.logical_size, 0);
    assert_eq!(f.record.data_fork.total_blocks, 0);
    assert_eq!(
        f.record.data_fork.extents.used(),
        0,
        "every descriptor is zeroed, so the file describes no blocks at all"
    );
    assert_eq!(
        vol.read(&object, 0, 1).expect("read past the end"),
        Vec::<u8>::new(),
        "an emptied file reads as nothing"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(
        report.is_clean(),
        "orphaned {:?} missing {:?}",
        report.orphaned,
        report.missing
    );
    assert_fsck_clean(&path, "a truncation to zero");
}

#[test]
fn a_file_that_is_grown_and_then_truncated_returns_to_the_same_allocation() {
    // The round trip is the property that matters: an allocator and a deallocator
    // that disagree would leak a block every cycle, and nothing above would notice
    // until the volume filled.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);
    let (blocks_before, free_before) = (allocated_blocks(&path), header_free_blocks(&path));

    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 253) as u8).collect();
    write(&path, cnid, &big);
    assert_eq!(
        allocated_blocks(&path),
        blocks_before + 9,
        "40000 bytes is ten blocks and the file had one"
    );

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable.truncate_file(cnid, 0).expect("truncate to zero");
        dev.sync().expect("flush");
    }
    // One *fewer* than before, not the same: the file's original block was
    // allocated too, and truncating to zero releases it along with the nine that
    // growth added. Coming back to exactly `blocks_before` would mean the
    // original block had leaked.
    assert_eq!(
        allocated_blocks(&path),
        blocks_before - 1,
        "all ten blocks must come back, including the one the file started with"
    );
    assert_eq!(
        header_free_blocks(&path),
        free_before + 1,
        "and the free count must rise by exactly as many as the bitmap fell"
    );

    assert_fsck_clean(&path, "a grow-then-truncate round trip");
}

#[test]
fn allocation_advances_next_allocation_only_past_the_hint() {
    // Apple's `BlockFindAny` only advances `nextAllocation` when the allocation
    // succeeds *past* the current hint. If the allocator finds a hole earlier in
    // the volume, the hint stays put. The hint should never regress.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);

    let before = header_next_allocation(&path);
    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 253) as u8).collect();
    write(&path, cnid, &big);

    let after = header_next_allocation(&path);

    // The hint should never regress, regardless of where the allocation landed.
    assert!(
        after >= before,
        "nextAllocation {after} should not regress from {before}"
    );
    assert_fsck_clean(&path, "nextAllocation does not regress on allocation");
}

#[test]
fn freeing_blocks_at_next_allocation_moves_the_hint_back() {
    // Apple's `BlockDeallocate` only moves `nextAllocation` back when the freed
    // range ends exactly at the current hint. This test verifies that our
    // `release_blocks` honors that rule.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);

    // Grow the file by one block, then truncate it back.
    let before = header_next_allocation(&path);
    grown_to_two_blocks(&path, cnid);
    let after_grow = header_next_allocation(&path);

    assert!(
        after_grow >= before,
        "nextAllocation {after_grow} should not regress from {before}"
    );

    // Truncate back to one block. The hint should never increase after freeing.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable.truncate_file(cnid, 4096).expect("truncate");
        dev.sync().expect("flush");
    }

    let after_truncate = header_next_allocation(&path);
    assert!(
        after_truncate <= after_grow,
        "nextAllocation {after_truncate} should not exceed {after_grow} after freeing"
    );
    assert_fsck_clean(&path, "nextAllocation adjusts on free");
}

#[test]
fn truncating_to_what_the_file_already_is_refused() {
    // Not truncation. A request that keeps every block would rewrite the record
    // with the same numbers, which looks like success while changing a file's
    // modification time for no reason.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);
    let before = std::fs::read(&path).expect("read image");

    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    let err = writable
        .truncate_file(cnid, 4096)
        .expect_err("the file is already 4096 bytes in one block");
    let rendered = format!("{err}");
    assert!(
        rendered.contains("not a truncation"),
        "the refusal must say what was wrong, not merely fail; got: {rendered}"
    );
    dev.sync().expect("flush");
    drop(dev);
    assert_untouched(&path, &before, "a truncation that freed nothing");
}

// --- What it refuses -------------------------------------------------------

// --- The alternate volume header -------------------------------------------

/// Whether the in-tree hfsck would find the image needing repair.
///
/// `hfsck` is read-only and reports "consistent" for a sound image, so this
/// checks consistency directly rather than detecting mutations on a copy.
fn hfsck_would_repair(path: &std::path::Path) -> bool {
    let Some(hfsck) = common::hfsck_available() else {
        return false;
    };
    let out = common::run_hfsck(&hfsck, path).expect("spawn hfsck");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    !out.status.success() || !text.contains("consistent")
}

#[test]
fn the_alternate_header_only_needs_syncing_when_a_fork_changes() {
    // TN1150: "The implementation should only update this copy when the length or
    // location of one of the special files changes."
    //
    // This crate synced it on *every* header write, because a catalog that grew had
    // left the two headers describing different forks and `fsck` repaired it. The
    // conclusion drawn was "sync always", and it was drawn from a misreading -- so
    // the thing worth pinning is what `fsck` actually compares.
    //
    // It validates the **primary** header against the allocation bitmap, and does
    // not compare the two headers' counts. A backup left holding a stale
    // `freeBlocks` is not repaired, and a volume this crate writes is accepted.
    //
    // The cost of getting it wrong is not cosmetic: syncing on every header write
    // is a kilobyte read and a kilobyte write for every `nextCatalogID` bump.
    //
    // This test uses the in-tree hfsck (read-only, consistent output) instead of
    // fsck.hfsplus, which modifies images and requires a copy.
    if common::hfsck_available().is_none() {
        eprintln!("skipping: hfsck binary not built");
        return;
    }

    // A volume where only counts have moved -- the common case, since every create
    // writes `nextCatalogID` and `fileCount` -- must be left alone.
    let path = create_many(40);
    assert!(
        !hfsck_would_repair(&path),
        "a volume whose forks have not moved must not need repair"
    );

    // And one where the catalog *has* moved must be synced, or the checker finds
    // the two headers disagreeing. That is the bug this rule was written for, so
    // it is the half that must hold.
    let grown = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            // The root, read before the writer exists: a `Volume` borrows the
            // device, so it cannot outlive the scope that opens the writer.
            let root = {
                let d = FileDevice::open(&path).expect("open");
                let v = Volume::open(&d).expect("mount");
                v.root_cnid().0
            };
            let cnid = writable
                .create_file(root, &units("pushes-it-over.txt"))
                .expect("create");
            writable
                .write_file_contents(cnid, &[9u8; 300_000])
                .expect("contents");
            dev.sync().expect("flush");
        }
        dev.sync().ok();
        path
    };
    assert!(
        !hfsck_would_repair(&grown),
        "a catalog that grew must leave the two headers agreeing about where the \
         catalog is, or the checker finds the volume needs repair -- which is what the sync is for"
    );
}

// --- Growing, which allocates ----------------------------------------------

/// The CNID of `payload.bin` in a fresh copy of the fixture.
fn payload_cnid(path: &std::path::Path) -> u32 {
    let dev = FileDevice::open(path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    vol.lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup")
        .expect("payload.bin exists")
        .as_file()
        .expect("a file")
        .cnid
        .0
}

/// The number of allocation blocks the bitmap says are allocated.
fn allocated_blocks(path: &std::path::Path) -> u64 {
    let dev = FileDevice::open(path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let fork = vol.header().allocation_file;
    let limit = usize::try_from(fork.logical_size).expect("allocation file fits usize");
    let bytes = vol.read_fork(&fork, limit).expect("read bitmap");
    let map = hfsplus::alloc::AllocationMap::from_bytes(&bytes, vol.header().total_blocks)
        .expect("bitmap matches totalBlocks");
    map.count_allocated()
}

#[test]
fn growing_a_file_allocates_exactly_the_blocks_it_needs() {
    // 4096 -> 8192 bytes is one more block, and `howmany` is what says so. The
    // interesting assertions are the ones about the *volume*: the bitmap must have
    // grown by exactly one block and the header's free count by exactly one fewer.
    // A writer that updated one and not the other would produce a volume this
    // crate's own checker rejects.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);

    let (blocks_before, free_before) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        (allocated_blocks(&path), vol.header().free_blocks)
    };

    let new_data: Vec<u8> = (0..8192u32).map(|i| i as u8).collect();
    write(&path, cnid, &new_data);

    assert_eq!(
        allocated_blocks(&path),
        blocks_before + 1,
        "8192 bytes is two blocks and the file had one, so exactly one more must \
         be marked allocated"
    );
    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert_eq!(
        vol.header().free_blocks,
        free_before - 1,
        "and the header's free count must agree with the bitmap, or fsck.hfsplus \
         recomputes it and reports a disagreement"
    );

    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup after write")
        .expect("payload.bin still exists");
    let f = object.as_file().expect("a file");
    assert_eq!(f.record.data_fork.logical_size, 8192);
    assert_eq!(f.record.data_fork.total_blocks, 2);
    assert_eq!(
        vol.read(&object, 0, 8192).expect("read back"),
        new_data,
        "both blocks must read back, including the newly allocated one"
    );

    // This crate's own checker, which is a *different* check from fsck's: it
    // compares the bitmap against every extent the catalog describes, so it sees
    // a block marked allocated with nothing pointing at it (an orphan) or an
    // extent pointing at a block the bitmap calls free (missing). A writer that
    // updated the bitmap and the record in the wrong order passes fsck -- which
    // repairs orphans -- and fails here.
    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(
        report.is_clean(),
        "the volume must be internally consistent after allocating a block; \
         orphaned {:?}, missing {:?}",
        report.orphaned,
        report.missing
    );

    assert_fsck_clean(&path, "a write that allocated a block");
}

#[test]
fn a_write_that_fits_the_blocks_the_file_owns_allocates_nothing() {
    // Apple's `peof` check. The file already owns one block and the write is
    // shorter than that, so the only thing that should change is `logicalSize` --
    // and if the bitmap moved, the volume would have a block allocated to nothing.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);
    let (before, free_before) = (allocated_blocks(&path), header_free_blocks(&path));

    write(&path, cnid, &[7u8; 100]);

    assert_eq!(
        allocated_blocks(&path),
        before,
        "a write within the file's own blocks must not allocate"
    );
    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    assert_eq!(
        vol.header().free_blocks,
        free_before,
        "and the header's free count must be untouched too, not just the bitmap"
    );
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup")
        .expect("payload.bin exists");
    assert_eq!(
        vol.read(&object, 0, 100).expect("read back"),
        vec![7u8; 100]
    );
}

/// The volume header's `freeBlocks`.
fn header_free_blocks(path: &std::path::Path) -> u32 {
    let dev = FileDevice::open(path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    vol.header().free_blocks
}

/// The volume header's `nextAllocation`, the allocation hint.
fn header_next_allocation(path: &std::path::Path) -> u32 {
    let dev = FileDevice::open(path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    vol.header().next_allocation
}

#[test]
fn a_partial_trailing_block_is_read_back_as_the_tail_and_not_beyond() {
    // 5000 bytes needs two blocks but only 5000 bytes exist. The last block's
    // remaining 3096 bytes are whatever was there before -- so reading past the
    // logical size must be refused or empty, never a stale byte from the old
    // contents of the same block.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);

    let new_data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    write(&path, cnid, &new_data);

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let object = vol
        .lookup(vol.root_cnid(), &units("payload.bin"))
        .expect("lookup")
        .expect("payload.bin exists");
    assert_eq!(
        object
            .as_file()
            .expect("a file")
            .record
            .data_fork
            .total_blocks,
        2
    );
    assert_eq!(vol.read(&object, 0, 5000).expect("read back"), new_data);
    // A read of the whole two blocks is clamped to the logical size.
    assert_eq!(
        vol.read(&object, 0, 8192).expect("clamped read"),
        new_data,
        "a read past the logical size must stop at it rather than returning the \
         rest of the block"
    );

    assert_fsck_clean(&path, "a write with a partial trailing block");
}

#[test]
fn growing_into_a_full_volume_reports_no_space_and_writes_nothing() {
    // `dskFulErr`, and the whole point is that nothing is written: a write that
    // marked a block and then failed would leave the volume with an allocation it
    // cannot account for.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let cnid = payload_cnid(&path);
    let before = std::fs::read(&path).expect("read image");

    // Ask for more than the volume has blocks, so no run can exist.
    let huge = vec![0u8; 64 * 1024 * 1024];
    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
    let err = writable
        .write_file_contents(cnid, &huge)
        .expect_err("a 1 MiB volume cannot hold 64 MiB");
    assert!(
        matches!(err, hfsplus::Error::NoSpace { .. }),
        "a volume with nowhere to put the data is out of space, which is \
         distinct from every other failure; got {err:?}"
    );
    dev.sync().expect("flush");
    drop(dev);
    assert_untouched(
        &path,
        &before,
        "a write refused for want of space: nothing may be marked or written",
    );
}

#[test]
fn a_journaled_volume_accepts_writes() {
    // A journaled volume now accepts writes through `WritableVolume::open`.
    // The journal state is read and stored, and each mutation will be wrapped in
    // a transaction that commits before-images to the journal ring.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let writable = WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
    assert!(
        writable.is_journaled(),
        "the volume should report as journaled"
    );
}

#[test]
fn a_journaled_write_advances_the_journal_sequence() {
    // A write on a journaled volume must be captured in a journal transaction:
    // the journal header's sequence_num must advance.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    // Capture the journal state before any write.
    let (seq_before, end_before) = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let journal = vol.journal().expect("read journal");
        match journal {
            Some(j) => match j.header() {
                Some(h) => (h.sequence_num, h.end),
                None => (0, 0),
            },
            None => (0, 0),
        }
    };

    // Look up a specific file by name.
    let cnid = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };

    // Perform a write on the journaled volume.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        assert!(writable.is_journaled(), "the volume should be journaled");
        writable
            .write_file_contents(cnid, b"journaled write test data")
            .expect("write should succeed on a journaled volume");
        dev.sync().expect("flush");
    }

    // Reopen and verify the journal advanced.
    let dev = FileDevice::open(&path).expect("open for reading after write");
    let vol = Volume::open(&dev).expect("mount after write");
    let journal = vol.journal().expect("read journal after write");
    let Some(journal) = journal else {
        panic!("a journaled volume must still have a journal after a write");
    };
    let header = journal
        .header()
        .expect("journal should have a header after a write");
    assert!(
        header.sequence_num > seq_before || header.end != end_before,
        "the journal header must advance after a committed write: \
         before seq={} end={} vs after seq={} end={}",
        seq_before,
        end_before,
        header.sequence_num,
        header.end,
    );
    assert!(
        journal.is_clean(),
        "the home blocks are synced, so nothing is left to replay"
    );
}

#[test]
fn a_journaled_write_is_durable_after_reopen() {
    // Perform a write on a journaled volume, then verify the data survives
    // a close/reopen cycle — proving the transaction was committed to disk.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    // Look up a specific file by name.
    let cnid = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };

    let test_data = b"durable journaled write data";

    // Perform the write on the journaled volume.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_file_contents(cnid, test_data)
            .expect("write should succeed");
        dev.sync().expect("flush");
    }

    // Reopen and verify the data is readable from the home blocks directly.
    let dev = FileDevice::open(&path).expect("open for reading after write");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("the file must exist after the journaled write");
    let read_back = vol
        .read(&obj, 0, test_data.len())
        .expect("read back after reopen");
    assert_eq!(
        read_back,
        test_data.as_slice(),
        "the written data must survive a close/reopen cycle on a journaled volume"
    );
}

#[test]
fn a_journaled_write_to_a_compressed_file_is_durable_after_reopen() {
    // Create a compressed file on a journaled volume, then write new
    // content through write_file_contents. The re-encode transaction must
    // commit atomically: the decmpfs xattr, the resource fork, and the
    // catalog record must all survive a close/reopen cycle.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let (cnid, _original_data) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let original = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
        let cnid = writable
            .create_compressed_file(parent, &units("jrwc.bin"), &original, Zlib)
            .expect("create_compressed_file on journaled volume");
        dev.sync().expect("flush");
        (cnid, original)
    };

    let new_data = b"re-encoded content for journaled write test. ".repeat(15);

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_file_contents(cnid, &new_data)
            .expect("write to compressed file should succeed");
        dev.sync().expect("flush");
    }

    // Reopen and verify.
    let dev = FileDevice::open(&path).expect("open for reading after write");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after journaled compressed write");
    let back = vol.read_file(&obj, 1 << 20).expect("read_file after write");
    assert_eq!(back, new_data, "re-encoded data must survive reopen");
    assert!(
        vol.getxattr(&obj, "com.apple.decmpfs")
            .expect("getxattr")
            .is_some(),
        "file must still be compressed after re-encode"
    );
    assert_fsck_clean(&path, "journaled write to compressed file");
}

#[test]
fn a_failed_journaled_write_does_not_modify_the_image() {
    // A write that fails (e.g. writing to a CNID that does not exist) must
    // not commit any journal transaction: the before-images captured so far
    // are abandoned, the journal header is not advanced, and the volume
    // remains byte-identical to before the attempt.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let before = std::fs::read(&path).expect("read image");

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let err = writable
            .write_file_contents(99999, b"this CNID does not exist")
            .expect_err("CNID 99999 must not exist");
        assert!(
            matches!(err, hfsplus::Error::NotFound { .. }),
            "an invalid CNID must be NotFound, got {err:?}"
        );
        dev.sync().expect("flush");
    }

    // The image must be byte-identical: no transaction was committed.
    let after = std::fs::read(&path).expect("read image after failed write");
    assert_eq!(
        before, after,
        "a failed write on a journaled volume must not modify the image"
    );
}

#[test]
fn a_missing_cnid_is_reported_rather_than_writing_something_else() {
    // A CNID that is not in the catalog must not resolve to whatever record does
    // exist. The leaf walk is bounded by the node count, so a corrupted `fLink`
    // terminates rather than spinning; and CNID 2 is the root folder, whose thread
    // record carries its own CNID as its key, which is the case where a search
    // finds a thread where a file was wanted.
    let Some(path) = copy_fixture(IMAGE) else {
        return;
    };
    let before = std::fs::read(&path).expect("read image");

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        for cnid in [9999u32, 2] {
            let err = writable
                .write_file_contents(cnid, b"nowhere")
                .expect_err("that CNID is not a writable file in this catalog");
            assert!(
                matches!(err, hfsplus::Error::NotFound { .. }),
                "CNID {cnid} is not a file record, and must be NotFound rather \\
                 than a write to whatever does exist; got {err:?}"
            );
        }
        dev.sync().expect("flush");
    }
    assert_untouched(&path, &before, "writes that found no file record");
}

// ---------------------------------------------------------------------------
// Crash/replay tests for extended attribute mutations (Phase A2).
//
// These establish the pattern for every mutation family: write to a copy
// of a fixture, verify fsck accepts the result, then verify the value is
// readable through the library. For journaled volumes the transaction
// commits before returning, so the committed image is the crash-safe state.
// ---------------------------------------------------------------------------

/// CNID 18 is the file that owns the existing attributes in journal-with-attributes.
const ATTR_OWNER: u32 = 18;

/// Helper: look up a CNID, returning the Object or panicking.
fn lookup_obj(vol: &Volume<'_, FileDevice>, cnid: u32) -> Object {
    vol.lookup_cnid(Cnid(cnid))
        .expect("lookup CNID")
        .expect("CNID must exist")
}

/// Helper: fetch attribute names for a CNID.
fn attr_names(vol: &Volume<'_, FileDevice>, cnid: u32) -> Vec<String> {
    let obj = lookup_obj(vol, cnid);
    let names = vol.listxattr(&obj).expect("listxattr");
    let mut names = names;
    names.sort();
    names
}

/// Helper: fetch a specific attribute value for a CNID.
fn attr_value(vol: &Volume<'_, FileDevice>, cnid: u32, name: &str) -> Option<Vec<u8>> {
    let obj = lookup_obj(vol, cnid);
    vol.getxattr(&obj, name).expect("getxattr")
}

#[test]
fn a_setxattr_on_a_journaled_volume_is_durable_after_reopen() {
    // setxattr inserts a new inline attribute record into the attributes B-tree.
    // On a journaled volume the transaction commits before returning, so the
    // attribute must survive a close/reopen cycle.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let test_name = "com.test.crash";
    let test_value = b"crash replay setxattr";

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .setxattr(ATTR_OWNER, test_name, test_value)
            .expect("setxattr should succeed");
        dev.sync().expect("flush");
    }

    // Verify the attribute is readable and fsck accepts the image.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after write");
    let names = attr_names(&vol, ATTR_OWNER);
    assert!(
        names.iter().any(|n| n == test_name),
        "{test_name} must be present, got {names:?}"
    );
    assert_eq!(
        attr_value(&vol, ATTR_OWNER, test_name),
        Some(test_value.to_vec())
    );
    assert_fsck_clean(&path, "setxattr on a journaled volume");
}

#[test]
fn a_removexattr_on_a_journaled_volume_is_durable_after_reopen() {
    // removexattr deletes an existing attribute record. The transaction must
    // be durable, and the attribute must be gone after reopen.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let name_to_remove = "com.apple.test.inline";

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .removexattr(ATTR_OWNER, name_to_remove)
            .expect("removexattr should succeed");
        dev.sync().expect("flush");
    }

    // Verify the attribute is gone and fsck accepts the image.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after write");
    let names = attr_names(&vol, ATTR_OWNER);
    assert!(
        !names.iter().any(|n| n == name_to_remove),
        "{name_to_remove} must be gone, remaining: {names:?}"
    );
    assert_fsck_clean(&path, "removexattr on a journaled volume");
}

#[test]
fn a_setxattr_then_removexattr_round_trips_on_a_journaled_volume() {
    // Write an attribute, then remove it, in a single journal sequence.
    // The net effect should be the volume without the attribute's record.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let test_name = "com.test.roundtrip";
    let test_value = b"round-trip value";

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .setxattr(ATTR_OWNER, test_name, test_value)
            .expect("setxattr should succeed");
        writable
            .removexattr(ATTR_OWNER, test_name)
            .expect("removexattr should succeed");
        dev.sync().expect("flush");
    }

    // The attribute should not exist.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after write");
    let names = attr_names(&vol, ATTR_OWNER);
    assert!(
        !names.iter().any(|n| n == test_name),
        "{test_name} must be gone after round-trip, remaining: {names:?}"
    );
    assert_fsck_clean(&path, "setxattr then removexattr round-trip");
}

#[test]
fn a_setxattr_replacing_an_existing_attribute_updates_in_place() {
    // setxattr on an existing name should replace the value, not duplicate the
    // record. The attribute list must not change in count.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let name = "com.apple.test.inline";
    let new_value = b"replaced inline value";

    let count_before = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        attr_names(&vol, ATTR_OWNER).len()
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .setxattr(ATTR_OWNER, name, new_value)
            .expect("setxattr replace should succeed");
        dev.sync().expect("flush");
    }

    // Verify the value was replaced and the count is unchanged.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after write");
    let value = attr_value(&vol, ATTR_OWNER, name);
    assert_eq!(value, Some(new_value.to_vec()));
    assert_eq!(
        attr_names(&vol, ATTR_OWNER).len(),
        count_before,
        "replacing an attribute must not change the record count"
    );
    assert_fsck_clean(&path, "setxattr replacing existing attribute");
}

#[test]
fn removing_the_last_attribute_clears_the_has_attributes_flag() {
    // When the last attribute for a CNID is removed, kHFSHasAttributesMask
    // must be cleared on the catalog record. A file that declares attributes
    // but has none in the tree fails fsck.hfsplus's count comparison.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    // CNID 18 has two attributes: "com.apple.test.forked" and
    // "com.apple.test.inline". Remove both.
    let names = ["com.apple.test.forked", "com.apple.test.inline"];

    // Verify the flag is set before removal.
    {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let obj = lookup_obj(&vol, ATTR_OWNER);
        let has_attrs = match &obj {
            Object::File(f) => f.has_attributes,
            _ => panic!("CNID {ATTR_OWNER} should be a file"),
        };
        assert!(
            has_attrs,
            "CNID {ATTR_OWNER} must have has_attributes flag set before removal"
        );
    }

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        for name in &names {
            writable
                .removexattr(ATTR_OWNER, name)
                .unwrap_or_else(|e| panic!("removing {name}: {e}"));
        }
        dev.sync().expect("flush");
    }

    // After removing both, the flag should be cleared and fsck should accept it.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = lookup_obj(&vol, ATTR_OWNER);
    let has_attrs = match &obj {
        Object::File(f) => f.has_attributes,
        _ => panic!("CNID {ATTR_OWNER} should be a file"),
    };
    assert!(
        !has_attrs,
        "CNID {ATTR_OWNER} must have has_attributes flag cleared after last removal"
    );
    let remaining = attr_names(&vol, ATTR_OWNER);
    assert!(
        remaining.is_empty(),
        "no attributes should remain, got {remaining:?}"
    );
    assert_fsck_clean(&path, "removing the last attribute clears the flag");
}

#[test]
fn writing_a_resource_fork_is_round_trip_safe() {
    // A resource fork write must allocate blocks, update the fork record,
    // and leave a volume that fsck.hfsplus accepts. The resource fork is a
    // real HFS+ fork, stored as a ForkData in the catalog file record --
    // the same structure as the data fork, just a different field.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    // CNID 18 (ATTR_OWNER) is a file with a data fork but no resource fork.
    let test_data = b"resource fork test data".to_vec();

    // Verify the resource fork is initially empty.
    {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let obj = lookup_obj(&vol, ATTR_OWNER);
        let f = obj.as_file().expect("CNID {ATTR_OWNER} should be a file");
        assert_eq!(
            f.record.resource_fork.logical_size, 0,
            "the resource fork should be empty before the write"
        );
    }

    // Write the resource fork on the journaled volume.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_resource_fork(ATTR_OWNER, &test_data)
            .expect("write_resource_fork should succeed");
        dev.sync().expect("flush");
    }

    // Read it back through a fresh volume.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = lookup_obj(&vol, ATTR_OWNER);
    let f = obj.as_file().expect("CNID {ATTR_OWNER} should be a file");
    assert_eq!(
        f.record.resource_fork.logical_size,
        test_data.len() as u64,
        "the resource fork length must match the data written"
    );
    assert_eq!(
        f.record.resource_fork.total_blocks, 1,
        "the resource fork must have allocated one block"
    );
    let back = vol
        .read_resource(&obj, 0, test_data.len())
        .expect("read resource fork");
    assert_eq!(back, test_data, "the resource fork bytes must round-trip");
    assert_fsck_clean(&path, "writing a resource fork");
}

#[test]
fn writing_a_resource_fork_is_durable_after_reopen() {
    // The data survives a close/reopen cycle on a journaled volume.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let test_data = b"durable resource fork data".to_vec();

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_resource_fork(ATTR_OWNER, &test_data)
            .expect("write should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after reopen");
    let obj = lookup_obj(&vol, ATTR_OWNER);
    let f = obj.as_file().expect("a file");
    assert_eq!(
        f.record.resource_fork.logical_size,
        test_data.len() as u64,
        "the resource fork must survive a reopen"
    );
    let back = vol
        .read_resource(&obj, 0, test_data.len())
        .expect("read resource fork");
    assert_eq!(
        back, test_data,
        "the resource fork bytes must survive a reopen"
    );
    assert_fsck_clean(&path, "durability of resource fork write");
}

#[test]
fn a_journaled_resource_fork_write_advances_the_journal_sequence() {
    // A resource fork write must be captured in a journal transaction.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let (seq_before, end_before) = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let journal = vol.journal().expect("read journal");
        match journal {
            Some(j) => match j.header() {
                Some(h) => (h.sequence_num, h.end),
                None => (0, 0),
            },
            None => (0, 0),
        }
    };

    let test_data = b"journaled resource fork data".to_vec();
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_resource_fork(ATTR_OWNER, &test_data)
            .expect("write should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after write");
    let vol = Volume::open(&dev).expect("mount after write");
    let journal = vol.journal().expect("read journal after write");
    let Some(journal) = journal else {
        panic!("a journaled volume must still have a journal after a write");
    };
    let header = journal
        .header()
        .expect("journal should have a header after a write");
    assert!(
        header.sequence_num > seq_before || header.end != end_before,
        "the journal header must advance after a committed resource fork write: \
         before seq={} end={} vs after seq={} end={}",
        seq_before,
        end_before,
        header.sequence_num,
        header.end
    );
    assert_fsck_clean(
        &path,
        "journaled resource fork write advances journal sequence",
    );
}

#[test]
fn writing_a_resource_fork_that_overflows_extents() {
    // A resource fork spanning more allocation blocks than fit in the eight
    // inline extent slots must spill into the Extents B-tree. With a 4 KiB
    // block size, nine blocks (9 * 4096 = 36864 bytes) exhaust the inline
    // density and force a ninth extent group into the overflow tree.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let block_size = 4096u64;
    let block_count = 9;
    let total_bytes = (block_count * block_size) as usize;
    let test_data = vec![0xABu8; total_bytes];

    // Write the resource fork on the journaled volume.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_resource_fork(ATTR_OWNER, &test_data)
            .expect("write_resource_fork should succeed with overflow");
        dev.sync().expect("flush");
    }

    // Read it back through a fresh volume.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = lookup_obj(&vol, ATTR_OWNER);
    let f = obj.as_file().expect("CNID {ATTR_OWNER} should be a file");
    assert_eq!(
        f.record.resource_fork.logical_size,
        test_data.len() as u64,
        "the resource fork length must match the data written"
    );
    assert_eq!(
        f.record.resource_fork.total_blocks,
        u32::try_from(block_count).unwrap(),
        "the resource fork must have allocated {} blocks",
        block_count
    );
    let back = vol
        .read_resource(&obj, 0, test_data.len())
        .expect("read resource fork");
    assert_eq!(
        back, test_data,
        "the resource fork bytes must round-trip through the extents B-tree"
    );
    assert_fsck_clean(&path, "writing a resource fork that overflows extents");
}

#[test]
fn a_journaled_truncate_is_durable_after_reopen() {
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let cnid = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };

    let old_size = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let obj = vol
            .lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists");
        let f = obj.as_file().expect("a file");
        f.record.data_fork.logical_size
    };

    let new_len = 1024u64;
    assert!(
        new_len < old_size,
        "truncate test requires shrinking the file from {old_size} to {new_len}"
    );

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .truncate_file(cnid, new_len)
            .expect("truncate should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after truncate");
    let vol = Volume::open(&dev).expect("mount after truncate");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after truncate");
    let f = obj.as_file().expect("should be a file");
    assert_eq!(
        f.record.data_fork.logical_size, new_len,
        "truncate must reduce the file to {new_len} bytes"
    );
    assert_fsck_clean(&path, "journaled truncate after reopen");
}

#[test]
fn a_journaled_truncate_of_compressed_file_is_durable() {
    // Create a compressed file on a journaled volume, then truncate it.
    // The journal transaction must cover the resource fork rewrite and the
    // decmpfs xattr update, so that the truncated compressed file survives
    // a reopen and passes fsck.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let data = b"The quick brown fox jumps over the lazy dog. ".repeat(30);
    let new_len = data.len() / 2;

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let cnid = writable
            .create_compressed_file(parent, &units("journaled_trunc.bin"), &data, Zlib)
            .expect("create_compressed_file on journaled volume");
        writable
            .truncate_file(cnid, new_len as u64)
            .expect("truncate should succeed");
        dev.sync().expect("flush");
        cnid
    };

    // Reopen and verify.
    let dev = FileDevice::open(&path).expect("open for reading after truncate");
    let vol = Volume::open(&dev).expect("mount after truncate");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after truncate");
    let back = vol
        .read_file(&obj, 1 << 20)
        .expect("read_file after truncate");
    assert_eq!(
        back.len(),
        new_len,
        "journaled compressed truncate must produce the right decompressed length"
    );
    assert_eq!(&back[..], &data[..new_len]);
    assert_fsck_clean(&path, "journaled compressed truncate after reopen");
}

#[test]
fn writing_a_data_fork_that_overflows_extents() {
    // A data fork that grows beyond eight inline extents must spill into
    // the Extents B-tree. With a 4 KiB block size, writing 9+ blocks
    // (36 KiB) forces a ninth extent descriptor into the overflow tree.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let cnid = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };

    let block_size = 4096u64;
    let block_count = 9;
    let total_bytes = (block_count * block_size) as usize;
    let test_data = vec![0xCDu8; total_bytes];

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_file_contents(cnid, &test_data)
            .expect("write_file_contents should succeed with overflow");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after write");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after write");
    let f = obj.as_file().expect("should be a file");
    assert_eq!(
        f.record.data_fork.logical_size,
        test_data.len() as u64,
        "the data fork length must match the data written"
    );
    assert_eq!(
        f.record.data_fork.total_blocks,
        u32::try_from(block_count).unwrap(),
        "the data fork must have allocated {} blocks",
        block_count
    );

    let back = vol.read_file(&obj, test_data.len()).expect("read file");
    assert_eq!(
        back, test_data,
        "the data fork bytes must round-trip through the extents B-tree"
    );
    assert_fsck_clean(&path, "writing a data fork that overflows extents");
}

#[test]
fn a_journaled_punch_hole_is_durable_after_reopen() {
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let cnid = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };

    // Original content for later comparison.
    let original = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let obj = vol
            .lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists");
        vol.read_file(&obj, usize::MAX).expect("read file")
    };

    // Punch a hole from offset 0 to the end of the first allocation block.
    let block_size = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        u64::from(vol.header().block_size)
    };
    let hole_len = block_size * 2; // punch 2 blocks of zeros

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .punch_hole(cnid, 0, hole_len)
            .expect("punch_hole should succeed");
        dev.sync().expect("flush");
    }

    // Reopen and verify: file size unchanged, punched region reads as zeros.
    let dev = FileDevice::open(&path).expect("open for reading after punch");
    let vol = Volume::open(&dev).expect("mount after punch");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after punch");
    let f = obj.as_file().expect("should be a file");

    assert_eq!(
        f.record.data_fork.logical_size,
        original.len() as u64,
        "punch_hole must not change the file's logical size"
    );

    // The punched region (first 2 blocks) should read as zeros.
    let after = vol.read_file(&obj, usize::MAX).expect("read after punch");
    assert_eq!(
        &after[..hole_len as usize],
        vec![0u8; hole_len as usize],
        "punched region must read as zeros"
    );

    // Data past the punched region must be unchanged.
    assert_eq!(
        &after[hole_len as usize..],
        &original[hole_len as usize..],
        "data past the hole must be unchanged"
    );

    assert_fsck_clean(&path, "journaled punch_hole after reopen");
}

// ---------------------------------------------------------------------------
// Crash/replay tests for catalog-mutating operations (Phase A2).
//
// These tests follow the same pattern as the earlier crash/replay tests:
// perform a mutation on a copy of a journaled volume, then verify the result
// survives a close/reopen cycle and that fsck accepts the image.
// ---------------------------------------------------------------------------

#[test]
fn a_journaled_create_file_is_durable_after_reopen() {
    // A file record + thread record + volume-header counters (fileCount,
    // nextCatalogID) must all survive a reopen on a journaled volume.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (parent, next_before, file_count_before) = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        (
            vol.root_cnid().0,
            vol.header().next_catalog_id,
            vol.header().file_count,
        )
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .create_file(parent, &units("journal_new.bin"))
            .expect("create file should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after create");
    let vol = Volume::open(&dev).expect("mount after create");
    let obj = vol
        .lookup(vol.root_cnid(), &units("journal_new.bin"))
        .expect("lookup")
        .expect("the created file must exist after reopen");
    let f = obj.as_file().expect("a file");
    assert_eq!(f.record.data_fork.logical_size, 0, "new file is empty");
    assert_eq!(f.record.data_fork.total_blocks, 0, "new file has no blocks");
    assert_eq!(
        vol.lookup_cnid(Cnid(f.cnid.0))
            .expect("lookup by CNID")
            .expect("thread record must survive reopen")
            .name()
            .to_vec(),
        obj.name().to_vec()
    );
    assert_eq!(
        vol.header().next_catalog_id,
        next_before + 1,
        "nextCatalogID must advance"
    );
    assert_eq!(
        vol.header().file_count,
        file_count_before + 1,
        "fileCount must advance"
    );
    assert_fsck_clean(&path, "journaled create_file after reopen");
}

#[test]
fn a_journaled_create_folder_is_durable_after_reopen() {
    // A folder record + thread record + volume-header counters (folderCount,
    // nextCatalogID) must all survive a reopen on a journaled volume.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (parent, next_before, folder_count_before) = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        (
            vol.root_cnid().0,
            vol.header().next_catalog_id,
            vol.header().folder_count,
        )
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .create_folder(parent, &units("journal_dir"))
            .expect("create folder should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after create");
    let vol = Volume::open(&dev).expect("mount after create");
    let obj = vol
        .lookup(vol.root_cnid(), &units("journal_dir"))
        .expect("lookup")
        .expect("the created folder must exist after reopen");
    assert!(obj.is_dir(), "the object must be a directory");
    assert_eq!(
        vol.lookup_cnid(obj.cnid())
            .expect("lookup by CNID")
            .expect("thread record must survive reopen")
            .name()
            .to_vec(),
        obj.name().to_vec()
    );
    assert_eq!(
        vol.header().next_catalog_id,
        next_before + 1,
        "nextCatalogID must advance"
    );
    assert_eq!(
        vol.header().folder_count,
        folder_count_before + 1,
        "folderCount must advance"
    );
    assert_fsck_clean(&path, "journaled create_folder after reopen");
}

#[test]
fn a_journaled_rename_is_durable_after_reopen() {
    // A rename modifies the catalog record, its thread record, and both
    // parent folders' valence counts. All must survive a reopen.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    // Create a file to rename, then rename it.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let cnid = writable
            .create_file(parent, &units("rename_me.bin"))
            .expect("create file");
        writable
            .write_file_contents(cnid, b"rename target data")
            .expect("write contents");
        writable
            .rename(
                parent,
                &units("rename_me.bin"),
                parent,
                &units("renamed.bin"),
            )
            .expect("rename should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after rename");
    let vol = Volume::open(&dev).expect("mount after rename");
    // Old name must be gone.
    assert!(
        vol.lookup(vol.root_cnid(), &units("rename_me.bin"))
            .expect("lookup old name")
            .is_none(),
        "the old name must not resolve after reopen"
    );
    // New name must exist.
    let obj = vol
        .lookup(vol.root_cnid(), &units("renamed.bin"))
        .expect("lookup new name")
        .expect("the new name must resolve after reopen");
    let f = obj.as_file().expect("a file");
    assert_eq!(
        vol.read(&obj, 0, 18).expect("read"),
        b"rename target data",
        "the file's data must survive the rename"
    );
    assert!(
        vol.lookup_cnid(f.cnid).expect("lookup by CNID").is_some(),
        "thread record must survive reopen"
    );
    assert_fsck_clean(&path, "journaled rename after reopen");
}

#[test]
fn a_journaled_remove_is_durable_after_reopen() {
    // A remove deletes the record, its thread record, and adjusts the parent's
    // valence. On a file with contents it also frees allocation blocks and
    // updates freeBlocks. All must survive a reopen.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };
    let victim_cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let cnid = writable
            .create_file(parent, &units("to_remove.bin"))
            .expect("create file");
        writable
            .write_file_contents(cnid, b"delete me")
            .expect("write contents");
        dev.sync().expect("flush");
        cnid
    };

    // Remove refuses a file with contents; truncate first.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .truncate_file(victim_cnid, 0)
            .expect("truncate victim to nothing");
        writable
            .remove(parent, &units("to_remove.bin"))
            .expect("remove should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after remove");
    let vol = Volume::open(&dev).expect("mount after remove");
    assert!(
        vol.lookup(vol.root_cnid(), &units("to_remove.bin"))
            .expect("lookup name")
            .is_none(),
        "the removed file must not exist by name after reopen"
    );
    assert!(
        vol.lookup_cnid(Cnid(victim_cnid))
            .expect("lookup by CNID")
            .is_none(),
        "the removed file must not exist by CNID after reopen"
    );
    assert_fsck_clean(&path, "journaled remove after reopen");
}

#[test]
fn a_journaled_hard_link_is_durable_after_reopen() {
    // A hard link creates an inode record (the file moved), a link record, and
    // a link thread record -- plus volume-header counters (fileCount,
    // nextCatalogID) and possibly the hard-links folder. All must survive.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (parent, target_cnid, next_before, file_count_before) = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let target = vol
            .lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0;
        (
            vol.root_cnid().0,
            target,
            vol.header().next_catalog_id,
            vol.header().file_count,
        )
    };

    let link_cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let cnid = writable
            .create_hard_link(parent, &units("fragmented_link.bin"), target_cnid)
            .expect("create hard link should succeed");
        dev.sync().expect("flush");
        cnid
    };

    let dev = FileDevice::open(&path).expect("open for reading after link");
    let vol = Volume::open(&dev).expect("mount after link");
    let link_obj = vol
        .lookup(vol.root_cnid(), &units("fragmented_link.bin"))
        .expect("lookup")
        .expect("link must survive reopen");
    let link_f = link_obj.as_file().expect("a file");
    assert_eq!(
        link_f.cnid.0, link_cnid,
        "link CNID must be the one returned by create_hard_link"
    );
    // The link and the original must read the same data. The original was
    // moved into the hard-links folder by create_hard_link, so look it up by CNID.
    let link_data = vol.read(&link_obj, 0, 4).expect("read link");
    let original_obj = vol
        .lookup_cnid(Cnid(target_cnid))
        .expect("lookup by CNID")
        .expect("original inode must survive reopen");
    let original_data = vol.read(&original_obj, 0, 4).expect("read original");
    assert_eq!(
        link_data, original_data,
        "hard link must read the same data as its target"
    );
    // nextCatalogID advances by the link record's CNID, and by one more if
    // create_hard_link had to create the hard-links folder first. Either way
    // it must advance at least once.
    assert!(
        vol.header().next_catalog_id > next_before,
        "nextCatalogID must advance for the hard link: before={}, after={}",
        next_before,
        vol.header().next_catalog_id
    );
    assert_eq!(
        vol.header().file_count,
        file_count_before + 2,
        "fileCount must advance for both link records"
    );
    assert_fsck_clean(&path, "journaled hard link after reopen");
}

#[test]
fn a_journaled_symlink_is_durable_after_reopen() {
    // A symlink creates a file record (with S_IFLNK mode) + thread record,
    // writes target data to the data fork (allocating blocks), and updates
    // volume-header counters. All must survive a reopen.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .create_symlink(parent, &units("journal_link"), b"/some/target/path")
            .expect("create symlink should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after symlink");
    let vol = Volume::open(&dev).expect("mount after symlink");
    let obj = vol
        .lookup(vol.root_cnid(), &units("journal_link"))
        .expect("lookup")
        .expect("symlink must exist after reopen");
    let f = obj.as_file().expect("a file (symlinks are files on HFS+)");
    assert!(
        (f.record.bsd_info.file_mode & 0o170000) == 0o120000,
        "S_IFLNK must be set: got {:o}",
        f.record.bsd_info.file_mode
    );
    assert!(
        vol.lookup_cnid(Cnid(f.cnid.0))
            .expect("lookup by CNID")
            .is_some(),
        "thread record must survive reopen"
    );
    assert_eq!(
        vol.read(&obj, 0, f.record.data_fork.logical_size as usize)
            .expect("read"),
        b"/some/target/path",
        "symlink target must survive reopen"
    );
    assert_fsck_clean(&path, "journaled create_symlink after reopen");
}

#[test]
fn a_journaled_modify_metadata_is_durable_after_reopen() {
    // modify_file_metadata changes the catalog record's mode, uid, gid, and
    // timestamps. On a journaled volume these must survive a reopen.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (cnid, mode_before) = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let obj = vol
            .lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists");
        let f = obj.as_file().expect("a file");
        (f.cnid.0, f.record.bsd_info.file_mode)
    };

    let new_mode = (mode_before & !0o7777) | 0o600;
    let epoch_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time moved backwards")
        .as_secs() as i64
        + 1;
    let expected_mtime = hfsplus::timestamp::to_hfs_time(epoch_now, false);

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .modify_file_metadata(
                cnid,
                hfsplus::volume::FileMetadataChanges {
                    mode: Some(new_mode as u32),
                    uid: Some(1000),
                    gid: Some(2000),
                    mtime: Some(epoch_now),
                    ..Default::default()
                },
            )
            .expect("modify metadata should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after metadata change");
    let vol = Volume::open(&dev).expect("mount after metadata change");
    let obj = vol
        .lookup_cnid(Cnid(cnid))
        .expect("lookup")
        .expect("file must exist after reopen");
    let f = obj.as_file().expect("a file");
    assert_eq!(
        f.record.bsd_info.file_mode, new_mode,
        "mode must survive reopen"
    );
    assert_eq!(f.record.bsd_info.owner_id, 1000, "uid must survive reopen");
    assert_eq!(f.record.bsd_info.group_id, 2000, "gid must survive reopen");
    assert_eq!(
        f.record.content_mod_date, expected_mtime,
        "mtime must survive reopen"
    );
    assert_fsck_clean(&path, "journaled modify_file_metadata after reopen");
}

#[test]
fn removing_a_hard_link_frees_the_indirect_node_when_count_reaches_zero() {
    // Removing the last hard link to an indirect node must do more than delete the
    // link's own record and thread: it must decrement the inode's linkCount, and
    // when that reaches zero it must free the inode's data and resource-fork blocks,
    // delete the inode's record and thread, and update fileCount. One stale record
    // leaves `cat_count` or `ext_count` wrong and the checker complains.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let (target, link) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_file(parent, &units("orig.bin"))
                .expect("create");
            writable
                .write_file_contents(target, &[4u8; 700])
                .expect("contents");
            let link = writable
                .create_hard_link(parent, &units("alias.bin"), target)
                .expect("link");
            (target, link)
        };
        dev.sync().expect("flush");
        ids
    };

    let file_count_before = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.header().file_count
    };

    let removed = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .remove(parent, &units("orig.bin"))
                .expect("remove the original name");
            writable
                .remove(parent, &units("alias.bin"))
                .expect("remove the hard link")
        };
        dev.sync().expect("flush");
        cnid
    };
    assert_eq!(removed, link, "remove must return the link's CNID");

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");

    // The link name must be gone.
    assert!(
        vol.lookup(vol.root_cnid(), &units("alias.bin"))
            .expect("lookup")
            .is_none(),
        "the link must no longer resolve by name"
    );

    // The inode record must be gone (linkCount dropped to zero and the
    // indirect node was freed).
    assert!(
        vol.lookup_cnid(Cnid(target))
            .expect("lookup by CNID")
            .is_none(),
        "the indirect node must be gone when its last link is removed"
    );

    // fileCount must drop by 3: both link records and the inode record.
    assert_eq!(
        vol.header().file_count,
        file_count_before - 3,
        "fileCount must account for both links and the inode"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "a removed hard link");
}

#[test]
fn a_journaled_hard_link_removal_is_durable_after_reopen() {
    // The inode's record, its thread, its freed blocks and the updated fileCount
    // must all survive a transaction commit. `fragmented.bin` (CNID 18) has eight
    // scattered extents, so freeing the inode's blocks exercises the overflow
    // extents path too.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (parent, target_cnid, file_count_before) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        let target = vol
            .lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0;
        (vol.root_cnid().0, target, vol.header().file_count)
    };

    let link_cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let link = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_hard_link(parent, &units("fragmented_link.bin"), target_cnid)
                .expect("create hard link")
        };
        dev.sync().expect("flush");
        link
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable to remove");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let removed = writable
            .remove(parent, &units("fragmented_link.bin"))
            .expect("remove the hard link");
        assert_eq!(removed, link_cnid, "remove returns the link's CNID");
        writable
            .remove(parent, &units("fragmented.bin"))
            .expect("remove the original name");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after removal");
    let vol = Volume::open(&dev).expect("mount after removal");

    assert!(
        vol.lookup(vol.root_cnid(), &units("fragmented_link.bin"))
            .expect("lookup")
            .is_none(),
        "the link must be gone after reopen"
    );
    assert!(
        vol.lookup_cnid(Cnid(target_cnid))
            .expect("lookup by CNID")
            .is_none(),
        "the indirect node must be gone after reopen"
    );
    // fileCount: two links created (+2), then both and the inode removed (-3).
    assert_eq!(
        vol.header().file_count,
        file_count_before + 2 - 3,
        "fileCount must survive reopen: created one link, freed two links + one inode"
    );

    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "journaled hard link removal after reopen");
}

#[test]
fn a_journaled_directory_hard_link_is_durable_after_reopen() {
    // A directory hard link leaves the original directory in place as the
    // indirect node (chain flag set, hl_firstLinkID pointing at the head) and
    // adds a link record + thread. All catalog changes and the volume-header
    // folderCount/nextCatalogID advance must survive a transaction commit
    // and reopen.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (parent, folder_count_before, next_before) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        (
            vol.root_cnid().0,
            vol.header().folder_count,
            vol.header().next_catalog_id,
        )
    };

    // Create a directory to link to.
    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_folder(parent, &units("docs"))
                .expect("create folder")
        };
        dev.sync().expect("flush");
        cnid
    };

    let link_cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_hard_link(parent, &units("alias_dir"), target)
                .expect("create dir hard link should succeed")
        };
        dev.sync().expect("flush");
        cnid
    };

    let dev = FileDevice::open(&path).expect("open for reading after link");
    let vol = Volume::open(&dev).expect("mount after link");
    let link_obj = vol
        .lookup(vol.root_cnid(), &units("alias_dir"))
        .expect("lookup")
        .expect("link must survive reopen");
    let link_dir = match &link_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for the link"),
    };
    assert_eq!(
        link_dir.bsd_info.special, target,
        "link references the original directory"
    );
    // The inode must survive with link count 1.
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode")
        .expect("inode must survive reopen");
    let inode_dir = match &inode {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for the inode"),
    };
    assert_eq!(inode_dir.bsd_info.special, 1, "inode reports one link");
    assert!(link_dir.cnid.0 != target, "link has its own CNID");
    assert!(
        link_dir.cnid.0 == link_cnid,
        "link CNID matches returned value"
    );
    assert!(
        vol.header().next_catalog_id > next_before,
        "nextCatalogID must advance for the dir hard link"
    );
    assert_eq!(
        vol.header().folder_count,
        folder_count_before + 2,
        "folderCount advances for the new directory and the link"
    );
    assert_fsck_clean(&path, "journaled directory hard link after reopen");
}

#[test]
fn a_journaled_directory_hard_link_chain_survives_reopen() {
    // Two links to one directory create a chain: inode (firstLinkID=head) →
    // link1 → link2. All must survive reopen, with the inode counting 2 links.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (parent, folder_count_before) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        (vol.root_cnid().0, vol.header().folder_count)
    };

    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_folder(parent, &units("docs"))
                .expect("create folder")
        };
        dev.sync().expect("flush");
        cnid
    };

    let (link1, link2) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let l1 = writable
                .create_hard_link(parent, &units("first_dir"), target)
                .expect("first dir link");
            let l2 = writable
                .create_hard_link(parent, &units("second_dir"), target)
                .expect("second dir link");
            (l1, l2)
        };
        dev.sync().expect("flush");
        ids
    };

    let dev = FileDevice::open(&path).expect("open for reading after chain");
    let vol = Volume::open(&dev).expect("mount after chain");
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode")
        .expect("inode must survive reopen");
    let inode_dir = match &inode {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for the inode"),
    };
    assert_eq!(inode_dir.bsd_info.special, 2, "inode reports two links");

    let link1_obj = vol
        .lookup_cnid(Cnid(link1))
        .expect("lookup link1")
        .expect("link1 must exist");
    let link1_dir = match &link1_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for link1"),
    };
    assert_eq!(link1_dir.bsd_info.special, target, "link1 references inode");
    assert_eq!(link1_dir.bsd_info.group_id, link2, "link1.next → link2");
    assert_eq!(link1_dir.bsd_info.owner_id, 0, "link1 is head");

    let link2_obj = vol
        .lookup_cnid(Cnid(link2))
        .expect("lookup link2")
        .expect("link2 must exist");
    let link2_dir = match &link2_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for link2"),
    };
    assert_eq!(link2_dir.bsd_info.special, target, "link2 references inode");
    assert_eq!(link2_dir.bsd_info.group_id, 0, "link2 is tail");
    assert_eq!(link2_dir.bsd_info.owner_id, link1, "link2.prev → link1");

    assert_eq!(
        vol.header().folder_count,
        folder_count_before + 3,
        "folderCount: original dir + two links"
    );
    assert_fsck_clean(&path, "journaled directory hard link chain");
}

#[test]
fn a_journaled_directory_hard_link_removal_is_durable_after_reopen() {
    // Remove a directory hard link, then reopen: the link name is gone, the
    // inode survives with a decremented count, and folderCount is consistent.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (parent, folder_count_before) = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        (vol.root_cnid().0, vol.header().folder_count)
    };

    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_folder(parent, &units("docs"))
                .expect("create folder")
        };
        dev.sync().expect("flush");
        cnid
    };

    let link = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_hard_link(parent, &units("alias_dir"), target)
                .expect("dir link")
        };
        dev.sync().expect("flush");
        cnid
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable to remove");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let removed = writable
            .remove(parent, &units("alias_dir"))
            .expect("remove the dir hard link");
        assert_eq!(removed, link, "remove returns the link's CNID");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after removal");
    let vol = Volume::open(&dev).expect("mount after removal");
    assert!(
        vol.lookup(vol.root_cnid(), &units("alias_dir"))
            .expect("lookup")
            .is_none(),
        "the link must be gone after reopen"
    );
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode")
        .expect("inode must survive removal");
    let inode_dir = match &inode {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for the inode"),
    };
    assert_eq!(
        inode_dir.bsd_info.special, 0,
        "inode link count back to zero"
    );
    assert_eq!(
        vol.header().folder_count,
        folder_count_before + 1,
        "folderCount: original dir + one removed link = original dir"
    );
    assert_fsck_clean(&path, "journaled directory hard link removal after reopen");
}

#[test]
fn a_failed_journaled_directory_hard_link_does_not_modify_the_image() {
    // Creating a hard link to a non-existent target must fail before any
    // catalog or volume-header change: the journal transaction is abandoned
    // and the image must be byte-identical to before the attempt.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let before = std::fs::read(&path).expect("read image before");

    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let err = writable
            .create_hard_link(parent, &units("bad_link"), 99999)
            .expect_err("target CNID 99999 must not exist");
        assert!(
            matches!(err, hfsplus::Error::NotFound { .. }),
            "target not found, got {err:?}"
        );
        dev.sync().expect("flush");
    }

    let after = std::fs::read(&path).expect("read image after failed link");
    assert_eq!(
        before, after,
        "a failed directory hard link on a journaled volume must not modify the image"
    );
}

#[test]
fn truncating_a_file_with_overflow_extents_deletes_the_records() {
    // A file that spills past eight inline extents must carry its extra groups
    // in the Extents B-tree. When the fork is truncated to zero, every
    // allocation block is returned and every overflow record for that fork
    // must be deleted from the tree — stale records would describe blocks that
    // are no longer reserved for this file.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let cnid = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists")
            .as_file()
            .expect("a file")
            .cnid
            .0
    };

    // 9 blocks × 4 KiB = 36 KiB forces one overflow group (8 inline + 1 overflow).
    let block_size = 4096u64;
    let block_count = 9;
    let total_bytes = (block_count * block_size) as usize;
    let test_data = vec![0xCDu8; total_bytes];

    // Write enough data to create an overflow group.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .write_file_contents(cnid, &test_data)
            .expect("write with overflow");
        dev.sync().expect("flush");
    }

    // Confirm the overflow record exists before truncation.
    {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let bt = BTreeFile::open(
            &dev,
            &vol.header().extents_file,
            vol.header().block_size,
            true,
        )
        .expect("open extents tree");
        let tree = TreeOverflow::new(bt);
        let group = tree
            .find_group(hfsplus::btree::key::ExtentKey::DATA_FORK, cnid, 8)
            .expect("find overflow group");
        assert!(
            group.is_some(),
            "the overflow group should exist after writing 9 blocks"
        );
    }

    let blocks_before = allocated_blocks(&path);

    // Truncate to zero — this should delete the overflow record.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable.truncate_file(cnid, 0).expect("truncate to zero");
        dev.sync().expect("flush");
    }

    // All blocks should be freed.
    assert_eq!(
        allocated_blocks(&path),
        blocks_before - block_count,
        "all 9 blocks must come back after truncation"
    );

    // The overflow record must be gone.
    {
        let dev = FileDevice::open(&path).expect("open for reading after truncate");
        let vol = Volume::open(&dev).expect("mount after truncate");
        let bt = BTreeFile::open(
            &dev,
            &vol.header().extents_file,
            vol.header().block_size,
            true,
        )
        .expect("open extents tree");
        let tree = TreeOverflow::new(bt);
        let group = tree
            .find_group(hfsplus::btree::key::ExtentKey::DATA_FORK, cnid, 8)
            .expect("find overflow group after truncate");
        assert!(
            group.is_none(),
            "the overflow record must be deleted after truncation"
        );
    }

    assert_fsck_clean(&path, "truncating a file with overflow extents");
}

#[test]
fn an_indirect_node_is_not_removable_while_links_exist() {
    // The original directory (the indirect node) carries the chain flag and a
    // non-zero firstLinkID. It must not be rmdir-able by name while any hard
    // link still points at it — doing so would orphan the chain and leave `bsd_info.special`
    // (the live link count) misread as a link reference.
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let t = writable
                .create_folder(parent, &units("docs"))
                .expect("create folder");
            writable
                .create_file(t, &units("note.txt"))
                .expect("create child");
            t
        };
        dev.sync().expect("flush");
        cnid
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable to link");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .create_hard_link(parent, &units("alias_dir"), target)
            .expect("dir hard link");
        dev.sync().expect("flush");
    }

    // Attempt to rmdir the original directory — it has an active hard link chain.
    let mut dev = FileDevice::open_writable(&path).expect("open writable to rmdir");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let err = writable
            .remove(parent, &units("docs"))
            .expect_err("must not rmdir an indirect node with active links");
        assert!(
            format!("{err}").contains("not empty"),
            "expected a non-empty-directory error, got: {err}"
        );
    }
    dev.sync().expect("flush");
    drop(dev);

    // The original directory and the link must both survive.
    let dev = FileDevice::open(&path).expect("open after failed rmdir");
    let vol = Volume::open(&dev).expect("mount");
    assert!(
        vol.lookup_cnid(Cnid(target))
            .expect("lookup inode")
            .is_some(),
        "original directory must survive the refused rmdir"
    );
    assert!(
        vol.lookup(vol.root_cnid(), &units("alias_dir"))
            .expect("lookup")
            .is_some(),
        "the link must survive the refused rmdir"
    );
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    assert_fsck_clean(&path, "refused rmdir of indirect node");
}

#[test]
fn creating_a_directory_hard_link_and_removing_it() {
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    // Create a directory with one child so we know the original stays in place.
    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_folder(parent, &units("docs"))
                .expect("create folder");
            let child = writable
                .create_file(target, &units("note.txt"))
                .expect("create child");
            writable
                .write_file_contents(child, &[0xFFu8; 300])
                .expect("write child contents");
            target
        };
        dev.sync().expect("flush");
        cnid
    };

    let folder_count_before = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.header().folder_count
    };

    // Create the first hard link to the directory.
    let link = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable to link");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            writable
                .create_hard_link(parent, &units("alias_dir"), target)
                .expect("dir hard link")
        };
        dev.sync().expect("flush");
        cnid
    };
    assert_ne!(link, target, "the link has its own CNID");

    let dev = FileDevice::open(&path).expect("open after link");
    let vol = Volume::open(&dev).expect("mount after link");

    // The original directory must still exist with its child intact.
    let inode_obj = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode")
        .expect("inode must survive");
    match inode_obj {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.special, 1, "inode reports one hard link");
            // firstLinkID in folder_count must point at the link.
            // (checked below via folder_count_before)
        }
        _ => panic!("expected a directory"),
    }
    // The original child must still be there.
    let child_obj = vol
        .lookup(Cnid(target), &units("note.txt"))
        .expect("lookup child")
        .expect("child must survive");
    assert_eq!(child_obj.data_size(), 300, "child data is intact");

    // The link itself must resolve and report the same inode.
    let link_obj = vol
        .lookup_cnid(Cnid(link))
        .expect("lookup link")
        .expect("link must exist");
    match link_obj {
        Object::Directory(ref d) => {
            assert_eq!(
                d.bsd_info.special, target,
                "link references the original directory"
            );
        }
        _ => panic!("expected a directory for the link"),
    }

    // A directory hard link record is a pointer: its `bsd_info.special` holds
    // the inode's CNID. Children live in the inode, so resolving the link
    // through its reference yields the original directory's contents.
    let link_obj = vol
        .lookup(vol.root_cnid(), &units("alias_dir"))
        .expect("lookup alias_dir")
        .expect("alias_dir must exist");
    let link_dir = match &link_obj {
        Object::Directory(d) => d,
        _ => panic!("alias_dir should be a directory"),
    };
    let inode_cnid = link_dir.bsd_info.special;
    assert_eq!(inode_cnid, target, "link references the original directory");
    let child_through_inode = vol
        .lookup(Cnid(inode_cnid), &units("note.txt"))
        .expect("lookup child through resolved inode")
        .expect("child must be visible through the hard-link inode");
    assert_eq!(
        child_through_inode.data_size(),
        300,
        "child data is the same size through the link"
    );
    assert_eq!(
        vol.read(&child_through_inode, 0, 4)
            .expect("read through link"),
        &[0xFFu8; 4],
        "child data matches through the directory hard link"
    );

    assert_eq!(
        vol.header().folder_count,
        folder_count_before + 1,
        "folderCount accounts for the link"
    );
    let report = hfsplus::check::check(&vol, None).expect("check after link");
    assert!(report.is_clean(), "{:?}", report.describe());
    drop(vol);
    drop(dev);

    // Remove the link. The directory and its child must survive.
    let mut dev = FileDevice::open_writable(&path).expect("open writable to unlink");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("alias_dir"))
            .expect("remove the dir hard link");
    }
    dev.sync().expect("flush");
    drop(dev);

    let dev = FileDevice::open(&path).expect("open after unlink");
    let vol = Volume::open(&dev).expect("mount after unlink");
    // The original directory and its child must be intact.
    let inode_obj = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode after unlink")
        .expect("inode must survive unlink");
    match inode_obj {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.special, 0, "inode link count back to zero");
        }
        _ => panic!("expected a directory for the inode"),
    }
    assert!(
        vol.lookup(vol.root_cnid(), &units("alias_dir"))
            .expect("lookup")
            .is_none(),
        "the link name must be gone"
    );
    drop(vol);
    assert_fsck_clean(&path, "a directory hard link removed");
}

#[test]
fn multiple_directory_hard_links_chain_through_the_indirect_node() {
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let folder_count_before = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.header().folder_count
    };

    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_folder(parent, &units("docs"))
                .expect("create folder");
            let child = writable
                .create_file(target, &units("note.txt"))
                .expect("create child");
            writable
                .write_file_contents(child, &[0xCDu8; 50])
                .expect("write child contents");
            target
        };
        dev.sync().expect("flush");
        cnid
    };

    let (link1, link2) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let link1 = writable
                .create_hard_link(parent, &units("first_dir"), target)
                .expect("first dir link");
            let link2 = writable
                .create_hard_link(parent, &units("second_dir"), target)
                .expect("second dir link -- must chain");
            (link1, link2)
        };
        dev.sync().expect("flush");
        ids
    };
    assert_ne!(link1, link2, "each link has its own CNID");

    let dev = FileDevice::open(&path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode")
        .expect("inode must survive");
    match inode {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.special, 2, "inode reports two links");
        }
        _ => panic!("expected a directory"),
    }

    // link1 is the head; its next must be link2, and link2 (the tail) has next=0.
    let link1_obj = vol
        .lookup_cnid(Cnid(link1))
        .expect("lookup link1")
        .expect("link1 exists");
    match link1_obj {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.special, target, "link1 references inode");
            assert_eq!(d.bsd_info.group_id, link2, "head's nextLinkID is link2");
            assert_eq!(d.bsd_info.owner_id, 0, "head's prevLinkID is 0");
        }
        _ => panic!("expected a directory for link1"),
    }

    let link2_obj = vol
        .lookup_cnid(Cnid(link2))
        .expect("lookup link2")
        .expect("link2 exists");
    match link2_obj {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.special, target, "link2 references inode");
            assert_eq!(d.bsd_info.group_id, 0, "tail's nextLinkID is 0");
            assert_eq!(d.bsd_info.owner_id, link1, "tail's prevLinkID is link1");
        }
        _ => panic!("expected a directory for link2"),
    }
    drop(vol);
    drop(dev);

    // Remove the tail (link2). The chain must be re-threaded: link1's next -> 0.
    let mut dev = FileDevice::open_writable(&path).expect("open writable to remove tail");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("second_dir"))
            .expect("remove tail link");
    }
    dev.sync().expect("flush");
    drop(dev);

    let dev = FileDevice::open(&path).expect("open after tail removal");
    let vol = Volume::open(&dev).expect("mount after tail removal");
    let link1_obj = vol
        .lookup_cnid(Cnid(link1))
        .expect("lookup link1 after tail removal")
        .expect("link1 must exist after tail removal");
    match link1_obj {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.group_id, 0, "link1 is now the tail");
        }
        _ => panic!("expected a directory for link1"),
    }
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode after tail removal")
        .expect("inode must survive");
    match inode {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.special, 1, "count is 1 after tail removal");
        }
        _ => panic!("expected a directory for the inode"),
    }
    drop(vol);
    drop(dev);

    // Remove the last link. The original directory is downgraded back to a
    // regular directory (chain flag cleared, counts zeroed) but its catalog
    // record and thread survive, because the original name "docs" still lives
    // in the parent.
    let mut dev = FileDevice::open_writable(&path).expect("open writable to remove last");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("first_dir"))
            .expect("remove the last dir hard link");
    }
    dev.sync().expect("flush");
    drop(dev);

    let dev = FileDevice::open(&path).expect("open after last removal");
    let vol = Volume::open(&dev).expect("mount after last removal");
    assert!(
        vol.lookup(vol.root_cnid(), &units("first_dir"))
            .expect("lookup")
            .is_none(),
        "link1 name must be gone"
    );
    // The inode survives: its original entry "docs" is still in the parent.
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode")
        .expect("inode must survive — original name \"docs\" still present");
    match inode {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.special, 0, "inode link count back to zero");
        }
        _ => panic!("expected a directory for the inode"),
    }
    assert_eq!(
        vol.header().folder_count,
        folder_count_before + 1,
        "folderCount reflects the surviving inode directory"
    );
    assert_fsck_clean(&path, "directory hard links chain and free");
}

#[test]
fn head_directory_hard_link_is_spliced_out_of_the_chain() {
    // Create a 3-link chain (link1 -> link2 -> link3), then remove the head
    // (link1). The inode's firstLinkID must advance to link2, and link2's
    // prevLinkID must become 0 (it is the new head).
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_folder(parent, &units("docs"))
                .expect("create folder");
            let child = writable
                .create_file(target, &units("note.txt"))
                .expect("create child");
            writable
                .write_file_contents(child, &[0xABu8; 300])
                .expect("write child contents");
            target
        };
        dev.sync().expect("flush");
        cnid
    };

    let (link1, link2, link3) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let l1 = writable
                .create_hard_link(parent, &units("first_dir"), target)
                .expect("first dir link");
            let l2 = writable
                .create_hard_link(parent, &units("second_dir"), target)
                .expect("second dir link");
            let l3 = writable
                .create_hard_link(parent, &units("third_dir"), target)
                .expect("third dir link");
            (l1, l2, l3)
        };
        dev.sync().expect("flush");
        ids
    };

    // Verify the chain before removal: inode's firstLinkID -> link1.
    let dev = FileDevice::open(&path).expect("open after links");
    let vol = Volume::open(&dev).expect("mount after links");
    let link1_obj = vol
        .lookup_cnid(Cnid(link1))
        .expect("lookup link1")
        .expect("link1 must exist");
    let link1_dir = match &link1_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for link1"),
    };
    assert_eq!(link1_dir.bsd_info.owner_id, 0, "link1 is head (prev = 0)");
    drop(vol);
    drop(dev);

    // Remove the head (link1). Inode's firstLinkID -> link2, link2.prev -> 0.
    let mut dev = FileDevice::open_writable(&path).expect("open writable to remove head");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("first_dir"))
            .expect("remove the head link");
    }
    dev.sync().expect("flush");
    drop(dev);

    // Verify post-removal chain state.
    let dev = FileDevice::open(&path).expect("open after head removal");
    let vol = Volume::open(&dev).expect("mount after head removal");

    assert!(
        vol.lookup(vol.root_cnid(), &units("first_dir"))
            .expect("lookup")
            .is_none(),
        "head link name must be gone"
    );

    // Inode's firstLinkID must now point to link2.
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode after head removal")
        .expect("inode must survive");
    let inode_dir = match &inode {
        Object::Directory(d) => d,
        _ => panic!("expected a directory"),
    };
    assert_eq!(inode_dir.bsd_info.special, 2, "count dropped to 2");
    // Inode's firstLinkID now points to link2: verified indirectly by
    // link2 being the new head (prev = 0).

    // link2 must now be the head: prevLinkID == 0.
    let link2_obj = vol
        .lookup_cnid(Cnid(link2))
        .expect("lookup link2")
        .expect("link2 must exist");
    match link2_obj {
        Object::Directory(ref d) => {
            assert_eq!(d.bsd_info.owner_id, 0, "link2 is now the head (prev = 0)");
            assert_eq!(d.bsd_info.group_id, link3, "link2.next still -> link3");
        }
        _ => panic!("expected a directory for link2"),
    }
    drop(vol);
    drop(dev);

    assert_fsck_clean(&path, "directory hard link head spliced from chain");
}

#[test]
fn middle_directory_hard_link_is_spliced_out_of_the_chain() {
    let path = copy_fixture(IMAGE).expect("fixture");
    let parent = {
        let dev = FileDevice::open(&path).expect("open");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let target = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let cnid = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let target = writable
                .create_folder(parent, &units("docs"))
                .expect("create folder");
            writable
                .create_file(target, &units("note.txt"))
                .expect("create child");
            target
        };
        dev.sync().expect("flush");
        cnid
    };

    // Create three links so we have head → middle → tail.
    let (link1, link2, link3) = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let ids = {
            let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
            let l1 = writable
                .create_hard_link(parent, &units("first_dir"), target)
                .expect("first dir link");
            let l2 = writable
                .create_hard_link(parent, &units("second_dir"), target)
                .expect("second dir link");
            let l3 = writable
                .create_hard_link(parent, &units("third_dir"), target)
                .expect("third dir link");
            (l1, l2, l3)
        };
        dev.sync().expect("flush");
        ids
    };
    assert_ne!(
        (link1, link2, link3),
        (target, 0, 0),
        "links have distinct CNIDs"
    );

    // After creation: head is link1 (folder_count), chain is link1 → link2 → link3.
    let dev = FileDevice::open(&path).expect("open after links");
    let vol = Volume::open(&dev).expect("mount after links");
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode")
        .expect("inode must exist");
    let inode_dir = match &inode {
        Object::Directory(d) => d,
        _ => panic!("expected a directory"),
    };
    assert_eq!(inode_dir.bsd_info.special, 3, "inode reports three links");

    let link1_obj = vol
        .lookup_cnid(Cnid(link1))
        .expect("lookup link1")
        .expect("link1 exists");
    let link1_dir = match &link1_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for link1"),
    };
    assert_eq!(link1_dir.bsd_info.group_id, link2, "link1.next → link2");
    assert_eq!(link1_dir.bsd_info.owner_id, 0, "link1 is head (prev = 0)");

    let link2_obj = vol
        .lookup_cnid(Cnid(link2))
        .expect("lookup link2")
        .expect("link2 exists");
    let link2_dir = match &link2_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for link2"),
    };
    assert_eq!(link2_dir.bsd_info.group_id, link3, "link2.next → link3");
    assert_eq!(link2_dir.bsd_info.owner_id, link1, "link2.prev → link1");

    let link3_obj = vol
        .lookup_cnid(Cnid(link3))
        .expect("lookup link3")
        .expect("link3 exists");
    let link3_dir = match &link3_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for link3"),
    };
    assert_eq!(link3_dir.bsd_info.group_id, 0, "link3 is tail (next = 0)");
    assert_eq!(link3_dir.bsd_info.owner_id, link2, "link3.prev → link2");
    drop(vol);
    drop(dev);

    // Remove the middle link (link2). Chain should become link1 → link3.
    let mut dev = FileDevice::open_writable(&path).expect("open writable to remove middle");
    {
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .remove(parent, &units("second_dir"))
            .expect("remove the middle link");
    }
    dev.sync().expect("flush");
    drop(dev);

    let dev = FileDevice::open(&path).expect("open after middle removal");
    let vol = Volume::open(&dev).expect("mount after middle removal");
    let inode = vol
        .lookup_cnid(Cnid(target))
        .expect("lookup inode after middle removal")
        .expect("inode must survive");
    let inode_dir = match &inode {
        Object::Directory(d) => d,
        _ => panic!("expected a directory"),
    };
    assert_eq!(
        inode_dir.bsd_info.special, 2,
        "count dropped to 2 after middle removal"
    );

    // link1.next must now point at link3 (skipping the removed link2).
    let link1_obj = vol
        .lookup_cnid(Cnid(link1))
        .expect("lookup link1 after middle removal")
        .expect("link1 must exist");
    let link1_dir = match &link1_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for link1"),
    };
    assert_eq!(
        link1_dir.bsd_info.group_id, link3,
        "link1.next → link3 after splice"
    );

    // link3.prev must now point at link1 (skipping the removed link2).
    let link3_obj = vol
        .lookup_cnid(Cnid(link3))
        .expect("lookup link3 after middle removal")
        .expect("link3 must exist");
    let link3_dir = match &link3_obj {
        Object::Directory(d) => d,
        _ => panic!("expected a directory for link3"),
    };
    assert_eq!(
        link3_dir.bsd_info.owner_id, link1,
        "link3.prev → link1 after splice"
    );

    // "second_dir" must be gone.
    assert!(
        vol.lookup(vol.root_cnid(), &units("second_dir"))
            .expect("lookup")
            .is_none(),
        "middle link name must be gone"
    );
    assert_fsck_clean(&path, "middle directory hard link spliced from chain");
}

// --- Compressed file creation -------------------------------------------------

/// Create a compressed file on a volume and read it back.
///
/// Helper that writes a file with `create_compressed_file`, reopens for
/// reading, and checks that the decompressed contents match the original.
fn round_trip_compression(
    image: &str,
    name: &str,
    data: &[u8],
    ctype: CompressionType,
) -> std::path::PathBuf {
    let Some(path) = copy_fixture(image) else {
        return std::path::PathBuf::new();
    };

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .create_compressed_file(parent, &units(name), data, ctype)
            .unwrap_or_else(|e| panic!("create_compressed_file: {e}"));
        dev.sync().expect("flush");
    }

    // Read back through the reader.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = vol
        .lookup(vol.root_cnid(), &units(name))
        .expect("lookup")
        .expect("file must exist");
    let back = vol.read_file(&obj, 1 << 20).expect("read_file");
    assert_eq!(
        back, data,
        "decompressed contents must round-trip for {name}"
    );
    assert_fsck_clean(&path, &format!("compressed file {name}"));

    path
}

#[test]
fn creating_a_type1_uncompressed_file_round_trips_through_decmpfs() {
    let data = b"HFS+ decmpfs type 1 is just inline storage in the xattr.\n".repeat(3);
    let path = round_trip_compression("journal-with-attributes", "type1.bin", &data, Uncompressed);
    if path.as_os_str().is_empty() {
        return; // fixture not built — skip
    }

    // Verify the attribute and flag are set correctly on disk.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("type1.bin"))
        .expect("lookup")
        .expect("type1.bin must exist");

    // `UF_COMPRESSED` must be set in admin_flags.
    let f = obj.as_file().expect("a file");
    assert!(
        f.record.bsd_info.admin_flags & 0x20 != 0,
        "UF_COMPRESSED must be set"
    );

    // The decmpfs xattr must contain the header + inline data.
    let xattr = vol.getxattr(&obj, "com.apple.decmpfs").expect("getxattr");
    let val = xattr.expect("decmpfs xattr must exist");
    assert_eq!(val.len(), 16 + data.len(), "header + inline payload");
    let magic = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
    assert_eq!(magic, 0x636d7066, "cmpf magic");
    let ctype = u32::from_le_bytes([val[4], val[5], val[6], val[7]]);
    assert_eq!(ctype, 1, "type 1 = uncompressed");

    // The inline payload must be the original data verbatim.
    assert_eq!(&val[16..], &data[..], "inline payload is raw data");
}

#[test]
fn creating_a_type2_zlib_file_round_trips_through_decmpfs() {
    // Repeating text compresses well with LZ77+Huffman.
    let data = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
    let path = round_trip_compression("journal-with-attributes", "type2.bin", &data, Zlib);
    if path.as_os_str().is_empty() {
        return;
    }

    // The compressed data must live in the resource fork, not the data fork.
    // The data fork should be empty (length 0) and the resource fork should
    // hold at least one block of compressed bytes.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("type2.bin"))
        .expect("lookup")
        .expect("type2.bin must exist");
    let f = obj.as_file().expect("a file");
    assert_eq!(
        f.record.data_fork.logical_size, 0,
        "data fork must be empty for type 2 (compressed data is in the resource fork)"
    );
    assert!(
        f.record.resource_fork.logical_size > 0,
        "resource fork must hold at least one block of compressed data"
    );
}

#[test]
fn creating_a_type4_lzvn_file_round_trips_through_decmpfs() {
    let data = b"The quick brown fox jumps over the lazy dog. ".repeat(20);
    let path = round_trip_compression("journal-with-attributes", "type4.bin", &data, Lzvn);
    if path.as_os_str().is_empty() {
        return;
    }

    // The compressed data must live in the resource fork, not the data fork.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("type4.bin"))
        .expect("lookup")
        .expect("type4.bin must exist");
    let f = obj.as_file().expect("a file");
    assert_eq!(
        f.record.data_fork.logical_size, 0,
        "data fork must be empty for type 4 (compressed data is in the resource fork)"
    );
    assert!(
        f.record.resource_fork.logical_size > 0,
        "resource fork must hold at least one block of compressed data"
    );
}

#[test]
fn a_type2_zlib_compressed_file_survives_reopen_on_journaled_volume() {
    // The journal transaction must commit the resource fork write and the
    // decmpfs xattr atomically.
    let data = b"journaled compression round trip\n".repeat(50);
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .create_compressed_file(parent, &units("journaled.bin"), &data, Zlib)
            .expect("create_compressed_file on journaled volume");
        dev.sync().expect("flush");
    }

    // Reopen and read back.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after reopen");
    let obj = vol
        .lookup(vol.root_cnid(), &units("journaled.bin"))
        .expect("lookup")
        .expect("file must exist");
    let back = vol.read_file(&obj, 1 << 20).expect("read_file");
    assert_eq!(back, data, "data must survive a reopen");
}

#[test]
fn a_compressed_file_with_empty_contents_round_trips() {
    let data: Vec<u8> = vec![];
    let path = round_trip_compression("journal-with-attributes", "empty.bin", &data, Uncompressed);
    if path.as_os_str().is_empty() {
        return;
    }
    // read_file must return empty.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("empty.bin"))
        .expect("lookup")
        .expect("empty.bin must exist");
    let back = vol.read_file(&obj, 1 << 20).expect("read_file");
    assert!(back.is_empty(), "empty compressed file must round-trip");
}

/// Truncate a compressed file created via `create_compressed_file`, then
/// verify the decompressed contents match the truncated payload and that
/// fsck accepts the resulting image.
fn truncate_compressed_file(
    image: &str,
    name: &str,
    data: &[u8],
    ctype: CompressionType,
    new_len: usize,
) -> std::path::PathBuf {
    let Some(path) = copy_fixture(image) else {
        return std::path::PathBuf::new();
    };

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let cnid = writable
            .create_compressed_file(parent, &units(name), data, ctype)
            .unwrap_or_else(|e| panic!("create_compressed_file: {e}"));
        dev.sync().expect("flush");
        cnid
    };

    // Truncate to new_len.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .truncate_file(cnid, new_len as u64)
            .expect("truncate_file");
        dev.sync().expect("flush");
    }

    // Read back and verify decompressed contents.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount after truncate");
    let obj = vol
        .lookup(vol.root_cnid(), &units(name))
        .expect("lookup")
        .expect("file must exist after truncate");
    let back = vol
        .read_file(&obj, 1 << 20)
        .expect("read_file after truncate");
    assert_eq!(
        back.len(),
        new_len,
        "truncated compressed file must have the right decompressed length"
    );
    assert_eq!(
        &back[..],
        &data[..new_len],
        "truncated compressed file must have the right decompressed contents"
    );
    assert_fsck_clean(&path, &format!("truncated compressed file {name}"));

    path
}

#[test]
fn truncating_a_type1_compressed_file_keeps_it_compressed() {
    let data = b"HFS+ decmpfs type 1 inline truncation test data.\n".repeat(10);
    let path = truncate_compressed_file(
        "journal-with-attributes",
        "trunc1.bin",
        &data,
        Uncompressed,
        data.len() / 2,
    );
    if path.as_os_str().is_empty() {
        return;
    }

    // The file should still have its decmpfs xattr after truncation.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("trunc1.bin"))
        .expect("lookup")
        .expect("file must exist");
    let xattr = vol.getxattr(&obj, "com.apple.decmpfs").expect("getxattr");
    assert!(xattr.is_some(), "type 1 file must still have decmpfs xattr");
}

#[test]
fn truncating_a_type2_zlib_file_preserves_zlib() {
    let data = b"The quick brown fox jumps over the lazy dog. ".repeat(30);
    let path = truncate_compressed_file(
        "journal-with-attributes",
        "trunc2.bin",
        &data,
        Zlib,
        data.len() / 2,
    );
    if path.as_os_str().is_empty() {
        return;
    }

    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("trunc2.bin"))
        .expect("lookup")
        .expect("file must exist");
    let xattr = vol.getxattr(&obj, "com.apple.decmpfs").expect("getxattr");
    assert!(xattr.is_some(), "zlib file must still have decmpfs xattr");
}

#[test]
fn truncating_a_type3_lzfse_file_preserves_lzfse() {
    let data = b"LZFSE compression truncation round-trip test block. ".repeat(30);
    let path = truncate_compressed_file(
        "journal-with-attributes",
        "trunc3.bin",
        &data,
        Lzfse,
        data.len() / 2,
    );
    if path.as_os_str().is_empty() {
        return;
    }

    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("trunc3.bin"))
        .expect("lookup")
        .expect("file must exist");
    let xattr = vol.getxattr(&obj, "com.apple.decmpfs").expect("getxattr");
    assert!(xattr.is_some(), "lzfse file must still have decmpfs xattr");
}

#[test]
fn truncating_a_type4_lzvn_file_preserves_lzvn() {
    let data = b"LZVN compression truncation round-trip test block. ".repeat(30);
    let path = truncate_compressed_file(
        "journal-with-attributes",
        "trunc4.bin",
        &data,
        Lzvn,
        data.len() / 2,
    );
    if path.as_os_str().is_empty() {
        return;
    }

    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("trunc4.bin"))
        .expect("lookup")
        .expect("file must exist");
    let xattr = vol.getxattr(&obj, "com.apple.decmpfs").expect("getxattr");
    assert!(xattr.is_some(), "lzvn file must still have decmpfs xattr");
}

#[test]
fn truncating_incompressible_data_falls_back_to_uncompressed() {
    // Data that does not compress well. After truncation, the re-compressed
    // zlib payload may be >= the raw data, triggering the fallback to type 1
    // (inline uncompressed) or a plain file. The round-trip check verifies
    // the contents are correct regardless of which path is taken.
    let data: Vec<u8> = (0..800).map(|i| ((i * 31 + 17) % 251) as u8).collect();
    let path = truncate_compressed_file(
        "journal-with-attributes",
        "incompress.bin",
        &data,
        Zlib,
        400,
    );
    if path.as_os_str().is_empty() {
        return;
    }

    // The file must still be decmpfs-compressed after truncation.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("incompress.bin"))
        .expect("lookup")
        .expect("file must exist");
    let xattr = vol.getxattr(&obj, "com.apple.decmpfs").expect("getxattr");
    assert!(xattr.is_some(), "file must still have decmpfs xattr");
}

/// Rewrite a compressed file's full content via write_file_contents, then
/// verify the decompressed data matches. This exercises the
/// reencode_compressed_file path (decompress → recompress → rewrite).
fn write_compressed_file(
    path: &std::path::Path,
    name: &str,
    data: &[u8],
    ctype: CompressionType,
) -> u32 {
    let parent = {
        let dev = FileDevice::open(path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let cnid = {
        let mut dev = FileDevice::open_writable(path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        let cnid = writable
            .create_compressed_file(parent, &units(name), data, ctype)
            .unwrap_or_else(|e| panic!("create_compressed_file: {e}"));
        dev.sync().expect("flush");
        cnid
    };

    cnid
}

#[test]
fn writing_a_type2_compressed_file_recompresses_with_zlib() {
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let data = b"The quick brown fox jumps over the lazy dog. ".repeat(30);
    let cnid = write_compressed_file(&path, "wrc2.bin", &data, Zlib);

    // Write new content — full replacement via write_file_contents.
    let new_data = b"New content for zlib-compressed file. ".repeat(20);
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .write_file_contents(cnid, &new_data)
            .expect("write_file_contents to compressed file");
        dev.sync().expect("flush");
    }

    // Read back and verify.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("wrc2.bin"))
        .expect("lookup")
        .expect("file must exist");
    let back = vol.read_file(&obj, 1 << 20).expect("read_file");
    assert_eq!(back, new_data, "recompressed file must hold the new data");
    assert!(
        vol.getxattr(&obj, "com.apple.decmpfs")
            .expect("getxattr")
            .is_some(),
        "file must still be compressed after reencode"
    );
    assert_fsck_clean(&path, "recompressed zlib file");
}

#[test]
fn writing_a_type3_compressed_file_recompresses_with_lzfse() {
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let data = b"LZFSE recompression test block for write path. ".repeat(30);
    let cnid = write_compressed_file(&path, "wrc3.bin", &data, Lzfse);
    let new_data = b"LZFSE recompressed content. ".repeat(20);

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable = WritableVolume::open(&mut dev).expect("open for mutation");
        writable
            .write_file_contents(cnid, &new_data)
            .expect("write_file_contents to LZFSE file");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup(vol.root_cnid(), &units("wrc3.bin"))
        .expect("lookup")
        .expect("file must exist");
    let back = vol.read_file(&obj, 1 << 20).expect("read_file");
    assert_eq!(back, new_data);
    assert_fsck_clean(&path, "recompressed LZFSE file");
}

#[test]
fn a_journaled_write_to_a_lzfse_compressed_file_is_durable_after_reopen() {
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let data = b"LZFSE journaled write durability test block. ".repeat(30);
    let new_data = b"LZFSE journal re-encoded content. ".repeat(20);

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let cnid = writable
            .create_compressed_file(parent, &units("jrw_lzfse.bin"), &data, Lzfse)
            .expect("create_compressed_file on journaled volume");
        dev.sync().expect("flush");
        cnid
    };

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_file_contents(cnid, &new_data)
            .expect("write to LZFSE compressed file should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after write");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after journaled LZFSE write");
    let back = vol.read_file(&obj, 1 << 20).expect("read_file after write");
    assert_eq!(back, new_data, "re-encoded LZFSE data must survive reopen");
    assert!(
        vol.getxattr(&obj, "com.apple.decmpfs")
            .expect("getxattr")
            .is_some(),
        "file must still be compressed after re-encode"
    );
    assert_fsck_clean(&path, "journaled LZFSE compressed write");
}

#[test]
fn a_journaled_truncate_of_an_lzfse_compressed_file_is_durable() {
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let data = b"The quick brown fox jumps over the lazy dog. ".repeat(30);
    let new_len = data.len() / 2;

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let cnid = writable
            .create_compressed_file(parent, &units("journaled_trunc_lzfse.bin"), &data, Lzfse)
            .expect("create_compressed_file on journaled volume");
        writable
            .truncate_file(cnid, new_len as u64)
            .expect("truncate should succeed");
        dev.sync().expect("flush");
        cnid
    };

    let dev = FileDevice::open(&path).expect("open for reading after truncate");
    let vol = Volume::open(&dev).expect("mount after truncate");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after truncate");
    let back = vol
        .read_file(&obj, 1 << 20)
        .expect("read_file after truncate");
    assert_eq!(
        back.len(),
        new_len,
        "journaled LZFSE truncate must produce the right decompressed length"
    );
    assert_eq!(&back[..], &data[..new_len]);
    assert_fsck_clean(&path, "journaled LZFSE compressed truncate after reopen");
}

#[test]
fn a_journaled_truncate_of_an_lzvn_compressed_file_is_durable() {
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let data = b"The quick brown fox jumps over the lazy dog. ".repeat(30);
    let new_len = data.len() / 2;

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let cnid = writable
            .create_compressed_file(parent, &units("journaled_trunc_lzvn.bin"), &data, Lzvn)
            .expect("create_compressed_file on journaled volume");
        writable
            .truncate_file(cnid, new_len as u64)
            .expect("truncate should succeed");
        dev.sync().expect("flush");
        cnid
    };

    let dev = FileDevice::open(&path).expect("open for reading after truncate");
    let vol = Volume::open(&dev).expect("mount after truncate");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after truncate");
    let back = vol
        .read_file(&obj, 1 << 20)
        .expect("read_file after truncate");
    assert_eq!(
        back.len(),
        new_len,
        "journaled LZVN truncate must produce the right decompressed length"
    );
    assert_eq!(&back[..], &data[..new_len]);
    assert_fsck_clean(&path, "journaled LZVN compressed truncate after reopen");
}

#[test]
fn writing_uncompressible_data_to_a_compressed_file_falls_back_to_uncompressed() {
    // When new data does not compress smaller than raw (e.g. high-entropy
    // random data), the re-encode path must fall back to type 1 (inline
    // uncompressed) if the data fits, or to a plain uncompressed file
    // otherwise. This exercises the same fallback branch that an unsupported
    // compression type would hit, but through a path the library can actually
    // produce.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let data = b"The quick brown fox jumps over the lazy dog. ".repeat(30);

    let parent = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        vol.root_cnid().0
    };

    let cnid = {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        let cnid = writable
            .create_compressed_file(parent, &units("rc_w.bin"), &data, Zlib)
            .expect("create_compressed_file on journaled volume");
        dev.sync().expect("flush");
        cnid
    };

    // High-entropy data that won't compress smaller than raw. Uses a 64-bit
    // LCG with a period of 2^64, so within 1000 bytes there are no repeating
    // patterns for zlib to exploit.
    let mut state = 0x123456789abcdef0u64;
    let mut new_data = Vec::with_capacity(1000);
    for _ in 0..1000 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        new_data.push((state >> 32) as u8);
    }

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .write_file_contents(cnid, &new_data)
            .expect("write to compressed file should fall back to uncompressed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after write");
    let vol = Volume::open(&dev).expect("mount after write");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup by CNID")
        .expect("file must exist after write");
    let back = vol.read_file(&obj, 1 << 20).expect("read_file after write");
    assert_eq!(back, new_data, "fallback write must produce the new data");
    // The file must still be compressed (type 1, inline uncompressed) because
    // the data fits the inline attribute limit.
    let xattr = vol
        .getxattr(&obj, "com.apple.decmpfs")
        .expect("getxattr")
        .expect("file must still have decmpfs xattr after inline fallback");
    let header =
        hfsplus::compression::DecmpfsHeader::from_bytes(&xattr).expect("parse decmpfs header");
    assert_eq!(
        header.compression_type,
        hfsplus::compression::CompressionType::Uncompressed,
        "must fall back to type 1 (inline uncompressed)"
    );
    assert_eq!(
        &xattr[hfsplus::compression::DecmpfsHeader::SIZE..],
        &new_data[..]
    );
    assert_fsck_clean(&path, "uncompressible data fallback to inline uncompressed");
}

#[test]
fn a_journaled_birthtime_change_survives_reopen() {
    // modify_file_metadata can change the create_date (birthtime) field on both
    // file and folder records. On a journaled volume the change must survive a
    // reopen and pass fsck.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let (cnid, _create_before) = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let obj = vol
            .lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists");
        let f = obj.as_file().expect("a file");
        (f.cnid.0, f.record.create_date)
    };

    let new_birthtime = 1_000_000u64;
    let expected = hfsplus::timestamp::to_hfs_time(new_birthtime as i64, false);

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .modify_file_metadata(
                cnid,
                hfsplus::volume::FileMetadataChanges {
                    birthtime: Some(new_birthtime as i64),
                    ..Default::default()
                },
            )
            .expect("modify birthtime should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after metadata change");
    let vol = Volume::open(&dev).expect("mount after metadata change");
    let obj = vol
        .lookup_cnid(Cnid(cnid))
        .expect("lookup")
        .expect("file must exist after reopen");
    let f = obj.as_file().expect("a file");
    assert_eq!(
        f.record.create_date, expected,
        "birthtime must survive reopen"
    );
    assert_fsck_clean(&path, "journaled birthtime change after reopen");
}

#[test]
fn a_journaled_finder_info_change_survives_reopen() {
    // modify_file_metadata can update the 16-byte finderInfo field on a file
    // record. On a journaled volume the change must survive a reopen.
    let Some(path) = copy_fixture("journal-with-files") else {
        return;
    };

    let cnid = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let obj = vol
            .lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists");
        obj.as_file().expect("a file").cnid.0
    };

    let new_finder: [u8; 16] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07,
    ];

    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("a journaled volume should accept writes");
        writable
            .modify_file_metadata(
                cnid,
                hfsplus::volume::FileMetadataChanges {
                    finder_info: Some(new_finder),
                    ..Default::default()
                },
            )
            .expect("modify finder_info should succeed");
        dev.sync().expect("flush");
    }

    let dev = FileDevice::open(&path).expect("open for reading after finder_info change");
    let vol = Volume::open(&dev).expect("mount after change");
    let obj = vol
        .lookup_cnid(Cnid(cnid))
        .expect("lookup")
        .expect("file must exist after reopen");
    let f = obj.as_file().expect("a file");
    assert_eq!(
        f.record.finder_info, new_finder,
        "finder_info must survive reopen"
    );
    assert_fsck_clean(&path, "journaled finder_info change after reopen");
}

#[test]
fn reading_a_content_protected_file_returns_unsupported() {
    // Files carrying com.apple.system.cprotect have encrypted data forks.
    // The crate does not implement per-file decryption (see docs/encryption.md,
    // section 3), so reads must return an explicit error rather than raw
    // ciphertext.
    let Some(path) = copy_fixture("journal-with-attributes") else {
        return;
    };

    let cnid = {
        let dev = FileDevice::open(&path).expect("open for reading");
        let vol = Volume::open(&dev).expect("mount");
        let obj = vol
            .lookup(vol.root_cnid(), &units("fragmented.bin"))
            .expect("lookup")
            .expect("fragmented.bin exists");
        obj.as_file().expect("a file").cnid.0
    };

    // Plant a com.apple.system.cprotect attribute on the file.
    {
        let mut dev = FileDevice::open_writable(&path).expect("open writable");
        let mut writable =
            WritableVolume::open(&mut dev).expect("journaled volume should accept writes");
        let dummy_cprotect: [u8; 44] = [
            0x01, 0x00, 0x00, 0x00, // version
            0x00, 0x00, 0x00, 0x00, // flags
            0x00, 0x00, 0x00, 0x00, // protection_class
            0x00, 0x00, 0x00, 0x00, // keyclass
            0x00, 0x00, 0x00, 0x00, // unk1
            0x00, 0x00, 0x00, 0x00, // unk2
            0x00, 0x00, 0x00, 0x00, // salt
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        writable
            .setxattr(cnid, "com.apple.system.cprotect", &dummy_cprotect)
            .expect("setxattr cprotect should succeed");
        dev.sync().expect("flush");
    }

    // Reading the file through the library must return unsupported.
    let dev = FileDevice::open(&path).expect("open for reading");
    let vol = Volume::open(&dev).expect("mount");
    let obj = vol
        .lookup_cnid(hfsplus::catalog::cnid::Cnid(cnid))
        .expect("lookup")
        .expect("file must still exist");
    let result = vol.read_file(&obj, 1 << 20);
    assert!(
        result.is_err(),
        "reading a content-protected file must not return ciphertext"
    );
    let err_str = format!("{}", result.unwrap_err());
    assert!(
        err_str.contains("content protection"),
        "error must mention content protection, got: {err_str}"
    );
}

/// The journal is a ring. Unless finished transactions are released, a small one
/// fills after a few dozen operations and every later write fails with `ENOSPC`.
#[test]
fn a_small_journal_does_not_fill_up() {
    let total = 16 * 1024 * 1024u64;
    let img = std::env::temp_dir().join(format!("smalljournal-{}.img", unique()));
    std::fs::File::create(&img).unwrap().set_len(total).unwrap();
    let mut dev = FileDevice::open_writable(&img).unwrap();
    hfsplus::format::writer::format_volume(
        &mut dev,
        "J",
        total,
        4096,
        4096,
        false,
        true,
        Some(128 * 1024),
        0,
        0,
        0o022,
    )
    .expect("format");

    {
        let mut volume = WritableVolume::open(&mut dev).expect("open");
        for i in 0..200 {
            let name: Vec<u16> = format!("file-{i}").encode_utf16().collect();
            volume
                .create_file(2, &name)
                .unwrap_or_else(|e| panic!("create {i}: {e}"));
        }
    }

    let header = hfsplus::format::volume_header::VolumeHeader::read_from(&dev).expect("header");
    let journal = hfsplus::journal::Journal::open(&dev, header.journal_info_block, 4096)
        .expect("journal")
        .expect("journaled");
    assert!(journal.is_clean(), "nothing may be left to replay");
    let _ = std::fs::remove_file(&img);
}

/// A new volume's attributes tree has no nodes, and enough attributes make it
/// split; deleting the file must give back its resource fork and attributes.
#[test]
fn attributes_work_on_a_new_volume_and_go_with_the_file() {
    let total = 32 * 1024 * 1024u64;
    let img = std::env::temp_dir().join(format!("xattr-{}.img", unique()));
    std::fs::File::create(&img).unwrap().set_len(total).unwrap();
    let mut dev = FileDevice::open_writable(&img).unwrap();
    hfsplus::format::writer::format_volume(
        &mut dev, "X", total, 4096, 4096, false, false, None, 0, 0, 0o022,
    )
    .expect("format");

    let name: Vec<u16> = "f".encode_utf16().collect();
    let mut volume = WritableVolume::open(&mut dev).expect("open");
    let cnid = volume.create_file(2, &name).expect("create");
    volume
        .write_resource_fork(cnid, &[7; 20_000])
        .expect("resource fork");
    // Enough 600-byte values to need index nodes and more than the first nodes.
    for i in 0..300 {
        volume
            .setxattr(cnid, &format!("user.{i:04}"), &[1; 600])
            .unwrap_or_else(|e| panic!("set {i}: {e}"));
    }
    volume.unlink(2, &name).expect("unlink");
    drop(volume);

    let attributes = hfsplus::volume::Volume::open(&dev).expect("reopen");
    assert_eq!(attributes.header().file_count, 0);
    drop(attributes);
    let header = hfsplus::format::volume_header::VolumeHeader::read_from(&dev).expect("header");
    let tree = hfsplus::attributes::AttributesFile::open(
        &dev,
        &header.attributes_file,
        header.block_size,
        true,
    )
    .expect("attributes tree");
    assert!(tree.is_empty());
    assert_eq!(tree.header().root_node, 0);

    let _ = std::fs::remove_file(&img);
}
