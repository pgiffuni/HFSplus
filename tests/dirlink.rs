//! Directory hard links, in Apple's on-disk layout, each checked by fsck.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use hfsplus::blockdev::{BlockDeviceMut, FileDevice};
use hfsplus::catalog::cnid::Cnid;
use hfsplus::volume::{Object, Volume, WritableVolume, DIR_HARDLINKS_FOLDER};

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

const ROOT: u32 = 2;

/// A fresh volume holding `/home/docs/note` and an empty `/other`.
struct Fixture {
    path: PathBuf,
    home: u32,
    docs: u32,
    other: u32,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn fixture(name: &str, extra: &[&str]) -> Fixture {
    let path = std::env::temp_dir().join(format!("dirlink-{name}-{}.img", std::process::id()));
    let file = std::fs::File::create(&path).expect("create image");
    file.set_len(32 << 20).expect("size image");
    drop(file);
    let status = Command::new(env!("CARGO_BIN_EXE_hnewfs"))
        .args(["-v", "Links"])
        .args(extra)
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run hnewfs");
    assert!(status.success(), "hnewfs failed");

    let (home, docs, other) = edit(&path, |w| {
        let home = w.create_folder(ROOT, &units("home")).expect("home");
        let docs = w.create_folder(home, &units("docs")).expect("docs");
        let note = w.create_file(docs, &units("note")).expect("note");
        w.write_file_contents(note, b"through a link")
            .expect("data");
        let other = w.create_folder(ROOT, &units("other")).expect("other");
        (home, docs, other)
    });
    Fixture {
        path,
        home,
        docs,
        other,
    }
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

fn with<T>(path: &Path, f: impl FnOnce(&Volume<'_, FileDevice>) -> T) -> T {
    let dev = FileDevice::open(path).expect("open");
    let vol = Volume::open(&dev).expect("mount");
    f(&vol)
}

fn get(vol: &Volume<'_, FileDevice>, parent: u32, name: &str) -> Option<Object> {
    vol.lookup(Cnid(parent), &units(name)).expect("lookup")
}

/// The names of `target`, head first, following the chain from `head`.
fn chain(path: &Path, head: u32) -> Vec<u32> {
    with(path, |vol| {
        let mut out = Vec::new();
        let (mut cursor, mut prev) = (head, 0);
        while cursor != 0 && out.len() < 16 {
            let object = vol
                .lookup_cnid(Cnid(cursor))
                .expect("lookup")
                .expect("link");
            let Object::File(link) = object else {
                panic!("a directory link is a file record");
            };
            assert!(link.record.is_dir_link());
            assert_eq!(link.bsd_info.owner_id, prev, "prevLinkID of {cursor}");
            out.push(cursor);
            prev = cursor;
            cursor = link.bsd_info.group_id;
        }
        out
    })
}

fn link_count(path: &Path, dir: u32) -> u32 {
    with(path, |vol| {
        match vol.lookup_cnid(Cnid(dir)).expect("lookup") {
            Some(Object::Directory(d)) => d.bsd_info.special,
            other => panic!("expected the linked directory, got {other:?}"),
        }
    })
}

/// fsck must find nothing to repair. It writes its own signature into the image,
/// so it checks a copy.
fn fsck(path: &Path) {
    let Some(fsck) = common::fsck_available() else {
        eprintln!("skipping fsck check: fsck.hfsplus not installed");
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
    assert!(
        out.status.success() && text.contains("appears to be OK"),
        "fsck:\n{text}"
    );
}

#[test]
fn a_directory_link_reaches_the_directory() {
    for (name, extra) in [
        ("plain", &[][..]),
        ("journaled", &["-J"][..]),
        ("hfsx", &["-s"][..]),
    ] {
        let f = fixture(name, extra);
        let folders = with(&f.path, |v| v.header().folder_count);
        let link = edit(&f.path, |w| {
            w.create_hard_link(f.other, &units("alias"), f.docs)
                .expect("link")
        });
        fsck(&f.path);
        assert_eq!(link_count(&f.path, f.docs), 2, "the old name and the new");
        with(&f.path, |vol| {
            // The directory has left for the private folder; both names are links.
            let private = get(vol, ROOT, DIR_HARDLINKS_FOLDER).expect("private folder");
            let inode = get(vol, private.cnid().0, &format!("dir_{}", f.docs));
            assert_eq!(inode.expect("inode").cnid().0, f.docs);
            for (parent, link_name) in [(f.home, "docs"), (f.other, "alias")] {
                let raw = get(vol, parent, link_name).expect("name");
                assert!(matches!(raw, Object::File(_)));
                let resolved = vol.resolve_link(raw).expect("resolve");
                assert!(matches!(resolved, Object::Directory(_)));
                assert_eq!(resolved.cnid().0, f.docs);
            }
            let note = get(vol, f.docs, "note").expect("child");
            assert_eq!(vol.read_file(&note, 100).expect("read"), b"through a link");
            // The two private folders are the only new ones.
            assert_eq!(vol.header().folder_count, folders + 2);
        });
        assert_eq!(
            chain(&f.path, link).len(),
            2,
            "the new link heads the chain"
        );
    }
}

#[test]
fn links_are_spliced_out_and_the_last_takes_the_directory() {
    for victim in 0..3 {
        let f = fixture(&format!("splice{victim}"), &["-J"]);
        let (a, b) = edit(&f.path, |w| {
            let a = w.create_hard_link(f.other, &units("a"), f.docs).expect("a");
            let b = w.create_hard_link(f.other, &units("b"), f.docs).expect("b");
            (a, b)
        });
        let links = chain(&f.path, b);
        assert_eq!(links[..2], [b, a]);
        fsck(&f.path);

        // Head, middle, tail.
        let names = [(f.other, "b"), (f.other, "a"), (f.home, "docs")];
        let (parent, name) = names[victim];
        edit(&f.path, |w| w.remove(parent, &units(name)).expect("remove"));
        fsck(&f.path);
        let mut left = links.clone();
        left.remove(victim);
        assert_eq!(chain(&f.path, left[0]), left);
        assert_eq!(link_count(&f.path, f.docs), 2);

        // The second removal is fine; the last needs the directory empty.
        let mut rest = names.to_vec();
        rest.remove(victim);
        edit(&f.path, |w| {
            w.remove(rest[0].0, &units(rest[0].1)).expect("second");
            let err = w
                .remove(rest[1].0, &units(rest[1].1))
                .expect_err("not empty");
            assert!(err.to_string().contains("not empty"), "{err}");
            let note = units("note");
            let id = w
                .create_file(f.docs, &units("spare"))
                .expect("still usable");
            assert!(id > 0);
            w.unlink(f.docs, &units("spare")).expect("spare");
            w.unlink(f.docs, &note).expect("note");
            w.remove(rest[1].0, &units(rest[1].1)).expect("last");
        });
        fsck(&f.path);
        with(&f.path, |vol| {
            assert!(vol.lookup_cnid(Cnid(f.docs)).expect("lookup").is_none());
        });
    }
}

#[test]
fn apples_placement_rules_are_enforced() {
    let f = fixture("rules", &[]);
    let link = edit(&f.path, |w| {
        w.create_hard_link(f.other, &units("alias"), f.docs)
            .expect("link")
    });
    let before = std::fs::read(&f.path).expect("read");
    edit(&f.path, |w| {
        let mut refused = |parent: u32, name: &str, target: u32, why: &str| {
            let err = w
                .create_hard_link(parent, &units(name), target)
                .expect_err(why);
            assert!(err.to_string().contains(why), "{err}");
        };
        refused(ROOT, "x", f.docs, "root folder");
        refused(f.other, "x", f.home, "directly under the root");
        refused(f.docs, "x", f.docs, "inside itself");
        refused(f.other, "x", link, "indirect node");
        refused(f.other, "alias", f.docs, "exists");
    });
    assert_eq!(before, std::fs::read(&f.path).expect("read"));
    fsck(&f.path);
}

#[test]
fn renames_keep_the_tree_free_of_loops() {
    let f = fixture("rename", &["-J", "-s"]);
    let (deep, holder) = edit(&f.path, |w| {
        let holder = w.create_folder(f.other, &units("holder")).expect("holder");
        w.create_hard_link(holder, &units("alias"), f.docs)
            .expect("link");
        let deep = w.create_folder(f.other, &units("deep")).expect("deep");
        (deep, holder)
    });
    edit(&f.path, |w| {
        // A link, or a folder holding one, cannot move into a linked directory.
        for (from, name) in [(holder, "alias"), (f.other, "holder")] {
            w.rename(from, &units(name), f.docs, &units("loop"))
                .expect_err("loop");
        }
        // Elsewhere is fine.
        w.rename(holder, &units("alias"), deep, &units("moved"))
            .expect("move the link");
        w.rename(f.other, &units("deep"), f.home, &units("deep"))
            .expect("move its folder");
    });
    fsck(&f.path);
    assert_eq!(link_count(&f.path, f.docs), 2);
}

#[test]
fn a_device_node_cannot_be_hard_linked() {
    let fixture = fixture("device-link", &[]);
    let path = &fixture.path;
    edit(path, |w| {
        let node = w
            .create_special(2, &units("disk"), 0o060600, 0x0102)
            .expect("mknod");
        let refused = w.create_hard_link(2, &units("disk2"), node);
        assert!(
            matches!(refused, Err(hfsplus::error::Error::NotPermitted { .. })),
            "{refused:?}"
        );
    });
    with(path, |vol| assert!(get(vol, 2, "disk2").is_none()));
    fsck(path);
}

#[test]
fn a_hard_link_cannot_take_a_name_differing_only_in_case() {
    let fixture = fixture("folded-link", &[]);
    let path = &fixture.path;
    edit(path, |w| {
        let file = w.create_file(2, &units("a")).expect("create");
        assert!(w.create_hard_link(2, &units("A"), file).is_err());
    });
    with(path, |vol| {
        let report = hfsplus::check::check(vol, None).expect("check");
        assert!(report.is_clean(), "{:?}", report.describe());
    });
    fsck(path);
}
