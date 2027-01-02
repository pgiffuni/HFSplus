//! Walks that start partway into a tree: directory listings and attributes on
//! volumes whose trees have many leaves.

mod common;

use std::process::Command;

use hfsplus::blockdev::{BlockDeviceMut, FileDevice};
use hfsplus::catalog::cnid::Cnid;
use hfsplus::volume::{Volume, WritableVolume};

const ROOT: u32 = 2;
const DIRS: usize = 12;
const FILES: usize = 150;

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn file_name(d: usize, f: usize) -> String {
    format!("file {f:03} of directory {d:02}, with a name long enough to fill leaves")
}

fn value(d: usize, n: usize) -> Vec<u8> {
    vec![(d * 31 + n) as u8; 700]
}

#[test]
fn listings_and_attributes_are_found_in_every_leaf() {
    let path = std::env::temp_dir().join(format!("descent-{}.img", std::process::id()));
    std::fs::File::create(&path)
        .and_then(|f| f.set_len(128 << 20))
        .expect("image");
    let status = Command::new(env!("CARGO_BIN_EXE_hnewfs"))
        .args(["-J", "-v", "Descent"])
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run hnewfs");
    assert!(status.success());

    let mut dev = FileDevice::open_writable(&path).expect("open writable");
    let mut dirs = Vec::new();
    let mut tagged = Vec::new();
    {
        let mut w = WritableVolume::open(&mut dev).expect("open for mutation");
        for d in 0..DIRS {
            let dir = w
                .create_folder(ROOT, &units(&format!("dir{d:02}")))
                .expect("mkdir");
            dirs.push(dir);
            for f in 0..FILES {
                let id = w
                    .create_file(dir, &units(&file_name(d, f)))
                    .expect("create");
                if f == 0 {
                    tagged.push(id);
                }
            }
        }
        for (d, &id) in tagged.iter().enumerate() {
            for n in 0..20 {
                w.setxattr(id, &format!("user.{n:02}"), &value(d, n))
                    .expect("set");
            }
        }
        // Replacing and removing walk the same records.
        for &id in &tagged {
            w.setxattr(id, "user.07", b"again").expect("replace");
            w.removexattr(id, "user.13").expect("remove");
        }
    }
    dev.sync().expect("flush");

    let vol = Volume::open(&dev).expect("mount");
    for (d, &dir) in dirs.iter().enumerate() {
        let expected: Vec<String> = (0..FILES).map(|f| file_name(d, f)).collect();
        let all = vol.read_dir(Cnid(dir)).expect("read_dir");
        let names: Vec<String> = all.iter().map(|o| o.name_string()).collect();
        assert_eq!(names, expected);

        let mut paged = Vec::new();
        let mut cursor = Default::default();
        loop {
            let (page, next) = vol.read_dir_plus(Cnid(dir), cursor, 7).expect("page");
            if page.is_empty() {
                break;
            }
            paged.extend(page.iter().map(|o| o.name_string()));
            cursor = next;
        }
        assert_eq!(paged, expected);

        let file = vol
            .lookup(Cnid(dir), &units(&file_name(d, 0)))
            .expect("lookup")
            .expect("exists");
        let attrs = vol.listxattr(&file).expect("list");
        assert_eq!(attrs.len(), 19, "directory {d}: {attrs:?}");
        for n in (0..20).filter(|&n| n != 13) {
            let got = vol
                .getxattr(&file, &format!("user.{n:02}"))
                .expect("get")
                .expect("set");
            let want = if n == 7 {
                b"again".to_vec()
            } else {
                value(d, n)
            };
            assert_eq!(got, want, "directory {d}, attribute {n}");
        }
    }
    let report = hfsplus::check::check(&vol, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
    if let Some(fsck) = common::fsck_available() {
        let out = Command::new(fsck)
            .args(["-f", "-n"])
            .arg(&path)
            .output()
            .expect("run fsck");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("appears to be OK"), "fsck:\n{text}");
    }
    let _ = std::fs::remove_file(&path);
}
