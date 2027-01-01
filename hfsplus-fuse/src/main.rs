// SPDX-License-Identifier: BSD-2-Clause

//! Entry point for the HFS+ FUSE adapter.
//!
//! Usage:
//!
//! ```text
//! hfsplus-fuse <image> <mountpoint> [options]
//! ```
//!
//! By default the mount is read-write. Pass `--readonly` or `-r` for a
//! read-only mount.

use std::path::PathBuf;
use std::process::ExitCode;

use fuser::Config;
use fuser::MountOption;
use fuser::SessionACL;
use hfsplus_fuse::HfsPlusFilesystem;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "usage: {} <image> <mountpoint> [-r|--readonly] [--allow-other]",
            args[0]
        );
        return ExitCode::from(1);
    }

    let image = &args[1];
    let mountpoint = &args[2];
    let readonly = args.iter().any(|a| a == "-r" || a == "--readonly");

    let fs = if readonly {
        HfsPlusFilesystem::open(image)
    } else {
        HfsPlusFilesystem::open_writable(image)
    };

    let fs = match fs {
        Ok(fs) => fs,
        Err(e) => {
            eprintln!("hfsplus-fuse: {}: {}", image, e);
            return ExitCode::from(2);
        }
    };

    // Needed for users other than the mounter, e.g. when running pjdfstest.
    let allow_other = args.iter().any(|a| a == "--allow-other");

    let mountpoint_path = PathBuf::from(mountpoint);
    let mut config = Config::default();
    if readonly {
        config.mount_options = vec![MountOption::RO, MountOption::FSName("hfsplus".to_string())];
    } else {
        config.mount_options = vec![MountOption::FSName("hfsplus".to_string()), MountOption::RW];
    }

    // Let the kernel enforce the on-disk mode, owner and group.
    config.mount_options.push(MountOption::DefaultPermissions);
    if allow_other {
        config.acl = SessionACL::All;
    }

    match fuser::mount(fs, &mountpoint_path, &config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hfsplus-fuse: mount failed: {}", e);
            ExitCode::from(1)
        }
    }
}
