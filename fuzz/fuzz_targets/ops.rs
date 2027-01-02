//! Any series of operations on a sound volume must leave it sound.

#![no_main]

use hfsplus::blockdev::{BlockDeviceMut, MemoryDevice};
use hfsplus::volume::{Volume, WritableVolume};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [kind, ref script @ ..] = *data else {
        return;
    };
    let mut device = MemoryDevice::new_writable(hfsplus_fuzz::pristine(kind).to_vec());
    {
        let mut writable = WritableVolume::open(&mut device).expect("open for writing");
        hfsplus_fuzz::operate(&mut writable, script);
    }
    device.sync().expect("sync");
    let volume = Volume::open(&device).expect("the volume still mounts");
    hfsplus_fuzz::walk(&volume);
    let report = hfsplus::check::check(&volume, None).expect("check");
    assert!(report.is_clean(), "{:?}", report.describe());
});
