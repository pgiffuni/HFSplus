//! Any bytes at all, mounted read-only and walked.

#![no_main]

use hfsplus::blockdev::MemoryDevice;
use hfsplus::volume::Volume;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let device = MemoryDevice::new(data.to_vec());
    if let Ok(volume) = Volume::open(&device) {
        hfsplus_fuzz::walk(&volume);
        let _ = hfsplus::check::check(&volume, None);
    };
});
