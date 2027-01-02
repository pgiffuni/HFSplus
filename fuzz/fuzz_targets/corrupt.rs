//! A sound volume with fuzzer-chosen damage: read it, check it, then change it.
//!
//! Random bytes rarely get past the volume header; this reaches the B-trees,
//! the journal and the records.
//!
//! Input: a volume kind, a patch count, that many patches of
//! `offset[3] length[1] bytes[length]`, and the rest as operations.

#![no_main]

use hfsplus::blockdev::MemoryDevice;
use hfsplus::volume::{Volume, WritableVolume};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [kind, count, ref rest @ ..] = *data else {
        return;
    };
    let mut image = hfsplus_fuzz::pristine(kind).to_vec();
    // Damage where there is something to damage.
    let used = image.iter().rposition(|&b| b != 0).map_or(1, |i| i + 1);
    let mut rest = rest;
    for _ in 0..count % 16 {
        let [a, b, c, len, ref tail @ ..] = *rest else {
            break;
        };
        let at = (usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c)) % used;
        let len = usize::from(len).min(tail.len()).min(image.len() - at);
        image[at..at + len].copy_from_slice(&tail[..len]);
        rest = &tail[len..];
    }

    let mut device = MemoryDevice::new_writable(image);
    if let Ok(volume) = Volume::open(&device) {
        hfsplus_fuzz::walk(&volume);
        let _ = hfsplus::check::check(&volume, None);
    };
    if let Ok(mut writable) = WritableVolume::open(&mut device) {
        hfsplus_fuzz::operate(&mut writable, rest);
    };
});
