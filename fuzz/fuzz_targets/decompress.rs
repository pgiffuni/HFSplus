//! The decmpfs decoders, on any payload and declared size.

#![no_main]

use hfsplus::compression::{decompress, CompressionType, DecmpfsHeader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [kind, a, b, c, ref payload @ ..] = *data else {
        return;
    };
    let _ = DecmpfsHeader::from_bytes(payload);
    let size = u64::from(u32::from_be_bytes([0, a, b, c]));
    let kind = match kind % 4 {
        0 => CompressionType::Zlib,
        1 => CompressionType::Lzvn,
        2 => CompressionType::Lzfse,
        _ => CompressionType::Lz4,
    };
    if let Ok(out) = decompress(payload, kind, size) {
        assert_eq!(out.len() as u64, size, "{kind:?}");
    }
});
