#!/bin/bash -eu
# Build the fuzz targets for OSS-Fuzz and ClusterFuzzLite.

cd "$SRC/hfsplus"
cargo fuzz build -O

for source in fuzz/fuzz_targets/*.rs; do
    target=$(basename "${source%.rs}")
    cp "fuzz/target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"
done

# The test images are a starting point for the targets that take whole volumes.
zip -j -q "$OUT/mount_seed_corpus.zip" tests/images/generated/*.img tests/images/malformed/*.img

# libFuzzer's default input limit is far below the size of a volume.
printf '[libfuzzer]\nmax_len = 1100000\n' > "$OUT/mount.options"
printf '[libfuzzer]\nmax_len = 4096\n' > "$OUT/corrupt.options"
printf '[libfuzzer]\nmax_len = 257\n' > "$OUT/ops.options"
