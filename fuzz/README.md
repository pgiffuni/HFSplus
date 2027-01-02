# Fuzzing

| Target | What it does |
|--------|--------------|
| `mount` | Mounts any bytes read-only and reads everything. |
| `corrupt` | Damages a fresh volume, then reads, checks and changes it. |
| `ops` | Applies operations to a fresh volume, which must stay sound. |
| `decompress` | Runs the decmpfs decoders on any input. |

With [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and a nightly
compiler, from the top of the tree:

    cargo +nightly fuzz run ops -- -max_len=257
    cargo +nightly fuzz run corrupt -- -max_len=4096
    mkdir -p fuzz/corpus/mount
    cp tests/images/generated/*.img tests/images/malformed/*.img fuzz/corpus/mount/
    cargo +nightly fuzz run mount -- -max_len=1100000

To replay a failure, pass the file libFuzzer wrote:

    cargo +nightly fuzz run ops fuzz/artifacts/ops/crash-...

`oss-fuzz/` holds the three files an OSS-Fuzz submission needs in
`projects/hfsplus/` of <https://github.com/google/oss-fuzz>.
`.clusterfuzzlite/` and `.github/workflows/fuzz.yml` run the same build on pull
requests without that submission.
