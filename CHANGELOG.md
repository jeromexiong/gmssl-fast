## 0.2.0 (2026-12-23)

- Migrated the SM2 / SM3 / SM4 / SM4-GCM implementation from GmSSL 3.1.1 (`gmssl-rs` + CMake) to the pure Rust [`sm-core`](https://github.com/jeromexiong/sm-crypto-x) crate
- Removed `gmssl-rs`, `[patch.crates-io]`, `build.rs` and `src/sm2_fmt.rs`; builds no longer need CMake or a C toolchain
- Public contract preserved: raw C1C3C2 ciphertext, raw 64-byte `r||s` signature, 128/130-char public keys, two-candidate decrypt, 255-byte SM2 plaintext cap in the binding, strict PKCS7 unpadding, SM4-GCM 12-byte nonce / 16-byte tag
- Added binding-level contract tests (`tests/test_core_contract.py`); 72 pytest tests pass including `snowland-smx` round-trip checks
- CI / packaging: dropped CMake steps, updated package description, refreshed README, docstrings and benchmark numbers

## 0.1.0 (2026-09-26)

- Initial release: SM2 / SM3 / SM4 with static GmSSL 3.1.1, raw wire formats (bare C1C3C2 ciphertext, bare `r||s` signature), `gmssl_fast.compat` facade aligned with `snowland-smx`
- 8 prebuilt abi3 wheels (Linux glibc / musl x x86_64 / aarch64, macOS arm64 / x86_64, Windows x64 / arm64) plus sdist
