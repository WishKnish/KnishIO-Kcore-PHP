# Changelog

All notable changes to this package are documented here. Versions follow [Semantic Versioning](https://semver.org/); the package version equals the version of the Knish.IO Crypto Core it bundles.

## [Unreleased]

## [0.5.0] — unreleased

First release: the PHP binding of Knish.IO Crypto Core 0.5.0 through `ext-ffi`.

- `MlKem1024` and `MlKem768`: `generate`, `seal` and `open` of sealed messages (ML-KEM key encapsulation plus AES-256-GCM, FIPS 203).
- `MlDsa87`: `generate`, hedged `sign` and `verify` (FIPS 204).
- `Aes256Gcm`: `seal` and `open` with a random IV generated inside kcore.
- `Kcore`: `random`, `shake256`, `fipsMode`, `lastIndicator`, `moduleInfo`, `version`, `abiVersion`, `libraryPath`.
- `Advanced`: seeded ML-KEM and ML-DSA-87 key pairs, encapsulation with caller coins, decapsulation, signing with caller randomness, WOTS+ chains and addresses.
- Errors: `BadArgumentException`, `RejectedException` and `UnavailableException`, all `KcoreException`. Nothing falls back to another implementation.
- Bundles kcore 0.5.0 for `linux-x64-gnu`, `linux-arm64-gnu`, `linux-x64-musl`, `linux-arm64-musl`, `darwin-universal` and `windows-x64`, with the licence texts of mlkem-native, mldsa-native and OpenSSL and kcore's notice.
- PHP 8.2 or later.
