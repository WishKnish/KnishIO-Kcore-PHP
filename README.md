# wishknish/knishio-kcore

PHP binding of **Knish.IO Crypto Core** (kcore, [KnishIO-Crypto-Core](https://github.com/WishKnish/KnishIO-Crypto-Core) 0.5.0), a C library that implements FIPS 203 (ML-KEM-1024 and ML-KEM-768), FIPS 204 (ML-DSA-87), FIPS 202 (SHAKE-256) and AES-256-GCM. It gives PHP:

- sealed messages to an ML-KEM public key (key encapsulation plus AES-256-GCM, in one call);
- ML-DSA-87 signatures;
- AES-256-GCM, SHAKE-256 and random bytes from the operating system's generator.

The package calls the prebuilt kcore library it bundles through PHP's FFI extension. It only passes arguments: every byte format, every random value and all the cryptography come from kcore. Nothing falls back to another implementation: if the library cannot be loaded, every call throws `UnavailableException`.

## Requirements

- PHP 8.2 or later with `ext-ffi`.
- `ffi.enable`: PHP's default (`preload`) lets the CLI call `FFI::cdef`, which this package needs, but not PHP-FPM or other web SAPIs. Under PHP-FPM, set `ffi.enable=true`, or preload the package with `opcache.preload` so that it runs in the preload phase.
- One of the platforms below. The package carries one library per platform in `kcore/<target>/` and picks it from the operating system, the CPU and (on Linux) whether the C library is musl:

| target | library |
|---|---|
| `linux-x64-gnu`, `linux-arm64-gnu` (glibc 2.17 or later) | `kcore/<target>/libkcore.so` |
| `linux-x64-musl`, `linux-arm64-musl` (Alpine) | `kcore/<target>/libkcore.so` |
| `darwin-universal` (macOS 11 or later, arm64 and x86_64) | `kcore/darwin-universal/libkcore.dylib` |
| `windows-x64` (Windows 10 or later) | `kcore/windows-x64/kcore.dll` |

`KNISHIO_KCORE_LIB`, read on first use, is the path of a kcore 0.5.0 shared library to load instead of the bundled one.

## Quick start

```sh
composer require wishknish/knishio-kcore
```

<!-- example: examples/quickstart.php -->
```php
<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

require __DIR__ . '/../vendor/autoload.php';

use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;

// Seal a message to a recipient's ML-KEM-1024 public key; only the secret key opens it.
$recipient = MlKem1024::generate();
$sealed = MlKem1024::seal( $recipient->publicKey, 'hello, post-quantum world', 'greeting-v1' );
$opened = MlKem1024::open( $recipient->secretKey, $sealed, 'greeting-v1' );

// Sign it with ML-DSA-87 and verify the signature.
$signer = MlDsa87::generate();
$signature = MlDsa87::sign( $signer->secretKey, $opened );
$valid = MlDsa87::verify( $signer->publicKey, $opened, $signature );

if ( $opened !== 'hello, post-quantum world' || !$valid ) {
  fwrite( STDERR, "quickstart failed\n" );
  exit( 1 );
}
echo "ok\n";
```

## API

Namespace `WishKnish\Kcore`. Every byte value, in and out, is a binary PHP `string`. Key pairs are `KeyPair` objects with `string $publicKey` and `string $secretKey` (`var_dump` and `print_r` hide the secret key).

| call | |
|---|---|
| `Kcore::random(int $n): string` | `$n` (1..1048576) random bytes from the operating system's generator |
| `Kcore::shake256(string $data, int $outLen): string` | SHAKE-256, `$outLen` 1..1048576 bytes |
| `MlKem1024::generate(): KeyPair` | ML-KEM-1024 key pair (public key 1568 bytes, secret key 3168) |
| `MlKem1024::seal(string $publicKey, string $plaintext, string $aad = ''): string` | sealed message, 1596 bytes longer than the plaintext |
| `MlKem1024::open(string $secretKey, string $sealed, string $aad = ''): string` | the plaintext |
| `MlKem768::generate()`, `::seal()`, `::open()` | the same for ML-KEM-768 (public key 1184, secret key 2400, overhead 1116) |
| `MlDsa87::generate(): KeyPair` | ML-DSA-87 key pair (public key 2592 bytes, secret key 4896) |
| `MlDsa87::sign(string $secretKey, string $message, string $context = ''): string` | 4627-byte hedged signature; `$context` 0..255 bytes |
| `MlDsa87::verify(string $publicKey, string $message, string $signature, string $context = ''): bool` | `false` for an invalid signature and for a public key or signature of the wrong length |
| `Aes256Gcm::seal(string $key, string $plaintext, string $aad = ''): string` | IV (12) ‖ ciphertext ‖ tag (16) under a 32-byte key; see the key-usage limit below |
| `Aes256Gcm::open(string $key, string $sealed, string $aad = ''): string` | the plaintext |
| `Kcore::fipsMode(): int` | `0` in this (default) build of kcore |
| `Kcore::lastIndicator(): int` | approved-service indicator of the last kcore call; always `-1` in the default build |
| `Kcore::moduleInfo(): string` | which code performs the cryptography, e.g. `kcore native: mlkem-native 1.2.0 (0ba906cb), mldsa-native 2.1.0 (c9999d77), AES-256-GCM OpenSSL 3.5.9 libcrypto (default provider)` |
| `Kcore::version(): string` | the bundled kcore `0.5.0`, which is also this package's version (`Kcore::VERSION`) |
| `Kcore::abiVersion(): int` | the loaded library's ABI version, `1` |
| `Kcore::libraryPath(): string` | the library file that was loaded |

A sealed message is the ML-KEM ciphertext, then a random 12-byte IV, the AES-256-GCM ciphertext and the 16-byte tag. The 32-byte ML-KEM shared secret is the AES-256 key, and `$aad` is authenticated, not encrypted: use it to bind context such as a message type or a recipient. Every message is encrypted under a fresh shared secret.

**AES-256-GCM key-usage limit.** `Aes256Gcm::seal` uses a random 96-bit IV, so NIST SP 800-38D (section 8.3) limits one key to at most 2^32 seal calls. kcore keeps no count: the caller must, and must change the key before the limit. `MlKem1024::seal` and `MlKem768::seal` are not affected.

Limits: plaintext, sealed input and `$aad` up to 1 GiB each.

### Errors

Every error is a `WishKnish\Kcore\Exception\KcoreException` (a `RuntimeException`); nothing returns `null` or `false` for failure, except `verify`, which answers `false`.

| exception | when |
|---|---|
| `BadArgumentException` | refused before kcore is called: a key, seed or input of the wrong length, a sealed input shorter than its overhead (1596, 1116 or 28 bytes), a context over 255 bytes, a size out of range, an unknown parameter set |
| `RejectedException` | kcore refused the call: a sealed message or AES-256-GCM input that does not open with this key and `$aad` (tampered, truncated or for another key), or a failure of the random generator; no plaintext is released |
| `UnavailableException` | the library could not be loaded: no `ext-ffi`, FFI disabled by `ffi.enable`, no library for this platform, a library without every kcore 0.5.0 function, or an ABI other than 1 |

### Seeded and deterministic calls

`Advanced` exposes the seeded calls for known-answer tests, interoperability and the KnishIO ledger SDKs: `mlkemKeypair(int $set, string $seed)`, `mlkemEncaps(int $set, string $publicKey, string $coins)` (returns `['cipherText' => …, 'sharedSecret' => …]`), `mlkemDecaps(int $set, string $cipherText, string $secretKey)`, `mldsa87Keypair(string $seed)`, `mldsa87Sign(string $secretKey, string $message, string $rnd, string $context = '')`, `chainsHex(string $chunks, array $counts)`, `wotsAddress(string $key)` and `wotsAddressV2(string $key)`. `$set` is `1024` or `768`.

**Warning:** with these calls the caller supplies the seeds, coins and signing randomness. Reused coins against one public key repeat the ciphertext and the shared secret; a predictable seed gives a predictable key. Use `MlKem1024`, `MlKem768` and `MlDsa87` unless you need exactly these bytes.

## Building and testing from source

```sh
composer install
bash scripts/fetch-kcore.sh --write     # sha256-pinned kcore release packages -> kcore/<target>/, licences -> kcore/
vendor/bin/phpunit
vendor/bin/phpstan analyse
bash scripts/check-version.sh
```

`scripts/fetch-kcore.sh --from-dir <dir>` takes the kcore packages from a local directory instead (for a kcore version that is not published yet); it still checks every file against the package's `SHAKE256SUMS`, and leaves `UNPINNED` markers that make `scripts/check-version.sh` fail until the libraries are fetched from the pinned release.

## License

GPL-3.0-or-later (`LICENSE`); see `NOTICE`. The bundled libraries also contain mlkem-native, mldsa-native and OpenSSL 3.5.9 libcrypto (statically linked, AES-256-GCM); their licence texts ship as `kcore/LICENSE-mlkem-native`, `kcore/LICENSE-mldsa-native` and `kcore/LICENSE-openssl.txt`, with kcore's own `kcore/NOTICE`, all copied from the kcore release packages.
