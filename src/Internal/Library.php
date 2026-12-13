<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Internal;

use FFI;
use FFI\CData;
use Throwable;
use WishKnish\Kcore\Exception\UnavailableException;

/**
 * Loads the bundled kcore shared library through ext-ffi and owns the byte buffers passed to it.
 *
 * The package carries one library per platform under kcore/<target>/. KNISHIO_KCORE_LIB, read on
 * first use, names a library file to load instead. A missing ext-ffi, an FFI setting that forbids
 * FFI::cdef, a missing file, a library without every kcore 0.5.0 symbol or an ABI other than 1 make
 * every call throw UnavailableException; nothing falls back to another implementation.
 *
 * @internal
 */
final class Library {

  public const ABI_VERSION = 1;

  /** The 28 functions of kcore 0.5.0 (include/kcore.h). FFI resolves every one at load. */
  private const CDEF = <<<'C'
int kcore_abi_version(void);
int kcore_shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);
int kcore_chains_hex(char *chunks, const int *counts, size_t n, int ways);
int kcore_wots_address(const char *key_hex2048, char *address_hex64);
int kcore_wots_address_v2(const char *key_hex8192, char *address_hex64);
int kcore_mlkem1024_keypair(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
int kcore_mlkem1024_encaps(const uint8_t *pk, const uint8_t *coins, uint8_t *ct, uint8_t *ss);
int kcore_mlkem1024_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss);
int kcore_mlkem768_keypair(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
int kcore_mlkem768_encaps(const uint8_t *pk, const uint8_t *coins, uint8_t *ct, uint8_t *ss);
int kcore_mlkem768_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss);
int kcore_mldsa87_keypair(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
int kcore_mldsa87_sign(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen, const uint8_t *rnd, uint8_t *sig);
int kcore_mldsa87_verify(const uint8_t *pk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sig);
int kcore_fips_mode(void);
int kcore_last_indicator(void);
int kcore_module_info(char *out, size_t cap);
int kcore_random(uint8_t *out, size_t len);
int kcore_aes256gcm_seal(const uint8_t *key, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen, uint8_t *out);
int kcore_aes256gcm_open(const uint8_t *key, const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *pt);
int kcore_mlkem1024_generate(uint8_t *pk, uint8_t *sk);
int kcore_mlkem768_generate(uint8_t *pk, uint8_t *sk);
int kcore_mldsa87_generate(uint8_t *pk, uint8_t *sk);
int kcore_mlkem1024_seal(const uint8_t *pk, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen, uint8_t *out);
int kcore_mlkem1024_open(const uint8_t *sk, const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *pt);
int kcore_mlkem768_seal(const uint8_t *pk, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen, uint8_t *out);
int kcore_mlkem768_open(const uint8_t *sk, const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *pt);
int kcore_mldsa87_sign_hedged(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen, uint8_t *sig);
C;

  private const NAMES = [ 'linux' => 'libkcore.so', 'darwin' => 'libkcore.dylib', 'windows' => 'kcore.dll' ];

  private static ?FFI $ffi = null;
  private static ?string $path = null;
  private static ?string $failure = null;

  /**
   * The loaded library.
   *
   * @throws UnavailableException when it cannot be loaded (the reason is cached and rethrown)
   */
  public static function ffi (): FFI {
    if ( self::$ffi !== null ) {
      return self::$ffi;
    }
    if ( self::$failure === null ) {
      $loaded = self::load();
      if ( $loaded instanceof FFI ) {
        return self::$ffi = $loaded;
      }
      self::$failure = $loaded;
    }
    throw new UnavailableException( 'kcore unavailable: ' . self::$failure . ' (' . ( self::$path ?? 'no path' ) . ')' );
  }

  /**
   * Path of the loaded library file.
   *
   * @throws UnavailableException
   */
  public static function path (): string {
    self::ffi();
    return self::$path;
  }

  /**
   * The bundled library's target for this platform (linux-x64-gnu, linux-arm64-musl,
   * darwin-universal, windows-x64, ...), or null when the package carries none for it.
   */
  public static function target (): ?string {
    $machine = strtolower( php_uname( 'm' ) );
    $arch = match ( true ) {
      in_array( $machine, [ 'x86_64', 'amd64' ], true ) => 'x64',
      in_array( $machine, [ 'aarch64', 'arm64' ], true ) => 'arm64',
      default => null,
    };
    return match ( PHP_OS_FAMILY ) {
      'Linux' => $arch === null ? null : 'linux-' . $arch . '-' . ( glob( '/lib/ld-musl-*' ) ? 'musl' : 'gnu' ),
      'Darwin' => 'darwin-universal',
      'Windows' => $arch === 'x64' ? 'windows-x64' : null,
      default => null,
    };
  }

  /**
   * Forgets the load result so the next call re-reads KNISHIO_KCORE_LIB.
   *
   * @internal tests only
   */
  public static function reset (): void {
    self::$ffi = self::$path = self::$failure = null;
  }

  /**
   * A uint8_t array holding $data (at least one element, so an empty input is still a valid pointer).
   */
  public static function bytes ( string $data ): CData {
    $len = strlen( $data );
    $buf = self::ffi()->new( 'uint8_t[' . max( $len, 1 ) . ']' );
    if ( $len > 0 ) {
      FFI::memcpy( $buf, $data, $len );
    }
    return $buf;
  }

  /**
   * A zeroed uint8_t array of $len (at least one) elements.
   */
  public static function buffer ( int $len ): CData {
    return self::ffi()->new( 'uint8_t[' . max( $len, 1 ) . ']' );
  }

  /**
   * The first $len bytes of $buf as a string.
   */
  public static function read ( CData $buf, int $len ): string {
    return $len > 0 ? FFI::string( $buf, $len ) : '';
  }

  /**
   * Overwrites the first $len bytes of a buffer that held secret material.
   */
  public static function wipe ( CData $buf, int $len ): void {
    if ( $len > 0 ) {
      FFI::memset( $buf, 0, $len );
    }
  }

  /**
   * Opens the library; returns it, or the reason it could not be opened.
   */
  private static function load (): FFI|string {
    $override = getenv( 'KNISHIO_KCORE_LIB' );
    if ( $override !== false && $override !== '' ) {
      self::$path = $override;
    }
    else {
      $target = self::target();
      if ( $target === null ) {
        return 'no kcore target for ' . PHP_OS_FAMILY . '/' . php_uname( 'm' );
      }
      $os = substr( $target, 0, (int) strpos( $target, '-' ) );
      self::$path = dirname( __DIR__, 2 ) . "/kcore/{$target}/" . self::NAMES[ $os ];
    }
    if ( !extension_loaded( 'ffi' ) ) {
      return 'ext-ffi is not loaded';
    }
    if ( !is_file( self::$path ) ) {
      return 'library file not found';
    }
    try {
      $ffi = FFI::cdef( self::CDEF, self::$path );
      $abi = $ffi->kcore_abi_version();
    }
    catch ( Throwable $e ) {
      return 'FFI::cdef failed: ' . $e->getMessage();
    }
    if ( $abi !== self::ABI_VERSION ) {
      return "ABI version {$abi}, expected " . self::ABI_VERSION;
    }
    return $ffi;
  }
}
