<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore;

use FFI;
use WishKnish\Kcore\Exception\BadArgumentException;
use WishKnish\Kcore\Exception\RejectedException;
use WishKnish\Kcore\Exception\UnavailableException;
use WishKnish\Kcore\Internal\Args;
use WishKnish\Kcore\Internal\Library;

/**
 * Random bytes, SHAKE-256 and introspection of the loaded Knish.IO Crypto Core (kcore).
 *
 * Every method loads the bundled kcore library on first use and throws UnavailableException when
 * it cannot be loaded.
 */
final class Kcore {

  /** The kcore version this package bundles; the package version equals it. */
  public const VERSION = '0.5.0';

  /**
   * $n bytes (1..1048576) from the operating system's generator, read inside kcore.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function random ( int $n ): string {
    $ffi = Library::ffi();
    Args::range( $n, 1, Args::OUTPUT_MAX, 'n' );
    $out = Library::buffer( $n );
    Args::ok( $ffi->kcore_random( $out, $n ), 'kcore_random' );
    return Library::read( $out, $n );
  }

  /**
   * SHAKE-256 (FIPS 202) of $data, $outLen bytes (1..1048576).
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function shake256 ( string $data, int $outLen ): string {
    $ffi = Library::ffi();
    Args::range( $outLen, 1, Args::OUTPUT_MAX, 'outLen' );
    $in = Library::bytes( $data );
    $out = Library::buffer( $outLen );
    Args::ok( $ffi->kcore_shake256( $in, strlen( $data ), $out, $outLen ), 'kcore_shake256' );
    return Library::read( $out, $outLen );
  }

  /**
   * 0 in the default build (kcore's own mlkem-native and mldsa-native code), 1 in the FIPS build,
   * -1 when the FIPS build could not load its provider.
   *
   * @throws UnavailableException
   */
  public static function fipsMode (): int {
    return Library::ffi()->kcore_fips_mode();
  }

  /**
   * The approved-service indicator of the last kcore call: 1 approved, 0 not approved, -1 when the
   * call made no module operation (always -1 in the default build).
   *
   * @throws UnavailableException
   */
  public static function lastIndicator (): int {
    return Library::ffi()->kcore_last_indicator();
  }

  /**
   * Which library performs the cryptography (name, version, build).
   *
   * @throws RejectedException|UnavailableException
   */
  public static function moduleInfo (): string {
    $ffi = Library::ffi();
    $out = $ffi->new( 'char[256]' );
    Args::ok( $ffi->kcore_module_info( $out, 256 ), 'kcore_module_info' );
    return FFI::string( $out );
  }

  /**
   * The kcore version this package bundles ("0.5.0").
   *
   * @throws UnavailableException
   */
  public static function version (): string {
    Library::ffi();
    return self::VERSION;
  }

  /**
   * The loaded library's ABI version (1).
   *
   * @throws UnavailableException
   */
  public static function abiVersion (): int {
    return Library::ffi()->kcore_abi_version();
  }

  /**
   * Path of the loaded kcore library file.
   *
   * @throws UnavailableException
   */
  public static function libraryPath (): string {
    return Library::path();
  }
}
