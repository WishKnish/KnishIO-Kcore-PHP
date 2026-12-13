<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Internal\Library;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\KeyPair;
use WishKnish\Kcore\MlKem768;

/**
 * T6: what the loaded library reports about itself, and where it was loaded from.
 */
final class IntrospectionTest extends TestCase {

  public function testVersionAbiAndBuild (): void {
    $this->assertSame( '0.5.0', Kcore::version() );
    $this->assertSame( Kcore::VERSION, Kcore::version() );
    $this->assertSame( 1, Kcore::abiVersion() );
    if ( getenv( 'KNISHIO_KCORE_TEST_FIPS' ) === '1' ) {
      $this->assertSame( 1, Kcore::fipsMode() );
      $this->assertStringContainsString( 'OpenSSL FIPS Provider', Kcore::moduleInfo() );
      return;
    }
    $this->assertSame( 0, Kcore::fipsMode() );
    MlKem768::generate();
    $this->assertSame( -1, Kcore::lastIndicator() );
    $this->assertStringContainsString( 'mlkem-native', Kcore::moduleInfo() );
    $this->assertStringContainsString( 'mldsa-native', Kcore::moduleInfo() );
  }

  /**
   * The bundled library of this platform is the one loaded. KCORE_EXPECT_TARGET (set by the
   * platform workflow) pins which target detection must pick.
   */
  public function testBundledLibraryOfThisPlatformLoads (): void {
    $override = getenv( 'KNISHIO_KCORE_LIB' );
    if ( $override !== false && $override !== '' ) {
      $this->assertSame( $override, Kcore::libraryPath() );
      return;
    }
    $target = Library::target();
    $expected = getenv( 'KCORE_EXPECT_TARGET' );
    if ( $expected !== false && $expected !== '' ) {
      $this->assertSame( $expected, $target );
    }
    $this->assertNotNull( $target );
    $name = match ( true ) {
      str_starts_with( $target, 'windows' ) => 'kcore.dll',
      str_starts_with( $target, 'darwin' ) => 'libkcore.dylib',
      default => 'libkcore.so',
    };
    $path = str_replace( '\\', '/', Kcore::libraryPath() );
    $this->assertStringEndsWith( "/kcore/{$target}/{$name}", $path );
    $this->assertFileExists( Kcore::libraryPath() );
  }

  public function testKeyPairHidesTheSecretKeyFromDumps (): void {
    $pair = new KeyPair( 'public', 'very-secret' );
    $this->assertStringNotContainsString( 'very-secret', print_r( $pair, true ) );
    $this->assertSame( 'very-secret', $pair->secretKey );
  }
}
