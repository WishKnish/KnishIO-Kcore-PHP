<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Aes256Gcm;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem768;
use WishKnish\Kcore\MlKem1024;

/**
 * FIPS build verification: run with KNISHIO_KCORE_TEST_FIPS=1 and
 * KNISHIO_KCORE_LIB=/path/to/libkcore-fips.so.1.
 */
final class FipsTest extends TestCase {

  public function testFipsProviderModeAndApprovedIndicators (): void {
    if ( getenv( 'KNISHIO_KCORE_TEST_FIPS' ) !== '1' ) {
      $this->markTestSkipped( 'set KNISHIO_KCORE_TEST_FIPS=1 with KNISHIO_KCORE_LIB=libkcore-fips.so.1' );
    }

    $this->assertSame( 1, Kcore::abiVersion() );
    $this->assertSame( 1, Kcore::fipsMode() );
    $this->assertStringContainsString( 'OpenSSL FIPS Provider', Kcore::moduleInfo() );

    $key = Kcore::random( 32 );
    $this->assertSame( 1, Kcore::lastIndicator() );
    Kcore::shake256( 'fips-check', 32 );
    $this->assertSame( 1, Kcore::lastIndicator() );

    $aesBox = Aes256Gcm::seal( $key, 'secret-at-rest', 'aad' );
    $this->assertSame( 1, Kcore::lastIndicator() );
    $this->assertSame( 'secret-at-rest', Aes256Gcm::open( $key, $aesBox, 'aad' ) );
    $this->assertSame( 1, Kcore::lastIndicator() );

    $k1024 = MlKem1024::generate();
    $this->assertSame( 1, Kcore::lastIndicator() );
    $box1024 = MlKem1024::seal( $k1024->publicKey, 'pq-payload', 'ctx' );
    $this->assertSame( 1, Kcore::lastIndicator() );
    $this->assertSame( 'pq-payload', MlKem1024::open( $k1024->secretKey, $box1024, 'ctx' ) );
    $this->assertSame( 1, Kcore::lastIndicator() );

    $k768 = MlKem768::generate();
    $this->assertSame( 1, Kcore::lastIndicator() );
    $box768 = MlKem768::seal( $k768->publicKey, 'pq-768', 'ctx' );
    $this->assertSame( 1, Kcore::lastIndicator() );
    $this->assertSame( 'pq-768', MlKem768::open( $k768->secretKey, $box768, 'ctx' ) );
    $this->assertSame( 1, Kcore::lastIndicator() );

    $dsa = MlDsa87::generate();
    $this->assertSame( 1, Kcore::lastIndicator() );
    $sig = MlDsa87::sign( $dsa->secretKey, 'record', 'doc-v1' );
    $this->assertSame( 1, Kcore::lastIndicator() );
    $this->assertTrue( MlDsa87::verify( $dsa->publicKey, 'record', $sig, 'doc-v1' ) );
    $this->assertSame( 1, Kcore::lastIndicator() );
  }
}
