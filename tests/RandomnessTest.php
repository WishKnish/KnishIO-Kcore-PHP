<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Aes256Gcm;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;
use WishKnish\Kcore\MlKem768;

/**
 * T5: randomness comes from inside kcore on every call: identical inputs give different outputs.
 */
final class RandomnessTest extends TestCase {

  public function testRandomDiffers (): void {
    $this->assertNotSame( Kcore::random( 32 ), Kcore::random( 32 ) );
  }

  public function testSealsDiffer (): void {
    foreach ( [ MlKem1024::class, MlKem768::class ] as $kem ) {
      $pair = $kem::generate();
      $a = $kem::seal( $pair->publicKey, 'same', 'aad' );
      $b = $kem::seal( $pair->publicKey, 'same', 'aad' );
      $this->assertNotSame( $a, $b, $kem );
      $this->assertSame( 'same', $kem::open( $pair->secretKey, $b, 'aad' ) );
      $this->assertNotSame( $pair->publicKey, $kem::generate()->publicKey, $kem );
    }
    $key = Kcore::random( 32 );
    $this->assertNotSame( Aes256Gcm::seal( $key, 'same' ), Aes256Gcm::seal( $key, 'same' ) );
  }

  public function testHedgedSignaturesDiffer (): void {
    $pair = MlDsa87::generate();
    $a = MlDsa87::sign( $pair->secretKey, 'same' );
    $b = MlDsa87::sign( $pair->secretKey, 'same' );
    $this->assertNotSame( $a, $b );
    $this->assertTrue( MlDsa87::verify( $pair->publicKey, 'same', $a ) );
    $this->assertTrue( MlDsa87::verify( $pair->publicKey, 'same', $b ) );
    $this->assertNotSame( $pair->publicKey, MlDsa87::generate()->publicKey );
  }
}
