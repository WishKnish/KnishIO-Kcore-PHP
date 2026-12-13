<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Advanced;
use WishKnish\Kcore\Aes256Gcm;
use WishKnish\Kcore\Exception\RejectedException;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;
use WishKnish\Kcore\MlKem768;
use WishKnish\Kcore\Tests\Support\Vectors;

/**
 * T1: every case of the shared known-answer master, produced by an independent implementation
 * (@noble/post-quantum, @noble/hashes and node:crypto), never by kcore.
 */
final class KnownAnswerTest extends TestCase {

  public function testMasterHasEveryCase (): void {
    $counts = [];
    foreach ( [ 'shake256', 'mlkemKeypair', 'mlkemOpen', 'aesOpen', 'mldsaKeypair', 'mldsaVerify' ] as $section ) {
      $counts[ $section ] = count( Vectors::section( $section ) );
    }
    $this->assertSame( [ 'shake256' => 8, 'mlkemKeypair' => 8, 'mlkemOpen' => 20, 'aesOpen' => 12, 'mldsaKeypair' => 4, 'mldsaVerify' => 14 ], $counts );
  }

  /** @return array<string, array{array<string, mixed>}> */
  public static function shake256Cases (): array {
    return Vectors::cases( 'shake256' );
  }

  /** @param array<string, mixed> $c */
  #[DataProvider( 'shake256Cases' )]
  public function testShake256 ( array $c ): void {
    $this->assertSame( $c[ 'out' ], bin2hex( Kcore::shake256( hex2bin( $c[ 'in' ] ), $c[ 'outLen' ] ) ) );
  }

  /** @return array<string, array{array<string, mixed>}> */
  public static function mlkemKeypairCases (): array {
    return Vectors::cases( 'mlkemKeypair' );
  }

  /** @param array<string, mixed> $c */
  #[DataProvider( 'mlkemKeypairCases' )]
  public function testMlKemKeypairFromSeed ( array $c ): void {
    $pair = Advanced::mlkemKeypair( $c[ 'set' ], hex2bin( $c[ 'seed' ] ) );
    $this->assertSame( $c[ 'publicKey' ], bin2hex( $pair->publicKey ) );
    $this->assertSame( $c[ 'secretKey' ], bin2hex( $pair->secretKey ) );
  }

  /** @return array<string, array{array<string, mixed>}> */
  public static function mlkemOpenCases (): array {
    return Vectors::cases( 'mlkemOpen' );
  }

  /** @param array<string, mixed> $c */
  #[DataProvider( 'mlkemOpenCases' )]
  public function testMlKemOpen ( array $c ): void {
    $kem = $c[ 'set' ] === 1024 ? MlKem1024::class : MlKem768::class;
    if ( !$c[ 'valid' ] ) {
      $this->expectException( RejectedException::class );
    }
    $plaintext = $kem::open( hex2bin( $c[ 'secretKey' ] ), hex2bin( $c[ 'sealed' ] ), hex2bin( $c[ 'aad' ] ) );
    $this->assertSame( $c[ 'plaintext' ], bin2hex( $plaintext ) );
  }

  /** @return array<string, array{array<string, mixed>}> */
  public static function aesOpenCases (): array {
    return Vectors::cases( 'aesOpen' );
  }

  /** @param array<string, mixed> $c */
  #[DataProvider( 'aesOpenCases' )]
  public function testAesOpen ( array $c ): void {
    if ( !$c[ 'valid' ] ) {
      $this->expectException( RejectedException::class );
    }
    $plaintext = Aes256Gcm::open( hex2bin( $c[ 'key' ] ), hex2bin( $c[ 'sealed' ] ), hex2bin( $c[ 'aad' ] ) );
    $this->assertSame( $c[ 'plaintext' ], bin2hex( $plaintext ) );
  }

  /** @return array<string, array{array<string, mixed>}> */
  public static function mldsaKeypairCases (): array {
    return Vectors::cases( 'mldsaKeypair' );
  }

  /** @param array<string, mixed> $c */
  #[DataProvider( 'mldsaKeypairCases' )]
  public function testMlDsaKeypairFromSeed ( array $c ): void {
    $pair = Advanced::mldsa87Keypair( hex2bin( $c[ 'seed' ] ) );
    $this->assertSame( $c[ 'publicKey' ], bin2hex( $pair->publicKey ) );
    $this->assertSame( $c[ 'secretKey' ], bin2hex( $pair->secretKey ) );
  }

  /** @return array<string, array{array<string, mixed>}> */
  public static function mldsaVerifyCases (): array {
    return Vectors::cases( 'mldsaVerify' );
  }

  /** @param array<string, mixed> $c */
  #[DataProvider( 'mldsaVerifyCases' )]
  public function testMlDsaVerify ( array $c ): void {
    $this->assertSame( $c[ 'valid' ], MlDsa87::verify( hex2bin( $c[ 'publicKey' ] ), hex2bin( $c[ 'message' ] ), hex2bin( $c[ 'signature' ] ), hex2bin( $c[ 'context' ] ) ) );
  }
}
