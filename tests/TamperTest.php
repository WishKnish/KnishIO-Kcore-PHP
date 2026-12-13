<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Aes256Gcm;
use WishKnish\Kcore\Exception\RejectedException;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;
use WishKnish\Kcore\MlKem768;

/**
 * T3: one flipped bit in each part of a sealed message, a changed aad and a truncated message are
 * Rejected; a changed message fails verification.
 */
final class TamperTest extends TestCase {

  private static function flip ( string $s, int $offset ): string {
    $s[ $offset ] = chr( ord( $s[ $offset ] ) ^ 0x01 );
    return $s;
  }

  /**
   * @param callable(): mixed $call
   */
  private function assertRejected ( callable $call, string $what ): void {
    try {
      $call();
      $this->fail( "{$what}: no RejectedException" );
    }
    catch ( RejectedException ) {
      $this->addToAssertionCount( 1 );
    }
  }

  /** @return array<string, array{class-string<MlKem1024|MlKem768>, int}> */
  public static function kems (): array {
    return [ 'ML-KEM-1024' => [ MlKem1024::class, 1568 ], 'ML-KEM-768' => [ MlKem768::class, 1088 ] ];
  }

  /** @param class-string<MlKem1024|MlKem768> $kem */
  #[DataProvider( 'kems' )]
  public function testSealedMessageTamper ( string $kem, int $ctLen ): void {
    $pair = $kem::generate();
    $sealed = $kem::seal( $pair->publicKey, 'attack at dawn', 'aad' );
    $this->assertSame( 'attack at dawn', $kem::open( $pair->secretKey, $sealed, 'aad' ) );
    $parts = [ 'KEM ciphertext' => 0, 'IV' => $ctLen, 'body' => $ctLen + 12, 'tag' => strlen( $sealed ) - 1 ];
    foreach ( $parts as $part => $offset ) {
      $this->assertRejected( fn () => $kem::open( $pair->secretKey, self::flip( $sealed, $offset ), 'aad' ), $part );
    }
    $this->assertRejected( fn () => $kem::open( $pair->secretKey, $sealed, 'aaD' ), 'changed aad' );
    $this->assertRejected( fn () => $kem::open( $pair->secretKey, $sealed ), 'missing aad' );
    $this->assertRejected( fn () => $kem::open( $pair->secretKey, substr( $sealed, 0, -1 ), 'aad' ), 'truncated' );
    $this->assertRejected( fn () => $kem::open( $kem::generate()->secretKey, $sealed, 'aad' ), 'other key' );
  }

  public function testAesTamper (): void {
    $key = Kcore::random( 32 );
    $sealed = Aes256Gcm::seal( $key, 'attack at dawn', 'aad' );
    foreach ( [ 'IV' => 0, 'body' => 12, 'tag' => strlen( $sealed ) - 1 ] as $part => $offset ) {
      $this->assertRejected( fn () => Aes256Gcm::open( $key, self::flip( $sealed, $offset ), 'aad' ), $part );
    }
    $this->assertRejected( fn () => Aes256Gcm::open( $key, $sealed, 'aaD' ), 'changed aad' );
    $this->assertRejected( fn () => Aes256Gcm::open( $key, substr( $sealed, 0, -1 ), 'aad' ), 'truncated' );
    $this->assertRejected( fn () => Aes256Gcm::open( self::flip( $key, 0 ), $sealed, 'aad' ), 'other key' );
  }

  public function testChangedMessageFailsVerification (): void {
    $pair = MlDsa87::generate();
    $signature = MlDsa87::sign( $pair->secretKey, 'message', 'ctx' );
    $this->assertTrue( MlDsa87::verify( $pair->publicKey, 'message', $signature, 'ctx' ) );
    $this->assertFalse( MlDsa87::verify( $pair->publicKey, 'messagf', $signature, 'ctx' ) );
    $this->assertFalse( MlDsa87::verify( $pair->publicKey, 'message', $signature, 'ctX' ) );
    $this->assertFalse( MlDsa87::verify( $pair->publicKey, 'message', self::flip( $signature, 100 ), 'ctx' ) );
    $this->assertFalse( MlDsa87::verify( MlDsa87::generate()->publicKey, 'message', $signature, 'ctx' ) );
  }
}
