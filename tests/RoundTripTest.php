<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Advanced;
use WishKnish\Kcore\Aes256Gcm;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;
use WishKnish\Kcore\MlKem768;

/**
 * T2: round trips through the binding, with the documented lengths, empty inputs and 1 MiB.
 */
final class RoundTripTest extends TestCase {

  /** @return array<string, array{class-string<MlKem1024|MlKem768>, int}> */
  public static function kems (): array {
    return [ 'ML-KEM-1024' => [ MlKem1024::class, 1024 ], 'ML-KEM-768' => [ MlKem768::class, 768 ] ];
  }

  /** @param class-string<MlKem1024|MlKem768> $kem */
  #[DataProvider( 'kems' )]
  public function testMlKemSealOpen ( string $kem, int $set ): void {
    $pair = $kem::generate();
    $this->assertSame( $kem::PUBLIC_KEY_BYTES, strlen( $pair->publicKey ) );
    $this->assertSame( $kem::SECRET_KEY_BYTES, strlen( $pair->secretKey ) );
    $this->assertSame( $set === 1024 ? 1596 : 1116, $kem::SEAL_OVERHEAD );
    foreach ( [ '', 'kcore-matrix' ] as $aad ) {
      foreach ( [ '', 'hello, post-quantum world', str_repeat( "\x5a", 1048576 ) ] as $plaintext ) {
        $sealed = $kem::seal( $pair->publicKey, $plaintext, $aad );
        $this->assertSame( strlen( $plaintext ) + $kem::SEAL_OVERHEAD, strlen( $sealed ) );
        $this->assertSame( $plaintext, $kem::open( $pair->secretKey, $sealed, $aad ) );
      }
    }
  }

  /**
   * The sealed format is KEM ciphertext || AES-256-GCM(shared secret) output: a message assembled
   * from Advanced::mlkemEncaps and Aes256Gcm::seal opens with MlKem*::open.
   *
   * @param class-string<MlKem1024|MlKem768> $kem
   */
  #[DataProvider( 'kems' )]
  public function testSealedFormatIsKemCiphertextThenAesGcm ( string $kem, int $set ): void {
    $pair = $kem::generate();
    $enc = Advanced::mlkemEncaps( $set, $pair->publicKey, Kcore::random( 32 ) );
    $this->assertSame( $enc[ 'sharedSecret' ], Advanced::mlkemDecaps( $set, $enc[ 'cipherText' ], $pair->secretKey ) );
    $sealed = $enc[ 'cipherText' ] . Aes256Gcm::seal( $enc[ 'sharedSecret' ], 'assembled by hand', 'aad' );
    $this->assertSame( 'assembled by hand', $kem::open( $pair->secretKey, $sealed, 'aad' ) );
  }

  public function testMlDsaSignVerify (): void {
    $pair = MlDsa87::generate();
    $this->assertSame( MlDsa87::PUBLIC_KEY_BYTES, strlen( $pair->publicKey ) );
    $this->assertSame( MlDsa87::SECRET_KEY_BYTES, strlen( $pair->secretKey ) );
    foreach ( [ '', 'kcore-matrix', str_repeat( 'c', 255 ) ] as $context ) {
      foreach ( [ '', 'message', str_repeat( "\x00", 1048576 ) ] as $message ) {
        $signature = MlDsa87::sign( $pair->secretKey, $message, $context );
        $this->assertSame( MlDsa87::SIGNATURE_BYTES, strlen( $signature ) );
        $this->assertTrue( MlDsa87::verify( $pair->publicKey, $message, $signature, $context ) );
      }
    }
  }

  public function testDeterministicSigningWithZeroRnd (): void {
    $pair = Advanced::mldsa87Keypair( str_repeat( "\x07", 32 ) );
    $a = Advanced::mldsa87Sign( $pair->secretKey, 'message', str_repeat( "\x00", 32 ), 'ctx' );
    $this->assertSame( $a, Advanced::mldsa87Sign( $pair->secretKey, 'message', str_repeat( "\x00", 32 ), 'ctx' ) );
    $this->assertTrue( MlDsa87::verify( $pair->publicKey, 'message', $a, 'ctx' ) );
    $this->assertFalse( MlDsa87::verify( $pair->publicKey, 'message', $a ) );
  }

  public function testAesSealOpen (): void {
    $key = Kcore::random( 32 );
    foreach ( [ '', 'aad' ] as $aad ) {
      foreach ( [ '', 'x', str_repeat( "\xff", 1048576 ) ] as $plaintext ) {
        $sealed = Aes256Gcm::seal( $key, $plaintext, $aad );
        $this->assertSame( strlen( $plaintext ) + Aes256Gcm::SEAL_OVERHEAD, strlen( $sealed ) );
        $this->assertSame( $plaintext, Aes256Gcm::open( $key, $sealed, $aad ) );
      }
    }
  }

  public function testRandomAndShakeLengths (): void {
    foreach ( [ 1, 32, 1048576 ] as $n ) {
      $this->assertSame( $n, strlen( Kcore::random( $n ) ) );
      $this->assertSame( $n, strlen( Kcore::shake256( 'abc', $n ) ) );
    }
    // FIPS 202 SHAKE256("abc"), first 32 bytes.
    $this->assertSame( '483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739', bin2hex( Kcore::shake256( 'abc', 32 ) ) );
  }

  /** WOTS+ chains: count i applies hex(SHAKE256(chunk, 64 bytes)) i times. */
  public function testChainsHexMatchesShake (): void {
    $chunks = bin2hex( Kcore::shake256( 'kcore-wheel-check', 64 * 16 ) );
    $expected = '';
    foreach ( str_split( $chunks, 128 ) as $i => $chunk ) {
      for ( $round = 0; $round < $i; $round++ ) {
        $chunk = bin2hex( Kcore::shake256( $chunk, 64 ) );
      }
      $expected .= $chunk;
    }
    $this->assertSame( $expected, Advanced::chainsHex( $chunks, range( 0, 15 ) ) );
  }

  public function testWotsAddresses (): void {
    $v1 = bin2hex( Kcore::shake256( 'wots-v1', 1024 ) );
    $v2 = bin2hex( Kcore::shake256( 'wots-v2', 4096 ) );
    $a1 = Advanced::wotsAddress( $v1 );
    $a2 = Advanced::wotsAddressV2( $v2 );
    $this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/D', $a1 );
    $this->assertMatchesRegularExpression( '/^[0-9a-f]{64}$/D', $a2 );
    $this->assertSame( $a1, Advanced::wotsAddress( $v1 ) );
    $this->assertNotSame( $a1, Advanced::wotsAddress( bin2hex( Kcore::shake256( 'wots-v1x', 1024 ) ) ) );
  }
}
