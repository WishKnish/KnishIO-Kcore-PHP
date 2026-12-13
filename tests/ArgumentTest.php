<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Advanced;
use WishKnish\Kcore\Aes256Gcm;
use WishKnish\Kcore\Exception\BadArgumentException;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;
use WishKnish\Kcore\MlKem768;

/**
 * T4: arguments the binding refuses before calling kcore (BadArgumentException), and the inputs
 * verify answers false for instead of throwing.
 */
final class ArgumentTest extends TestCase {

  /**
   * @param array<string, callable(): mixed> $calls
   */
  private function assertBadArgument ( array $calls ): void {
    foreach ( $calls as $what => $call ) {
      try {
        $call();
        $this->fail( "{$what}: no BadArgumentException" );
      }
      catch ( BadArgumentException ) {
        $this->addToAssertionCount( 1 );
      }
    }
  }

  public function testRandomAndShakeRanges (): void {
    $this->assertBadArgument( [
      'random(0)' => fn () => Kcore::random( 0 ),
      'random(1048577)' => fn () => Kcore::random( 1048577 ),
      'random(-1)' => fn () => Kcore::random( -1 ),
      'shake256 outLen 0' => fn () => Kcore::shake256( 'x', 0 ),
      'shake256 outLen 1048577' => fn () => Kcore::shake256( 'x', 1048577 ),
    ] );
  }

  public function testMlKemLengths (): void {
    $k1024 = MlKem1024::generate();
    $k768 = MlKem768::generate();
    $this->assertBadArgument( [
      '1024 seal with a 768 public key' => fn () => MlKem1024::seal( $k768->publicKey, 'x' ),
      '768 seal with a 1024 public key' => fn () => MlKem768::seal( $k1024->publicKey, 'x' ),
      '1024 seal with a short public key' => fn () => MlKem1024::seal( substr( $k1024->publicKey, 1 ), 'x' ),
      '1024 open with a 768 secret key' => fn () => MlKem1024::open( $k768->secretKey, str_repeat( "\0", 2000 ) ),
      '768 open with a long secret key' => fn () => MlKem768::open( $k768->secretKey . "\0", str_repeat( "\0", 2000 ) ),
      '1024 open shorter than 1596' => fn () => MlKem1024::open( $k1024->secretKey, str_repeat( "\0", 1595 ) ),
      '768 open shorter than 1116' => fn () => MlKem768::open( $k768->secretKey, str_repeat( "\0", 1115 ) ),
      '1024 open of nothing' => fn () => MlKem1024::open( $k1024->secretKey, '' ),
    ] );
  }

  public function testAesLengths (): void {
    $key = Kcore::random( 32 );
    $this->assertBadArgument( [
      'seal with a 31-byte key' => fn () => Aes256Gcm::seal( substr( $key, 1 ), 'x' ),
      'seal with a 33-byte key' => fn () => Aes256Gcm::seal( $key . "\0", 'x' ),
      'open with a 16-byte key' => fn () => Aes256Gcm::open( substr( $key, 16 ), str_repeat( "\0", 28 ) ),
      'open shorter than 28' => fn () => Aes256Gcm::open( $key, str_repeat( "\0", 27 ) ),
    ] );
  }

  public function testMlDsaArguments (): void {
    $pair = MlDsa87::generate();
    $signature = MlDsa87::sign( $pair->secretKey, 'm' );
    $long = str_repeat( 'c', 256 );
    $this->assertBadArgument( [
      'sign with a short secret key' => fn () => MlDsa87::sign( substr( $pair->secretKey, 1 ), 'm' ),
      'sign with a 256-byte context' => fn () => MlDsa87::sign( $pair->secretKey, 'm', $long ),
      'verify with a 256-byte context' => fn () => MlDsa87::verify( $pair->publicKey, 'm', $signature, $long ),
    ] );
    $this->assertFalse( MlDsa87::verify( substr( $pair->publicKey, 1 ), 'm', $signature ), 'short public key' );
    $this->assertFalse( MlDsa87::verify( $pair->publicKey . "\0", 'm', $signature ), 'long public key' );
    $this->assertFalse( MlDsa87::verify( $pair->publicKey, 'm', substr( $signature, 1 ) ), 'short signature' );
    $this->assertFalse( MlDsa87::verify( $pair->publicKey, 'm', $signature . "\0" ), 'long signature' );
    $this->assertFalse( MlDsa87::verify( $pair->publicKey, 'm', '' ), 'empty signature' );
  }

  public function testAdvancedArguments (): void {
    $kem = MlKem1024::generate();
    $dsa = MlDsa87::generate();
    $this->assertBadArgument( [
      'unknown parameter set' => fn () => Advanced::mlkemKeypair( 512, str_repeat( "\0", 64 ) ),
      'mlkem seed of 32 bytes' => fn () => Advanced::mlkemKeypair( 1024, str_repeat( "\0", 32 ) ),
      'encaps coins of 31 bytes' => fn () => Advanced::mlkemEncaps( 1024, $kem->publicKey, str_repeat( "\0", 31 ) ),
      'encaps 768 with a 1024 key' => fn () => Advanced::mlkemEncaps( 768, $kem->publicKey, str_repeat( "\0", 32 ) ),
      'decaps short ciphertext' => fn () => Advanced::mlkemDecaps( 1024, str_repeat( "\0", 1567 ), $kem->secretKey ),
      'decaps 768 with a 1024 secret key' => fn () => Advanced::mlkemDecaps( 768, str_repeat( "\0", 1088 ), $kem->secretKey ),
      'mldsa seed of 64 bytes' => fn () => Advanced::mldsa87Keypair( str_repeat( "\0", 64 ) ),
      'mldsa rnd of 31 bytes' => fn () => Advanced::mldsa87Sign( $dsa->secretKey, 'm', str_repeat( "\0", 31 ) ),
      'mldsa sign with a 256-byte context' => fn () => Advanced::mldsa87Sign( $dsa->secretKey, 'm', str_repeat( "\0", 32 ), str_repeat( 'c', 256 ) ),
      'chainsHex with no counts' => fn () => Advanced::chainsHex( '', [] ),
      'chainsHex with 65 chains' => fn () => Advanced::chainsHex( str_repeat( 'a', 128 * 65 ), array_fill( 0, 65, 0 ) ),
      'chainsHex with a short chunk' => fn () => Advanced::chainsHex( str_repeat( 'a', 127 ), [ 0 ] ),
      'chainsHex with count 65' => fn () => Advanced::chainsHex( str_repeat( 'a', 128 ), [ 65 ] ),
      'chainsHex with count -1' => fn () => Advanced::chainsHex( str_repeat( 'a', 128 ), [ -1 ] ),
      'wotsAddress of 2047 characters' => fn () => Advanced::wotsAddress( str_repeat( 'a', 2047 ) ),
      'wotsAddressV2 of 2048 characters' => fn () => Advanced::wotsAddressV2( str_repeat( 'a', 2048 ) ),
    ] );
  }
}
