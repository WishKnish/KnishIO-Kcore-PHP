<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore;

use WishKnish\Kcore\Exception\BadArgumentException;
use WishKnish\Kcore\Exception\RejectedException;
use WishKnish\Kcore\Exception\UnavailableException;
use WishKnish\Kcore\Internal\Args;
use WishKnish\Kcore\Internal\Library;
use WishKnish\Kcore\Internal\MlKem;

/**
 * Seeded and deterministic calls, for known-answer tests, interoperability and the KnishIO ledger
 * SDKs.
 *
 * WARNING: here the caller supplies the seeds, coins and signing randomness. Reusing coins against
 * one public key repeats the ciphertext and the shared secret; a predictable seed gives a
 * predictable key. Use MlKem1024, MlKem768 and MlDsa87 unless you need exactly these bytes.
 *
 * $set is 1024 or 768; anything else throws BadArgumentException.
 */
final class Advanced {

  /**
   * Deterministic ML-KEM key pair from a 64-byte seed (d || z).
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function mlkemKeypair ( int $set, string $seed ): KeyPair {
    return MlKem::keypair( $set, $seed );
  }

  /**
   * ML-KEM encapsulation with caller-supplied 32-byte coins.
   *
   * @return array{cipherText: string, sharedSecret: string}
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function mlkemEncaps ( int $set, string $publicKey, string $coins ): array {
    return MlKem::encaps( $set, $publicKey, $coins );
  }

  /**
   * ML-KEM decapsulation: the 32-byte shared secret. A tampered ciphertext yields a different
   * secret (implicit rejection), not an error.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function mlkemDecaps ( int $set, string $cipherText, string $secretKey ): string {
    return MlKem::decaps( $set, $cipherText, $secretKey );
  }

  /**
   * Deterministic ML-DSA-87 key pair from a 32-byte seed (xi).
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function mldsa87Keypair ( string $seed ): KeyPair {
    $ffi = Library::ffi();
    Args::length( $seed, 32, 'seed' );
    $sd = Library::bytes( $seed );
    $pk = Library::buffer( MlDsa87::PUBLIC_KEY_BYTES );
    $sk = Library::buffer( MlDsa87::SECRET_KEY_BYTES );
    try {
      Args::ok( $ffi->kcore_mldsa87_keypair( $sd, $pk, $sk ), 'kcore_mldsa87_keypair' );
      return new KeyPair( Library::read( $pk, MlDsa87::PUBLIC_KEY_BYTES ), Library::read( $sk, MlDsa87::SECRET_KEY_BYTES ) );
    }
    finally {
      Library::wipe( $sd, 32 );
      Library::wipe( $sk, MlDsa87::SECRET_KEY_BYTES );
    }
  }

  /**
   * ML-DSA-87 signature with caller-supplied 32-byte $rnd: fresh random bytes (hedged) or 32 zero
   * bytes (the FIPS 204 deterministic variant).
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function mldsa87Sign ( string $secretKey, string $message, string $rnd, string $context = '' ): string {
    $ffi = Library::ffi();
    Args::length( $secretKey, MlDsa87::SECRET_KEY_BYTES, 'secretKey' );
    Args::length( $rnd, 32, 'rnd' );
    Args::atMost( $context, Args::CONTEXT_MAX, 'context' );
    $sk = Library::bytes( $secretKey );
    $msg = Library::bytes( $message );
    $ctx = Library::bytes( $context );
    $rn = Library::bytes( $rnd );
    $sig = Library::buffer( MlDsa87::SIGNATURE_BYTES );
    try {
      Args::ok( $ffi->kcore_mldsa87_sign( $sk, $msg, strlen( $message ), $ctx, strlen( $context ), $rn, $sig ), 'kcore_mldsa87_sign' );
      return Library::read( $sig, MlDsa87::SIGNATURE_BYTES );
    }
    finally {
      Library::wipe( $sk, MlDsa87::SECRET_KEY_BYTES );
      Library::wipe( $rn, 32 );
    }
  }

  /**
   * Advances count($counts) WOTS+ chains of 128 hex characters each: chain i becomes
   * hex(SHAKE256(chain, 64 bytes)) applied $counts[i] (0..64) times. 1..64 chains.
   *
   * @param array<mixed> $counts integers 0..64
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function chainsHex ( string $chunks, array $counts ): string {
    $ffi = Library::ffi();
    $n = count( $counts );
    Args::range( $n, 1, 64, 'count($counts)' );
    Args::length( $chunks, 128 * $n, 'chunks' );
    $cnt = $ffi->new( "int[{$n}]" );
    foreach ( array_values( $counts ) as $i => $c ) {
      if ( !is_int( $c ) ) {
        throw new BadArgumentException( 'counts must be integers' );
      }
      Args::range( $c, 0, 64, "counts[{$i}]" );
      $cnt[ $i ] = $c;
    }
    $buf = $ffi->new( 'char[' . ( 128 * $n ) . ']' );
    \FFI::memcpy( $buf, $chunks, 128 * $n );
    Args::ok( $ffi->kcore_chains_hex( $buf, $cnt, $n, 4 ), 'kcore_chains_hex' );
    return \FFI::string( $buf, 128 * $n );
  }

  /**
   * WOTS+ address (64 hex characters) of a 2048-hex (16-chain, OTS v1) key.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function wotsAddress ( string $key ): string {
    return self::address( 'kcore_wots_address', $key, 2048 );
  }

  /**
   * WOTS+ address (64 hex characters) of an 8192-hex (64-chain, OTS v2) key.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function wotsAddressV2 ( string $key ): string {
    return self::address( 'kcore_wots_address_v2', $key, 8192 );
  }

  private static function address ( string $function, string $key, int $length ): string {
    $ffi = Library::ffi();
    Args::length( $key, $length, 'key' );
    $in = $ffi->new( "char[{$length}]" );
    \FFI::memcpy( $in, $key, $length );
    $out = $ffi->new( 'char[64]' );
    Args::ok( $ffi->$function( $in, $out ), $function );
    return \FFI::string( $out, 64 );
  }
}
