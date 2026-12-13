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

/**
 * ML-DSA-87 signatures (FIPS 204, pure variant, NIST category 5). Signing is hedged: kcore
 * generates the signing randomness itself. $context is the FIPS 204 context string, 0..255 bytes.
 */
final class MlDsa87 {

  public const PUBLIC_KEY_BYTES = 2592;
  public const SECRET_KEY_BYTES = 4896;
  public const SIGNATURE_BYTES = 4627;

  /**
   * A key pair from fresh randomness (public key 2592 bytes, secret key 4896 bytes).
   *
   * @throws RejectedException|UnavailableException
   */
  public static function generate (): KeyPair {
    $ffi = Library::ffi();
    $pk = Library::buffer( self::PUBLIC_KEY_BYTES );
    $sk = Library::buffer( self::SECRET_KEY_BYTES );
    try {
      Args::ok( $ffi->kcore_mldsa87_generate( $pk, $sk ), 'kcore_mldsa87_generate' );
      return new KeyPair( Library::read( $pk, self::PUBLIC_KEY_BYTES ), Library::read( $sk, self::SECRET_KEY_BYTES ) );
    }
    finally {
      Library::wipe( $sk, self::SECRET_KEY_BYTES );
    }
  }

  /**
   * A 4627-byte signature of $message.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function sign ( string $secretKey, string $message, string $context = '' ): string {
    $ffi = Library::ffi();
    Args::length( $secretKey, self::SECRET_KEY_BYTES, 'secretKey' );
    Args::atMost( $context, Args::CONTEXT_MAX, 'context' );
    $sk = Library::bytes( $secretKey );
    $msg = Library::bytes( $message );
    $ctx = Library::bytes( $context );
    $sig = Library::buffer( self::SIGNATURE_BYTES );
    try {
      Args::ok( $ffi->kcore_mldsa87_sign_hedged( $sk, $msg, strlen( $message ), $ctx, strlen( $context ), $sig ), 'kcore_mldsa87_sign_hedged' );
      return Library::read( $sig, self::SIGNATURE_BYTES );
    }
    finally {
      Library::wipe( $sk, self::SECRET_KEY_BYTES );
    }
  }

  /**
   * True when $signature is a valid signature of $message under $publicKey and $context. False for
   * an invalid signature and for a public key or signature of the wrong length.
   *
   * @throws BadArgumentException for a context over 255 bytes
   * @throws UnavailableException
   */
  public static function verify ( string $publicKey, string $message, string $signature, string $context = '' ): bool {
    $ffi = Library::ffi();
    Args::atMost( $context, Args::CONTEXT_MAX, 'context' );
    if ( strlen( $publicKey ) !== self::PUBLIC_KEY_BYTES || strlen( $signature ) !== self::SIGNATURE_BYTES ) {
      return false;
    }
    $pk = Library::bytes( $publicKey );
    $msg = Library::bytes( $message );
    $ctx = Library::bytes( $context );
    $sig = Library::bytes( $signature );
    return $ffi->kcore_mldsa87_verify( $pk, $msg, strlen( $message ), $ctx, strlen( $context ), $sig ) === 0;
  }
}
