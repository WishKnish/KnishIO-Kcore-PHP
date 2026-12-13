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
 * AES-256-GCM with a random 96-bit IV generated inside kcore. A sealed value is
 * IV (12 bytes) || ciphertext || tag (16 bytes), 28 bytes longer than its plaintext.
 */
final class Aes256Gcm {

  public const KEY_BYTES = 32;
  public const SEAL_OVERHEAD = 28;

  /**
   * Encrypts $plaintext (0..1 GiB) under a 32-byte $key, authenticating $aad (0..1 GiB).
   *
   * Key-usage limit: because the IV is 96 random bits, NIST SP 800-38D (section 8.3) allows at
   * most 2^32 seal calls per key. kcore keeps no count; the caller must, and must change the key
   * before that limit.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function seal ( string $key, string $plaintext, string $aad = '' ): string {
    $ffi = Library::ffi();
    Args::length( $key, self::KEY_BYTES, 'key' );
    Args::atMost( $plaintext, Args::AEAD_MAX, 'plaintext' );
    Args::atMost( $aad, Args::AEAD_MAX, 'aad' );
    $ptLen = strlen( $plaintext );
    $outLen = $ptLen + self::SEAL_OVERHEAD;
    $k = Library::bytes( $key );
    $ad = Library::bytes( $aad );
    $pt = Library::bytes( $plaintext );
    $out = Library::buffer( $outLen );
    try {
      Args::ok( $ffi->kcore_aes256gcm_seal( $k, $ad, strlen( $aad ), $pt, $ptLen, $out ), 'kcore_aes256gcm_seal' );
      return Library::read( $out, $outLen );
    }
    finally {
      Library::wipe( $k, self::KEY_BYTES );
      Library::wipe( $pt, $ptLen );
    }
  }

  /**
   * Decrypts IV || ciphertext || tag. RejectedException when the key, the aad or any byte does not
   * match; the tag is checked before any plaintext is released.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function open ( string $key, string $sealed, string $aad = '' ): string {
    $ffi = Library::ffi();
    Args::length( $key, self::KEY_BYTES, 'key' );
    $inLen = strlen( $sealed );
    if ( $inLen < self::SEAL_OVERHEAD ) {
      throw new BadArgumentException( 'sealed must be at least ' . self::SEAL_OVERHEAD . " bytes, got {$inLen}" );
    }
    Args::atMost( $sealed, Args::AEAD_MAX + self::SEAL_OVERHEAD, 'sealed' );
    Args::atMost( $aad, Args::AEAD_MAX, 'aad' );
    $ptLen = $inLen - self::SEAL_OVERHEAD;
    $k = Library::bytes( $key );
    $ad = Library::bytes( $aad );
    $in = Library::bytes( $sealed );
    $pt = Library::buffer( $ptLen );
    try {
      Args::ok( $ffi->kcore_aes256gcm_open( $k, $ad, strlen( $aad ), $in, $inLen, $pt ), 'kcore_aes256gcm_open' );
      return Library::read( $pt, $ptLen );
    }
    finally {
      Library::wipe( $k, self::KEY_BYTES );
      Library::wipe( $pt, $ptLen );
    }
  }
}
