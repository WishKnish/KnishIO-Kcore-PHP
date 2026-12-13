<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore;

use WishKnish\Kcore\Exception\BadArgumentException;
use WishKnish\Kcore\Exception\RejectedException;
use WishKnish\Kcore\Exception\UnavailableException;
use WishKnish\Kcore\Internal\MlKem;

/**
 * Sealed messages to an ML-KEM-1024 public key (FIPS 203, NIST category 5, the default).
 *
 * A sealed message is KEM ciphertext || IV || AES-256-GCM ciphertext || tag, 1596 bytes longer
 * than its plaintext. The 32-byte ML-KEM shared secret is the AES-256 key; $aad is authenticated,
 * not encrypted. Every message is encrypted under a fresh shared secret, and kcore generates all
 * randomness itself.
 */
final class MlKem1024 {

  public const PUBLIC_KEY_BYTES = 1568;
  public const SECRET_KEY_BYTES = 3168;
  public const SEAL_OVERHEAD = 1596;

  /**
   * A key pair from fresh randomness (public key 1568 bytes, secret key 3168 bytes).
   *
   * @throws RejectedException|UnavailableException
   */
  public static function generate (): KeyPair {
    return MlKem::generate( 1024 );
  }

  /**
   * Seals $plaintext (0..1 GiB) to $publicKey, binding $aad (0..1 GiB).
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function seal ( string $publicKey, string $plaintext, string $aad = '' ): string {
    return MlKem::seal( 1024, $publicKey, $plaintext, $aad );
  }

  /**
   * Opens a sealed message. RejectedException when the key, the aad or any byte of the message
   * does not match; nothing is released then.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function open ( string $secretKey, string $sealed, string $aad = '' ): string {
    return MlKem::open( 1024, $secretKey, $sealed, $aad );
  }
}
