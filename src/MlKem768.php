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
 * Sealed messages to an ML-KEM-768 public key (FIPS 203, NIST category 3, the step-back parameter set).
 *
 * A sealed message is KEM ciphertext || IV || AES-256-GCM ciphertext || tag, 1116 bytes longer
 * than its plaintext. The 32-byte ML-KEM shared secret is the AES-256 key; $aad is authenticated,
 * not encrypted. Every message is encrypted under a fresh shared secret, and kcore generates all
 * randomness itself.
 */
final class MlKem768 {

  public const PUBLIC_KEY_BYTES = 1184;
  public const SECRET_KEY_BYTES = 2400;
  public const SEAL_OVERHEAD = 1116;

  /**
   * A key pair from fresh randomness (public key 1184 bytes, secret key 2400 bytes).
   *
   * @throws RejectedException|UnavailableException
   */
  public static function generate (): KeyPair {
    return MlKem::generate( 768 );
  }

  /**
   * Seals $plaintext (0..1 GiB) to $publicKey, binding $aad (0..1 GiB).
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function seal ( string $publicKey, string $plaintext, string $aad = '' ): string {
    return MlKem::seal( 768, $publicKey, $plaintext, $aad );
  }

  /**
   * Opens a sealed message. RejectedException when the key, the aad or any byte of the message
   * does not match; nothing is released then.
   *
   * @throws BadArgumentException|RejectedException|UnavailableException
   */
  public static function open ( string $secretKey, string $sealed, string $aad = '' ): string {
    return MlKem::open( 768, $secretKey, $sealed, $aad );
  }
}
