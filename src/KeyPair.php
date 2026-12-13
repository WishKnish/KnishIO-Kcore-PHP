<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore;

/**
 * A public key and its secret key, both raw binary strings.
 */
final class KeyPair {

  public function __construct (
    public readonly string $publicKey,
    public readonly string $secretKey,
  ) {
  }

  /**
   * Keeps the secret key out of var_dump() and print_r() output.
   *
   * @return array<string, string>
   */
  public function __debugInfo (): array {
    return [ 'publicKey' => bin2hex( $this->publicKey ), 'secretKey' => '[' . strlen( $this->secretKey ) . ' bytes, hidden]' ];
  }
}
