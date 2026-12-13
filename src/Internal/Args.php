<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Internal;

use WishKnish\Kcore\Exception\BadArgumentException;
use WishKnish\Kcore\Exception\RejectedException;

/**
 * Argument checks made before every kcore call, so that a -1 from kcore afterwards always means
 * Rejected.
 *
 * @internal
 */
final class Args {

  /** Plaintext, sealed input and associated-data limit, each (KCORE_AEAD_MAX, 1 GiB). */
  public const AEAD_MAX = 1073741824;

  /** Most bytes one random() or shake256() call returns (1 MiB). */
  public const OUTPUT_MAX = 1048576;

  /** Longest ML-DSA-87 context (FIPS 204). */
  public const CONTEXT_MAX = 255;

  /**
   * @throws BadArgumentException unless strlen($value) === $length
   */
  public static function length ( string $value, int $length, string $name ): void {
    if ( strlen( $value ) !== $length ) {
      throw new BadArgumentException( "{$name} must be {$length} bytes, got " . strlen( $value ) );
    }
  }

  /**
   * @throws BadArgumentException when $value is longer than $max bytes
   */
  public static function atMost ( string $value, int $max, string $name ): void {
    if ( strlen( $value ) > $max ) {
      throw new BadArgumentException( "{$name} must be at most {$max} bytes, got " . strlen( $value ) );
    }
  }

  /**
   * @throws BadArgumentException unless $lo <= $n <= $hi
   */
  public static function range ( int $n, int $lo, int $hi, string $name ): void {
    if ( $n < $lo || $n > $hi ) {
      throw new BadArgumentException( "{$name} must be in {$lo}..{$hi}, got {$n}" );
    }
  }

  /**
   * @throws RejectedException unless kcore returned 0
   */
  public static function ok ( int $rc, string $function ): void {
    if ( $rc !== 0 ) {
      throw new RejectedException( "{$function} rejected the input" );
    }
  }
}
