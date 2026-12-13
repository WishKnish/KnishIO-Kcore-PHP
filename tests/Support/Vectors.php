<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests\Support;

/**
 * The shared known-answer master (tests/fixtures/crypto-core-vectors.json, a byte-identical copy of
 * sdks/shared-test-results/crypto-core-vectors.json in the KnishIOClientSDK monorepo).
 */
final class Vectors {

  /** @var array<string, list<array<string, mixed>>>|null */
  private static ?array $vectors = null;

  /**
   * @return list<array<string, mixed>>
   */
  public static function section ( string $name ): array {
    if ( self::$vectors === null ) {
      $json = json_decode( (string) file_get_contents( dirname( __DIR__ ) . '/fixtures/crypto-core-vectors.json' ), true, 512, JSON_THROW_ON_ERROR );
      self::$vectors = $json[ 'vectors' ];
    }
    return self::$vectors[ $name ];
  }

  /**
   * One data-provider row per case, keyed by the case name.
   *
   * @return array<string, array{array<string, mixed>}>
   */
  public static function cases ( string $name ): array {
    $rows = [];
    foreach ( self::section( $name ) as $case ) {
      $rows[ $case[ 'name' ] ] = [ $case ];
    }
    return $rows;
  }
}
