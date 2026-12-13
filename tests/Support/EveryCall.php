<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests\Support;

use Closure;
use WishKnish\Kcore\Advanced;
use WishKnish\Kcore\Aes256Gcm;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;
use WishKnish\Kcore\MlKem768;

/**
 * One call of every public method, with well-formed arguments, so that the only way any of them
 * can fail is the library itself. Loaded without Composer by UnavailableTest's child process.
 */
final class EveryCall {

  /** The classes whose public static methods make up the API. */
  public const CLASSES = [ Kcore::class, MlKem1024::class, MlKem768::class, MlDsa87::class, Aes256Gcm::class, Advanced::class ];

  /**
   * @return array<string, Closure(): mixed> keyed "Class::method" (short class name)
   */
  public static function calls (): array {
    $z = static fn ( int $n ): string => str_repeat( "\0", $n );
    return [
      'Kcore::random' => fn () => Kcore::random( 32 ),
      'Kcore::shake256' => fn () => Kcore::shake256( 'abc', 32 ),
      'Kcore::fipsMode' => fn () => Kcore::fipsMode(),
      'Kcore::lastIndicator' => fn () => Kcore::lastIndicator(),
      'Kcore::moduleInfo' => fn () => Kcore::moduleInfo(),
      'Kcore::version' => fn () => Kcore::version(),
      'Kcore::abiVersion' => fn () => Kcore::abiVersion(),
      'Kcore::libraryPath' => fn () => Kcore::libraryPath(),
      'MlKem1024::generate' => fn () => MlKem1024::generate(),
      'MlKem1024::seal' => fn () => MlKem1024::seal( $z( 1568 ), 'x' ),
      'MlKem1024::open' => fn () => MlKem1024::open( $z( 3168 ), $z( 1597 ) ),
      'MlKem768::generate' => fn () => MlKem768::generate(),
      'MlKem768::seal' => fn () => MlKem768::seal( $z( 1184 ), 'x' ),
      'MlKem768::open' => fn () => MlKem768::open( $z( 2400 ), $z( 1117 ) ),
      'MlDsa87::generate' => fn () => MlDsa87::generate(),
      'MlDsa87::sign' => fn () => MlDsa87::sign( $z( 4896 ), 'm' ),
      'MlDsa87::verify' => fn () => MlDsa87::verify( $z( 2592 ), 'm', $z( 4627 ) ),
      'Aes256Gcm::seal' => fn () => Aes256Gcm::seal( $z( 32 ), 'x' ),
      'Aes256Gcm::open' => fn () => Aes256Gcm::open( $z( 32 ), $z( 29 ) ),
      'Advanced::mlkemKeypair' => fn () => Advanced::mlkemKeypair( 1024, $z( 64 ) ),
      'Advanced::mlkemEncaps' => fn () => Advanced::mlkemEncaps( 768, $z( 1184 ), $z( 32 ) ),
      'Advanced::mlkemDecaps' => fn () => Advanced::mlkemDecaps( 1024, $z( 1568 ), $z( 3168 ) ),
      'Advanced::mldsa87Keypair' => fn () => Advanced::mldsa87Keypair( $z( 32 ) ),
      'Advanced::mldsa87Sign' => fn () => Advanced::mldsa87Sign( $z( 4896 ), 'm', $z( 32 ) ),
      'Advanced::chainsHex' => fn () => Advanced::chainsHex( str_repeat( 'a', 128 ), [ 1 ] ),
      'Advanced::wotsAddress' => fn () => Advanced::wotsAddress( str_repeat( 'a', 2048 ) ),
      'Advanced::wotsAddressV2' => fn () => Advanced::wotsAddressV2( str_repeat( 'a', 8192 ) ),
    ];
  }
}
