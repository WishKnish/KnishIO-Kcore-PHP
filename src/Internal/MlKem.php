<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Internal;

use WishKnish\Kcore\Exception\BadArgumentException;
use WishKnish\Kcore\KeyPair;

/**
 * The ML-KEM calls shared by MlKem1024, MlKem768 and Advanced. Each loads the library first, so a
 * missing library is reported before any argument check.
 *
 * @internal
 */
final class MlKem {

  /** Public key, secret key, KEM ciphertext and sealed-message overhead per parameter set. */
  private const SIZES = [
    1024 => [ 'pk' => 1568, 'sk' => 3168, 'ct' => 1568, 'overhead' => 1596 ],
    768 => [ 'pk' => 1184, 'sk' => 2400, 'ct' => 1088, 'overhead' => 1116 ],
  ];

  public const SEED_BYTES = 64;
  public const COINS_BYTES = 32;
  public const SHARED_SECRET_BYTES = 32;

  /**
   * @return array{pk: int, sk: int, ct: int, overhead: int}
   * @throws BadArgumentException unless $set is 1024 or 768
   */
  public static function sizes ( int $set ): array {
    if ( !isset( self::SIZES[ $set ] ) ) {
      throw new BadArgumentException( "parameter set must be 1024 or 768, got {$set}" );
    }
    return self::SIZES[ $set ];
  }

  public static function generate ( int $set ): KeyPair {
    $ffi = Library::ffi();
    $s = self::sizes( $set );
    $pk = Library::buffer( $s[ 'pk' ] );
    $sk = Library::buffer( $s[ 'sk' ] );
    try {
      Args::ok( $ffi->{"kcore_mlkem{$set}_generate"}( $pk, $sk ), "kcore_mlkem{$set}_generate" );
      return new KeyPair( Library::read( $pk, $s[ 'pk' ] ), Library::read( $sk, $s[ 'sk' ] ) );
    }
    finally {
      Library::wipe( $sk, $s[ 'sk' ] );
    }
  }

  public static function seal ( int $set, string $publicKey, string $plaintext, string $aad ): string {
    $ffi = Library::ffi();
    $s = self::sizes( $set );
    Args::length( $publicKey, $s[ 'pk' ], 'publicKey' );
    Args::atMost( $plaintext, Args::AEAD_MAX, 'plaintext' );
    Args::atMost( $aad, Args::AEAD_MAX, 'aad' );
    $ptLen = strlen( $plaintext );
    $outLen = $ptLen + $s[ 'overhead' ];
    $pk = Library::bytes( $publicKey );
    $ad = Library::bytes( $aad );
    $pt = Library::bytes( $plaintext );
    $out = Library::buffer( $outLen );
    try {
      Args::ok( $ffi->{"kcore_mlkem{$set}_seal"}( $pk, $ad, strlen( $aad ), $pt, $ptLen, $out ), "kcore_mlkem{$set}_seal" );
      return Library::read( $out, $outLen );
    }
    finally {
      Library::wipe( $pt, $ptLen );
    }
  }

  public static function open ( int $set, string $secretKey, string $sealed, string $aad ): string {
    $ffi = Library::ffi();
    $s = self::sizes( $set );
    Args::length( $secretKey, $s[ 'sk' ], 'secretKey' );
    $inLen = strlen( $sealed );
    if ( $inLen < $s[ 'overhead' ] ) {
      throw new BadArgumentException( "sealed must be at least {$s['overhead']} bytes, got {$inLen}" );
    }
    Args::atMost( $sealed, Args::AEAD_MAX + $s[ 'overhead' ], 'sealed' );
    Args::atMost( $aad, Args::AEAD_MAX, 'aad' );
    $ptLen = $inLen - $s[ 'overhead' ];
    $sk = Library::bytes( $secretKey );
    $ad = Library::bytes( $aad );
    $in = Library::bytes( $sealed );
    $pt = Library::buffer( $ptLen );
    try {
      Args::ok( $ffi->{"kcore_mlkem{$set}_open"}( $sk, $ad, strlen( $aad ), $in, $inLen, $pt ), "kcore_mlkem{$set}_open" );
      return Library::read( $pt, $ptLen );
    }
    finally {
      Library::wipe( $sk, $s[ 'sk' ] );
      Library::wipe( $pt, $ptLen );
    }
  }

  public static function keypair ( int $set, string $seed ): KeyPair {
    $ffi = Library::ffi();
    $s = self::sizes( $set );
    Args::length( $seed, self::SEED_BYTES, 'seed' );
    $sd = Library::bytes( $seed );
    $pk = Library::buffer( $s[ 'pk' ] );
    $sk = Library::buffer( $s[ 'sk' ] );
    try {
      Args::ok( $ffi->{"kcore_mlkem{$set}_keypair"}( $sd, $pk, $sk ), "kcore_mlkem{$set}_keypair" );
      return new KeyPair( Library::read( $pk, $s[ 'pk' ] ), Library::read( $sk, $s[ 'sk' ] ) );
    }
    finally {
      Library::wipe( $sd, self::SEED_BYTES );
      Library::wipe( $sk, $s[ 'sk' ] );
    }
  }

  /**
   * @return array{cipherText: string, sharedSecret: string}
   */
  public static function encaps ( int $set, string $publicKey, string $coins ): array {
    $ffi = Library::ffi();
    $s = self::sizes( $set );
    Args::length( $publicKey, $s[ 'pk' ], 'publicKey' );
    Args::length( $coins, self::COINS_BYTES, 'coins' );
    $pk = Library::bytes( $publicKey );
    $cn = Library::bytes( $coins );
    $ct = Library::buffer( $s[ 'ct' ] );
    $ss = Library::buffer( self::SHARED_SECRET_BYTES );
    try {
      Args::ok( $ffi->{"kcore_mlkem{$set}_encaps"}( $pk, $cn, $ct, $ss ), "kcore_mlkem{$set}_encaps" );
      return [ 'cipherText' => Library::read( $ct, $s[ 'ct' ] ), 'sharedSecret' => Library::read( $ss, self::SHARED_SECRET_BYTES ) ];
    }
    finally {
      Library::wipe( $cn, self::COINS_BYTES );
      Library::wipe( $ss, self::SHARED_SECRET_BYTES );
    }
  }

  public static function decaps ( int $set, string $cipherText, string $secretKey ): string {
    $ffi = Library::ffi();
    $s = self::sizes( $set );
    Args::length( $cipherText, $s[ 'ct' ], 'cipherText' );
    Args::length( $secretKey, $s[ 'sk' ], 'secretKey' );
    $ct = Library::bytes( $cipherText );
    $sk = Library::bytes( $secretKey );
    $ss = Library::buffer( self::SHARED_SECRET_BYTES );
    try {
      Args::ok( $ffi->{"kcore_mlkem{$set}_decaps"}( $ct, $sk, $ss ), "kcore_mlkem{$set}_decaps" );
      return Library::read( $ss, self::SHARED_SECRET_BYTES );
    }
    finally {
      Library::wipe( $sk, $s[ 'sk' ] );
      Library::wipe( $ss, self::SHARED_SECRET_BYTES );
    }
  }
}
