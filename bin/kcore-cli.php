<?php

/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 WishKnish Corp.
 *
 * kcore-cli: the PHP lane of the Knish.IO Crypto Core cross-binding matrix
 * (scripts/crypto-core-matrix.sh in the KnishIOClientSDK monorepo). Never part of the package.
 * Every operation goes through the public WishKnish\Kcore API.
 *
 * Every binary argument is the path of a file holding lowercase hex on one line; "-" means empty.
 * Prints one line on stdout. Exit 0 on success; 3 with "REJECTED" when kcore refuses the input; 2
 * with "BADARG" for malformed input (unknown command, bad hex, wrong length, out-of-range number).
 *
 *   version                               -> "<kcoreVersion> <fipsMode> <abiVersion>"
 *   random <n>                            -> hex
 *   shake256 <in> <outLen>                -> hex
 *   mlkem-generate <1024|768>             -> "<pk-hex> <sk-hex>"
 *   mlkem-seal <set> <pk> <pt> <aad>      -> hex
 *   mlkem-open <set> <sk> <sealed> <aad>  -> hex
 *   mldsa-generate                        -> "<pk-hex> <sk-hex>"
 *   mldsa-sign <sk> <msg> <ctx>           -> hex
 *   mldsa-verify <pk> <msg> <sig> <ctx>   -> "true" | "false"
 *   aes-seal <key> <pt> <aad>             -> hex
 *   aes-open <key> <sealed> <aad>         -> hex
 *   adv-mlkem-keypair <set> <seed>        -> "<pk-hex> <sk-hex>"
 *   adv-mlkem-decaps <set> <ct> <sk>      -> hex
 *   adv-mldsa-keypair <seed>              -> "<pk-hex> <sk-hex>"
 *   adv-mldsa-sign <sk> <msg> <rnd> <ctx> -> hex
 *
 * Run: php bin/kcore-cli.php <command> [args...]
 */

declare( strict_types = 1 );

require dirname( __DIR__ ) . '/vendor/autoload.php';

use WishKnish\Kcore\Advanced;
use WishKnish\Kcore\Aes256Gcm;
use WishKnish\Kcore\Exception\BadArgumentException;
use WishKnish\Kcore\Exception\RejectedException;
use WishKnish\Kcore\Exception\UnavailableException;
use WishKnish\Kcore\Kcore;
use WishKnish\Kcore\KeyPair;
use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;
use WishKnish\Kcore\MlKem768;

/** Thrown for malformed command-line input; reported like BadArgumentException. */
final class CliBadArg extends Exception {
}

/**
 * Bytes of a hex file ("-" = empty). Trailing newlines, carriage returns and spaces are ignored;
 * anything else that is not lowercase hex is BADARG.
 */
function readHex ( string $path ): string {
  if ( $path === '-' ) {
    return '';
  }
  $text = is_file( $path ) ? file_get_contents( $path ) : false;
  if ( $text === false ) {
    throw new CliBadArg();
  }
  $text = rtrim( $text, "\n\r " );
  if ( strlen( $text ) % 2 !== 0 || !preg_match( '/^[0-9a-f]*$/D', $text ) ) {
    throw new CliBadArg();
  }
  return (string) hex2bin( $text );
}

/**
 * A non-negative decimal number, accepted as C's strtoull accepts it (leading whitespace and '+');
 * the binding checks its range.
 */
function number ( string $s ): int {
  if ( !preg_match( '/^[ \t\n\v\f\r]*\+?([0-9]+)$/D', $s, $m ) ) {
    throw new CliBadArg();
  }
  $digits = ltrim( $m[ 1 ], '0' );
  if ( strlen( $digits ) > 18 ) {
    throw new CliBadArg();
  }
  return (int) $digits;
}

/**
 * @return class-string<MlKem1024|MlKem768>
 */
function kemClass ( string $set ): string {
  return match ( $set ) {
    '1024' => MlKem1024::class,
    '768' => MlKem768::class,
    default => throw new CliBadArg(),
  };
}

function kemSet ( string $set ): int {
  kemClass( $set );
  return (int) $set;
}

function pair ( KeyPair $k ): string {
  return bin2hex( $k->publicKey ) . ' ' . bin2hex( $k->secretKey );
}

/**
 * @param list<string> $a arguments after the command
 */
function run ( string $cmd, array $a ): string {
  $n = count( $a );
  $want = [
    'version' => 0, 'random' => 1, 'shake256' => 2, 'mlkem-generate' => 1, 'mlkem-seal' => 4,
    'mlkem-open' => 4, 'mldsa-generate' => 0, 'mldsa-sign' => 3, 'mldsa-verify' => 4, 'aes-seal' => 3,
    'aes-open' => 3, 'adv-mlkem-keypair' => 2, 'adv-mlkem-decaps' => 3, 'adv-mldsa-keypair' => 1,
    'adv-mldsa-sign' => 4,
  ];
  if ( !isset( $want[ $cmd ] ) || $want[ $cmd ] !== $n ) {
    throw new CliBadArg();
  }
  return match ( $cmd ) {
    'version' => Kcore::version() . ' ' . Kcore::fipsMode() . ' ' . Kcore::abiVersion(),
    'random' => bin2hex( Kcore::random( number( $a[ 0 ] ) ) ),
    'shake256' => bin2hex( Kcore::shake256( readHex( $a[ 0 ] ), number( $a[ 1 ] ) ) ),
    'mlkem-generate' => pair( kemClass( $a[ 0 ] )::generate() ),
    'mlkem-seal' => bin2hex( kemClass( $a[ 0 ] )::seal( readHex( $a[ 1 ] ), readHex( $a[ 2 ] ), readHex( $a[ 3 ] ) ) ),
    'mlkem-open' => bin2hex( kemClass( $a[ 0 ] )::open( readHex( $a[ 1 ] ), readHex( $a[ 2 ] ), readHex( $a[ 3 ] ) ) ),
    'mldsa-generate' => pair( MlDsa87::generate() ),
    'mldsa-sign' => bin2hex( MlDsa87::sign( readHex( $a[ 0 ] ), readHex( $a[ 1 ] ), readHex( $a[ 2 ] ) ) ),
    'mldsa-verify' => MlDsa87::verify( readHex( $a[ 0 ] ), readHex( $a[ 1 ] ), readHex( $a[ 2 ] ), readHex( $a[ 3 ] ) ) ? 'true' : 'false',
    'aes-seal' => bin2hex( Aes256Gcm::seal( readHex( $a[ 0 ] ), readHex( $a[ 1 ] ), readHex( $a[ 2 ] ) ) ),
    'aes-open' => bin2hex( Aes256Gcm::open( readHex( $a[ 0 ] ), readHex( $a[ 1 ] ), readHex( $a[ 2 ] ) ) ),
    'adv-mlkem-keypair' => pair( Advanced::mlkemKeypair( kemSet( $a[ 0 ] ), readHex( $a[ 1 ] ) ) ),
    'adv-mlkem-decaps' => bin2hex( Advanced::mlkemDecaps( kemSet( $a[ 0 ] ), readHex( $a[ 1 ] ), readHex( $a[ 2 ] ) ) ),
    'adv-mldsa-keypair' => pair( Advanced::mldsa87Keypair( readHex( $a[ 0 ] ) ) ),
    'adv-mldsa-sign' => bin2hex( Advanced::mldsa87Sign( readHex( $a[ 0 ] ), readHex( $a[ 1 ] ), readHex( $a[ 2 ] ), readHex( $a[ 3 ] ) ) ),
  };
}

try {
  $line = run( $_SERVER[ 'argv' ][ 1 ] ?? '', array_slice( $_SERVER[ 'argv' ], 2 ) );
}
catch ( CliBadArg | BadArgumentException ) {
  fwrite( STDOUT, "BADARG\n" );
  exit( 2 );
}
catch ( RejectedException ) {
  fwrite( STDOUT, "REJECTED\n" );
  exit( 3 );
}
catch ( UnavailableException $e ) {
  fwrite( STDERR, 'kcore-cli: ' . $e->getMessage() . "\n" );
  exit( 1 );
}
fwrite( STDOUT, $line . "\n" );
exit( 0 );
