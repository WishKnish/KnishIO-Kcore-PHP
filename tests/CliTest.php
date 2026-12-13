<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Tests\Support\Php;
use WishKnish\Kcore\Tests\Support\Vectors;

/**
 * bin/kcore-cli.php, the matrix lane: output lines and exit codes of the shared CLI contract.
 */
final class CliTest extends TestCase {

  private string $dir;

  protected function setUp (): void {
    $this->dir = sys_get_temp_dir() . '/knishio-kcore-cli-' . bin2hex( random_bytes( 8 ) );
    mkdir( $this->dir, 0700 );
  }

  protected function tearDown (): void {
    array_map( 'unlink', glob( "{$this->dir}/*" ) ?: [] );
    rmdir( $this->dir );
  }

  private function hexFile ( string $name, string $hex ): string {
    file_put_contents( "{$this->dir}/{$name}", $hex . "\n" );
    return "{$this->dir}/{$name}";
  }

  /**
   * @return array{int, string}
   */
  private function cli ( string ...$args ): array {
    $r = Php::run( dirname( __DIR__ ) . '/bin/kcore-cli.php', array_values( $args ) );
    return [ $r[ 'status' ], $r[ 'stdout' ] ];
  }

  public function testVersion (): void {
    $this->assertSame( [ 0, "0.5.0 0 1\n" ], $this->cli( 'version' ) );
  }

  public function testKnownAnswers (): void {
    $s = Vectors::section( 'shake256' )[ 1 ];
    $this->assertSame( [ 0, $s[ 'out' ] . "\n" ], $this->cli( 'shake256', $s[ 'in' ] === '' ? '-' : $this->hexFile( 'in', $s[ 'in' ] ), (string) $s[ 'outLen' ] ) );
    $k = Vectors::section( 'mlkemKeypair' )[ 0 ];
    $this->assertSame( [ 0, "{$k['publicKey']} {$k['secretKey']}\n" ], $this->cli( 'adv-mlkem-keypair', (string) $k[ 'set' ], $this->hexFile( 'seed', $k[ 'seed' ] ) ) );
    foreach ( Vectors::section( 'mlkemOpen' ) as $o ) {
      $expected = $o[ 'valid' ] ? [ 0, $o[ 'plaintext' ] . "\n" ] : [ 3, "REJECTED\n" ];
      $aad = $o[ 'aad' ] === '' ? '-' : $this->hexFile( 'aad', $o[ 'aad' ] );
      $this->assertSame( $expected, $this->cli( 'mlkem-open', (string) $o[ 'set' ], $this->hexFile( 'sk', $o[ 'secretKey' ] ), $this->hexFile( 'sealed', $o[ 'sealed' ] ), $aad ), $o[ 'name' ] );
    }
  }

  public function testSealOpenSignVerify (): void {
    [ $status, $line ] = $this->cli( 'mlkem-generate', '768' );
    $this->assertSame( 0, $status );
    [ $pk, $sk ] = explode( ' ', trim( $line ) );
    $pt = $this->hexFile( 'pt', '6869' );
    [ $status, $sealed ] = $this->cli( 'mlkem-seal', '768', $this->hexFile( 'pk', $pk ), $pt, '-' );
    $this->assertSame( 0, $status );
    $this->assertSame( [ 0, "6869\n" ], $this->cli( 'mlkem-open', '768', $this->hexFile( 'sk', $sk ), $this->hexFile( 'sealed', trim( $sealed ) ), '-' ) );
    $this->assertSame( [ 3, "REJECTED\n" ], $this->cli( 'mlkem-open', '768', $this->hexFile( 'sk', $sk ), $this->hexFile( 'sealed', trim( $sealed ) ), $pt ) );

    [ , $line ] = $this->cli( 'mldsa-generate' );
    [ $pk, $sk ] = explode( ' ', trim( $line ) );
    [ $status, $sig ] = $this->cli( 'mldsa-sign', $this->hexFile( 'dsk', $sk ), $pt, '-' );
    $this->assertSame( 0, $status );
    $this->assertSame( [ 0, "true\n" ], $this->cli( 'mldsa-verify', $this->hexFile( 'dpk', $pk ), $pt, $this->hexFile( 'sig', trim( $sig ) ), '-' ) );
    $this->assertSame( [ 0, "false\n" ], $this->cli( 'mldsa-verify', $this->hexFile( 'dpk', $pk ), '-', $this->hexFile( 'sig', trim( $sig ) ), '-' ) );
  }

  public function testMalformedInputIsBadArg (): void {
    $bad = [ 0 => [ 'nope' ], 1 => [ 'random', '0' ], 2 => [ 'random', '1048577' ], 3 => [ 'random', '-1' ], 4 => [ 'version', 'extra' ],
      5 => [ 'mlkem-generate', '512' ], 6 => [ 'shake256', $this->hexFile( 'odd', 'abc' ), '32' ], 7 => [ 'shake256', $this->hexFile( 'upper', 'AB' ), '32' ],
      8 => [ 'shake256', "{$this->dir}/missing", '32' ], 9 => [ 'aes-open', $this->hexFile( 'key', str_repeat( '00', 32 ) ), $this->hexFile( 'short', str_repeat( '00', 27 ) ), '-' ],
      10 => [ 'mldsa-verify', '-', '-', '-', $this->hexFile( 'ctx', str_repeat( '63', 256 ) ) ] ];
    foreach ( $bad as $i => $args ) {
      $this->assertSame( [ 2, "BADARG\n" ], $this->cli( ...$args ), "case {$i}: " . implode( ' ', $args ) );
    }
  }
}
