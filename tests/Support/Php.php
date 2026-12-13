<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests\Support;

use RuntimeException;

/**
 * Runs a PHP script in a child process with this PHP binary.
 */
final class Php {

  /**
   * @param list<string> $args
   * @param array<string, string|null> $env changes to this process's environment (null removes)
   * @return array{status: int, stdout: string, stderr: string}
   */
  public static function run ( string $script, array $args = [], array $env = [] ): array {
    $environment = getenv();
    foreach ( $env as $name => $value ) {
      if ( $value === null ) {
        unset( $environment[ $name ] );
      }
      else {
        $environment[ $name ] = $value;
      }
    }
    $process = proc_open( [ PHP_BINARY, $script, ...$args ], [ 1 => [ 'pipe', 'w' ], 2 => [ 'pipe', 'w' ] ], $pipes, null, $environment );
    if ( !is_resource( $process ) ) {
      throw new RuntimeException( "cannot start {$script}" );
    }
    $stdout = (string) stream_get_contents( $pipes[ 1 ] );
    $stderr = (string) stream_get_contents( $pipes[ 2 ] );
    fclose( $pipes[ 1 ] );
    fclose( $pipes[ 2 ] );
    return [ 'status' => proc_close( $process ), 'stdout' => $stdout, 'stderr' => $stderr ];
  }
}
