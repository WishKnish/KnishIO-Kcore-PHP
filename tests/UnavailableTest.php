<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionMethod;
use WishKnish\Kcore\Exception\UnavailableException;
use WishKnish\Kcore\Internal\Library;
use WishKnish\Kcore\Tests\Support\EveryCall;
use WishKnish\Kcore\Tests\Support\Php;

/**
 * Without a loadable kcore library every call throws UnavailableException: there is no fallback.
 */
final class UnavailableTest extends TestCase {

  public function testEveryCallCoversTheWholeApi (): void {
    $api = [];
    foreach ( EveryCall::CLASSES as $class ) {
      $reflection = new ReflectionClass( $class );
      foreach ( $reflection->getMethods( ReflectionMethod::IS_PUBLIC ) as $method ) {
        $this->assertTrue( $method->isStatic(), "{$class}::{$method->name} is not static" );
        $api[] = $reflection->getShortName() . '::' . $method->name;
      }
    }
    $calls = array_keys( EveryCall::calls() );
    sort( $api );
    sort( $calls );
    $this->assertSame( $api, $calls );
  }

  public function testMissingLibraryFileMakesEveryCallUnavailable (): void {
    $this->assertEveryCallUnavailable( __DIR__ . '/no-such-library.so' );
  }

  public function testFileThatIsNotALibraryMakesEveryCallUnavailable (): void {
    $this->assertEveryCallUnavailable( __FILE__ );
  }

  /**
   * The package with its kcore/ directory removed: a copy of src/ alone, loaded in a child process
   * with no KNISHIO_KCORE_LIB.
   */
  public function testPackageWithoutKcoreDirectory (): void {
    $dir = sys_get_temp_dir() . '/knishio-kcore-php-' . bin2hex( random_bytes( 8 ) );
    try {
      self::copyTree( dirname( __DIR__ ) . '/src', "{$dir}/src" );
      copy( __DIR__ . '/Support/EveryCall.php', "{$dir}/EveryCall.php" );
      file_put_contents( "{$dir}/child.php", <<<'PHP'
        <?php
        declare( strict_types = 1 );
        spl_autoload_register( function ( string $class ): void {
          $prefix = 'WishKnish\\Kcore\\';
          if ( str_starts_with( $class, $prefix ) ) {
            require __DIR__ . '/src/' . str_replace( '\\', '/', substr( $class, strlen( $prefix ) ) ) . '.php';
          }
        } );
        require __DIR__ . '/EveryCall.php';
        $calls = WishKnish\Kcore\Tests\Support\EveryCall::calls();
        $unavailable = 0;
        foreach ( $calls as $name => $call ) {
          try {
            $call();
            echo "{$name} returned\n";
          }
          catch ( WishKnish\Kcore\Exception\UnavailableException ) {
            $unavailable++;
          }
          catch ( Throwable $e ) {
            echo "{$name} threw ", get_class( $e ), "\n";
          }
        }
        echo "UNAVAILABLE {$unavailable}/", count( $calls ), "\n";
        PHP );
      $this->assertDirectoryDoesNotExist( "{$dir}/kcore" );
      $result = Php::run( "{$dir}/child.php", [], [ 'KNISHIO_KCORE_LIB' => null ] );
      $n = count( EveryCall::calls() );
      $this->assertSame( "UNAVAILABLE {$n}/{$n}\n", $result[ 'stdout' ], $result[ 'stderr' ] );
      $this->assertSame( 0, $result[ 'status' ] );
    }
    finally {
      self::removeTree( $dir );
    }
  }

  private function assertEveryCallUnavailable ( string $library ): void {
    $saved = getenv( 'KNISHIO_KCORE_LIB' );
    putenv( "KNISHIO_KCORE_LIB={$library}" );
    Library::reset();
    try {
      foreach ( EveryCall::calls() as $name => $call ) {
        try {
          $call();
          $this->fail( "{$name} returned without the library" );
        }
        catch ( UnavailableException $e ) {
          $this->assertStringContainsString( $library, $e->getMessage() );
        }
      }
    }
    finally {
      putenv( $saved === false ? 'KNISHIO_KCORE_LIB' : "KNISHIO_KCORE_LIB={$saved}" );
      Library::reset();
    }
  }

  private static function copyTree ( string $from, string $to ): void {
    mkdir( $to, 0700, true );
    foreach ( scandir( $from ) as $entry ) {
      if ( $entry === '.' || $entry === '..' ) {
        continue;
      }
      is_dir( "{$from}/{$entry}" ) ? self::copyTree( "{$from}/{$entry}", "{$to}/{$entry}" ) : copy( "{$from}/{$entry}", "{$to}/{$entry}" );
    }
  }

  private static function removeTree ( string $dir ): void {
    if ( !is_dir( $dir ) ) {
      return;
    }
    foreach ( scandir( $dir ) as $entry ) {
      if ( $entry === '.' || $entry === '..' ) {
        continue;
      }
      is_dir( "{$dir}/{$entry}" ) ? self::removeTree( "{$dir}/{$entry}" ) : unlink( "{$dir}/{$entry}" );
    }
    rmdir( $dir );
  }
}
