<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Tests;

use PHPUnit\Framework\TestCase;
use WishKnish\Kcore\Tests\Support\Php;

/**
 * T7: the README's quick-start example (examples/quickstart.php) runs and prints "ok".
 */
final class QuickstartTest extends TestCase {

  public function testQuickstartPrintsOk (): void {
    $result = Php::run( dirname( __DIR__ ) . '/examples/quickstart.php' );
    $this->assertSame( "ok\n", $result[ 'stdout' ], $result[ 'stderr' ] );
    $this->assertSame( 0, $result[ 'status' ] );
  }
}
