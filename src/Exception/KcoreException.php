<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Exception;

use RuntimeException;

/**
 * Base of every error this package throws. Catch it to handle all three kinds at once.
 */
class KcoreException extends RuntimeException {
}
