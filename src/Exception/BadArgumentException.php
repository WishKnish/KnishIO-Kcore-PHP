<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Exception;

/**
 * An argument was refused before kcore was called: a key, seed or input of the wrong length, a
 * context over 255 bytes, a sealed input shorter than its overhead, a size outside its range or an
 * unknown parameter set.
 */
final class BadArgumentException extends KcoreException {
}
