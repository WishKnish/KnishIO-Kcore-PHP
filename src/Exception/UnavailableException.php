<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Exception;

/**
 * The kcore library could not be loaded: no ext-ffi, FFI disabled by ffi.enable, no library for
 * this platform, a library without every kcore 0.5.0 symbol, or an ABI other than 1.
 */
final class UnavailableException extends KcoreException {
}
