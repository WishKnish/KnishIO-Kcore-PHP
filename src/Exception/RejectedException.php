<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

namespace WishKnish\Kcore\Exception;

/**
 * kcore refused a well-formed call: a sealed message or AES-256-GCM input that does not open with
 * this key and associated data (tampered, truncated or not for this key), a public key that fails
 * the FIPS 203 check, or a failure of the random generator.
 */
final class RejectedException extends KcoreException {
}
