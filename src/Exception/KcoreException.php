<?php

declare( strict_types = 1 );

namespace WishKnish\Kcore\Exception;

use RuntimeException;

/**
 * Base of every error this package throws. Catch it to handle all three kinds at once.
 */
class KcoreException extends RuntimeException {
}
