<?php
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.

declare( strict_types = 1 );

require __DIR__ . '/../vendor/autoload.php';

use WishKnish\Kcore\MlDsa87;
use WishKnish\Kcore\MlKem1024;

// Seal a message to a recipient's ML-KEM-1024 public key; only the secret key opens it.
$recipient = MlKem1024::generate();
$sealed = MlKem1024::seal( $recipient->publicKey, 'hello, post-quantum world', 'greeting-v1' );
$opened = MlKem1024::open( $recipient->secretKey, $sealed, 'greeting-v1' );

// Sign it with ML-DSA-87 and verify the signature.
$signer = MlDsa87::generate();
$signature = MlDsa87::sign( $signer->secretKey, $opened );
$valid = MlDsa87::verify( $signer->publicKey, $opened, $signature );

if ( $opened !== 'hello, post-quantum world' || !$valid ) {
  fwrite( STDERR, "quickstart failed\n" );
  exit( 1 );
}
echo "ok\n";
