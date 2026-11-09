<?php
/**
 * QR encoder tests: structural invariants, version selection, and golden
 * matrices for the enrollment payloads the plugin actually renders.
 * Does not require a WordPress installation.
 *
 * The golden hashes below were verified by decoding the rendered symbols with
 * an independent reader, so a change in output here means a real behaviour
 * change (mask, layout, or capacity) rather than a refactor.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
require_once ABSPATH . 'includes/class-adc-security-qr.php';

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

/**
 * @param array $matrix Module matrix.
 * @return string Concatenated rows.
 */
$flatten = static function ( array $matrix ) {
	$flat = '';
	foreach ( $matrix as $row ) {
		$flat .= implode( '', $row );
	}
	return $flat;
};

$payloads = array(
	'otpauth://totp/Example%20Site:dan%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Site&algorithm=SHA1&digits=6&period=30',
	str_repeat( 'x', 150 ),
	'A',
);

// 1. Structural invariants.
foreach ( $payloads as $payload ) {
	$matrix = ADC_Security_QR::matrix( $payload );

	if ( ! is_array( $matrix ) ) {
		$fail( 'Matrix generation failed for a supported payload.' );
	}

	$size = count( $matrix );

	if ( ( $size - 17 ) % 4 !== 0 || $size < 21 || $size > 177 ) {
		$fail( "Invalid symbol size $size." );
	}

	foreach ( $matrix as $row ) {
		if ( count( $row ) !== $size ) {
			$fail( 'Symbol rows are not square.' );
		}
	}

	// Finder patterns: 1:1:3:1:1 along the top-left, top-right, bottom-left edges.
	$finders = array( array( 0, 0 ), array( $size - 7, 0 ), array( 0, $size - 7 ) );

	foreach ( $finders as $origin ) {
		list( $ox, $oy ) = $origin;

		for ( $y = 0; $y < 7; $y++ ) {
			for ( $x = 0; $x < 7; $x++ ) {
				$distance = max( abs( $x - 3 ), abs( $y - 3 ) );
				$expected = ( 2 !== $distance && 4 !== $distance ) ? 1 : 0;

				if ( $matrix[ $oy + $y ][ $ox + $x ] !== $expected ) {
					$fail( "Finder pattern damaged at $ox,$oy." );
				}
			}
		}
	}

	// Timing patterns alternate along row 6 and column 6 (outside the finders).
	for ( $i = 8; $i < $size - 8; $i++ ) {
		$expected = 0 === $i % 2 ? 1 : 0;

		if ( $matrix[6][ $i ] !== $expected ) {
			$fail( "Horizontal timing pattern damaged at $i." );
		}

		if ( $matrix[ $i ][6] !== $expected ) {
			$fail( "Vertical timing pattern damaged at $i." );
		}
	}

	// Fixed dark module, directly above the bottom-left finder's separator.
	if ( 1 !== $matrix[ $size - 8 ][8] ) {
		$fail( 'Dark module is missing.' );
	}

	// Both format information copies must agree and select error correction M.
	$first  = array();
	$second = array();

	for ( $i = 0; $i <= 5; $i++ ) {
		$first[ $i ] = $matrix[ $i ][8];
	}
	$first[6]  = $matrix[7][8];
	$first[7]  = $matrix[8][8];
	$first[8]  = $matrix[8][7];
	for ( $i = 9; $i < 15; $i++ ) {
		$first[ $i ] = $matrix[8][14 - $i];
	}

	for ( $i = 0; $i < 8; $i++ ) {
		$second[ $i ] = $matrix[8][ $size - 1 - $i ];
	}
	for ( $i = 8; $i < 15; $i++ ) {
		$second[ $i ] = $matrix[ $size - 15 + $i ][8];
	}

	if ( $first !== $second ) {
		$fail( 'The two format information copies disagree.' );
	}

	$format_bits = 0;

	foreach ( $first as $i => $bit ) {
		if ( 1 === $bit ) {
			$format_bits |= ( 1 << $i );
		}
	}

	$format_raw  = $format_bits ^ 0x5412;
	$ecl_bits    = ( $format_raw >> 13 ) & 0x03;
	$chosen_mask = ( $format_raw >> 10 ) & 0x07;

	if ( 0 !== $ecl_bits ) {
		$fail( 'Format information does not declare error correction level M.' );
	}

	// The declared format value must be a valid BCH(15,5) codeword.
	$format_data      = ( $ecl_bits << 3 ) | $chosen_mask;
	$format_remainder = $format_data;

	for ( $i = 0; $i < 10; $i++ ) {
		$format_remainder = ( $format_remainder << 1 ) ^ ( ( $format_remainder >> 9 ) * 0x537 );
	}

	if ( ( ( ( $format_data << 10 ) | $format_remainder ) ^ 0x5412 ) !== $format_bits ) {
		$fail( 'Format information is not a valid BCH codeword.' );
	}
}

// 2. Version selection: error correction level M byte capacities are 14, 26, 42, 62, 84, 106.
$version_for = static function ( $length ) {
	$matrix = ADC_Security_QR::matrix( str_repeat( 'a', $length ) );
	return count( $matrix );
};

$expectations = array(
	1   => 21, // Version 1.
	14  => 21,
	15  => 25, // Version 2.
	106 => 41, // Version 6.
	107 => 45, // Version 7.
);

foreach ( $expectations as $length => $expected_size ) {
	$size = $version_for( $length );

	if ( $size !== $expected_size ) {
		$fail( "Payload of $length bytes produced size $size, expected $expected_size." );
	}
}

// 3. Payloads that cannot fit a version 40 symbol must fail cleanly.
if ( false !== ADC_Security_QR::matrix( str_repeat( 'a', 2400 ) ) ) {
	$fail( 'An oversized payload should not produce a symbol.' );
}

if ( '' !== ADC_Security_QR::svg( str_repeat( 'a', 2400 ) ) ) {
	$fail( 'An oversized payload should not produce SVG output.' );
}

// 4. Golden matrices: guards against layout, mask, or padding regressions.
$golden = array(
	127 => 'f0f10a3502773f6ea163ce3154832a12cc663237',
	150 => '317e2540eb3f5f3f0fe6c6a101bc0df15388558d',
	1   => '444d3cd9b5a3fc15d7b2816edba96777efb85194',
);

foreach ( $payloads as $index => $payload ) {
	$hash = substr( sha1( $flatten( ADC_Security_QR::matrix( $payload ) ) ), 0, 40 );
	$key  = strlen( $payload );

	if ( ! isset( $golden[ $key ] ) || $golden[ $key ] !== $hash ) {
		$fail( "Golden matrix mismatch for payload #$index (len $key): $hash." );
	}
}

// 5. SVG output is well-formed and only contains the expected markup.
$svg = ADC_Security_QR::svg( $payloads[0] );

if ( false === strpos( $svg, '<svg' ) || false === strpos( $svg, '</svg>' ) ) {
	$fail( 'SVG output is missing its root element.' );
}

if ( preg_match( '/<script|<image|on[a-z]+=/i', $svg ) ) {
	$fail( 'SVG output contains unexpected markup.' );
}

echo "QR tests passed." . PHP_EOL;
