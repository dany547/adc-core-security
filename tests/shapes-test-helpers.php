<?php
/**
 * Shared helpers for the shape puzzle tests (spec 14.8). Pure PHP, no WordPress.
 * Included by the generator, validator, renderer and captcha tests. Only the
 * test files use mt_srand / mt_rand; production code uses wp_rand.
 */

/**
 * Deterministic integer random source for a seed.
 *
 * @param int $seed Seed.
 * @return callable function( int $min, int $max ): int
 */
function shapes_seeded_rand( $seed ) {
	mt_srand( (int) $seed );
	return function ( $min, $max ) {
		return mt_rand( $min, $max );
	};
}

/**
 * Distance from point to segment, in lu.
 *
 * @param array $p Point array( x, y ).
 * @param array $a Segment start.
 * @param array $b Segment end.
 * @return float
 */
function shapes_seg_dist( $p, $a, $b ) {
	return ADC_Security_Shapes_Generator::point_segment_distance( $p, $a, $b );
}

/**
 * Index of the real anchor (the midpoint anchor) of a given side.
 *
 * @param array $anchors Anchors from a challenge.
 * @param int   $slot    Side index.
 * @return int
 */
function shapes_real_anchor( array $anchors, $slot ) {
	foreach ( $anchors as $index => $anchor ) {
		if ( isset( $anchor['slot'] ) && (int) $anchor['slot'] === (int) $slot ) {
			return $index;
		}
	}
	throw new RuntimeException( 'no real anchor for slot ' . $slot );
}

/**
 * Normalises an x in lu to the 0..10000 wire scale.
 *
 * @param float $x X in lu.
 * @return int
 */
function shapes_norm_x( $x ) {
	return max( 0, min( 10000, (int) round( $x / 360 * 10000 ) ) );
}

/**
 * Normalises a y in lu to the 0..10000 wire scale.
 *
 * @param float $y Y in lu.
 * @return int
 */
function shapes_norm_y( $y ) {
	return max( 0, min( 10000, (int) round( $y / 600 * 10000 ) ) );
}

/**
 * Builds the answer of an ideal human for a stored challenge (spec 14.8).
 *
 * Pointer mode ('p'): each piece is dragged from its cell to its real anchor
 * along an eased quadratic curve, with an error of up to 10 lu at the drop.
 * Keyboard mode ('k'): two points, the cell and then the exact anchor.
 *
 * @param array    $stored Stored challenge (anchors, pieces).
 * @param callable $rand   Integer random source (see shapes_seeded_rand).
 * @param string   $mode   'p' or 'k'.
 * @param float    $now    Reference "now" in seconds (microtime-like).
 * @return array array( $answer, $created ) where $created is the value to store as 'created'.
 */
function ideal_human_answer( array $stored, callable $rand, $mode = 'p', $now = 1000000.0 ) {
	$anchors = $stored['anchors'];
	$pieces  = $stored['pieces'];
	$order   = ADC_Security_Shapes_Generator::shuffle( range( 0, count( $pieces ) - 1 ), $rand );
	$t       = $rand( 600, 1200 );
	$answer  = array();

	foreach ( $order as $i ) {
		$piece = $pieces[ $i ];
		$S     = array( (float) $piece['cell'][0], (float) $piece['cell'][1] );
		$j     = shapes_real_anchor( $anchors, $piece['orig'] );
		$A     = array( (float) $anchors[ $j ]['x'], (float) $anchors[ $j ]['y'] );

		if ( 'k' === $mode ) {
			$D   = $rand( 250, 600 );
			$pts = array(
				array( shapes_norm_x( $S[0] ), shapes_norm_y( $S[1] ), (int) $t ),
				array( shapes_norm_x( $A[0] ), shapes_norm_y( $A[1] ), (int) ( $t + $D ) ),
			);
		} else {
			// Drop point: the anchor plus an error uniform in a disc of radius 10 lu.
			$radius = 10 * sqrt( $rand( 0, 1000000 ) / 1000000 );
			$theta  = ADC_Security_Shapes_Generator::rand_float( $rand, 0, 2 * M_PI );
			$E      = array( $A[0] + $radius * cos( $theta ), $A[1] + $radius * sin( $theta ) );

			$m  = $rand( 8, 24 );
			$D  = $rand( 350, 1100 );
			$dx = $E[0] - $S[0];
			$dy = $E[1] - $S[1];
			$len = hypot( $dx, $dy );
			$nx  = -$dy / $len;
			$ny  = $dx / $len;
			$off = ADC_Security_Shapes_Generator::rand_float( $rand, 15, 45 ) * ( 0 === $rand( 0, 1 ) ? -1 : 1 );
			$cx  = ( $S[0] + $E[0] ) / 2 + $nx * $off;
			$cy  = ( $S[1] + $E[1] ) / 2 + $ny * $off;

			$pts = array();
			for ( $q = 0; $q < $m; $q++ ) {
				$u = $q / ( $m - 1 );
				$s = 3 * $u * $u - 2 * $u * $u * $u;
				$x = ( 1 - $s ) * ( 1 - $s ) * $S[0] + 2 * ( 1 - $s ) * $s * $cx + $s * $s * $E[0];
				$y = ( 1 - $s ) * ( 1 - $s ) * $S[1] + 2 * ( 1 - $s ) * $s * $cy + $s * $s * $E[1];
				if ( $q > 0 ) {
					$x += ADC_Security_Shapes_Generator::rand_float( $rand, -0.8, 0.8 );
					$y += ADC_Security_Shapes_Generator::rand_float( $rand, -0.8, 0.8 );
				}
				$pts[] = array( shapes_norm_x( $x ), shapes_norm_y( $y ), (int) ( $t + round( $u * $D ) ) );
			}
		}

		$answer[] = array(
			'i' => (int) $i,
			'a' => (int) $j,
			'r' => 0,
			'm' => $mode,
			'g' => array( $pts ),
		);
		$t += $D + $rand( 150, 500 );
	}

	$created = $now - ( $t / 1000 + ADC_Security_Shapes_Generator::rand_float( $rand, 0.5, 3.0 ) );

	return array( array( 'v' => 1, 'p' => $answer ), $created );
}
