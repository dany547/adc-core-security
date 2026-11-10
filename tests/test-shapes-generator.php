<?php
/**
 * Shape puzzle generator tests (spec 14.8, pure geometry, no WordPress, no GD).
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

require_once __DIR__ . '/shapes-test-helpers.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-generator.php';

$GLOBALS['gen_failures'] = array();

/**
 * Records a failure with its context.
 *
 * @param string $label Label.
 * @param string $msg   Details.
 */
function gen_fail( $label, $msg = '' ) {
	$GLOBALS['gen_failures'][] = $label . ( '' !== $msg ? ' : ' . $msg : '' );
}

/**
 * Checks the rules of spec 14.3 and 14.4 on one challenge. Returns the first
 * violated rule as a string, or null when the challenge passes.
 *
 * @param array $ch Challenge from generate() or build_fallback().
 * @return string|null
 */
function gen_check_challenge( array $ch ) {
	$G     = 'ADC_Security_Shapes_Generator';
	$verts = $ch['verts'];
	$slots = $ch['slots'];
	$n     = count( $verts );

	// Rule 1: polygon rules (spec 14.3.1).
	if ( ! $G::polygon_ok( $verts ) ) {
		return 'polygon_ok false';
	}
	if ( $n !== count( $slots ) || $n !== (int) $ch['n'] ) {
		return 'slot count';
	}
	foreach ( $slots as $s => $slot ) {
		if ( $slot['len'] < 32 || $slot['len'] > 96 ) {
			return 'slot length out of range';
		}
		$next = $slots[ ( $s + 1 ) % $n ];
		if ( abs( $slot['x2'] - $next['x1'] ) > 0.05 || abs( $slot['y2'] - $next['y1'] ) > 0.05 ) {
			return 'polygon not closed at side ' . $s;
		}
	}

	$anchors = $ch['anchors'];
	$decoys  = array();
	foreach ( $anchors as $idx => $anchor ) {
		if ( -1 === (int) $anchor['slot'] ) {
			$decoys[] = $idx;
		}
		if ( $anchor['x'] < 16 || $anchor['x'] > 344 || $anchor['y'] < 16 || $anchor['y'] > 224 ) {
			return 'anchor outside [16,344]x[16,224]';
		}
	}

	// Rule 3: decoys (4-6), 52 lu from every side, 60 lu from every other anchor.
	if ( count( $decoys ) < 4 || count( $decoys ) > 6 ) {
		return 'decoy count ' . count( $decoys );
	}
	foreach ( $decoys as $d ) {
		$p = array( $anchors[ $d ]['x'], $anchors[ $d ]['y'] );
		foreach ( $slots as $slot ) {
			if ( shapes_seg_dist( $p, array( $slot['x1'], $slot['y1'] ), array( $slot['x2'], $slot['y2'] ) ) < 52 - 1e-9 ) {
				return 'decoy closer than 52 to a side';
			}
		}
		foreach ( $anchors as $o => $other ) {
			if ( $o === $d ) {
				continue;
			}
			if ( hypot( $p[0] - $other['x'], $p[1] - $other['y'] ) < 60 - 1e-9 ) {
				return 'decoy closer than 60 to another anchor';
			}
		}
	}

	// Rule 4: pieces.
	$pieces = $ch['pieces'];
	if ( count( $pieces ) !== $n ) {
		return 'piece count';
	}
	$origs = array();
	$cells = array();
	foreach ( $pieces as $piece ) {
		$origs[] = $piece['orig'];
		$cells[] = $piece['cell'][0] . ',' . $piece['cell'][1];
		if ( 0 !== $piece['k'] ) {
			return 'k is not 0';
		}
		if ( $piece['a0'] !== $slots[ $piece['orig'] ]['ang'] ) {
			return 'a0 differs from slot angle';
		}
		$cx = $piece['cell'][0];
		$cy = $piece['cell'][1];
		if ( $piece['rect'] !== array( ( $cx - 60 ) * 2, ( $cy - 60 ) * 2, 240, 240 ) ) {
			return 'rect does not match cell';
		}
	}
	sort( $origs );
	if ( $origs !== range( 0, $n - 1 ) ) {
		return 'pieces do not cover every side once';
	}
	if ( count( array_unique( $cells ) ) !== $n ) {
		return 'cells not distinct';
	}

	// Rule 5 (e): a piece fits inside its cell.
	foreach ( $pieces as $piece ) {
		$len = $piece['len'];
		$a0  = deg2rad( $piece['a0'] );
		if ( $len * abs( cos( $a0 ) ) + 5 + 1.2 > 120 - 2 * 8 || $len * abs( sin( $a0 ) ) + 5 + 1.2 > 120 - 2 * 8 ) {
			return 'piece does not fit its cell';
		}
	}

	// Rule 6: a piece dropped on its own anchor covers the side within 1.5 lu.
	foreach ( $pieces as $piece ) {
		$j    = shapes_real_anchor( $anchors, $piece['orig'] );
		$A    = array( $anchors[ $j ]['x'], $anchors[ $j ]['y'] );
		$slot = $slots[ $piece['orig'] ];
		$a0   = deg2rad( $piece['a0'] );
		$h    = $piece['len'] / 2;
		$P1   = array( $A[0] - $h * cos( $a0 ), $A[1] - $h * sin( $a0 ) );
		$P2   = array( $A[0] + $h * cos( $a0 ), $A[1] + $h * sin( $a0 ) );
		$S1   = array( $slot['x1'], $slot['y1'] );
		$S2   = array( $slot['x2'], $slot['y2'] );
		$err  = min(
			max( hypot( $P1[0] - $S1[0], $P1[1] - $S1[1] ), hypot( $P2[0] - $S2[0], $P2[1] - $S2[1] ) ),
			max( hypot( $P1[0] - $S2[0], $P1[1] - $S2[1] ), hypot( $P2[0] - $S1[0], $P2[1] - $S1[1] ) )
		);
		if ( $err > 1.5 ) {
			return sprintf( 'piece orig %d misaligned by %.3f lu', $piece['orig'], $err );
		}
	}

	// Rule 7: snap safety. Near a side, the nearest anchor is the side's own.
	foreach ( $slots as $s => $slot ) {
		$j   = shapes_real_anchor( $anchors, $s );
		$S1  = array( $slot['x1'], $slot['y1'] );
		$S2  = array( $slot['x2'], $slot['y2'] );
		$len = $slot['len'];
		$u   = array( ( $S2[0] - $S1[0] ) / $len, ( $S2[1] - $S1[1] ) / $len );
		$nr  = array( -$u[1], $u[0] );
		$mid = array( $slot['mx'], $slot['my'] );

		for ( $along = -10; $along <= 10; $along += 2 ) {
			for ( $lat = -6; $lat <= 6; $lat += 2 ) {
				$P    = array( $mid[0] + $along * $u[0] + $lat * $nr[0], $mid[1] + $along * $u[1] + $lat * $nr[1] );
				$best = -1;
				$bd   = INF;
				foreach ( $anchors as $o => $anchor ) {
					$d = hypot( $P[0] - $anchor['x'], $P[1] - $anchor['y'] );
					if ( $d < $bd ) {
						$bd   = $d;
						$best = $o;
					}
				}
				if ( $best !== $j ) {
					return sprintf( 'snap: side %d nearest anchor is not its own near midpoint', $s );
				}
			}
		}

		for ( $pos = 0; $pos <= $len; $pos += 2 ) {
			for ( $lat = -8; $lat <= 8; $lat += 2 ) {
				$P = array( $S1[0] + $pos * $u[0] + $lat * $nr[0], $S1[1] + $pos * $u[1] + $lat * $nr[1] );
				foreach ( $decoys as $d ) {
					if ( hypot( $P[0] - $anchors[ $d ]['x'], $P[1] - $anchors[ $d ]['y'] ) < 44 - 1e-6 ) {
						return sprintf( 'snap: side %d within 8 lu reaches a decoy', $s );
					}
				}
			}
		}
	}

	return null;
}

// -----------------------------------------------------------------------------
// 1. Random challenges, every n, 2000 seeds each.
// -----------------------------------------------------------------------------
foreach ( array( 4, 5, 6, 7 ) as $n ) {
	for ( $seed = 1; $seed <= 2000; $seed++ ) {
		$ch = ADC_Security_Shapes_Generator::generate( shapes_seeded_rand( $seed ), $n );
		if ( $n !== (int) $ch['n'] ) {
			gen_fail( "n=$n seed=$seed", 'wrong n' );
			continue;
		}
		$why = gen_check_challenge( $ch );
		if ( null !== $why ) {
			gen_fail( "n=$n seed=$seed", $why );
		}
	}
}

// -----------------------------------------------------------------------------
// 2. Closure: the circle solver gives a closed polygon with the requested sides.
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 500; $seed++ ) {
	$ch      = ADC_Security_Shapes_Generator::generate( shapes_seeded_rand( $seed ) );
	$lengths = array();
	foreach ( $ch['slots'] as $slot ) {
		$lengths[] = $slot['len'];
	}
	$rho = ADC_Security_Shapes_Generator::solve_radius( $lengths );
	if ( null === $rho ) {
		gen_fail( "closure seed=$seed", 'solve_radius returned null for an emitted polygon' );
		continue;
	}
	$sum = 0.0;
	foreach ( $lengths as $l ) {
		$sum += 2 * asin( min( 1.0, $l / ( 2 * $rho ) ) );
	}
	if ( abs( $sum - 2 * M_PI ) > 1e-6 ) {
		gen_fail( "closure seed=$seed", 'central angles do not sum to 2 pi' );
	}
}

// -----------------------------------------------------------------------------
// 3. Pieces: the rules of gen_check_challenge() already cover k, a0, cells, rects.
//    Here: the sides of the emitted polygon are the piece lengths, in order.
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 200; $seed++ ) {
	$ch = ADC_Security_Shapes_Generator::generate( shapes_seeded_rand( $seed ) );
	foreach ( $ch['pieces'] as $piece ) {
		if ( $piece['len'] !== $ch['slots'][ $piece['orig'] ]['len'] ) {
			gen_fail( "piece len seed=$seed", 'len differs from its slot' );
		}
	}
}

// -----------------------------------------------------------------------------
// 4. Fallback: every n and every start angle 0..359 degrees.
// -----------------------------------------------------------------------------
foreach ( array( 4, 5, 6, 7 ) as $n ) {
	for ( $deg = 0; $deg < 360; $deg++ ) {
		$ch  = ADC_Security_Shapes_Generator::build_fallback( $n, shapes_seeded_rand( $n * 1000 + $deg ), deg2rad( $deg ) );
		$why = gen_check_challenge( $ch );
		if ( null !== $why ) {
			gen_fail( "fallback n=$n deg=$deg", $why );
		}
	}
}

// -----------------------------------------------------------------------------
// 5. Determinism and shuffle.
// -----------------------------------------------------------------------------
$a = ADC_Security_Shapes_Generator::generate( shapes_seeded_rand( 42 ) );
$b = ADC_Security_Shapes_Generator::generate( shapes_seeded_rand( 42 ) );
if ( $a !== $b ) {
	gen_fail( 'determinism', 'same seed, different challenge' );
}
$items    = range( 0, 9 );
$shuffled = ADC_Security_Shapes_Generator::shuffle( $items, shapes_seeded_rand( 7 ) );
sort( $shuffled );
if ( $shuffled !== $items ) {
	gen_fail( 'shuffle', 'multiset changed' );
}

// -----------------------------------------------------------------------------
// Report.
// -----------------------------------------------------------------------------
if ( ! empty( $GLOBALS['gen_failures'] ) ) {
	$list = $GLOBALS['gen_failures'];
	foreach ( array_slice( $list, 0, 30 ) as $line ) {
		fwrite( STDERR, 'FAIL: ' . $line . PHP_EOL );
	}
	fwrite( STDERR, count( $list ) . " generator check(s) failed.\n" );
	exit( 1 );
}

fwrite( STDOUT, "Shapes generator tests passed.\n" );
