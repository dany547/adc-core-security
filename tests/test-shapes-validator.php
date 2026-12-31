<?php
/**
 * Shape puzzle validator tests (spec 14.8, pure logic, no WordPress, no GD).
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

require_once __DIR__ . '/shapes-test-helpers.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-generator.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-validator.php';

const SHAPES_VALIDATOR_NOW = 1000000.0;

$GLOBALS['val_failures'] = array();

/**
 * Records a failure.
 *
 * @param string $label Label.
 * @param string $msg   Details.
 */
function val_fail( $label, $msg = '' ) {
	$GLOBALS['val_failures'][] = $label . ( '' !== $msg ? ' : ' . $msg : '' );
}

/**
 * Builds a stored challenge and its ideal answer for one seed.
 *
 * @param int    $seed Seed.
 * @param int    $n    Side count, or null for random 5..7.
 * @param string $mode 'p' or 'k'.
 * @return array array( $stored, $answer )
 */
function val_ideal( $seed, $n = null, $mode = 'p' ) {
	$rand = shapes_seeded_rand( $seed );
	if ( null === $n ) {
		$n = $rand( 5, 7 );
	}
	$stored = ADC_Security_Shapes_Generator::generate( $rand, $n );
	list( $answer, $created ) = ideal_human_answer( $stored, $rand, $mode, SHAPES_VALIDATOR_NOW );
	$stored['created']        = $created;
	return array( $stored, $answer );
}

/**
 * Validates with the default thresholds at the reference time.
 *
 * @param array $stored    Stored challenge.
 * @param array $answer    Answer.
 * @param array $overrides Threshold overrides.
 * @return array
 */
function val_run( array $stored, array $answer, array $overrides = array() ) {
	return ADC_Security_Shapes_Validator::validate( $stored, $answer, SHAPES_VALIDATOR_NOW, $overrides );
}

// -----------------------------------------------------------------------------
// 1. Ideal pointer human, 5000 seeds, n random 5..7.
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 5000; $seed++ ) {
	list( $stored, $answer ) = val_ideal( $seed );
	$res                     = val_run( $stored, $answer );
	if ( true !== $res['ok'] ) {
		val_fail( "ideal pointer seed=$seed n=" . $stored['n'], $res['code'] . ' / ' . $res['reason'] );
	}
}

// 1b. Same with n = 4 (not used by production, but the rules must hold).
for ( $seed = 1; $seed <= 500; $seed++ ) {
	list( $stored, $answer ) = val_ideal( 100000 + $seed, 4 );
	$res                     = val_run( $stored, $answer );
	if ( true !== $res['ok'] ) {
		val_fail( "ideal pointer n=4 seed=" . ( 100000 + $seed ), $res['code'] . ' / ' . $res['reason'] );
	}
}

// -----------------------------------------------------------------------------
// 2. Ideal keyboard human, 500 seeds.
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 500; $seed++ ) {
	list( $stored, $answer ) = val_ideal( 200000 + $seed, null, 'k' );
	$res                     = val_run( $stored, $answer );
	if ( true !== $res['ok'] ) {
		val_fail( 'ideal keyboard seed=' . ( 200000 + $seed ), $res['code'] . ' / ' . $res['reason'] );
	}
}

// -----------------------------------------------------------------------------
// 3. Snap: for each piece, the anchor nearest to its last point within 44 lu
//    is the declared one.
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 500; $seed++ ) {
	list( $stored, $answer ) = val_ideal( 300000 + $seed );
	foreach ( $answer['p'] as $p ) {
		$pts  = end( $p['g'][0] );
		$x    = $pts[0] / 10000 * 360;
		$y    = $pts[1] / 10000 * 600;
		$best = -1;
		$bd   = INF;
		foreach ( $stored['anchors'] as $o => $anchor ) {
			$d = hypot( $x - $anchor['x'], $y - $anchor['y'] );
			if ( $d < $bd ) {
				$bd   = $d;
				$best = $o;
			}
		}
		if ( $best !== $p['a'] || $bd > 44 ) {
			val_fail( 'snap seed=' . ( 300000 + $seed ), 'nearest anchor ' . $best . ' at ' . round( $bd, 2 ) . ' lu, declared ' . $p['a'] );
		}
	}
}

// -----------------------------------------------------------------------------
// 4. Structure: r = 1 and other malformed answers.
// -----------------------------------------------------------------------------
list( $stored, $answer ) = val_ideal( 7 );
$res                     = val_run( $stored, $answer );
if ( true !== $res['ok'] ) {
	val_fail( 'baseline seed=7', $res['reason'] );
}

$bad = $answer;
$bad['p'][0]['r'] = 1;
if ( 'malformed' !== val_run( $stored, $bad )['code'] ) {
	val_fail( 'r = 1 is not malformed' );
}

$bad = $answer;
$bad['v'] = 2;
if ( 'malformed' !== val_run( $stored, $bad )['code'] ) {
	val_fail( 'v = 2 is not malformed' );
}

$bad = $answer;
$bad['p'][0]['g'][0][0][0] = 10001;
if ( 'malformed' !== val_run( $stored, $bad )['code'] ) {
	val_fail( 'coordinate 10001 is not malformed' );
}

$bad = $answer;
$last = count( $bad['p'][0]['g'][0] ) - 1;
$bad['p'][0]['g'][0][ $last ][2] = $bad['p'][0]['g'][0][0][2] - 1;
if ( 'malformed' !== val_run( $stored, $bad )['code'] ) {
	val_fail( 'decreasing t is not malformed' );
}

$bad = $answer;
$bad['p'][1]['a'] = $bad['p'][0]['a'];
if ( 'malformed' !== val_run( $stored, $bad )['code'] ) {
	val_fail( 'duplicate anchor is not malformed' );
}

$bad = $answer;
array_pop( $bad['p'] );
if ( 'malformed' !== val_run( $stored, $bad )['code'] ) {
	val_fail( 'missing piece is not malformed' );
}

$bad = $answer;
$bad['p'][0]['g'][0] = array_slice( $bad['p'][0]['g'][0], 0, 3 );
if ( 'malformed' !== val_run( $stored, $bad )['code'] ) {
	val_fail( 'gesture of 3 points is not malformed' );
}

// -----------------------------------------------------------------------------
// 5. Geometry: swapping the anchors of two pieces (different lengths) fails.
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 200; $seed++ ) {
	list( $stored, $answer ) = val_ideal( 400000 + $seed );
	$count                   = count( $answer['p'] );
	for ( $i = 0; $i < $count; $i++ ) {
		for ( $k = $i + 1; $k < $count; $k++ ) {
			$bad = $answer;
			$tmp = $bad['p'][ $i ]['a'];
			$bad['p'][ $i ]['a'] = $bad['p'][ $k ]['a'];
			$bad['p'][ $k ]['a'] = $tmp;
			$res = val_run( $stored, $bad );
			if ( 'geometry' !== $res['code'] ) {
				val_fail( 'swap seed=' . ( 400000 + $seed ) . " pair $i,$k", $res['code'] . ' / ' . $res['reason'] );
			}
		}
	}
}

// -----------------------------------------------------------------------------
// 6. Geometry: a piece on a decoy fails.
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 200; $seed++ ) {
	list( $stored, $answer ) = val_ideal( 500000 + $seed );
	$decoy = -1;
	foreach ( $stored['anchors'] as $o => $anchor ) {
		if ( -1 === (int) $anchor['slot'] ) {
			$decoy = $o;
			break;
		}
	}
	$bad              = $answer;
	$bad['p'][0]['a'] = $decoy;
	$res              = val_run( $stored, $bad );
	if ( 'geometry' !== $res['code'] ) {
		val_fail( 'decoy seed=' . ( 500000 + $seed ), $res['code'] . ' / ' . $res['reason'] );
	}
}

// -----------------------------------------------------------------------------
// 7. End tolerance: last point 60 lu from the anchor is motion, 50 lu is ok.
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 50; $seed++ ) {
	list( $stored, $answer ) = val_ideal( 600000 + $seed );
	$p      = $answer['p'][0];
	$anchor = $stored['anchors'][ $p['a'] ];
	$piece  = $stored['pieces'][ $p['i'] ];
	$dx     = $piece['cell'][0] - $anchor['x'];
	$dy     = $piece['cell'][1] - $anchor['y'];
	$len    = hypot( $dx, $dy );
	foreach ( array( 60 => 'motion', 50 => 'ok' ) as $dist => $want ) {
		$bad  = $answer;
		$last = count( $bad['p'][0]['g'][0] ) - 1;
		$bad['p'][0]['g'][0][ $last ][0] = shapes_norm_x( $anchor['x'] + $dist * $dx / $len );
		$bad['p'][0]['g'][0][ $last ][1] = shapes_norm_y( $anchor['y'] + $dist * $dy / $len );
		$res = val_run( $stored, $bad );
		$got = $res['ok'] ? 'ok' : $res['code'];
		if ( $got !== $want ) {
			val_fail( "end $dist lu seed=" . ( 600000 + $seed ), "want $want got $got / " . $res['reason'] );
		}
	}
}

// -----------------------------------------------------------------------------
// 8. Thresholds are read, not hardcoded.
// -----------------------------------------------------------------------------
list( $stored, $answer ) = val_ideal( 9 );
if ( 'motion' !== val_run( $stored, $answer, array( 'min_gesture_ms' => 100000 ) )['code'] ) {
	val_fail( 'min_gesture_ms override ignored' );
}

// -----------------------------------------------------------------------------
// 9. Timing.
// -----------------------------------------------------------------------------
list( $stored, $answer ) = val_ideal( 11 );
$stored['created'] = SHAPES_VALIDATOR_NOW - 0.5;
if ( 'timing' !== val_run( $stored, $answer )['code'] ) {
	val_fail( 'solve under 1.2 s is not timing' );
}

list( $stored, $answer ) = val_ideal( 11 );
$stored['created'] = SHAPES_VALIDATOR_NOW - 2;
$bad               = $answer;
$last              = count( $bad['p'][0]['g'][0] ) - 1;
$bad['p'][0]['g'][0][ $last ][2] = 600000;
if ( 'timing' !== val_run( $stored, $bad )['code'] ) {
	val_fail( 'client clock 3 s ahead is not timing' );
}

// -----------------------------------------------------------------------------
// 10. Keyboard rules.
// -----------------------------------------------------------------------------
/**
 * Builds a keyboard-only answer where piece k walks cell -> anchor in two points at $t0 and $t1.
 *
 * @param array $stored Stored challenge.
 * @param int   $t0_base Start time of the first piece, ms.
 * @param int   $step    Time between piece starts, ms.
 * @param int   $span    Duration of each piece, ms.
 * @return array
 */
function val_keyboard_answer( array $stored, $t0_base, $step, $span ) {
	$answer = array( 'v' => 1, 'p' => array() );
	foreach ( $stored['pieces'] as $i => $piece ) {
		$j = shapes_real_anchor( $stored['anchors'], $piece['orig'] );
		$t = $t0_base + $i * $step;
		$answer['p'][] = array(
			'i' => $i,
			'a' => $j,
			'r' => 0,
			'm' => 'k',
			'g' => array(
				array(
					array( shapes_norm_x( $piece['cell'][0] ), shapes_norm_y( $piece['cell'][1] ), $t ),
					array( shapes_norm_x( $stored['anchors'][ $j ]['x'] ), shapes_norm_y( $stored['anchors'][ $j ]['y'] ), $t + $span ),
				),
			),
		);
	}
	return $answer;
}

list( $stored, $answer ) = val_ideal( 13 );
$stored['created'] = SHAPES_VALIDATOR_NOW - 2;

$ok_keys = val_keyboard_answer( $stored, 100, 300, 400 );
$res     = val_run( $stored, $ok_keys );
if ( true !== $res['ok'] ) {
	val_fail( 'keyboard baseline', $res['code'] . ' / ' . $res['reason'] );
}

$short_total = val_keyboard_answer( $stored, 100, 100, 150 );
if ( 'motion' !== val_run( $stored, $short_total )['code'] ) {
	val_fail( 'keyboard total under 1000 ms is not motion' );
}

$fast = val_keyboard_answer( $stored, 100, 300, 400 );
$fast['p'][0]['g'][0][1][2] = $fast['p'][0]['g'][0][0][2] + 10;
if ( 'motion' !== val_run( $stored, $fast )['code'] ) {
	val_fail( 'keyboard step interval 10 ms is not motion' );
}

$off_spot = val_keyboard_answer( $stored, 100, 300, 400 );
$first    = $off_spot['p'][0]['g'][0][0];
$off_spot['p'][0]['g'][0] = array(
	$first,
	array( $first[0], $first[1], $first[2] + 300 ),
	$off_spot['p'][0]['g'][0][1],
);
if ( 'motion' !== val_run( $stored, $off_spot )['code'] ) {
	val_fail( 'keyboard intermediate point off every anchor is not motion' );
}

// -----------------------------------------------------------------------------
// 11. Keyboard-placed piece dragged by pointer:
//     - Old buggy payload (keyboard 2-point gesture + pointer gesture with m='p') fails.
//     - Pointer chain starting from an anchor (not the tray cell) fails.
//     - Returning the piece to the tray and dragging it from the tray cell (mixed 'k' + 'p'
//       answer) produces a payload accepted by the unmodified validator.
// -----------------------------------------------------------------------------
list( $stored, $pointer_answer ) = val_ideal( 19, 5, 'p' );
$stored['created']               = SHAPES_VALIDATOR_NOW - 10;
$key_answer                      = val_keyboard_answer( $stored, 200, 350, 400 );

// Find pointer entry for piece 0.
$ptr_entry_0 = null;
foreach ( $pointer_answer['p'] as $entry ) {
	if ( 0 === $entry['i'] ) {
		$ptr_entry_0 = $entry;
		break;
	}
}

// Old buggy shape: m='p' with keyboard 2-point gesture followed by pointer gesture.
$buggy_mixed                 = $key_answer;
$buggy_mixed['p'][0]['m']    = 'p';
$buggy_mixed['p'][0]['g'][]  = $ptr_entry_0['g'][0];
if ( 'malformed' !== val_run( $stored, $buggy_mixed )['code'] ) {
	val_fail( 'appending pointer gesture to keyboard chain should be rejected as malformed' );
}

// Starting a pointer chain from a board anchor instead of the tray cell is rejected.
$anchor_start_chain = $ptr_entry_0['g'][0];
$other_anchor       = $stored['anchors'][ $key_answer['p'][1]['a'] ];
$anchor_start_chain[0][0] = shapes_norm_x( $other_anchor['x'] );
$anchor_start_chain[0][1] = shapes_norm_y( $other_anchor['y'] );
$off_tray_mixed              = $key_answer;
$off_tray_mixed['p'][0]['m'] = 'p';
$off_tray_mixed['p'][0]['g'] = array( $anchor_start_chain );
$off_tray_res                = val_run( $stored, $off_tray_mixed );
if ( 'motion' !== $off_tray_res['code'] || 'chain start off tray' !== $off_tray_res['reason'] ) {
	val_fail( 'pointer chain starting off tray must fail with chain start off tray', $off_tray_res['code'] . ' / ' . $off_tray_res['reason'] );
}

// Resulting payload after returnToTray() + fresh pointer drag from tray cell:
// remaining pieces stay mode 'k', piece 0 has mode 'p' starting at its tray cell.
$returned_mixed              = $key_answer;
$returned_mixed['p'][0]['m'] = 'p';
$returned_mixed['p'][0]['a'] = $ptr_entry_0['a'];
$returned_mixed['p'][0]['g'] = $ptr_entry_0['g'];
$mixed_res                   = val_run( $stored, $returned_mixed );
if ( true !== $mixed_res['ok'] ) {
	val_fail( 'mixed answer after returning keyboard piece to tray and dragging failed', $mixed_res['code'] . ' / ' . $mixed_res['reason'] );
}

// -----------------------------------------------------------------------------
// Report.
// -----------------------------------------------------------------------------
if ( ! empty( $GLOBALS['val_failures'] ) ) {
	$list = $GLOBALS['val_failures'];
	foreach ( array_slice( $list, 0, 30 ) as $line ) {
		fwrite( STDERR, 'FAIL: ' . $line . PHP_EOL );
	}
	fwrite( STDERR, count( $list ) . " validator check(s) failed.\n" );
	exit( 1 );
}

fwrite( STDOUT, "Shapes validator tests passed.\n" );
