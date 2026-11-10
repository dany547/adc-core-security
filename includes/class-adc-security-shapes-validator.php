<?php
/**
 * ADC Security Shapes Validator
 *
 * Pure check of a shape puzzle answer: structure, timing, geometry and motion.
 * Makes no WordPress calls, so it can be unit tested without WordPress.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Shapes_Validator {

	/**
	 * Trajectory and timing thresholds. Filtered in the glue class, not here.
	 *
	 * @var array
	 */
	const DEFAULT_THRESHOLDS = array(
		// Geometry.
		'len_tol'             => 4.0,
		'angle_tol'           => 2.0,
		// Pointer.
		'min_points'          => 4,
		'max_points'          => 30,
		'max_gestures'        => 4,
		'min_gesture_ms'      => 80,
		'min_chain_ms'        => 120,
		'max_chain_ms'        => 30000,
		'max_step'            => 160.0,
		'min_travel'          => 20.0,
		'start_tol'           => 8.0,
		'chain_tol'           => 8.0,
		'end_tol'             => 52.0,
		'straight_dev'        => 0.75,
		'speed_cv'            => 0.05,
		'overlap_tol_ms'      => 5,
		// Keyboard.
		'key_min_interval_ms' => 25,
		'key_min_piece_ms'    => 150,
		'key_min_total_ms'    => 1000,
		'anchor_tol'          => 2.0,
		// Global time.
		'min_solve_ms'        => 1200,
		'clock_slack_ms'      => 3000,
	);

	/**
	 * Validate a submitted answer against the stored challenge.
	 *
	 * @param array $stored     Stored transient value (generator output plus glue fields).
	 * @param array $answer     Decoded JSON answer.
	 * @param float $now        microtime( true ).
	 * @param array $thresholds Threshold overrides (merged over DEFAULT_THRESHOLDS).
	 * @return array{ok:bool, code:string, reason:string} code is ok|malformed|geometry|motion|timing.
	 */
	public static function validate( array $stored, array $answer, $now, array $thresholds ) {
		$t = array_merge( self::DEFAULT_THRESHOLDS, $thresholds );

		if ( ! isset( $stored['n'], $stored['slots'], $stored['pieces'], $stored['anchors'], $stored['created'] ) ) {
			return self::fail( 'malformed', 'stored challenge incomplete' );
		}

		$n       = (int) $stored['n'];
		$slots   = $stored['slots'];
		$pieces  = $stored['pieces'];
		$anchors = $stored['anchors'];

		// 1. Structure.
		$result = self::check_structure( $answer, $n, count( $anchors ), $t );
		if ( null !== $result ) {
			return $result;
		}

		// 2. Global timing.
		$elapsed_ms = ( (float) $now - (float) $stored['created'] ) * 1000;
		if ( $elapsed_ms < $t['min_solve_ms'] ) {
			return self::fail( 'timing', 'solved too fast' );
		}
		$max_t = 0;
		foreach ( $answer['p'] as $p ) {
			foreach ( $p['g'] as $gesture ) {
				foreach ( $gesture as $pt ) {
					$max_t = max( $max_t, $pt[2] );
				}
			}
		}
		if ( $max_t > $elapsed_ms + $t['clock_slack_ms'] ) {
			return self::fail( 'timing', 'client clock ahead of server' );
		}

		// 3. Geometry.
		foreach ( $answer['p'] as $p ) {
			$anchor = $anchors[ $p['a'] ];
			if ( ! isset( $anchor['slot'] ) || (int) $anchor['slot'] < 0 ) {
				return self::fail( 'geometry', 'decoy anchor' );
			}
			$slot  = $slots[ (int) $anchor['slot'] ];
			$piece = $pieces[ $p['i'] ];

			if ( abs( (float) $piece['len'] - (float) $slot['len'] ) > $t['len_tol'] ) {
				return self::fail( 'geometry', 'length mismatch' );
			}

			// No rotation: the piece is drawn at its final angle, so a0 is compared directly.
			$diff = abs( (float) $piece['a0'] - (float) $slot['ang'] );
			$diff  = min( $diff, 180 - $diff );
			if ( $diff > $t['angle_tol'] ) {
				return self::fail( 'geometry', 'angle mismatch' );
			}
		}

		// 4. Pointer trajectories, then overlap between pointer gestures.
		$intervals = array();
		foreach ( $answer['p'] as $p ) {
			foreach ( $p['g'] as $gesture ) {
				if ( 'p' === $p['m'] ) {
					$intervals[] = array( $gesture[0][2], $gesture[ count( $gesture ) - 1 ][2] );
				}
			}
			if ( 'p' !== $p['m'] ) {
				continue;
			}
			$result = self::check_pointer_piece( $p, $pieces[ $p['i'] ], $anchors, $t );
			if ( null !== $result ) {
				return $result;
			}
		}

		usort(
			$intervals,
			function ( $a, $b ) {
				return $a[0] <=> $b[0];
			}
		);
		for ( $q = 1, $count = count( $intervals ); $q < $count; $q++ ) {
			if ( $intervals[ $q ][0] < $intervals[ $q - 1 ][1] - $t['overlap_tol_ms'] ) {
				return self::fail( 'motion', 'overlapping gestures' );
			}
		}

		// 5. Keyboard.
		$has_key = false;
		$key_t0  = null;
		$key_t1  = null;
		foreach ( $answer['p'] as $p ) {
			if ( 'k' !== $p['m'] ) {
				continue;
			}
			$result = self::check_keyboard_piece( $p, $pieces[ $p['i'] ], $anchors, $t );
			if ( null !== $result ) {
				return $result;
			}
			$gesture = $p['g'][0];
			$first_t = $gesture[0][2];
			$last_t  = $gesture[ count( $gesture ) - 1 ][2];
			$key_t0  = null === $key_t0 ? $first_t : min( $key_t0, $first_t );
			$key_t1  = null === $key_t1 ? $last_t : max( $key_t1, $last_t );
			$has_key = true;
		}
		if ( $has_key && ( $key_t1 - $key_t0 ) < $t['key_min_total_ms'] ) {
			return self::fail( 'motion', 'keyboard total too short' );
		}

		return array(
			'ok'     => true,
			'code'   => 'ok',
			'reason' => 'ok',
		);
	}

	/**
	 * Structure checks. Returns null when the answer is well formed.
	 *
	 * @param array $answer       Decoded answer.
	 * @param int   $n            Number of pieces.
	 * @param int   $anchor_count Number of anchors.
	 * @param array $t            Thresholds.
	 * @return array|null
	 */
	private static function check_structure( array $answer, $n, $anchor_count, array $t ) {
		if ( ! isset( $answer['v'], $answer['p'] ) || 1 !== $answer['v'] ) {
			return self::fail( 'malformed', 'bad envelope' );
		}
		if ( ! self::is_list( $answer['p'] ) || count( $answer['p'] ) !== $n ) {
			return self::fail( 'malformed', 'piece count' );
		}

		$seen_i = array();
		$seen_a = array();

		foreach ( $answer['p'] as $p ) {
			if ( ! is_array( $p ) || ! isset( $p['i'], $p['a'], $p['r'], $p['m'], $p['g'] ) ) {
				return self::fail( 'malformed', 'bad piece' );
			}
			if ( ! is_int( $p['i'] ) || $p['i'] < 0 || $p['i'] >= $n ) {
				return self::fail( 'malformed', 'piece index' );
			}
			if ( ! is_int( $p['a'] ) || $p['a'] < 0 || $p['a'] >= $anchor_count ) {
				return self::fail( 'malformed', 'anchor index' );
			}
			if ( ! is_int( $p['r'] ) || 0 !== $p['r'] ) {
				return self::fail( 'malformed', 'rotation' );
			}
			if ( ! in_array( $p['m'], array( 'p', 'k' ), true ) ) {
				return self::fail( 'malformed', 'mode' );
			}
			if ( ! self::is_list( $p['g'] ) || empty( $p['g'] ) ) {
				return self::fail( 'malformed', 'gestures' );
			}
			if ( isset( $seen_i[ $p['i'] ] ) || isset( $seen_a[ $p['a'] ] ) ) {
				return self::fail( 'malformed', 'duplicate piece or anchor' );
			}
			$seen_i[ $p['i'] ] = true;
			$seen_a[ $p['a'] ] = true;

			if ( 'p' === $p['m'] && count( $p['g'] ) > $t['max_gestures'] ) {
				return self::fail( 'malformed', 'too many gestures' );
			}
			if ( 'k' === $p['m'] && 1 !== count( $p['g'] ) ) {
				return self::fail( 'malformed', 'keyboard gesture count' );
			}

			foreach ( $p['g'] as $gesture ) {
				if ( ! is_array( $gesture ) || empty( $gesture ) || ! self::is_list( $gesture ) ) {
					return self::fail( 'malformed', 'gesture' );
				}
				$count = count( $gesture );
				if ( 'p' === $p['m'] ) {
					if ( $count < $t['min_points'] || $count > $t['max_points'] ) {
						return self::fail( 'malformed', 'points per gesture' );
					}
				} elseif ( $count < 2 || $count > 64 ) {
					return self::fail( 'malformed', 'keyboard points' );
				}

				$prev_t = -1;
				foreach ( $gesture as $pt ) {
					if ( ! is_array( $pt ) || 3 !== count( $pt ) || ! self::is_list( $pt ) ) {
						return self::fail( 'malformed', 'point' );
					}
					if ( ! is_int( $pt[0] ) || ! is_int( $pt[1] ) || ! is_int( $pt[2] ) ) {
						return self::fail( 'malformed', 'point type' );
					}
					if ( $pt[0] < 0 || $pt[0] > 10000 || $pt[1] < 0 || $pt[1] > 10000 || $pt[2] < 0 || $pt[2] > 600000 ) {
						return self::fail( 'malformed', 'point range' );
					}
					if ( $pt[2] < $prev_t ) {
						return self::fail( 'malformed', 'time order' );
					}
					$prev_t = $pt[2];
				}
			}
		}

		return null;
	}

	/**
	 * Pointer trajectory checks for one piece. Returns null when it passes.
	 *
	 * @param array $p       Answer entry with m = 'p'.
	 * @param array $piece   Stored piece.
	 * @param array $anchors Stored anchors.
	 * @param array $t       Thresholds.
	 * @return array|null
	 */
	private static function check_pointer_piece( array $p, array $piece, array $anchors, array $t ) {
		$chain = array();
		foreach ( $p['g'] as $gesture ) {
			$points = array();
			foreach ( $gesture as $pt ) {
				$points[] = self::to_lu( $pt );
			}
			$chain[] = $points;
		}

		$first = $chain[0][0];
		if ( self::dist( $first[0], $first[1], $piece['cell'][0], $piece['cell'][1] ) > $t['start_tol'] ) {
			return self::fail( 'motion', 'chain start off tray' );
		}

		$total_ms     = 0;
		$last_index   = count( $chain ) - 1;
		$prev_anchor  = -1;

		foreach ( $chain as $k => $points ) {
			$count = count( $points );
			$dur   = $points[ $count - 1 ][2] - $points[0][2];
			if ( $dur < $t['min_gesture_ms'] ) {
				return self::fail( 'motion', 'gesture too short' );
			}
			$total_ms += $dur;

			for ( $q = 0; $q < $count - 1; $q++ ) {
				if ( self::dist( $points[ $q ][0], $points[ $q ][1], $points[ $q + 1 ][0], $points[ $q + 1 ][1] ) > $t['max_step'] ) {
					return self::fail( 'motion', 'teleport step' );
				}
			}

			if ( $k > 0 ) {
				$anchor = $anchors[ $prev_anchor ];
				if ( self::dist( $points[0][0], $points[0][1], $anchor['x'], $anchor['y'] ) > $t['chain_tol'] ) {
					return self::fail( 'motion', 'gesture start off anchor' );
				}
			}

			if ( self::is_robotic( $points, $t ) ) {
				return self::fail( 'motion', 'robotic stroke' );
			}

			if ( $k < $last_index ) {
				$last        = $points[ $count - 1 ];
				$prev_anchor = self::nearest_anchor( $last[0], $last[1], $anchors, $t['end_tol'] );
				if ( -1 === $prev_anchor ) {
					return self::fail( 'motion', 'gesture ended off anchor' );
				}
			}
		}

		if ( $total_ms < $t['min_chain_ms'] || $total_ms > $t['max_chain_ms'] ) {
			return self::fail( 'motion', 'chain duration' );
		}

		$last = $chain[ $last_index ][ count( $chain[ $last_index ] ) - 1 ];
		if ( self::dist( $first[0], $first[1], $last[0], $last[1] ) < $t['min_travel'] ) {
			return self::fail( 'motion', 'chain too short' );
		}

		$target = $anchors[ $p['a'] ];
		if ( self::dist( $last[0], $last[1], $target['x'], $target['y'] ) > $t['end_tol'] ) {
			return self::fail( 'motion', 'chain end off anchor' );
		}

		return null;
	}

	/**
	 * Keyboard step checks for one piece. Returns null when it passes.
	 *
	 * @param array $p       Answer entry with m = 'k'.
	 * @param array $piece   Stored piece.
	 * @param array $anchors Stored anchors.
	 * @param array $t       Thresholds.
	 * @return array|null
	 */
	private static function check_keyboard_piece( array $p, array $piece, array $anchors, array $t ) {
		$points = array();
		foreach ( $p['g'][0] as $pt ) {
			$points[] = self::to_lu( $pt );
		}
		$count = count( $points );
		$first = $points[0];

		$on_cell   = self::dist( $first[0], $first[1], $piece['cell'][0], $piece['cell'][1] ) <= $t['start_tol'];
		$on_anchor = -1 !== self::nearest_anchor( $first[0], $first[1], $anchors, $t['anchor_tol'] );
		if ( ! $on_cell && ! $on_anchor ) {
			return self::fail( 'motion', 'key start off spot' );
		}

		for ( $q = 1; $q < $count; $q++ ) {
			if ( -1 === self::nearest_anchor( $points[ $q ][0], $points[ $q ][1], $anchors, $t['anchor_tol'] ) ) {
				return self::fail( 'motion', 'key step off spot' );
			}
		}

		$last   = $points[ $count - 1 ];
		$target = $anchors[ $p['a'] ];
		if ( self::dist( $last[0], $last[1], $target['x'], $target['y'] ) > $t['anchor_tol'] ) {
			return self::fail( 'motion', 'key end off anchor' );
		}

		for ( $q = 0; $q < $count - 1; $q++ ) {
			if ( $points[ $q + 1 ][2] - $points[ $q ][2] < $t['key_min_interval_ms'] ) {
				return self::fail( 'motion', 'key interval too short' );
			}
		}

		if ( $last[2] - $first[2] < $t['key_min_piece_ms'] ) {
			return self::fail( 'motion', 'key piece too short' );
		}

		return null;
	}

	/**
	 * Whether a stroke is both straight and at constant speed (a robot line).
	 *
	 * @param array $points Points as [x_lu, y_lu, t_ms].
	 * @param array $t      Thresholds.
	 * @return bool
	 */
	private static function is_robotic( array $points, array $t ) {
		$count  = count( $points );
		$speeds = array();

		for ( $q = 0; $q < $count - 1; $q++ ) {
			$dt = $points[ $q + 1 ][2] - $points[ $q ][2];
			if ( $dt > 0 ) {
				$speeds[] = self::dist( $points[ $q ][0], $points[ $q ][1], $points[ $q + 1 ][0], $points[ $q + 1 ][1] ) / $dt;
			}
		}
		if ( count( $speeds ) < 3 ) {
			return false;
		}

		$sx   = $points[0][0];
		$sy   = $points[0][1];
		$ex   = $points[ $count - 1 ][0];
		$ey   = $points[ $count - 1 ][1];
		$len  = hypot( $ex - $sx, $ey - $sy );
		$dev  = 0.0;

		foreach ( $points as $pt ) {
			if ( $len > 0 ) {
				$d = abs( ( $ey - $sy ) * ( $pt[0] - $sx ) - ( $ex - $sx ) * ( $pt[1] - $sy ) ) / $len;
			} else {
				$d = hypot( $pt[0] - $sx, $pt[1] - $sy );
			}
			$dev = max( $dev, $d );
		}

		$mean = array_sum( $speeds ) / count( $speeds );
		$cv   = 0.0;
		if ( $mean > 0 ) {
			$var = 0.0;
			foreach ( $speeds as $v ) {
				$var += ( $v - $mean ) * ( $v - $mean );
			}
			$cv = sqrt( $var / count( $speeds ) ) / $mean;
		}

		return $dev < $t['straight_dev'] && $cv < $t['speed_cv'];
	}

	/**
	 * Index of the closest anchor within $tol of (x, y), or -1.
	 *
	 * @param float $x       X in lu.
	 * @param float $y       Y in lu.
	 * @param array $anchors Stored anchors.
	 * @param float $tol     Tolerance in lu.
	 * @return int
	 */
	private static function nearest_anchor( $x, $y, array $anchors, $tol ) {
		$best      = -1;
		$best_dist = null;
		foreach ( $anchors as $index => $anchor ) {
			$d = self::dist( $x, $y, $anchor['x'], $anchor['y'] );
			if ( $d <= $tol && ( null === $best_dist || $d < $best_dist ) ) {
				$best      = $index;
				$best_dist = $d;
			}
		}
		return $best;
	}

	/**
	 * Convert a normalised point [xn, yn, t] to [x_lu, y_lu, t_ms].
	 *
	 * @param array $pt Point with integers 0-10000 and t.
	 * @return array
	 */
	private static function to_lu( array $pt ) {
		return array( $pt[0] / 10000 * 360, $pt[1] / 10000 * 600, $pt[2] );
	}

	/**
	 * Euclidean distance.
	 *
	 * @param float $ax X of A.
	 * @param float $ay Y of A.
	 * @param float $bx X of B.
	 * @param float $by Y of B.
	 * @return float
	 */
	private static function dist( $ax, $ay, $bx, $by ) {
		return hypot( (float) $ax - (float) $bx, (float) $ay - (float) $by );
	}

	/**
	 * Whether a value is a JSON-style list (keys 0..n-1 in order).
	 *
	 * @param mixed $value Value.
	 * @return bool
	 */
	private static function is_list( $value ) {
		return is_array( $value ) && array_values( $value ) === $value;
	}

	/**
	 * Failure result.
	 *
	 * @param string $code   Code: malformed|geometry|motion|timing.
	 * @param string $reason Short English reason for the log.
	 * @return array
	 */
	private static function fail( $code, $reason ) {
		return array(
			'ok'     => false,
			'code'   => $code,
			'reason' => $reason,
		);
	}
}
