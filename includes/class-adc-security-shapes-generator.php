<?php
/**
 * ADC Security Shapes Generator
 *
 * Pure geometry for the "shapes" captcha (spec section 14). Builds a cyclic
 * polygon from distinct side lengths, its edge slots, the pieces the visitor
 * has to rebuild (each drawn at its final angle and full size, k = 0) and the
 * anchors: real slot midpoints plus decoys kept away from the outline.
 * Randomness only comes from the injected callable (wp_rand by default), so
 * the output is reproducible in tests. All coordinates are logical units (lu)
 * of a 360 x 600 surface: board y in [0, 240), tray y in [240, 600).
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Shapes_Generator {

	const CANVAS_W         = 360; // lu.
	const CANVAS_H         = 600;
	const BOARD_H          = 240; // Board: y in [0, 240); tray: y in [240, 600).
	const BOARD_MARGIN     = 20;
	const CELL_COLS        = 3;   // Tray: 3 x 3 cells of 120 x 120 lu.
	const CELL_ROWS        = 3;
	const CELL_SIZE        = 120;
	const CELL_INSET       = 8;   // Free margin inside a cell.
	const PIECE_THICK      = 5;   // Piece line width.
	const RENDER_SCALE     = 2;   // PNG pixels per lu.
	const MIN_SIDES        = 5;   // See spec 14.7; the generator also supports 4.
	const MAX_SIDES        = 7;
	const MIN_EDGE         = 32;
	const MAX_EDGE         = 96;  // 96 + 5 (caps) + 0.6 * 2 (jitter) <= 120 - 2 * 8.
	const LEN_RATIO        = 1.18; // Between neighbouring lengths after sorting.
	const MIN_PARALLEL_DEG = 12;  // Minimum angle difference mod 180 between any two sides.
	const MIN_ANGLE_DEG    = 35;  // Minimum interior angle.
	const MIN_REAL_GAP     = 30;  // Minimum distance between two side midpoints.
	const DECOY_EDGE_GAP   = 52;  // = SNAP (44) + 8.
	const DECOY_GAP        = 60;  // Decoy distance from any other anchor.
	const SNAP             = 44;  // Client snap radius, lu.

	const FALLBACK_LENGTHS = array(
		4 => array( 42.0, 92.3, 71.0, 54.6 ),
		5 => array( 38.0, 89.8, 47.1, 58.4, 72.5 ),
		6 => array( 36.0, 43.2, 51.8, 89.6, 74.6, 62.2 ),
		7 => array( 33.0, 93.7, 39.3, 55.6, 78.7, 46.7, 66.2 ),
	);
	const FALLBACK_DECOYS = array(
		array( 36, 40 ),
		array( 36, 120 ),
		array( 36, 200 ),
		array( 324, 40 ),
		array( 324, 120 ),
		array( 324, 200 ),
	);

	/**
	 * Generates a full challenge (schema in the spec, section 14.3.5).
	 *
	 * @param callable|null $rand function( int $min, int $max ): int. Default 'wp_rand'.
	 * @param int|null      $n    Forces the side count (tests). Null = random in MIN_SIDES..MAX_SIDES.
	 * @return array Challenge with coordinates in lu.
	 */
	public static function generate( $rand = null, $n = null ) {
		$rand = self::resolve_rand( $rand );
		if ( null === $n ) {
			$n = $rand( self::MIN_SIDES, self::MAX_SIDES );
		}
		$n = (int) $n;

		$qmax = pow( self::MAX_EDGE / self::MIN_EDGE, 1 / ( $n - 1 ) );

		for ( $attempt = 1; $attempt <= 200; $attempt++ ) {
			$q    = self::rand_float( $rand, self::LEN_RATIO, $qmax );
			$lmin = self::rand_float( $rand, self::MIN_EDGE, self::MAX_EDGE / pow( $q, $n - 1 ) );

			$lengths = array();
			for ( $j = 0; $j < $n; $j++ ) {
				$lengths[] = $lmin * pow( $q, $j );
			}
			$lengths = self::shuffle( $lengths, $rand );

			$rho = self::solve_radius( $lengths );
			if ( null === $rho ) {
				continue;
			}

			$a     = self::rand_float( $rand, 0, 2 * M_PI );
			$verts = array();
			for ( $i = 0; $i < $n; $i++ ) {
				$verts[] = array( $rho * cos( $a ), $rho * sin( $a ) );
				$a      += 2 * asin( min( 1.0, $lengths[ $i ] / ( 2 * $rho ) ) );
			}

			// The validated geometry must be the geometry that is emitted.
			$verts = self::round_points( $verts );
			if ( ! self::polygon_ok( $verts ) ) {
				continue;
			}
			$verts = self::place( $verts, $rand );
			if ( ! self::polygon_ok( $verts ) ) {
				continue;
			}

			$decoys = self::place_decoys( $verts, $rand );
			if ( count( $decoys ) < 4 ) {
				continue;
			}

			return self::build( $verts, $decoys, $rand );
		}

		return self::build_fallback( $n, $rand );
	}

	/**
	 * Side lengths are chosen first, then a convex polygon inscribed in a
	 * circle is built with exactly those lengths. Returns the circle radius,
	 * or null when no circle fits.
	 *
	 * @param float[] $lengths Side lengths in lu.
	 * @return float|null
	 */
	public static function solve_radius( array $lengths ) {
		$lo = max( $lengths ) / 2;
		$hi = 10000.0;
		if ( self::central_excess( $lengths, $lo ) < 0 ) {
			return null;
		}
		for ( $i = 0; $i < 60; $i++ ) {
			$mid = ( $lo + $hi ) / 2;
			if ( self::central_excess( $lengths, $mid ) > 0 ) {
				$lo = $mid;
			} else {
				$hi = $mid;
			}
		}
		return ( $lo + $hi ) / 2;
	}

	/**
	 * Checks the geometric rules of spec 14.3.1 on a polygon.
	 *
	 * @param array $verts List of array( x, y ) in lu, already rounded.
	 * @return bool
	 */
	public static function polygon_ok( array $verts ) {
		$n = count( $verts );
		if ( $n < 3 ) {
			return false;
		}

		$lens  = array();
		$angs  = array();
		$area  = 0.0;
		for ( $i = 0; $i < $n; $i++ ) {
			$a   = $verts[ $i ];
			$b   = $verts[ ( $i + 1 ) % $n ];
			$dx  = $b[0] - $a[0];
			$dy  = $b[1] - $a[1];
			// Judge the lengths as they are emitted (2 decimals), so the checks hold exactly on the output.
			$len = round( hypot( $dx, $dy ), 2 );
			if ( $len < self::MIN_EDGE || $len > self::MAX_EDGE ) {
				return false;
			}
			$lens[] = $len;
			$angs[] = fmod( rad2deg( atan2( $dy, $dx ) ) + 360, 180 );
			$area  += $a[0] * $b[1] - $b[0] * $a[1];
		}

		$positive = $area > 0;
		for ( $i = 0; $i < $n; $i++ ) {
			$prev   = $verts[ ( $i - 1 + $n ) % $n ];
			$cur    = $verts[ $i ];
			$next   = $verts[ ( $i + 1 ) % $n ];
			$e_prev = array( $cur[0] - $prev[0], $cur[1] - $prev[1] );
			$e_next = array( $next[0] - $cur[0], $next[1] - $cur[1] );
			$cross  = $e_prev[0] * $e_next[1] - $e_prev[1] * $e_next[0];
			$dot    = $e_prev[0] * $e_next[0] + $e_prev[1] * $e_next[1];
			$turn   = rad2deg( atan2( $cross, $dot ) );
			$inner  = $positive ? 180 - $turn : 180 + $turn;
			if ( $inner < self::MIN_ANGLE_DEG || $inner > 360 - self::MIN_ANGLE_DEG ) {
				return false;
			}
		}

		for ( $i = 0; $i < $n; $i++ ) {
			for ( $j = $i + 1; $j < $n; $j++ ) {
				$d = abs( $angs[ $i ] - $angs[ $j ] );
				$d = min( $d, 180 - $d );
				if ( $d < self::MIN_PARALLEL_DEG ) {
					return false;
				}
			}
		}

		$sorted = $lens;
		sort( $sorted );
		for ( $j = 0; $j + 1 < $n; $j++ ) {
			if ( $sorted[ $j ] <= 0 || $sorted[ $j + 1 ] / $sorted[ $j ] < self::LEN_RATIO ) {
				return false;
			}
		}

		$box = self::bbox( $verts );
		if ( $box[2] - $box[0] > 320 || $box[3] - $box[1] > 200 ) {
			return false;
		}

		$mids = self::midpoints( $verts );
		$m    = count( $mids );
		for ( $i = 0; $i < $m; $i++ ) {
			for ( $j = $i + 1; $j < $m; $j++ ) {
				if ( hypot( $mids[ $i ][0] - $mids[ $j ][0], $mids[ $i ][1] - $mids[ $j ][1] ) < self::MIN_REAL_GAP ) {
					return false;
				}
			}
		}

		return true;
	}

	/**
	 * Places the polygon on the board: bbox centre at (180 + jx, 120 + jy)
	 * with jitter inside the 320 x 200 box, coordinates rounded to 2 decimals.
	 *
	 * @param array    $verts List of array( x, y ).
	 * @param callable $rand  Integer random source.
	 * @return array
	 */
	public static function place( array $verts, $rand ) {
		$box = self::bbox( $verts );
		$bw  = $box[2] - $box[0];
		$bh  = $box[3] - $box[1];
		$jx  = self::rand_float( $rand, -1, 1 ) * ( 320 - $bw ) / 2;
		$jy  = self::rand_float( $rand, -1, 1 ) * ( 200 - $bh ) / 2;

		return self::translate(
			$verts,
			( self::CANVAS_W / 2 + $jx ) - ( $box[0] + $box[2] ) / 2,
			( self::BOARD_H / 2 + $jy ) - ( $box[1] + $box[3] ) / 2
		);
	}

	/**
	 * Decoy anchors: 4 to 6 points at least DECOY_EDGE_GAP from every side and
	 * DECOY_GAP from every other anchor. May return fewer than requested.
	 *
	 * @param array    $verts Placed polygon vertices.
	 * @param callable $rand  Integer random source.
	 * @return array List of array( x, y ), rounded to 2 decimals.
	 */
	public static function place_decoys( array $verts, $rand ) {
		$real   = self::midpoints( $verts );
		$want   = $rand( 4, 6 );
		$decoys = array();

		for ( $try = 0; $try < 400 && count( $decoys ) < $want; $try++ ) {
			$px = round( self::rand_float( $rand, 16, 344 ), 2 );
			$py = round( self::rand_float( $rand, 16, 224 ), 2 );

			if ( self::min_side_distance( $px, $py, $verts ) < self::DECOY_EDGE_GAP ) {
				continue;
			}

			$too_close = false;
			foreach ( array_merge( $real, $decoys ) as $anchor ) {
				if ( hypot( $px - $anchor[0], $py - $anchor[1] ) < self::DECOY_GAP ) {
					$too_close = true;
					break;
				}
			}
			if ( ! $too_close ) {
				$decoys[] = array( $px, $py );
			}
		}

		return $decoys;
	}

	/**
	 * Assembles the challenge from placed vertices and decoys.
	 *
	 * @param array    $verts  Placed polygon vertices.
	 * @param array    $decoys List of array( x, y ).
	 * @param callable $rand   Integer random source.
	 * @return array
	 */
	public static function build( array $verts, array $decoys, $rand ) {
		$n     = count( $verts );
		$slots = self::slots( $verts );

		$anchors = array();
		foreach ( $slots as $s => $slot ) {
			$anchors[] = array( 'x' => $slot['mx'], 'y' => $slot['my'], 'slot' => $s );
		}
		foreach ( $decoys as $p ) {
			$anchors[] = array( 'x' => $p[0], 'y' => $p[1], 'slot' => -1 );
		}
		$anchors = self::shuffle( $anchors, $rand );
		foreach ( $anchors as $i => $anchor ) {
			$anchors[ $i ]['x'] = round( $anchor['x'], 2 );
			$anchors[ $i ]['y'] = round( $anchor['y'], 2 );
		}

		return array(
			'v'       => 2,
			'n'       => $n,
			'slots'   => $slots,
			'pieces'  => self::pieces( $n, $slots, $rand ),
			'anchors' => $anchors,
			'verts'   => $verts,
		);
	}

	/**
	 * Deterministic fallback when random generation keeps failing. Lengths and
	 * decoys are fixed; the random parts are the start angle (when not given)
	 * and the decoy subset and order.
	 *
	 * @param int           $n           Side count, 4..7.
	 * @param callable|null $rand        Integer random source.
	 * @param float|null    $start_angle Start angle in radians, or null for random.
	 * @return array
	 */
	public static function build_fallback( $n, $rand = null, $start_angle = null ) {
		$rand    = self::resolve_rand( $rand );
		$lengths = self::FALLBACK_LENGTHS[ $n ];
		$rho     = self::solve_radius( $lengths );

		$a = null === $start_angle ? self::rand_float( $rand, 0, 2 * M_PI ) : (float) $start_angle;

		$verts = array();
		foreach ( $lengths as $l ) {
			$verts[] = array( $rho * cos( $a ), $rho * sin( $a ) );
			$a      += 2 * asin( min( 1.0, $l / ( 2 * $rho ) ) );
		}
		$verts = self::round_points( $verts );

		$box   = self::bbox( $verts );
		$verts = self::translate(
			$verts,
			self::CANVAS_W / 2 - ( $box[0] + $box[2] ) / 2,
			120 - ( $box[1] + $box[3] ) / 2
		);

		$decoy_pool = self::shuffle( self::FALLBACK_DECOYS, $rand );
		$decoys     = array_slice( $decoy_pool, 0, $rand( 4, 6 ) );

		return self::build( $verts, $decoys, $rand );
	}

	/**
	 * Uniform float in [min, max] built on the integer random source.
	 *
	 * @param callable $rand Integer random source.
	 * @param float    $min  Lower bound.
	 * @param float    $max  Upper bound.
	 * @return float
	 */
	public static function rand_float( $rand, $min, $max ) {
		$rand = self::resolve_rand( $rand );
		return $min + ( $rand( 0, 1000000 ) / 1000000 ) * ( $max - $min );
	}

	/**
	 * Fisher-Yates shuffle driven by the injected random source.
	 *
	 * @param array    $items Items to shuffle.
	 * @param callable $rand  Integer random source.
	 * @return array Re-indexed shuffled list.
	 */
	public static function shuffle( array $items, $rand ) {
		$rand  = self::resolve_rand( $rand );
		$items = array_values( $items );

		for ( $i = count( $items ) - 1; $i >= 1; $i-- ) {
			$j           = $rand( 0, $i );
			$tmp         = $items[ $i ];
			$items[ $i ] = $items[ $j ];
			$items[ $j ] = $tmp;
		}

		return $items;
	}

	/**
	 * Distance from a point to a segment.
	 *
	 * @param array $p Point array( x, y ).
	 * @param array $a Segment start.
	 * @param array $b Segment end.
	 * @return float
	 */
	public static function point_segment_distance( $p, $a, $b ) {
		$abx  = $b[0] - $a[0];
		$aby  = $b[1] - $a[1];
		$len2 = $abx * $abx + $aby * $aby;
		if ( $len2 <= 0 ) {
			return hypot( $p[0] - $a[0], $p[1] - $a[1] );
		}
		$t = ( ( $p[0] - $a[0] ) * $abx + ( $p[1] - $a[1] ) * $aby ) / $len2;
		$t = max( 0.0, min( 1.0, $t ) );
		return hypot( $p[0] - ( $a[0] + $t * $abx ), $p[1] - ( $a[1] + $t * $aby ) );
	}

	/**
	 * Distance between two segments (0 when they cross).
	 *
	 * @param array $p1 Segment 1 start.
	 * @param array $p2 Segment 1 end.
	 * @param array $q1 Segment 2 start.
	 * @param array $q2 Segment 2 end.
	 * @return float
	 */
	public static function segment_distance( $p1, $p2, $q1, $q2 ) {
		$d1 = self::cross3( $q1, $q2, $p1 );
		$d2 = self::cross3( $q1, $q2, $p2 );
		$d3 = self::cross3( $p1, $p2, $q1 );
		$d4 = self::cross3( $p1, $p2, $q2 );
		if ( $d1 * $d2 < 0 && $d3 * $d4 < 0 ) {
			return 0.0;
		}

		return min(
			self::point_segment_distance( $p1, $q1, $q2 ),
			self::point_segment_distance( $p2, $q1, $q2 ),
			self::point_segment_distance( $q1, $p1, $p2 ),
			self::point_segment_distance( $q2, $p1, $p2 )
		);
	}

	/**
	 * Resolves the random source, defaulting to wp_rand.
	 *
	 * @param callable|null $rand Random source or null.
	 * @return callable
	 */
	private static function resolve_rand( $rand ) {
		return null === $rand ? 'wp_rand' : $rand;
	}

	/**
	 * Pieces to rebuild. Each piece is drawn at its slot's final angle and
	 * full length (k = 0, no rotation), in a 3 x 3 tray cell.
	 *
	 * @param int      $n     Piece count.
	 * @param array    $slots Slots from slots().
	 * @param callable $rand  Integer random source.
	 * @return array
	 */
	private static function pieces( $n, array $slots, $rand ) {
		$cells  = self::shuffle( range( 0, self::CELL_COLS * self::CELL_ROWS - 1 ), $rand );
		$order  = self::shuffle( range( 0, $n - 1 ), $rand );
		$pieces = array();

		for ( $i = 0; $i < $n; $i++ ) {
			$s   = $order[ $i ];
			$c   = $cells[ $i ];
			$col = $c % self::CELL_COLS;
			$row = intdiv( $c, self::CELL_COLS );
			$cx  = self::CELL_SIZE / 2 + self::CELL_SIZE * $col;
			$cy  = self::BOARD_H + self::CELL_SIZE / 2 + self::CELL_SIZE * $row;

			$pieces[] = array(
				'orig' => $s,
				'len'  => $slots[ $s ]['len'],
				'a0'   => $slots[ $s ]['ang'],
				'k'    => 0,
				'cell' => array( $cx, $cy ),
				'rect' => array(
					( $cx - self::CELL_SIZE / 2 ) * self::RENDER_SCALE,
					( $cy - self::CELL_SIZE / 2 ) * self::RENDER_SCALE,
					self::CELL_SIZE * self::RENDER_SCALE,
					self::CELL_SIZE * self::RENDER_SCALE,
				),
			);
		}

		return $pieces;
	}

	/**
	 * Edge slots: endpoints, midpoint, length and angle in [0, 180).
	 *
	 * @param array $verts Polygon vertices.
	 * @return array
	 */
	private static function slots( array $verts ) {
		$n     = count( $verts );
		$slots = array();
		for ( $s = 0; $s < $n; $s++ ) {
			$a   = $verts[ $s ];
			$b   = $verts[ ( $s + 1 ) % $n ];
			$dx  = $b[0] - $a[0];
			$dy  = $b[1] - $a[1];
			$ang = round( rad2deg( atan2( $dy, $dx ) ) + 360, 2 );

			$slots[] = array(
				'x1'  => round( $a[0], 2 ),
				'y1'  => round( $a[1], 2 ),
				'x2'  => round( $b[0], 2 ),
				'y2'  => round( $b[1], 2 ),
				'mx'  => round( ( $a[0] + $b[0] ) / 2, 2 ),
				'my'  => round( ( $a[1] + $b[1] ) / 2, 2 ),
				'len' => round( hypot( $dx, $dy ), 2 ),
				'ang' => fmod( $ang, 180 ),
			);
		}
		return $slots;
	}

	/**
	 * Sum of central angles minus 2 pi, for chords of the given lengths in a circle of radius r.
	 *
	 * @param float[] $lengths Side lengths.
	 * @param float   $r       Radius.
	 * @return float
	 */
	private static function central_excess( array $lengths, $r ) {
		$sum = 0.0;
		foreach ( $lengths as $l ) {
			$sum += 2 * asin( min( 1.0, $l / ( 2 * $r ) ) );
		}
		return $sum - 2 * M_PI;
	}

	/**
	 * Bounding box of a point list.
	 *
	 * @param array $verts List of array( x, y ).
	 * @return float[] array( min_x, min_y, max_x, max_y ).
	 */
	private static function bbox( array $verts ) {
		$min_x = $min_y = INF;
		$max_x = $max_y = -INF;
		foreach ( $verts as $v ) {
			$min_x = min( $min_x, $v[0] );
			$max_x = max( $max_x, $v[0] );
			$min_y = min( $min_y, $v[1] );
			$max_y = max( $max_y, $v[1] );
		}
		return array( $min_x, $min_y, $max_x, $max_y );
	}

	/**
	 * Shifts every point by (dx, dy) and rounds to 2 decimals.
	 *
	 * @param array $verts List of array( x, y ).
	 * @param float $dx    Shift on x.
	 * @param float $dy    Shift on y.
	 * @return array
	 */
	private static function translate( array $verts, $dx, $dy ) {
		$out = array();
		foreach ( $verts as $v ) {
			$out[] = array( round( $v[0] + $dx, 2 ), round( $v[1] + $dy, 2 ) );
		}
		return $out;
	}

	/**
	 * Midpoints of all polygon sides, rounded like the emitted slots.
	 *
	 * @param array $verts Polygon vertices.
	 * @return array
	 */
	private static function midpoints( array $verts ) {
		$n    = count( $verts );
		$mids = array();
		for ( $i = 0; $i < $n; $i++ ) {
			$a      = $verts[ $i ];
			$b      = $verts[ ( $i + 1 ) % $n ];
			$mids[] = array( round( ( $a[0] + $b[0] ) / 2, 2 ), round( ( $a[1] + $b[1] ) / 2, 2 ) );
		}
		return $mids;
	}

	/**
	 * Smallest distance from a point to any polygon side.
	 *
	 * @param float $x     Point x.
	 * @param float $y     Point y.
	 * @param array $verts Polygon vertices.
	 * @return float
	 */
	private static function min_side_distance( $x, $y, array $verts ) {
		$n    = count( $verts );
		$best = INF;
		for ( $i = 0; $i < $n; $i++ ) {
			$best = min( $best, self::point_segment_distance( array( $x, $y ), $verts[ $i ], $verts[ ( $i + 1 ) % $n ] ) );
		}
		return $best;
	}

	/**
	 * Cross product of (b - a) and (c - a).
	 *
	 * @param array $a Point.
	 * @param array $b Point.
	 * @param array $c Point.
	 * @return float
	 */
	private static function cross3( $a, $b, $c ) {
		return ( $b[0] - $a[0] ) * ( $c[1] - $a[1] ) - ( $b[1] - $a[1] ) * ( $c[0] - $a[0] );
	}

	/**
	 * Rounds every point to 2 decimals.
	 *
	 * @param array $points List of array( x, y ).
	 * @return array
	 */
	private static function round_points( array $points ) {
		$out = array();
		foreach ( $points as $p ) {
			$out[] = array( round( $p[0], 2 ), round( $p[1], 2 ) );
		}
		return $out;
	}
}
