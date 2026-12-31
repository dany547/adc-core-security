<?php
/**
 * ADC Security Shapes Renderer
 *
 * Draws the shapes captcha as one PNG with GD (spec section 14.5): the board
 * on top, and the tray below it with each piece already drawn in its own 3 x 3
 * cell, at its final angle and full length. Returns the PNG bytes and the
 * pixel rectangle of every piece, so the client can hit-test without the
 * server ever sending the answer. Randomness only comes from the injected
 * callable (wp_rand by default).
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Shapes_Renderer {

	const OUTLINE_COLORS = array( '#2F3B4C', '#3B3F58', '#2E4A47' );
	const PIECE_COLORS   = array( '#1D5FD1', '#B4235A', '#1E7A3C', '#7A3FB8' );
	const BOARD_BG       = '#F7F8FA';
	const NOISE_DOT_A    = '#D3D8DF';
	const NOISE_DOT_B    = '#E1E5EA';
	const ARC_COLOR      = '#DCE1E8';
	const FALSE_COLOR    = '#C8CED6';

	/**
	 * Whether the PNG can be rendered on this server.
	 *
	 * The ADC_SHAPES_TEST_FORCE_NO_GD constant lets tests simulate a missing GD extension.
	 *
	 * @return bool
	 */
	public static function is_supported(): bool {
		if ( defined( 'ADC_SHAPES_TEST_FORCE_NO_GD' ) && ADC_SHAPES_TEST_FORCE_NO_GD ) {
			return false;
		}

		if ( ! extension_loaded( 'gd' ) ) {
			return false;
		}

		$functions = array(
			'imagecreatetruecolor',
			'imagealphablending',
			'imagesavealpha',
			'imagecolorallocatealpha',
			'imagefilledpolygon',
			'imagefilledellipse',
			'imagearc',
			'imagesetthickness',
			'imagepng',
			'imagedestroy',
		);
		foreach ( $functions as $fn ) {
			if ( ! function_exists( $fn ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Fills a polygon. The point count is required before PHP 8.0 and deprecated since 8.1.
	 *
	 * @param resource|GdImage $im     Image.
	 * @param int[]            $points Flat list of x, y pairs.
	 * @param int              $colour Allocated colour.
	 */
	private static function filled_polygon( $im, array $points, $colour ) {
		if ( PHP_VERSION_ID >= 80000 ) {
			imagefilledpolygon( $im, $points, $colour );
			return;
		}
		imagefilledpolygon( $im, $points, (int) ( count( $points ) / 2 ), $colour );
	}

	/**
	 * Renders the board and the tray as one 720 x 1200 px PNG.
	 *
	 * @param array         $challenge Output of ADC_Security_Shapes_Generator::generate().
	 * @param callable|null $rand      Integer random source. Default 'wp_rand'.
	 * @return array|null array( 'png' => bytes, 'scale' => int, 'board' => int[], 'rects' => array ), or null if GD is missing or fails.
	 */
	public static function render( array $challenge, $rand = null ) {
		if ( ! self::is_supported() ) {
			return null;
		}

		$rand  = null === $rand ? 'wp_rand' : $rand;
		$scale = ADC_Security_Shapes_Generator::RENDER_SCALE;

		$width   = ADC_Security_Shapes_Generator::CANVAS_W * $scale;
		$height  = ADC_Security_Shapes_Generator::CANVAS_H * $scale;
		$board_w = $width;
		$board_h = ADC_Security_Shapes_Generator::BOARD_H * $scale;

		$im = imagecreatetruecolor( $width, $height );
		if ( false === $im ) {
			return null;
		}

		// Transparent canvas; the board area is filled opaque, the tray stays transparent.
		imagealphablending( $im, false );
		imagesavealpha( $im, true );
		$clear = imagecolorallocatealpha( $im, 0, 0, 0, 127 );
		imagefilledrectangle( $im, 0, 0, $width - 1, $height - 1, $clear );
		imagefilledrectangle( $im, 0, 0, $board_w - 1, $board_h - 1, self::color( $im, self::BOARD_BG ) );
		imagealphablending( $im, true );

		$outline_hex = self::pick( self::OUTLINE_COLORS, $rand );
		$piece_hex   = self::pick( self::PIECE_COLORS, $rand );

		// Keep the background noise on the board: arcs would otherwise run into the piece tray.
		imagesetclip( $im, 0, 0, $board_w - 1, $board_h - 1 );

		// 1. Background noise dots on the board.
		$dots = $rand( 250, 400 );
		for ( $d = 0; $d < $dots; $d++ ) {
			$x   = $rand( 0, $board_w - 1 );
			$y   = $rand( 0, $board_h - 1 );
			$dia = $rand( 2, 4 );
			$t   = self::rand_unit( $rand );
			imagefilledellipse( $im, $x, $y, $dia, $dia, self::mix_color( $im, self::NOISE_DOT_A, self::NOISE_DOT_B, $t ) );
		}

		// 2. Faint arcs.
		imagesetthickness( $im, 2 );
		$arc_col = self::color( $im, self::ARC_COLOR );
		$arcs    = $rand( 4, 6 );
		for ( $a = 0; $a < $arcs; $a++ ) {
			$cx  = $rand( 0, $board_w );
			$cy  = $rand( 0, $board_h );
			$dia = $rand( 80, 400 );
			$a1  = $rand( 0, 359 );
			$a2  = $rand( 0, 359 );
			imagearc( $im, $cx, $cy, $dia, $dia, $a1, $a2, $arc_col );
		}

		// 3. False dotted lines: 20 lu from every real side, 14 lu from every anchor.
		$sides = array();
		foreach ( $challenge['slots'] as $slot ) {
			$sides[] = array( array( $slot['x1'], $slot['y1'] ), array( $slot['x2'], $slot['y2'] ) );
		}
		$anchor_pts = array();
		foreach ( $challenge['anchors'] as $anchor ) {
			$anchor_pts[] = array( $anchor['x'], $anchor['y'] );
		}
		$false_col = self::color( $im, self::FALSE_COLOR );
		$want      = $rand( 2, 3 );
		for ( $f = 0; $f < $want; $f++ ) {
			for ( $try = 0; $try < 60; $try++ ) {
				$len = self::rand_unit_range( $rand, 40, 90 );
				$ang = self::rand_unit_range( $rand, 0, 2 * M_PI );
				$cx  = self::rand_unit_range( $rand, 20, 340 );
				$cy  = self::rand_unit_range( $rand, 20, 220 );
				$ux  = cos( $ang );
				$uy  = sin( $ang );
				$p1  = array( $cx - $ux * $len / 2, $cy - $uy * $len / 2 );
				$p2  = array( $cx + $ux * $len / 2, $cy + $uy * $len / 2 );

				if ( ! self::inside_board( $p1 ) || ! self::inside_board( $p2 ) ) {
					continue;
				}
				$too_close = false;
				foreach ( $sides as $side ) {
					if ( ADC_Security_Shapes_Generator::segment_distance( $p1, $p2, $side[0], $side[1] ) < 20 ) {
						$too_close = true;
						break;
					}
				}
				if ( ! $too_close ) {
					foreach ( $anchor_pts as $ap ) {
						if ( ADC_Security_Shapes_Generator::point_segment_distance( $ap, $p1, $p2 ) < 14 ) {
							$too_close = true;
							break;
						}
					}
				}
				if ( $too_close ) {
					continue;
				}

				self::dashed_line( $im, $p1, $p2, 1.5, $false_col, $rand, $scale );
				break;
			}
		}

		// 4. Dotted outline of the board polygon, one dash pattern per slot.
		$outline_col = self::color( $im, $outline_hex );
		foreach ( $challenge['slots'] as $slot ) {
			self::dashed_line(
				$im,
				array( $slot['x1'], $slot['y1'] ),
				array( $slot['x2'], $slot['y2'] ),
				3,
				$outline_col,
				$rand,
				$scale
			);
		}
		foreach ( $challenge['verts'] as $v ) {
			imagefilledellipse( $im, self::px( $v[0], $scale ), self::px( $v[1], $scale ), 14, 14, $outline_col );
		}

		// 5. Pieces, each drawn inside its own tray cell at its final angle and full length.
		imagesetclip( $im, 0, 0, $width - 1, $height - 1 );
		$piece_col = self::color( $im, $piece_hex );
		$inset     = ADC_Security_Shapes_Generator::CELL_SIZE / 2 - ADC_Security_Shapes_Generator::CELL_INSET;
		$thick     = ADC_Security_Shapes_Generator::PIECE_THICK;
		foreach ( $challenge['pieces'] as $piece ) {
			$cx   = $piece['cell'][0];
			$cy   = $piece['cell'][1];
			$half = $piece['len'] / 2;
			$rad  = deg2rad( $piece['a0'] );
			$ux   = cos( $rad );
			$uy   = sin( $rad );

			$a = array(
				$cx - $ux * $half + self::rand_unit_range( $rand, -0.6, 0.6 ),
				$cy - $uy * $half + self::rand_unit_range( $rand, -0.6, 0.6 ),
			);
			$b = array(
				$cx + $ux * $half + self::rand_unit_range( $rand, -0.6, 0.6 ),
				$cy + $uy * $half + self::rand_unit_range( $rand, -0.6, 0.6 ),
			);

			// Body with round caps.
			$nx = -$uy * $thick / 2;
			$ny = $ux * $thick / 2;
			self::filled_polygon(
				$im,
				array(
					self::px( $a[0] + $nx, $scale ), self::px( $a[1] + $ny, $scale ),
					self::px( $b[0] + $nx, $scale ), self::px( $b[1] + $ny, $scale ),
					self::px( $b[0] - $nx, $scale ), self::px( $b[1] - $ny, $scale ),
					self::px( $a[0] - $nx, $scale ), self::px( $a[1] - $ny, $scale ),
				),
				$piece_col
			);
			imagefilledellipse( $im, self::px( $a[0], $scale ), self::px( $a[1], $scale ), $thick * $scale, $thick * $scale, $piece_col );
			imagefilledellipse( $im, self::px( $b[0], $scale ), self::px( $b[1], $scale ), $thick * $scale, $thick * $scale, $piece_col );

			// 0-2 faint speckles inside the cell, at least 6 lu from the segment and CELL_INSET from the cell edge.
			$speckles  = $rand( 0, 2 );
			$speck_col = self::color( $im, $piece_hex, 90 );
			for ( $s = 0; $s < $speckles; $s++ ) {
				for ( $try = 0; $try < 20; $try++ ) {
					$px = $cx + self::rand_unit_range( $rand, -$inset, $inset );
					$py = $cy + self::rand_unit_range( $rand, -$inset, $inset );
					if ( ADC_Security_Shapes_Generator::point_segment_distance( array( $px, $py ), $a, $b ) < 6 ) {
						continue;
					}
					$dia = $rand( 1, 2 );
					imagefilledellipse( $im, self::px( $px, $scale ), self::px( $py, $scale ), $dia, $dia, $speck_col );
					break;
				}
			}
		}

		// Rectangles of the pieces: the tray cells, identical in size so they do not reveal the length.
		$rects = array();
		foreach ( $challenge['pieces'] as $i => $piece ) {
			$rects[ $i ] = $piece['rect'];
		}

		ob_start();
		imagepng( $im, null, 9 );
		$png = ob_get_clean();
		if ( PHP_VERSION_ID < 80000 ) {
			imagedestroy( $im ); // Does nothing since PHP 8.0 and is deprecated in 8.5.
		}

		if ( false === $png || '' === $png ) {
			return null;
		}

		return array(
			'png'   => $png,
			'scale' => $scale,
			'board' => array( 0, 0, $board_w, $board_h ),
			'rects' => $rects,
		);
	}

	/**
	 * Draws a dashed line as filled quads (GD ignores dash styles above 1 px).
	 *
	 * @param resource $im     GD image.
	 * @param array    $from   Start point in lu.
	 * @param array    $to     End point in lu.
	 * @param float    $width  Line width in lu.
	 * @param int      $colour Allocated colour.
	 * @param callable $rand   Integer random source.
	 * @param int      $scale  Pixels per lu.
	 */
	private static function dashed_line( $im, $from, $to, $width, $colour, $rand, $scale ) {
		$dx  = $to[0] - $from[0];
		$dy  = $to[1] - $from[1];
		$len = hypot( $dx, $dy );
		if ( $len <= 0 ) {
			return;
		}

		$ux   = $dx / $len;
		$uy   = $dy / $len;
		$nx   = -$uy * $width / 2;
		$ny   = $ux * $width / 2;
		$dash = 8;
		$gap  = 6;

		$t = self::rand_unit_range( $rand, 0, 6 );
		while ( $t < $len ) {
			$e = min( $t + $dash, $len );

			$a = array(
				$from[0] + $ux * $t + self::rand_unit_range( $rand, -0.6, 0.6 ),
				$from[1] + $uy * $t + self::rand_unit_range( $rand, -0.6, 0.6 ),
			);
			$b = array(
				$from[0] + $ux * $e + self::rand_unit_range( $rand, -0.6, 0.6 ),
				$from[1] + $uy * $e + self::rand_unit_range( $rand, -0.6, 0.6 ),
			);

			self::filled_polygon(
				$im,
				array(
					self::px( $a[0] + $nx, $scale ), self::px( $a[1] + $ny, $scale ),
					self::px( $b[0] + $nx, $scale ), self::px( $b[1] + $ny, $scale ),
					self::px( $b[0] - $nx, $scale ), self::px( $b[1] - $ny, $scale ),
					self::px( $a[0] - $nx, $scale ), self::px( $a[1] - $ny, $scale ),
				),
				$colour
			);

			$t += $dash + $gap;
		}
	}

	/**
	 * Whether a point lies inside the board area (0..360 x 0..240 lu).
	 *
	 * @param array $p Point in lu.
	 * @return bool
	 */
	private static function inside_board( $p ) {
		return $p[0] >= 0
			&& $p[0] <= ADC_Security_Shapes_Generator::CANVAS_W
			&& $p[1] >= 0
			&& $p[1] <= ADC_Security_Shapes_Generator::BOARD_H;
	}

	/**
	 * Converts lu to integer pixels.
	 *
	 * @param float $lu    Value in lu.
	 * @param int   $scale Pixels per lu.
	 * @return int
	 */
	private static function px( $lu, $scale ) {
		return (int) round( $lu * $scale );
	}

	/**
	 * Float in [0, 1] from the integer random source.
	 *
	 * @param callable $rand Integer random source.
	 * @return float
	 */
	private static function rand_unit( $rand ) {
		return $rand( 0, 1000000 ) / 1000000;
	}

	/**
	 * Float in [min, max] from the integer random source.
	 *
	 * @param callable $rand Integer random source.
	 * @param float    $min  Lower bound.
	 * @param float    $max  Upper bound.
	 * @return float
	 */
	private static function rand_unit_range( $rand, $min, $max ) {
		return $min + self::rand_unit( $rand ) * ( $max - $min );
	}

	/**
	 * Picks one item from a list using the injected random source.
	 *
	 * @param array    $items Non-empty list.
	 * @param callable $rand  Integer random source.
	 * @return mixed
	 */
	private static function pick( array $items, $rand ) {
		return $items[ $rand( 0, count( $items ) - 1 ) ];
	}

	/**
	 * Allocates an opaque or alpha colour from a hex string.
	 *
	 * @param resource $im    GD image.
	 * @param string   $hex   Colour as #RRGGBB.
	 * @param int      $alpha GD alpha, 0 (opaque) to 127 (transparent).
	 * @return int
	 */
	private static function color( $im, $hex, $alpha = 0 ) {
		$rgb = self::rgb( $hex );
		return imagecolorallocatealpha( $im, $rgb[0], $rgb[1], $rgb[2], $alpha );
	}

	/**
	 * Colour linearly interpolated between two hex colours.
	 *
	 * @param resource $im    GD image.
	 * @param string   $hex_a Start colour.
	 * @param string   $hex_b End colour.
	 * @param float    $t     Position in [0, 1].
	 * @return int
	 */
	private static function mix_color( $im, $hex_a, $hex_b, $t ) {
		$a = self::rgb( $hex_a );
		$b = self::rgb( $hex_b );
		$c = array();
		for ( $i = 0; $i < 3; $i++ ) {
			$c[] = (int) round( $a[ $i ] + ( $b[ $i ] - $a[ $i ] ) * $t );
		}
		return imagecolorallocatealpha( $im, $c[0], $c[1], $c[2], 0 );
	}

	/**
	 * Parses #RRGGBB into an array of three integers.
	 *
	 * @param string $hex Colour as #RRGGBB.
	 * @return int[]
	 */
	private static function rgb( $hex ) {
		$hex = ltrim( $hex, '#' );
		return array(
			hexdec( substr( $hex, 0, 2 ) ),
			hexdec( substr( $hex, 2, 2 ) ),
			hexdec( substr( $hex, 4, 2 ) ),
		);
	}
}
