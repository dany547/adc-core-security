<?php
/**
 * Shape puzzle renderer tests (spec 14.8). Needs GD. Skips cleanly without it.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

require_once __DIR__ . '/shapes-test-helpers.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-generator.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-renderer.php';

if ( ! extension_loaded( 'gd' ) || ! function_exists( 'imagecreatefromstring' ) ) {
	fwrite( STDOUT, "SKIP: GD extension not available, shapes renderer tests not run.\n" );
	exit( 0 );
}

$GLOBALS['ren_failures'] = array();

/**
 * Records a failure.
 *
 * @param string $label Label.
 * @param string $msg   Details.
 */
function ren_fail( $label, $msg = '' ) {
	$GLOBALS['ren_failures'][] = $label . ( '' !== $msg ? ' : ' . $msg : '' );
}

/**
 * Decodes a rendered PNG into a GD image.
 *
 * @param string $png PNG bytes.
 * @return resource|GdImage
 */
function ren_decode( $png ) {
	return imagecreatefromstring( $png );
}

/**
 * Alpha of a pixel as GD reports it (0 opaque, 127 transparent).
 *
 * @param resource|GdImage $im Image.
 * @param int              $x  X px.
 * @param int              $y  Y px.
 * @return int
 */
function ren_alpha( $im, $x, $y ) {
	return ( imagecolorat( $im, $x, $y ) >> 24 ) & 0x7F;
}

/**
 * Whether an RGB pixel is within $tol of a hex colour on each channel.
 *
 * @param int    $rgb Packed RGB.
 * @param string $hex Colour.
 * @param int    $tol Tolerance per channel.
 * @return bool
 */
function ren_near( $rgb, $hex, $tol = 8 ) {
	$hex = ltrim( $hex, '#' );
	$r   = ( $rgb >> 16 ) & 0xFF;
	$g   = ( $rgb >> 8 ) & 0xFF;
	$b   = $rgb & 0xFF;
	return abs( $r - hexdec( substr( $hex, 0, 2 ) ) ) <= $tol
		&& abs( $g - hexdec( substr( $hex, 2, 2 ) ) ) <= $tol
		&& abs( $b - hexdec( substr( $hex, 4, 2 ) ) ) <= $tol;
}

$G = 'ADC_Security_Shapes_Generator';
$R = 'ADC_Security_Shapes_Renderer';

// -----------------------------------------------------------------------------
// 1. PNG size and board for every n.
// -----------------------------------------------------------------------------
foreach ( array( 4, 5, 6, 7 ) as $n ) {
	$rand = shapes_seeded_rand( 900 + $n );
	$ch   = $G::generate( $rand, $n );
	$out  = $R::render( $ch, $rand );
	if ( null === $out ) {
		ren_fail( "png n=$n", 'render returned null' );
		continue;
	}
	$im = ren_decode( $out['png'] );
	if ( false === $im || 720 !== imagesx( $im ) || 1200 !== imagesy( $im ) ) {
		ren_fail( "png n=$n", 'size is not 720 x 1200' );
	}
	if ( array( 0, 0, 720, 480 ) !== $out['board'] ) {
		ren_fail( "png n=$n", 'board is not [0,0,720,480]' );
	}
}

// -----------------------------------------------------------------------------
// 2. Pixels: the piece frame is clear, and every piece pixel lies close to the
//    ideal segment centred in its cell: half the piece thickness, plus the 0.6 lu
//    jitter the renderer adds on each axis, plus one pixel (0.5 lu) of rounding on each axis. 200 seeds.
// -----------------------------------------------------------------------------
$tolerance = $G::PIECE_THICK / 2 + ( 0.6 + 0.5 ) * M_SQRT2;
for ( $seed = 1; $seed <= 200; $seed++ ) {
	$rand = shapes_seeded_rand( 10000 + $seed );
	$n    = 4 + $seed % 4;
	$ch   = $G::generate( $rand, $n );
	$out  = $R::render( $ch, $rand );
	if ( null === $out ) {
		ren_fail( "pixels seed=$seed", 'render returned null' );
		break;
	}
	$im = ren_decode( $out['png'] );

	foreach ( $ch['pieces'] as $idx => $piece ) {
		list( $x0, $y0, $w, $h ) = $out['rects'][ $idx ];

		for ( $py = $y0; $py < $y0 + $h; $py++ ) {
			for ( $px = $x0; $px < $x0 + $w; $px++ ) {
				$in_frame = $px < $x0 + 12 || $px >= $x0 + $w - 12 || $py < $y0 + 12 || $py >= $y0 + $h - 12;
				if ( $in_frame && ren_alpha( $im, $px, $py ) < 127 ) {
					ren_fail( "frame seed=$seed piece=$idx", "drawn pixel at $px,$py" );
					break 3;
				}
			}
		}

		$cx  = $piece['cell'][0];
		$cy  = $piece['cell'][1];
		$len = $piece['len'];
		$ang = deg2rad( $piece['a0'] );
		$P1  = array( $cx - $len / 2 * cos( $ang ), $cy - $len / 2 * sin( $ang ) );
		$P2  = array( $cx + $len / 2 * cos( $ang ), $cy + $len / 2 * sin( $ang ) );

		$count = 0;
		for ( $py = $y0; $py < $y0 + $h; $py++ ) {
			for ( $px = $x0; $px < $x0 + $w; $px++ ) {
				if ( ren_alpha( $im, $px, $py ) >= 40 ) {
					continue;
				}
				$rgb = imagecolorat( $im, $px, $py ) & 0xFFFFFF;
				$hit = false;
				foreach ( $R::PIECE_COLORS as $hex ) {
					if ( ren_near( $rgb, $hex ) ) {
						$hit = true;
						break;
					}
				}
				if ( ! $hit ) {
					continue;
				}
				$count++;
				$lu = array( ( $px + 0.5 ) / 2, ( $py + 0.5 ) / 2 );
				if ( shapes_seg_dist( $lu, $P1, $P2 ) > $tolerance ) {
					ren_fail( "pixels seed=$seed piece=$idx", sprintf( 'pixel %.2f lu from the ideal segment', shapes_seg_dist( $lu, $P1, $P2 ) ) );
					break 3;
				}
			}
		}
		if ( 0 === $count ) {
			ren_fail( "pixels seed=$seed piece=$idx", 'no piece pixels found' );
		}

		// 3. The centre of the cell is drawn (the segment passes through it).
		if ( ren_alpha( $im, (int) round( $cx * 2 ), (int) round( $cy * 2 ) ) >= 127 ) {
			ren_fail( "centre seed=$seed piece=$idx", 'centre of the cell is transparent' );
		}
	}
}

// -----------------------------------------------------------------------------
// 4. The outline is drawn at every side midpoint (no global offset).
// -----------------------------------------------------------------------------
for ( $seed = 1; $seed <= 50; $seed++ ) {
	$rand = shapes_seeded_rand( 20000 + $seed );
	$ch   = $G::generate( $rand );
	$out  = $R::render( $ch, $rand );
	if ( null === $out ) {
		ren_fail( "outline seed=$seed", 'render returned null' );
		break;
	}
	$im = ren_decode( $out['png'] );
	foreach ( $ch['slots'] as $s => $slot ) {
		$mx    = (int) round( $slot['mx'] * 2 );
		$my    = (int) round( $slot['my'] * 2 );
		$found = false;
		for ( $dy = -8; $dy <= 8 && ! $found; $dy++ ) {
			for ( $dx = -8; $dx <= 8 && ! $found; $dx++ ) {
				$x = $mx + $dx;
				$y = $my + $dy;
				if ( $x < 0 || $y < 0 || $x >= 720 || $y >= 480 ) {
					continue;
				}
				$rgb = imagecolorat( $im, $x, $y ) & 0xFFFFFF;
				foreach ( $R::OUTLINE_COLORS as $hex ) {
					if ( ren_near( $rgb, $hex ) ) {
						$found = true;
						break;
					}
				}
			}
		}
		if ( ! $found ) {
			ren_fail( "outline seed=$seed side=$s", 'no outline pixel within 4 lu of the midpoint' );
		}
	}
}

// -----------------------------------------------------------------------------
// Report.
// -----------------------------------------------------------------------------
if ( ! empty( $GLOBALS['ren_failures'] ) ) {
	$list = $GLOBALS['ren_failures'];
	foreach ( array_slice( $list, 0, 30 ) as $line ) {
		fwrite( STDERR, 'FAIL: ' . $line . PHP_EOL );
	}
	fwrite( STDERR, count( $list ) . " renderer check(s) failed.\n" );
	exit( 1 );
}

fwrite( STDOUT, "Shapes renderer tests passed.\n" );
