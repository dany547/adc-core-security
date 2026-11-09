<?php
/**
 * ADC Security QR encoder
 *
 * Minimal, dependency-free QR Code (ISO/IEC 18004) encoder used to render the
 * TOTP enrollment secret as something an authenticator app can scan. Byte mode
 * only, error correction level M, versions 1-40, rendered as inline SVG.
 *
 * Deliberately self-contained: the enrollment secret must never be sent to an
 * external QR service, and the setup screen must not depend on a JavaScript
 * bundle that a browser extension or a strict policy could block.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_QR {

	const VERSION_MIN = 1;
	const VERSION_MAX = 40;

	/** Error correction level M indicator used in the format information. */
	const EC_M_FORMAT_BITS = 0; // L=01, M=00, Q=11, H=10.

	/**
	 * Total codewords (data + error correction) per version; index = version.
	 */
	const CODEWORDS_COUNT = array(
		0,
		26, 44, 70, 100, 134, 172, 196, 242, 292, 346,
		404, 466, 532, 581, 655, 733, 815, 901, 991, 1085,
		1156, 1258, 1364, 1474, 1588, 1706, 1828, 1921, 2051, 2185,
		2323, 2465, 2611, 2761, 2876, 3034, 3196, 3362, 3532, 3706,
	);

	/**
	 * Error correction level M: number of Reed-Solomon blocks; index = version - 1.
	 */
	const EC_M_BLOCKS = array(
		1, 1, 1, 2, 2, 4, 4, 4, 5, 5,
		5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
		17, 17, 18, 20, 21, 23, 25, 26, 28, 29,
		31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
	);

	/**
	 * Error correction level M: total error correction codewords; index = version - 1.
	 */
	const EC_M_CODEWORDS = array(
		10, 16, 26, 36, 48, 64, 72, 88, 110, 130,
		150, 176, 198, 216, 240, 280, 308, 338, 364, 416,
		442, 476, 504, 560, 588, 644, 700, 728, 784, 812,
		868, 924, 980, 1036, 1064, 1120, 1204, 1260, 1316, 1372,
	);

	/**
	 * Build the module matrix for a text payload.
	 *
	 * @param string $text Payload, encoded as UTF-8 bytes.
	 * @return array|false 2D array of 0/1 rows (row-major), or false when the
	 *                     payload does not fit in a version 40 symbol.
	 */
	public static function matrix( $text ) {
		$bytes  = array();
		$length = strlen( $text );

		for ( $i = 0; $i < $length; $i++ ) {
			$bytes[] = ord( $text[ $i ] );
		}

		$version = self::pick_version( count( $bytes ) );

		if ( 0 === $version ) {
			return false;
		}

		$codewords = self::build_codewords( $bytes, $version );
		if ( false === $codewords ) {
			return false;
		}

		return self::build_matrix( $codewords, $version );
	}

	/**
	 * Render a payload as an inline SVG QR code.
	 *
	 * @param string $text        Payload to encode.
	 * @param int    $module_size Pixels per module.
	 * @param int    $quiet_zone  Quiet zone width in modules.
	 * @return string SVG markup, or an empty string when the payload is too long.
	 */
	public static function svg( $text, $module_size = 6, $quiet_zone = 4 ) {
		$matrix = self::matrix( $text );

		if ( false === $matrix ) {
			return '';
		}

		$size        = count( $matrix );
		$quiet_zone  = max( 0, (int) $quiet_zone );
		$module_size = max( 1, (int) $module_size );
		$dimension   = $size + ( 2 * $quiet_zone );
		$path        = '';

		for ( $y = 0; $y < $size; $y++ ) {
			for ( $x = 0; $x < $size; $x++ ) {
				if ( 1 === $matrix[ $y ][ $x ] ) {
					$path .= 'M' . ( $x + $quiet_zone ) . ' ' . ( $y + $quiet_zone ) . 'h1v1h-1z';
				}
			}
		}

		return sprintf(
			'<svg xmlns="http://www.w3.org/2000/svg" width="%1$d" height="%1$d" viewBox="0 0 %2$d %2$d" shape-rendering="crispEdges" focusable="false" aria-hidden="true"><rect width="100%%" height="100%%" fill="#ffffff"/><path d="%3$s" fill="#000000"/></svg>',
			$dimension * $module_size,
			$dimension,
			$path
		);
	}

	/**
	 * Symbol size in modules for a version.
	 *
	 * @param int $version QR version.
	 * @return int
	 */
	public static function size_for_version( $version ) {
		return ( 4 * (int) $version ) + 17;
	}

	/**
	 * Data codewords available for a version at error correction level M.
	 *
	 * @param int $version QR version.
	 * @return int
	 */
	private static function data_codewords( $version ) {
		return self::CODEWORDS_COUNT[ $version ] - self::EC_M_CODEWORDS[ $version - 1 ];
	}

	/**
	 * Smallest version that fits a byte-mode payload.
	 *
	 * @param int $length Payload length in bytes.
	 * @return int Version, or 0 when the payload does not fit.
	 */
	private static function pick_version( $length ) {
		for ( $version = self::VERSION_MIN; $version <= self::VERSION_MAX; $version++ ) {
			$count_bits = $version < 10 ? 8 : 16;

			if ( $length >= ( 1 << $count_bits ) ) {
				continue; // Character count indicator would overflow.
			}

			$needed = 4 + $count_bits + ( $length * 8 );

			if ( $needed <= self::data_codewords( $version ) * 8 ) {
				return $version;
			}
		}

		return 0;
	}

	/**
	 * Encode payload bytes as interleaved data and error correction codewords.
	 *
	 * @param int[] $bytes   Payload bytes.
	 * @param int   $version QR version.
	 * @return int[]|false
	 */
	private static function build_codewords( $bytes, $version ) {
		$count_bits  = $version < 10 ? 8 : 16;
		$data_total  = self::data_codewords( $version );
		$capacity    = $data_total * 8;
		$bit_string  = '0100'; // Byte mode.
		$bit_string .= str_pad( decbin( count( $bytes ) ), $count_bits, '0', STR_PAD_LEFT );

		foreach ( $bytes as $byte ) {
			$bit_string .= str_pad( decbin( $byte ), 8, '0', STR_PAD_LEFT );
		}

		if ( strlen( $bit_string ) > $capacity ) {
			return false;
		}

		// Terminator, then pad to a whole codeword.
		$bit_string .= str_repeat( '0', min( 4, $capacity - strlen( $bit_string ) ) );

		if ( strlen( $bit_string ) % 8 !== 0 ) {
			$bit_string .= str_repeat( '0', 8 - ( strlen( $bit_string ) % 8 ) );
		}

		$codewords = array();

		for ( $i = 0, $len = strlen( $bit_string ); $i < $len; $i += 8 ) {
			$codewords[] = bindec( substr( $bit_string, $i, 8 ) );
		}

		// Pad codewords, alternating 0xEC and 0x11.
		$pad = array( 0xEC, 0x11 );
		$p   = 0;

		while ( count( $codewords ) < $data_total ) {
			$codewords[] = $pad[ $p % 2 ];
			$p++;
		}

		$blocks        = self::EC_M_BLOCKS[ $version - 1 ];
		$ec_per_block  = (int) ( self::EC_M_CODEWORDS[ $version - 1 ] / $blocks );
		$short_length  = (int) intdiv( $data_total, $blocks );
		$long_blocks   = $data_total % $blocks;
		$short_blocks  = $blocks - $long_blocks;
		$offset        = 0;
		$data_blocks   = array();
		$ec_blocks     = array();

		for ( $i = 0; $i < $blocks; $i++ ) {
			$block_length   = $i < $short_blocks ? $short_length : $short_length + 1;
			$chunk          = array_slice( $codewords, $offset, $block_length );
			$offset        += $block_length;
			$data_blocks[]  = $chunk;
			$ec_blocks[]    = self::reed_solomon( $chunk, $ec_per_block );
		}

		// Interleave data codewords, then error correction codewords.
		$interleaved = array();

		for ( $i = 0; $i <= $short_length; $i++ ) {
			foreach ( $data_blocks as $block ) {
				if ( isset( $block[ $i ] ) ) {
					$interleaved[] = $block[ $i ];
				}
			}
		}

		for ( $i = 0; $i < $ec_per_block; $i++ ) {
			foreach ( $ec_blocks as $block ) {
				$interleaved[] = $block[ $i ];
			}
		}

		return $interleaved;
	}

	/**
	 * GF(256) exponent and logarithm tables for the QR polynomial field.
	 *
	 * @return array{0:int[],1:int[]}
	 */
	private static function gf_tables() {
		static $tables = null;

		if ( null !== $tables ) {
			return $tables;
		}

		$exp = array_fill( 0, 512, 0 );
		$log = array_fill( 0, 256, 0 );
		$x   = 1;

		for ( $i = 0; $i < 255; $i++ ) {
			$exp[ $i ] = $x;
			$log[ $x ] = $i;
			$x       <<= 1;

			if ( $x & 0x100 ) {
				$x ^= 0x11D; // Primitive polynomial x^8+x^4+x^3+x^2+1.
			}
		}

		// Repeat the exponent table so products can be looked up without a modulo.
		for ( $i = 255; $i < 512; $i++ ) {
			$exp[ $i ] = $exp[ $i - 255 ];
		}

		$tables = array( $exp, $log );

		return $tables;
	}

	/**
	 * Multiply two field elements.
	 *
	 * @param int $a First factor.
	 * @param int $b Second factor.
	 * @return int
	 */
	private static function gf_mul( $a, $b ) {
		if ( 0 === $a || 0 === $b ) {
			return 0;
		}

		list( $exp, $log ) = self::gf_tables();

		return $exp[ $log[ $a ] + $log[ $b ] ];
	}

	/**
	 * Reed-Solomon error correction codewords for one data block.
	 *
	 * @param int[] $data   Data codewords of the block.
	 * @param int   $degree Number of error correction codewords to produce.
	 * @return int[]
	 */
	private static function reed_solomon( $data, $degree ) {
		list( $exp ) = self::gf_tables();

		// Generator polynomial: (x - a^0)(x - a^1)...(x - a^(degree-1)).
		$generator = array( 1 );

		for ( $i = 0; $i < $degree; $i++ ) {
			$root  = $exp[ $i ];
			$next  = array_fill( 0, count( $generator ) + 1, 0 );
			$count = count( $generator );

			for ( $j = 0; $j < $count; $j++ ) {
				$next[ $j ]     ^= $generator[ $j ];
				$next[ $j + 1 ] ^= self::gf_mul( $generator[ $j ], $root );
			}

			$generator = $next;
		}

		$remainder = array_merge( $data, array_fill( 0, $degree, 0 ) );
		$data_len  = count( $data );

		for ( $i = 0; $i < $data_len; $i++ ) {
			$factor = $remainder[ $i ];

			if ( 0 === $factor ) {
				continue;
			}

			foreach ( $generator as $j => $coefficient ) {
				$remainder[ $i + $j ] ^= self::gf_mul( $coefficient, $factor );
			}
		}

		return array_slice( $remainder, $data_len, $degree );
	}

	/**
	 * Layout codewords into a masked module matrix.
	 *
	 * @param int[] $codewords Interleaved codewords.
	 * @param int   $version   QR version.
	 * @return array 2D array of 0/1 rows.
	 */
	private static function build_matrix( $codewords, $version ) {
		$size        = self::size_for_version( $version );
		$modules     = array_fill( 0, $size, array_fill( 0, $size, 0 ) );
		$is_function = array_fill( 0, $size, array_fill( 0, $size, false ) );

		// Timing patterns.
		for ( $i = 0; $i < $size; $i++ ) {
			self::set_function( $modules, $is_function, 6, $i, 0 === $i % 2 );
			self::set_function( $modules, $is_function, $i, 6, 0 === $i % 2 );
		}

		// Finder patterns with their separators.
		self::draw_finder( $modules, $is_function, 3, 3 );
		self::draw_finder( $modules, $is_function, $size - 4, 3 );
		self::draw_finder( $modules, $is_function, 3, $size - 4 );

		// Alignment patterns.
		$positions = self::alignment_positions( $version );

		foreach ( $positions as $cy ) {
			foreach ( $positions as $cx ) {
				if ( self::is_finder_center( $cx, $cy, $size ) ) {
					continue;
				}

				for ( $dy = -2; $dy <= 2; $dy++ ) {
					for ( $dx = -2; $dx <= 2; $dx++ ) {
						$dark = max( abs( $dx ), abs( $dy ) ) !== 1;
						self::set_function( $modules, $is_function, $cx + $dx, $cy + $dy, $dark );
					}
				}
			}
		}

		// Reserve the format areas (redrawn once a mask is chosen).
		self::draw_format_bits( $modules, $is_function, 0, $size );

		if ( $version >= 7 ) {
			self::draw_version_bits( $modules, $is_function, $version, $size );
		}

		self::place_data( $modules, $is_function, $codewords, $size );

		$best_mask    = 0;
		$best_penalty = PHP_INT_MAX;

		for ( $mask = 0; $mask < 8; $mask++ ) {
			$candidate = self::apply_mask( $modules, $is_function, $mask, $size );
			self::draw_format_bits( $candidate, $is_function, $mask, $size );
			$penalty = self::penalty( $candidate, $size );

			if ( $penalty < $best_penalty ) {
				$best_penalty = $penalty;
				$best_mask    = $mask;
			}
		}

		$final = self::apply_mask( $modules, $is_function, $best_mask, $size );
		self::draw_format_bits( $final, $is_function, $best_mask, $size );

		return $final;
	}

	/**
	 * Set a module that belongs to a function pattern.
	 *
	 * @param array $modules     Module matrix, by reference.
	 * @param array $is_function Function flag matrix, by reference.
	 * @param int   $x           Column.
	 * @param int   $y           Row.
	 * @param bool  $dark        Whether the module is dark.
	 * @return void
	 */
	private static function set_function( &$modules, &$is_function, $x, $y, $dark ) {
		$size = count( $modules );

		if ( $x < 0 || $y < 0 || $x >= $size || $y >= $size ) {
			return;
		}

		$modules[ $y ][ $x ]     = $dark ? 1 : 0;
		$is_function[ $y ][ $x ] = true;
	}

	/**
	 * Draw a finder pattern (plus its separator) centred on a module.
	 *
	 * @param array $modules     Module matrix, by reference.
	 * @param array $is_function Function flag matrix, by reference.
	 * @param int   $cx          Centre column.
	 * @param int   $cy          Centre row.
	 * @return void
	 */
	private static function draw_finder( &$modules, &$is_function, $cx, $cy ) {
		for ( $dy = -4; $dy <= 4; $dy++ ) {
			for ( $dx = -4; $dx <= 4; $dx++ ) {
				$distance = max( abs( $dx ), abs( $dy ) );
				$dark     = 2 !== $distance && 4 !== $distance;
				self::set_function( $modules, $is_function, $cx + $dx, $cy + $dy, $dark );
			}
		}
	}

	/**
	 * Alignment pattern centre coordinates for a version.
	 *
	 * @param int $version QR version.
	 * @return int[]
	 */
	private static function alignment_positions( $version ) {
		if ( $version < 2 ) {
			return array();
		}

		$count = (int) intdiv( $version, 7 ) + 2;
		$size  = self::size_for_version( $version );
		// Version 32 (size 145) keeps a 26-module grid; the general formula rounds to 28.
		$step = 145 === $size ? 26 : (int) ( ceil( ( $size - 13 ) / ( 2 * $count - 2 ) ) * 2 );
		$last  = $size - 7;
		$items = array( $last );

		for ( $i = 1; $i < $count - 1; $i++ ) {
			$items[] = $items[ $i - 1 ] - $step;
		}

		$items[] = 6;

		return array_reverse( $items );
	}

	/**
	 * Whether an alignment centre collides with a finder pattern.
	 *
	 * @param int $cx   Column.
	 * @param int $cy   Row.
	 * @param int $size Symbol size.
	 * @return bool
	 */
	private static function is_finder_center( $cx, $cy, $size ) {
		$left   = 6 === $cx;
		$right  = $cx === $size - 7;
		$top    = 6 === $cy;
		$bottom = $cy === $size - 7;

		return ( $left && $top ) || ( $left && $bottom ) || ( $right && $top );
	}

	/**
	 * Draw both copies of the format information for a mask.
	 *
	 * @param array $modules     Module matrix, by reference.
	 * @param array $is_function Function flag matrix, by reference.
	 * @param int   $mask        Mask pattern (0-7).
	 * @param int   $size        Symbol size.
	 * @return void
	 */
	private static function draw_format_bits( &$modules, &$is_function, $mask, $size ) {
		$data = ( self::EC_M_FORMAT_BITS << 3 ) | ( $mask & 0x07 );
		$rem  = $data;

		for ( $i = 0; $i < 10; $i++ ) {
			$rem = ( $rem << 1 ) ^ ( ( $rem >> 9 ) * 0x537 );
		}

		$bits = ( ( $data << 10 ) | $rem ) ^ 0x5412;

		for ( $i = 0; $i <= 5; $i++ ) {
			self::set_function( $modules, $is_function, 8, $i, 1 === ( ( $bits >> $i ) & 1 ) );
		}

		self::set_function( $modules, $is_function, 8, 7, 1 === ( ( $bits >> 6 ) & 1 ) );
		self::set_function( $modules, $is_function, 8, 8, 1 === ( ( $bits >> 7 ) & 1 ) );
		self::set_function( $modules, $is_function, 7, 8, 1 === ( ( $bits >> 8 ) & 1 ) );

		for ( $i = 9; $i < 15; $i++ ) {
			self::set_function( $modules, $is_function, 14 - $i, 8, 1 === ( ( $bits >> $i ) & 1 ) );
		}

		for ( $i = 0; $i < 8; $i++ ) {
			self::set_function( $modules, $is_function, $size - 1 - $i, 8, 1 === ( ( $bits >> $i ) & 1 ) );
		}

		for ( $i = 8; $i < 15; $i++ ) {
			self::set_function( $modules, $is_function, 8, $size - 15 + $i, 1 === ( ( $bits >> $i ) & 1 ) );
		}

		// Fixed dark module.
		self::set_function( $modules, $is_function, 8, $size - 8, true );
	}

	/**
	 * Draw both copies of the version information block (versions 7 and up).
	 *
	 * @param array $modules     Module matrix, by reference.
	 * @param array $is_function Function flag matrix, by reference.
	 * @param int   $version     QR version.
	 * @param int   $size        Symbol size.
	 * @return void
	 */
	private static function draw_version_bits( &$modules, &$is_function, $version, $size ) {
		$rem = $version;

		for ( $i = 0; $i < 12; $i++ ) {
			$rem = ( $rem << 1 ) ^ ( ( $rem >> 11 ) * 0x1F25 );
		}

		$bits = ( $version << 12 ) | $rem;

		for ( $i = 0; $i < 18; $i++ ) {
			$dark = 1 === ( ( $bits >> $i ) & 1 );
			$a    = $size - 11 + ( $i % 3 );
			$b    = (int) intdiv( $i, 3 );
			self::set_function( $modules, $is_function, $a, $b, $dark );
			self::set_function( $modules, $is_function, $b, $a, $dark );
		}
	}

	/**
	 * Write the codeword bits into the symbol in the standard zigzag order.
	 *
	 * @param array $modules     Module matrix, by reference.
	 * @param array $is_function Function flag matrix, by reference.
	 * @param int[] $codewords   Interleaved codewords.
	 * @param int   $size        Symbol size.
	 * @return void
	 */
	private static function place_data( &$modules, &$is_function, $codewords, $size ) {
		$total_bits = count( $codewords ) * 8;
		$index      = 0;

		for ( $right = $size - 1; $right >= 1; $right -= 2 ) {
			if ( 6 === $right ) {
				$right = 5;
			}

			for ( $vertical = 0; $vertical < $size; $vertical++ ) {
				for ( $column = 0; $column < 2; $column++ ) {
					$x      = $right - $column;
					$upward = 0 === ( ( $right + 1 ) & 2 );
					$y      = $upward ? $size - 1 - $vertical : $vertical;

					if ( $is_function[ $y ][ $x ] || $index >= $total_bits ) {
						continue;
					}

					$bit                 = 1 === ( ( $codewords[ $index >> 3 ] >> ( 7 - ( $index & 7 ) ) ) & 1 ) ? 1 : 0;
					$modules[ $y ][ $x ] = $bit;
					$index++;
				}
			}
		}
	}

	/**
	 * Apply a mask pattern to the data modules and return the new matrix.
	 *
	 * @param array $modules     Unmasked module matrix.
	 * @param array $is_function Function flag matrix.
	 * @param int   $mask        Mask pattern (0-7).
	 * @param int   $size        Symbol size.
	 * @return array
	 */
	private static function apply_mask( $modules, $is_function, $mask, $size ) {
		$masked = $modules;

		for ( $y = 0; $y < $size; $y++ ) {
			for ( $x = 0; $x < $size; $x++ ) {
				if ( $is_function[ $y ][ $x ] || ! self::mask_inverts( $mask, $x, $y ) ) {
					continue;
				}

				$masked[ $y ][ $x ] = $masked[ $y ][ $x ] ? 0 : 1;
			}
		}

		return $masked;
	}

	/**
	 * Mask condition for a module position.
	 *
	 * @param int $mask Mask pattern (0-7).
	 * @param int $x    Column.
	 * @param int $y    Row.
	 * @return bool
	 */
	private static function mask_inverts( $mask, $x, $y ) {
		switch ( $mask ) {
			case 0:
				return 0 === ( ( $x + $y ) % 2 );
			case 1:
				return 0 === ( $y % 2 );
			case 2:
				return 0 === ( $x % 3 );
			case 3:
				return 0 === ( ( $x + $y ) % 3 );
			case 4:
				return 0 === ( ( (int) intdiv( $x, 3 ) + (int) intdiv( $y, 2 ) ) % 2 );
			case 5:
				return 0 === ( ( ( $x * $y ) % 2 ) + ( ( $x * $y ) % 3 ) );
			case 6:
				return 0 === ( ( ( ( $x * $y ) % 2 ) + ( ( $x * $y ) % 3 ) ) % 2 );
			default:
				return 0 === ( ( ( ( $x + $y ) % 2 ) + ( ( $x * $y ) % 3 ) ) % 2 );
		}
	}

	/**
	 * Mask penalty score (the four rules of ISO/IEC 18004 section 8.8.2).
	 *
	 * @param array $modules Module matrix.
	 * @param int   $size    Symbol size.
	 * @return int
	 */
	private static function penalty( $modules, $size ) {
		$score = 0;

		// Rule 1: runs of five or more same-coloured modules.
		for ( $i = 0; $i < $size; $i++ ) {
			$run_row    = 0;
			$run_column = 0;
			$prev_row   = -1;
			$prev_col   = -1;

			for ( $j = 0; $j < $size; $j++ ) {
				if ( $modules[ $i ][ $j ] === $prev_row ) {
					$run_row++;
				} else {
					if ( $run_row >= 5 ) {
						$score += 3 + ( $run_row - 5 );
					}
					$prev_row = $modules[ $i ][ $j ];
					$run_row  = 1;
				}

				if ( $modules[ $j ][ $i ] === $prev_col ) {
					$run_column++;
				} else {
					if ( $run_column >= 5 ) {
						$score += 3 + ( $run_column - 5 );
					}
					$prev_col   = $modules[ $j ][ $i ];
					$run_column = 1;
				}
			}

			if ( $run_row >= 5 ) {
				$score += 3 + ( $run_row - 5 );
			}

			if ( $run_column >= 5 ) {
				$score += 3 + ( $run_column - 5 );
			}
		}

		// Rule 2: 2x2 blocks of the same colour.
		for ( $y = 0; $y < $size - 1; $y++ ) {
			for ( $x = 0; $x < $size - 1; $x++ ) {
				$value = $modules[ $y ][ $x ];

				if ( $value === $modules[ $y ][ $x + 1 ]
					&& $value === $modules[ $y + 1 ][ $x ]
					&& $value === $modules[ $y + 1 ][ $x + 1 ] ) {
					$score += 3;
				}
			}
		}

		// Rule 3: finder-like 1:1:3:1:1 patterns with four light modules beside them.
		$pattern_a = 0x5D0; // 10111010000.
		$pattern_b = 0x05D; // 00001011101.

		for ( $i = 0; $i < $size; $i++ ) {
			$row_window = 0;
			$col_window = 0;

			for ( $j = 0; $j < $size; $j++ ) {
				$row_window = ( ( $row_window << 1 ) & 0x7FF ) | $modules[ $i ][ $j ];
				$col_window = ( ( $col_window << 1 ) & 0x7FF ) | $modules[ $j ][ $i ];

				if ( $j >= 10 ) {
					if ( $pattern_a === $row_window || $pattern_b === $row_window ) {
						$score += 40;
					}

					if ( $pattern_a === $col_window || $pattern_b === $col_window ) {
						$score += 40;
					}
				}
			}
		}

		// Rule 4: proportion of dark modules.
		$dark  = 0;
		$total = $size * $size;

		foreach ( $modules as $row ) {
			$dark += array_sum( $row );
		}

		$score += (int) intdiv( abs( ( $dark * 20 ) - ( $total * 10 ) ), $total ) * 10;

		return $score;
	}
}
