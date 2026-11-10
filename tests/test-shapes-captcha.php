<?php
/**
 * Shape puzzle WordPress glue tests (spec 14.8). WordPress APIs are stubbed.
 * The parts that need a rendered PNG run only when GD is available; the rest always run.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'ADC_SECURITY_URL', 'https://example.test/plugins/adc-security/' );
define( 'ADC_SECURITY_VERSION', '0.0.0-test' );

require_once __DIR__ . '/shapes-test-helpers.php';

$GLOBALS['test_state'] = array(
	'transients' => array(),
	'hooks'      => array(),
	'events'     => array(),
	'ip'         => '203.0.113.10',
	'allowlist'  => array(),
);

function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['test_state']['hooks'][ $hook ][] = $callback;
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	add_action( $hook, $callback, $priority, $args );
}
function apply_filters( $hook, $value ) {
	return $value;
}
function get_transient( $key ) {
	$state = $GLOBALS['test_state']['transients'];
	if ( ! isset( $state[ $key ] ) ) {
		return false;
	}
	return $state[ $key ]['expires'] > time() ? $state[ $key ]['value'] : false;
}
function set_transient( $key, $value, $ttl = 0 ) {
	$GLOBALS['test_state']['transients'][ $key ] = array(
		'value'   => $value,
		'expires' => time() + (int) $ttl,
	);
	return true;
}
function delete_transient( $key ) {
	unset( $GLOBALS['test_state']['transients'][ $key ] );
	return true;
}
function wp_unslash( $value ) {
	return is_string( $value ) ? stripslashes( $value ) : $value;
}
function sanitize_text_field( $value ) {
	return trim( (string) $value );
}
function sanitize_key( $value ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $value ) );
}
function wp_rand( $min = 0, $max = 0 ) {
	return mt_rand( $min, $max );
}
function wp_generate_password( $length = 12, $special = true, $extra = false ) {
	$chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
	$out   = '';
	for ( $i = 0; $i < $length; $i++ ) {
		$out .= $chars[ random_int( 0, strlen( $chars ) - 1 ) ];
	}
	return $out;
}
function esc_html__( $text, $domain = '' ) {
	return $text;
}
function esc_attr__( $text, $domain = '' ) {
	return $text;
}
function __( $text, $domain = '' ) {
	return $text;
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}

class WP_Error {
	public $errors = array();
	public function __construct( $code = '', $message = '', $data = '' ) {
		if ( '' !== $code ) {
			$this->errors[ $code ][] = $message;
		}
	}
	public function get_error_code() {
		$codes = array_keys( $this->errors );
		return $codes ? $codes[0] : '';
	}
}

class ADC_Security_Ip {
	public static function get_client_ip() {
		return $GLOBALS['test_state']['ip'];
	}
	public static function is_allowlisted( $ip ) {
		return in_array( $ip, $GLOBALS['test_state']['allowlist'], true );
	}
}

class ADC_Security_Events {
	const SEVERITY_WARNING = 2;
	public static function log( $type, $severity, $data = array() ) {
		$GLOBALS['test_state']['events'][] = array( $type, $severity, $data );
	}
}

/**
 * Stand-in for the math captcha helper. The fallback is not under test here.
 */
class ADC_Security_Captcha {
	public function create_math_challenge() {
		return array( 'token' => 'x', 'question' => '1 + 1' );
	}
	public function check_math_answer( $token, $answer ) {
		return false;
	}
	public function render_math_captcha() {}
}

require_once ABSPATH . 'includes/class-adc-security-rate-limit.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-generator.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-renderer.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-validator.php';
require_once ABSPATH . 'includes/class-adc-security-shapes-captcha.php';

$GLOBALS['cap_failures'] = array();
$GLOBALS['cap_skipped']  = array();

/**
 * Records a failure.
 *
 * @param string $label Label.
 * @param string $msg   Details.
 */
function cap_fail( $label, $msg = '' ) {
	$GLOBALS['cap_failures'][] = $label . ( '' !== $msg ? ' : ' . $msg : '' );
}

/**
 * Resets the stubbed state between scenarios.
 */
function cap_reset() {
	$GLOBALS['test_state']['transients'] = array();
	$GLOBALS['test_state']['events']     = array();
	$GLOBALS['test_state']['allowlist']  = array();
	$GLOBALS['test_state']['ip']         = '203.0.113.10';
	$_POST                               = array();
}

/**
 * Glue instance with the shape puzzle enabled.
 *
 * @return ADC_Security_Shapes_Captcha
 */
function cap_glue() {
	return new ADC_Security_Shapes_Captcha(
		array(
			'captcha_type'            => 'shapes',
			'shapes_fallback_enabled' => 0,
		),
		new ADC_Security_Captcha()
	);
}

$gd = ADC_Security_Shapes_Renderer::is_supported();

// -----------------------------------------------------------------------------
// 0. Hooks are registered.
// -----------------------------------------------------------------------------
cap_reset();
cap_glue()->register();
$hooks = array_keys( $GLOBALS['test_state']['hooks'] );
foreach ( array( 'login_form', 'lostpassword_form', 'woocommerce_lostpassword_form', 'authenticate', 'lostpassword_post', 'wp_ajax_adc_shapes_challenge', 'wp_ajax_nopriv_adc_shapes_challenge', 'login_enqueue_scripts' ) as $hook ) {
	if ( ! in_array( $hook, $hooks, true ) ) {
		cap_fail( "hook $hook", 'not registered' );
	}
}

// -----------------------------------------------------------------------------
// 1. Public response: canvas, board, rects, no secrets, token, stored transient.
// -----------------------------------------------------------------------------
if ( ! $gd ) {
	$GLOBALS['cap_skipped'][] = 'public response (GD not available)';
} else {
	for ( $run = 0; $run < 20; $run++ ) {
		cap_reset();
		$resp = cap_glue()->build_challenge_response( array( 'ctx' => 'login' ), true );
		if ( true !== $resp['ok'] ) {
			cap_fail( 'challenge ok', 'status ' . $resp['status'] . ' ' . $resp['body']['code'] );
			break;
		}
		$body = $resp['body'];

		if ( 600 !== $body['canvas']['h'] || 360 !== $body['canvas']['w'] || 240 !== $body['canvas']['board_h'] ) {
			cap_fail( 'canvas size' );
		}
		if ( array( 0, 0, 720, 480 ) !== $body['board'] ) {
			cap_fail( 'board rect' );
		}
		foreach ( $body['pieces'] as $piece ) {
			if ( 240 !== $piece['rect'][2] || 240 !== $piece['rect'][3] ) {
				cap_fail( 'piece rect size' );
				break;
			}
		}

		$json = json_encode( $body );
		foreach ( array( '"orig"', '"a0"', '"k"', '"len"', '"slot"' ) as $secret ) {
			if ( false !== strpos( $json, $secret ) ) {
				cap_fail( 'public body leaks ' . $secret );
			}
		}

		if ( 32 !== strlen( $body['token'] ) || 1 !== preg_match( '/^[A-Za-z0-9]{32}$/', $body['token'] ) ) {
			cap_fail( 'token format' );
		}
		$png = base64_decode( $body['png'], true );
		if ( false === $png || 0 !== strpos( $png, "\x89PNG" ) ) {
			cap_fail( 'png is not decodable base64 PNG' );
		}

		$stored = get_transient( 'adc_shapes_' . $body['token'] );
		if ( ! is_array( $stored ) ) {
			cap_fail( 'stored challenge missing' );
			continue;
		}
		$decoys = count( $stored['anchors'] ) - (int) $stored['n'];
		if ( $decoys < 4 || $decoys > 6 ) {
			cap_fail( 'decoy count in stored challenge', (string) $decoys );
		}
		if ( count( $body['anchors'] ) !== count( $stored['anchors'] ) ) {
			cap_fail( 'public anchors differ from stored anchors' );
		}
		$ttl_left = $GLOBALS['test_state']['transients'][ 'adc_shapes_' . $body['token'] ]['expires'] - time();
		if ( $ttl_left !== (int) $body['ttl'] + 5 ) {
			cap_fail( 'transient TTL is not ttl + 5', (string) $ttl_left );
		}
	}
}

// -----------------------------------------------------------------------------
// 2. Failures per IP: five in a burst, the sixth sets the block; the block
//    answers 429 (GD only); an allowlisted IP is never blocked.
// -----------------------------------------------------------------------------
cap_reset();
$glue = cap_glue();
$key  = 'adc_shapes_block_' . md5( '203.0.113.10' );
for ( $i = 1; $i <= 5; $i++ ) {
	$_POST = array( 'adc_shapes_token' => 'bad' );
	$glue->check_submission( 'login' );
}
if ( false !== get_transient( $key ) ) {
	cap_fail( 'block after 5 failures' );
}
$_POST = array( 'adc_shapes_token' => 'bad' );
$glue->check_submission( 'login' );
if ( false === get_transient( $key ) ) {
	cap_fail( 'no block after the 6th failure' );
}

if ( ! $gd ) {
	$GLOBALS['cap_skipped'][] = '429 response (GD not available: is_supported() is checked first)';
} else {
	$resp = $glue->build_challenge_response( array( 'ctx' => 'login' ), true );
	if ( 429 !== $resp['status'] || 120 !== $resp['body']['retry_after'] ) {
		cap_fail( 'blocked IP gets 429 with retry_after 120', $resp['status'] . ' ' . json_encode( $resp['body'] ) );
	}

	$GLOBALS['test_state']['allowlist'] = array( '203.0.113.10' );
	$resp = $glue->build_challenge_response( array( 'ctx' => 'login' ), true );
	if ( 200 !== $resp['status'] ) {
		cap_fail( 'allowlisted IP is not blocked', (string) $resp['status'] );
	}
}

// -----------------------------------------------------------------------------
// 3. Expired puzzles never count against the IP.
// -----------------------------------------------------------------------------
cap_reset();
$glue = cap_glue();
for ( $i = 0; $i < 10; $i++ ) {
	$_POST = array( 'adc_shapes_token' => wp_generate_password( 32, false, false ) );
	$res   = $glue->check_submission( 'login' );
	if ( ! is_wp_error( $res ) || 'captcha_expired' !== $res->get_error_code() ) {
		cap_fail( 'unknown token is captcha_expired', is_wp_error( $res ) ? $res->get_error_code() : 'not an error' );
		break;
	}
}
if ( false !== get_transient( 'adc_rl_shapes_fail_' . md5( '203.0.113.10' ) ) ) {
	cap_fail( 'expired submissions touched the failure bucket' );
}
if ( false !== get_transient( 'adc_shapes_block_' . md5( '203.0.113.10' ) ) ) {
	cap_fail( 'expired submissions set a block' );
}

// -----------------------------------------------------------------------------
// Report.
// -----------------------------------------------------------------------------
foreach ( $GLOBALS['cap_skipped'] as $note ) {
	fwrite( STDOUT, "SKIP: $note\n" );
}

if ( ! empty( $GLOBALS['cap_failures'] ) ) {
	foreach ( $GLOBALS['cap_failures'] as $line ) {
		fwrite( STDERR, 'FAIL: ' . $line . PHP_EOL );
	}
	fwrite( STDERR, count( $GLOBALS['cap_failures'] ) . " captcha check(s) failed.\n" );
	exit( 1 );
}

fwrite( STDOUT, "Shapes captcha tests passed.\n" );
