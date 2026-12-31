<?php
/**
 * Shape puzzle WordPress glue tests (spec 14.8). WordPress APIs are stubbed.
 * The parts that need a rendered PNG run only when GD is available; the rest always run.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'ADC_SECURITY_URL', 'https://example.test/plugins/adc-security/' );
define( 'ADC_SECURITY_VERSION', '0.0.0-test' );
define( 'MINUTE_IN_SECONDS', 60 );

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
function wp_using_ext_object_cache() {
	return false;
}
function wp_cache_delete( $key, $group ) {}
function wp_cache_get( $key, $group ) {
	return false;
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
	$existed = isset( $GLOBALS['test_state']['transients'][ $key ] );
	unset( $GLOBALS['test_state']['transients'][ $key ] );
	return $existed && empty( $GLOBALS['test_state']['lost_delete_race'] );
}
function get_option( $name, $default = false ) {
	return $default;
}
function wp_verify_nonce( $nonce, $action ) {
	return 'woocommerce-login' === $action && 'wc-form-nonce' === $nonce;
}
function wp_unslash( $value ) {
	return is_string( $value ) ? stripslashes( $value ) : $value;
}
function sanitize_text_field( $value ) {
	return trim( (string) $value );
}
function esc_attr( $value ) {
	return htmlspecialchars( $value, ENT_QUOTES );
}
function admin_url( $path ) {
	return 'https://example.test/wp-admin/' . $path;
}
function wp_create_nonce( $action ) {
	return 'test-challenge-nonce';
}
function wp_script_is( $handle, $status ) {
	return isset( $GLOBALS['test_state']['scripts'][ $handle ][ $status ] );
}
function wp_register_script( $handle ) {
	$GLOBALS['test_state']['scripts'][ $handle ]['registered'] = true;
}
function wp_register_style() {}
function wp_localize_script() {}
function wp_enqueue_style( $handle ) {
	$GLOBALS['test_state']['styles'][ $handle ] = true;
}
function wp_enqueue_script( $handle ) {
	$GLOBALS['test_state']['scripts'][ $handle ]['enqueued'] = true;
}
function sanitize_key( $value ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $value ) );
}
function wp_rand( $min = 0, $max = 0 ) {
	return mt_rand( $min, $max );
}
function wp_salt( $scheme ) {
	return 'test-only-salt';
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
	public function get_error_message() {
		$code = $this->get_error_code();
		return '' !== $code && ! empty( $this->errors[ $code ] ) ? $this->errors[ $code ][0] : '';
	}
}

class ADC_Security_Ip {
	public static function get_client_ip() {
		return $GLOBALS['test_state']['ip'];
	}
	public static function is_allowlisted( $ip ) {
		return in_array( $ip, $GLOBALS['test_state']['allowlist'], true );
	}
	public static function bucket_id( $ip ) {
		return 0 === strpos( $ip, '2001:db8:1::' ) ? '2001:db8:1::/64' : $ip;
	}
}

class ADC_Security_Events {
	const SEVERITY_WARNING = 2;
	public static function log( $type, $severity, $data = array() ) {
		$GLOBALS['test_state']['events'][] = array( $type, $severity, $data );
	}
}

require_once ABSPATH . 'includes/class-adc-security-captcha.php';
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
	$GLOBALS['test_state']['lost_delete_race'] = false;
	$_REQUEST                            = array();
	$_POST                               = array(
		'login'                   => 'Log in',
		'username'                => 'shopper',
		'password'                => 'test-password',
		'woocommerce-login-nonce' => 'wc-form-nonce',
	);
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
foreach ( array( 'login_form', 'woocommerce_login_form', 'lostpassword_form', 'woocommerce_lostpassword_form', 'authenticate', 'lostpassword_post', 'wp_ajax_adc_shapes_challenge', 'wp_ajax_nopriv_adc_shapes_challenge', 'login_enqueue_scripts' ) as $hook ) {
	if ( ! in_array( $hook, $hooks, true ) ) {
		cap_fail( "hook $hook", 'not registered' );
	}
}

$render = static function ( $hook ) {
	ob_start();
	foreach ( $GLOBALS['test_state']['hooks'][ $hook ] ?? array() as $callback ) {
		$callback();
	}
	return ob_get_clean();
};
$render( 'wp_enqueue_scripts' );
if ( wp_script_is( 'adc-shapes-captcha', 'enqueued' ) ) {
	cap_fail( 'frontend without a rendered form does not load shapes assets' );
}
$html = $render( 'woocommerce_login_form' );
if ( false === strpos( $html, 'data-adc-shapes data-ctx="login"' ) || ! wp_script_is( 'adc-shapes-captcha', 'enqueued' ) || empty( $GLOBALS['test_state']['styles']['adc-shapes-captcha'] ) ) {
	cap_fail( 'Woo login renders shapes and loads the script and styles' );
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
$_POST['adc_shapes_token'] = 'bad';
for ( $i = 1; $i <= 5; $i++ ) {
	$glue->check_submission( 'login' );
}
if ( false !== get_transient( $key ) ) {
	cap_fail( 'block after 5 failures' );
}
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
	$_POST['adc_shapes_token'] = wp_generate_password( 32, false, false );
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
// 4. Woo login requires shapes; another login without the form stays untouched.
// A valid answer must not pass if this request lost the transient deletion race.
// -----------------------------------------------------------------------------
cap_reset();
$glue = cap_glue();
$user = new stdClass();
if ( ! is_wp_error( $glue->validate_login( $user, 'shopper', 'test-password' ) ) ) {
	cap_fail( 'Woo login requires a shape captcha' );
}

$now              = microtime( true );
$stored           = ADC_Security_Shapes_Generator::generate( shapes_seeded_rand( 42 ) );
list( $answer, $stored['created'] ) = ideal_human_answer( $stored, shapes_seeded_rand( 63 ), 'p', $now );
$stored['expires'] = $now + 45;
$stored['ctx']     = 'login';
$token             = wp_generate_password( 32, false, false );
$key               = 'adc_shapes_' . $token;
set_transient( $key, $stored, 45 );
$_POST['adc_shapes_token']  = $token;
$_POST['adc_shapes_answer'] = json_encode( $answer );
if ( $user !== $glue->validate_login( $user, 'shopper', 'test-password' ) || false !== get_transient( $key ) ) {
	cap_fail( 'Woo login accepts and consumes a correct shape answer' );
}

set_transient( $key, $stored, 45 );
$GLOBALS['test_state']['lost_delete_race'] = true;
$result = $glue->validate_login( $user, 'shopper', 'test-password' );
if ( ! is_wp_error( $result ) || 'captcha_expired' !== $result->get_error_code() ) {
	cap_fail( 'correct shape captcha is rejected if another request claimed it' );
}

$_POST = array( 'adc_shapes_token' => $token );
if ( $user !== $glue->validate_login( $user, 'shopper', 'test-password' ) ) {
	cap_fail( 'signon without either login form ignores unrelated shape input' );
}

// -----------------------------------------------------------------------------
// 5. Rotating IPv6 addresses share the generation bucket and failure block.
// -----------------------------------------------------------------------------
if ( $gd ) {
	cap_reset();
	$glue = new ADC_Security_Shapes_Captcha( array( 'captcha_type' => 'shapes', 'shapes_rate_per_min' => 3 ), new ADC_Security_Captcha() );
	$GLOBALS['test_state']['ip'] = '2001:db8:1::1';
	for ( $i = 0; $i < 3; $i++ ) {
		$res = $glue->build_challenge_response( array( 'ctx' => 'login' ), true );
		if ( 200 !== $res['status'] ) {
			cap_fail( 'IPv6 generation bucket admits its configured capacity' );
		}
	}
	$GLOBALS['test_state']['ip'] = '2001:db8:1::2';
	$res = $glue->build_challenge_response( array( 'ctx' => 'login' ), true );
	if ( 429 !== $res['status'] || 'rate_limited' !== $res['body']['code'] || 20 !== $res['body']['retry_after'] || '' === $res['body']['message'] ) {
		cap_fail( 'exhausted IPv6 generation bucket has a clear 429 and retry delay' );
	}

	$GLOBALS['test_state']['ip'] = '2001:db8:1::1';
	$_POST['adc_shapes_token']   = 'bad';
	for ( $i = 0; $i < 6; $i++ ) {
		$glue->check_submission( 'login' );
	}
	$GLOBALS['test_state']['ip'] = '2001:db8:1::3';
	$res = $glue->build_challenge_response( array( 'ctx' => 'login' ), true );
	if ( 429 !== $res['status'] || 120 !== $res['body']['retry_after'] ) {
		cap_fail( 'other IP in the same IPv6 bucket shares the failure block' );
	}
}

// -----------------------------------------------------------------------------
// 6. The AJAX math fallback uses the same signed and single-use challenge,
//    charges shapes_fb only on issue (full N tries), refuses unissued tokens,
//    and rate-limits direct answer POSTs without issuing.
// -----------------------------------------------------------------------------
cap_reset();
$captcha = new ADC_Security_Captcha();
$glue    = new ADC_Security_Shapes_Captcha(
	array(
		'captcha_type'            => 'shapes',
		'shapes_fallback_enabled' => 1,
		'shapes_fallback_rate'    => 3,
	),
	$captcha
);
$ip     = $GLOBALS['test_state']['ip'];
$refill = max( 1, (int) round( 600 / 3 ) );

// Exhaust the issue bucket (simulating 3 issued fallback questions).
for ( $i = 0; $i < 3; $i++ ) {
	if ( ! ADC_Security_Rate_Limit::consume_token( 'shapes_fb', $ip, 3, $refill ) ) {
		cap_fail( 'shapes_fb issue bucket admits its configured rate' );
	}
}
// All 3 answers must still be accepted without charging shapes_fb a second time.
for ( $i = 0; $i < 3; $i++ ) {
	$math = $captcha->create_math_challenge();
	if ( ! preg_match( '/^([1-9]) \+ ([1-9])$/', $math['question'], $operands ) ) {
		cap_fail( 'math question format' );
		break;
	}
	$_POST['adc_math_token']   = $math['token'];
	$_POST['adc_math_captcha'] = (string) ( (int) $operands[1] + (int) $operands[2] );
	if ( true !== $glue->check_submission( 'login' ) ) {
		cap_fail( 'fallback submission #' . ( $i + 1 ) . ' should not be double-charged against shapes_fb' );
	}
}

// Direct answer POSTs with never-issued tokens are refused and still rate-limited.
cap_reset();
$glue = new ADC_Security_Shapes_Captcha(
	array(
		'captcha_type'            => 'shapes',
		'shapes_fallback_enabled' => 1,
		'shapes_fallback_rate'    => 2,
	),
	new ADC_Security_Captcha()
);
$never_issued = str_repeat( 'Z', 32 ) . '.' . str_repeat( '0', 64 );
$_POST['adc_math_token']   = $never_issued;
$_POST['adc_math_captcha'] = '10';
$r1 = $glue->check_submission( 'login' );
$r2 = $glue->check_submission( 'login' );
$r3 = $glue->check_submission( 'login' );
if ( ! is_wp_error( $r1 ) || false === strpos( $r1->get_error_message(), 'Incorrect answer' ) ) {
	cap_fail( 'never-issued fallback token must be refused' );
}
if ( ! is_wp_error( $r2 ) || false === strpos( $r2->get_error_message(), 'Incorrect answer' ) ) {
	cap_fail( 'second unissued fallback token must be refused before rate limit' );
}
if ( ! is_wp_error( $r3 ) || false === strpos( $r3->get_error_message(), 'Too many attempts' ) ) {
	cap_fail( 'direct fallback answer POSTs without issuing must hit answer rate limit' );
}
if ( empty( $GLOBALS['test_state']['events'] ) || 'rate_limited' !== $GLOBALS['test_state']['events'][0][0] ) {
	cap_fail( 'fallback answer rate limit did not log rate_limited event' );
}

if ( $gd ) {
	cap_reset();
	$glue = new ADC_Security_Shapes_Captcha(
		array(
			'captcha_type'            => 'shapes',
			'shapes_fallback_enabled' => 1,
			'shapes_fallback_rate'    => 3,
		),
		new ADC_Security_Captcha()
	);
	for ( $attempt = 1; $attempt <= 3; $attempt++ ) {
		$res  = $glue->build_challenge_response( array( 'ctx' => 'login', 'mode' => 'fallback' ), true );
		$body = $res['body'];
		if ( 200 !== $res['status'] || array( 'mode', 'token', 'question', 'ttl' ) !== array_keys( $body ) || ! preg_match( '/^([1-9]) \+ ([1-9])$/', $body['question'], $operands ) ) {
			cap_fail( 'fallback response #' . $attempt . ' only exposes the visible question, token and lifetime' );
			break;
		}
		$_POST['adc_math_token']   = $body['token'];
		$_POST['adc_math_captcha'] = (string) ( (int) $operands[1] + (int) $operands[2] );
		if ( $user !== $glue->validate_login( $user, 'shopper', 'test-password' ) ) {
			cap_fail( 'fallback attempt #' . $attempt . ' of 3 should succeed without double-charging' );
		}
	}
	$over = $glue->build_challenge_response( array( 'ctx' => 'login', 'mode' => 'fallback' ), true );
	if ( 429 !== $over['status'] || 'rate_limited' !== $over['body']['code'] ) {
		cap_fail( '4th fallback issue must be rate limited' );
	}

	// Single-use check: replaying an already-answered fallback token fails.
	cap_reset();
	$glue = new ADC_Security_Shapes_Captcha( array( 'captcha_type' => 'shapes', 'shapes_fallback_enabled' => 1 ), new ADC_Security_Captcha() );
	$res  = $glue->build_challenge_response( array( 'ctx' => 'login', 'mode' => 'fallback' ), true );
	$body = $res['body'];
	preg_match( '/^([1-9]) \+ ([1-9])$/', $body['question'], $operands );
	$_POST['adc_math_token']   = $body['token'];
	$_POST['adc_math_captcha'] = (string) ( (int) $operands[1] + (int) $operands[2] );
	if ( $user !== $glue->validate_login( $user, 'shopper', 'test-password' ) || ! is_wp_error( $glue->validate_login( $user, 'shopper', 'test-password' ) ) ) {
		cap_fail( 'Woo shape fallback accepts the correct text answer only once' );
	}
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
