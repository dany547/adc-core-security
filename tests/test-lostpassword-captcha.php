<?php
/**
 * Lost-password captcha / honeypot tests (wp-login and Woo My Account share
 * lostpassword_post). Stubs only the WordPress APIs these callbacks touch.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'MINUTE_IN_SECONDS', 60 );

$GLOBALS['test_state'] = array(
	'options'    => array( 'adc_security_options' => array() ),
	'transients' => array(),
	'hooks'      => array(),
	'ip'         => '203.0.113.10',
);

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['test_state']['options'] ) ? $GLOBALS['test_state']['options'][ $name ] : $default;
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
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['test_state']['hooks'][ $hook ][] = array( $callback, $priority, $args );
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	add_action( $hook, $callback, $priority, $args );
}
function wp_unslash( $value ) {
	return is_string( $value ) ? stripslashes( $value ) : $value;
}
function sanitize_text_field( $value ) {
	return trim( $value );
}
function wp_rand( $min, $max ) {
	return 4;
}
function wp_salt( $scheme = 'auth' ) {
	return 'test-only-salt';
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function esc_attr( $value ) {
	return htmlspecialchars( (string) $value, ENT_QUOTES );
}
function wp_enqueue_script() {}
function wp_generate_password( $length = 12, $special = true ) {
	static $sequence = 0;
	return str_pad( (string) ++$sequence, $length, 'x' );
}

class WP_Error {
	public $errors = array();
	public function __construct( $code = '', $message = '', $data = '' ) {
		if ( '' !== $code ) {
			$this->errors[ $code ][] = $message;
		}
	}
	public function add( $code, $message, $data = '' ) {
		$this->errors[ $code ][] = $message;
	}
	public function get_error_codes() {
		return array_keys( $this->errors );
	}
	public function get_error_code() {
		$codes = array_keys( $this->errors );
		return $codes ? $codes[0] : '';
	}
	public function get_error_message( $code = '' ) {
		if ( '' === $code ) {
			$code = $this->get_error_code();
		}
		return isset( $this->errors[ $code ][0] ) ? $this->errors[ $code ][0] : '';
	}
}

class ADC_Security_Ip {
	public static function get_client_ip() {
		return $GLOBALS['test_state']['ip'];
	}
}

require_once ABSPATH . 'includes/class-adc-security-captcha.php';

$failures = 0;
$fail     = static function ( $label ) use ( &$failures ) {
	$failures++;
	fwrite( STDERR, 'FAIL: ' . $label . PHP_EOL );
};
$check = static function ( $label, $condition ) use ( $fail ) {
	if ( ! $condition ) {
		$fail( $label );
	}
};

$GLOBALS['test_state']['options']['adc_security_options'] = array(
	'captcha_type'   => 'math',
	'login_honeypot' => 1,
);
$captcha = new ADC_Security_Captcha();
$hooks   = $GLOBALS['test_state']['hooks'];

$check( 'lostpassword_form renders honeypot', isset( $hooks['lostpassword_form'] ) );
$check( 'woocommerce_lostpassword_form renders captcha', isset( $hooks['woocommerce_lostpassword_form'] ) );
$check( 'lostpassword_post validates math', isset( $hooks['lostpassword_post'] ) );

$_POST  = array( 'adc_hp_check' => 'filled-by-a-bot' );
$errors = new WP_Error();
$captcha->validate_honeypot_lostpassword( $errors );
$check( 'lost-password honeypot blocks', in_array( 'honeypot_fail', $errors->get_error_codes(), true ) );

$_POST  = array();
$errors = new WP_Error();
$captcha->validate_honeypot_lostpassword( $errors );
$check( 'empty honeypot passes', array() === $errors->errors );

$_POST  = array();
$errors = new WP_Error();
$captcha->validate_math_lostpassword( $errors );
$check( 'missing math captcha blocks', in_array( 'captcha_error', $errors->get_error_codes(), true ) );

$challenge = $captcha->create_math_challenge();
$_POST     = array(
	'adc_math_captcha' => '8',
	'adc_math_token'   => $challenge['token'],
);
$errors = new WP_Error();
$captcha->validate_math_lostpassword( $errors );
$check( 'correct math captcha passes', array() === $errors->errors );

$errors = new WP_Error();
$captcha->validate_math_lostpassword( $errors );
$check( 'previously used math captcha blocks', 'captcha_error' === $errors->get_error_code() );

$challenge = $captcha->create_math_challenge();
$token     = $challenge['token'];
$altered   = substr( $token, 0, -1 ) . ( '0' === substr( $token, -1 ) ? '1' : '0' );
$check( 'unsigned and tampered math tokens are rejected without consuming the valid token',
	! $captcha->check_math_answer( substr( $token, 0, 32 ), '8' ) &&
	! $captcha->check_math_answer( $altered, '8' ) &&
	$captcha->check_math_answer( $token, '8' )
);

$challenge = $captcha->create_math_challenge();
$key       = 'adc_math_captcha_' . substr( $challenge['token'], 0, 32 );
$ttl = ( $GLOBALS['test_state']['transients'][ $key ]['expires'] ?? 0 ) - time();
$check( 'math challenge expires in five minutes', $ttl >= 295 && $ttl <= 300 );
$GLOBALS['test_state']['transients'][ $key ]['expires'] = time() - 1;
$check( 'expired math challenge is rejected', ! $captcha->check_math_answer( $challenge['token'], '8' ) );

$challenge = $captcha->create_math_challenge();
$GLOBALS['test_state']['lost_delete_race'] = true;
$_POST['adc_math_token'] = $challenge['token'];
$errors = new WP_Error();
$captcha->validate_math_lostpassword( $errors );
$check( 'correct math answer cannot pass if another request claimed the challenge', 'captcha_error' === $errors->get_error_code() );
$GLOBALS['test_state']['lost_delete_race'] = false;

$challenge = $captcha->create_math_challenge();
$_POST     = array( 'adc_math_captcha' => '1', 'adc_math_token' => $challenge['token'] );
$errors    = new WP_Error();
$captcha->validate_math_lostpassword( $errors );
$check( 'wrong math captcha blocks and consumes the challenge', 'captcha_error' === $errors->get_error_code() && ! $captcha->check_math_answer( $challenge['token'], '8' ) );

if ( $failures > 0 ) {
	fwrite( STDERR, $failures . " check(s) failed.\n" );
	exit( 1 );
}

fwrite( STDOUT, "Lost-password captcha tests passed.\n" );
