<?php
/**
 * WordPress and WooCommerce login captcha wiring, using stubbed WordPress APIs.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'MINUTE_IN_SECONDS', 60 );

function get_option( $name ) {
	return $GLOBALS['login_test_options'];
}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['login_test_hooks'][ $hook ][] = $callback;
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	add_action( $hook, $callback, $priority, $args );
}
function wp_verify_nonce( $nonce, $action ) {
	return 'woocommerce-login' === $action && 'wc-form-nonce' === $nonce;
}
function wp_rand( $min, $max ) {
	return 4;
}
function wp_generate_password( $length, $special ) {
	static $sequence = 0;
	return str_pad( (string) ++$sequence, $length, 'x' );
}
function wp_salt( $scheme ) {
	return 'test-only-salt';
}
function esc_attr( $value ) {
	return htmlspecialchars( $value, ENT_QUOTES );
}
function esc_html( $value ) {
	return htmlspecialchars( $value, ENT_QUOTES );
}
function esc_html__( $value, $domain ) {
	return esc_html( $value );
}
function wp_unslash( $value ) {
	return is_string( $value ) ? stripslashes( $value ) : $value;
}
function sanitize_text_field( $value ) {
	return trim( $value );
}
function set_transient( $key, $value, $ttl ) {
	$GLOBALS['login_test_transients'][ $key ] = $value;
	return true;
}
function get_transient( $key ) {
	return $GLOBALS['login_test_transients'][ $key ] ?? false;
}
function delete_transient( $key ) {
	$existed = isset( $GLOBALS['login_test_transients'][ $key ] );
	unset( $GLOBALS['login_test_transients'][ $key ] );
	return $existed;
}
function wp_enqueue_script( $handle ) {
	$GLOBALS['login_test_scripts'][ $handle ] = true;
}
function wp_remote_post( $url, $args ) {
	$GLOBALS['login_test_requests']++;
	return array( 'body' => json_encode( array( 'success' => 'valid-response' === $args['body']['response'] ) ) );
}
function wp_remote_retrieve_body( $response ) {
	return $response['body'];
}
function current_user_can( $capability ) {
	return 'manage_options' === $capability && $GLOBALS['login_test_admin'];
}
function is_wp_error( $result ) {
	return $result instanceof WP_Error;
}

class WP_Error {
	private $code;
	public function __construct( $code, $message = '' ) {
		$this->code = $code;
	}
	public function get_error_code() {
		return $this->code;
	}
}

class ADC_Security_Ip {
	public static function get_client_ip() {
		return '203.0.113.10';
	}
}

require_once ABSPATH . 'includes/class-adc-security-captcha.php';

function login_test_init( array $options ) {
	$_POST = $_REQUEST = array();
	$GLOBALS['pagenow'] = 'index.php';
	$GLOBALS['login_test_options'] = $options;
	$GLOBALS['login_test_hooks'] = $GLOBALS['login_test_scripts'] = $GLOBALS['login_test_transients'] = array();
	$GLOBALS['login_test_requests'] = 0;
	$GLOBALS['login_test_admin'] = true;
	return new ADC_Security_Captcha();
}
function login_test_render( $hook ) {
	ob_start();
	foreach ( $GLOBALS['login_test_hooks'][ $hook ] ?? array() as $callback ) {
		$callback();
	}
	return ob_get_clean();
}
function login_test_authenticate( $user ) {
	foreach ( $GLOBALS['login_test_hooks']['authenticate'] ?? array() as $callback ) {
		$user = $callback( $user, 'shopper', 'test-password' );
	}
	return $user;
}
function login_test_error( $result ) {
	return is_wp_error( $result ) ? $result->get_error_code() : '';
}

$failures = 0;
$check = static function ( $label, $success ) use ( &$failures ) {
	if ( ! $success ) {
		$failures++;
		fwrite( STDERR, 'FAIL: ' . $label . PHP_EOL );
	}
};

$user = new stdClass();
$woo = array(
	'login'                   => 'Log in',
	'username'                => 'shopper',
	'password'                => 'test-password',
	'woocommerce-login-nonce' => 'wc-form-nonce',
);

$captcha = login_test_init( array( 'captcha_type' => 'math', 'login_honeypot' => 1 ) );
$html = login_test_render( 'woocommerce_login_form' );
$check( 'My Account and checkout login share math and honeypot markup', false !== strpos( $html, 'name="adc_math_captcha"' ) && 1 === substr_count( $html, 'name="adc_hp_check"' ) );
$check( 'operands appear only in the visible math question', 1 === substr_count( $html, '4 + 4' ) && false !== strpos( $html, '>Security Question: 4 + 4 = ?</label>' ) && ! preg_match( '/\sdata-[a-z-]+=/i', $html ) );
$check( 'math needs no frontend scripts', array() === $GLOBALS['login_test_scripts'] );

$_POST = $woo;
$check( 'Woo login does not authenticate without solving math', 'captcha_error' === login_test_error( login_test_authenticate( $user ) ) );
$challenge = $captcha->create_math_challenge();
$answer = array( 'adc_math_captcha' => '8', 'adc_math_token' => $challenge['token'] );
$_POST = $woo + $answer + array( 'adc_hp_check' => '' );
$check( 'Woo login accepts the correct math answer and empty honeypot', $user === login_test_authenticate( $user ) );

$challenge = $captcha->create_math_challenge();
$answer['adc_math_token'] = $challenge['token'];
$_POST = $woo + $answer + array( 'adc_hp_check' => '0' );
$check( 'Woo login rejects a filled honeypot even with correct math', 'honeypot_fail' === login_test_error( login_test_authenticate( $user ) ) );

$_POST = array( 'log' => 'shopper', 'pwd' => 'test-password' );
$GLOBALS['pagenow'] = 'wp-login.php';
$check( 'wp-login still requires math', 'captcha_error' === login_test_error( login_test_authenticate( $user ) ) );
$GLOBALS['pagenow'] = 'index.php';
$legacy = $woo;
unset( $legacy['woocommerce-login-nonce'] );
$_POST = $legacy + array( '_wpnonce' => 'wc-form-nonce' );
$check( 'legacy Woo login forms still require math', 'captcha_error' === login_test_error( login_test_authenticate( $user ) ) );
$_POST = $legacy + array( 'adc_math_token' => 'invalid', 'adc_math_captcha' => '1', 'adc_hp_check' => 'unrelated' );
$check( 'non-form authentication ignores unrelated POST fields', $user === login_test_authenticate( $user ) );
$_POST = array();
$check( 'non-form authentication with an empty POST is unchanged', $user === login_test_authenticate( $user ) );

$keys = array( 'turnstile_site_key' => 'test-site-key', 'turnstile_secret_key' => 'test-only-placeholder' );
login_test_init( array( 'captcha_type' => 'turnstile' ) + $keys );
login_test_render( 'wp_enqueue_scripts' );
$check( 'frontend without a captcha form does not load Turnstile', array() === $GLOBALS['login_test_scripts'] );
$html = login_test_render( 'woocommerce_login_form' );
$check( 'Woo login renders Turnstile and enqueues the script', false !== strpos( $html, 'class="cf-turnstile"' ) && isset( $GLOBALS['login_test_scripts']['adc-turnstile'] ) );
$_POST = $woo;
$check( 'Woo login requires a Turnstile response', 'turnstile_error' === login_test_error( login_test_authenticate( $user ) ) );
$_POST = $woo + array( 'cf-turnstile-response' => array( 'invalid' ) );
$check( 'array-shaped Turnstile token is rejected before the HTTP request', 'turnstile_fail' === login_test_error( login_test_authenticate( $user ) ) && 0 === $GLOBALS['login_test_requests'] );
$_POST = $woo + array( 'cf-turnstile-response' => 'valid-response' );
$check( 'Woo login accepts verified Turnstile response', $user === login_test_authenticate( $user ) && 1 === $GLOBALS['login_test_requests'] );
$_POST = array( 'cf-turnstile-response' => 'unrelated' );
$check( 'non-form login does not call Turnstile', $user === login_test_authenticate( $user ) && 1 === $GLOBALS['login_test_requests'] );

foreach ( array_keys( $keys ) as $missing ) {
	$captcha = login_test_init( array_merge( array( 'captcha_type' => 'turnstile', 'login_honeypot' => 1 ), $keys, array( $missing => ' ' ) ) );
	$_POST = $woo;
	$check( 'incomplete Turnstile does not block login', $user === login_test_authenticate( $user ) );
	$check( 'incomplete Turnstile does not register lost-password validation', ! isset( $GLOBALS['login_test_hooks']['lostpassword_post'][1] ) && count( $GLOBALS['login_test_hooks']['lostpassword_post'] ?? array() ) === 1 );
	$check( 'incomplete Turnstile does not render or enqueue the widget', false === strpos( login_test_render( 'woocommerce_login_form' ), 'cf-turnstile' ) && array() === $GLOBALS['login_test_scripts'] );
	$check( 'incomplete Turnstile displays a warning to administrators', false !== strpos( login_test_render( 'admin_notices' ), 'notice-warning' ) );
	$GLOBALS['login_test_admin'] = false;
	$check( 'incomplete Turnstile does not show the notice to non-admins', '' === login_test_render( 'admin_notices' ) );
}

if ( $failures > 0 ) {
	exit( 1 );
}
fwrite( STDOUT, "Login captcha tests passed.\n" );
