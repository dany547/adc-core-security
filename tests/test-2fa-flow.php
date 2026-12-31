<?php
/**
 * Plain-PHP regression tests for enrollment, challenge routing and password policy.
 * Pass xmlrpc as the first argument to exercise that API context instead of REST.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'COOKIEPATH', '/' );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );
define( 'MINUTE_IN_SECONDS', 60 );

final class ADC_Security_Settings {
	const OPTION_NAME = 'adc_security_options';
}

class WP_User {
	public $ID = 5;
	public $roles = array( 'customer' );
	public $user_login = 'customer';
	public $user_email = '';
	public $caps = array();
	public function exists() { return true; }
}

class WP_Error {
	private $messages = array();
	private $data = array();
	public function __construct( $code = '', $message = '', $data = '' ) {
		if ( $code ) {
			$this->add( $code, $message, $data );
		}
	}
	public function add( $code, $message, $data = '' ) {
		$this->messages[ $code ][] = $message;
		if ( '' !== $data ) {
			$this->data[ $code ] = $data;
		}
	}
	public function add_data( $data, $code = '' ) {
		$code = '' === $code ? $this->get_error_code() : $code;
		if ( '' !== $code ) {
			$this->data[ $code ] = $data;
		}
	}
	public function get_error_code() {
		$codes = array_keys( $this->messages );
		return $codes[0] ?? '';
	}
	public function get_error_codes() {
		return array_keys( $this->messages );
	}
	public function get_error_data( $code = '' ) {
		$code = '' === $code ? $this->get_error_code() : $code;
		return $this->data[ $code ] ?? null;
	}
	public function get_error_message( $code = '' ) {
		$messages = $this->get_error_messages( $code );
		return $messages[0] ?? '';
	}
	public function get_error_messages( $code = '' ) {
		if ( '' === $code ) {
			$all = array();
			foreach ( $this->messages as $list ) {
				$all = array_merge( $all, $list );
			}
			return $all;
		}
		return $this->messages[ $code ] ?? array();
	}
}

class WP_REST_Request {
	private $method;
	private $route;
	private $params;
	public function __construct( $method = 'GET', $route = '', array $params = array() ) {
		$this->method = $method;
		$this->route  = $route;
		$this->params = $params;
	}
	public function get_method() { return $this->method; }
	public function get_route() { return $this->route; }
	public function get_param( $key ) { return $this->params[ $key ] ?? null; }
}

final class Redirect extends RuntimeException {}
final class FooterRendered extends RuntimeException {}

function add_action( $name, $handler, $priority = 10, $accepted = 1 ) {
	$GLOBALS['hooks'][ $name ] = array( $handler, $priority, $accepted );
}
function add_filter( ...$args ) { add_action( ...$args ); }
function do_action( $name, ...$args ) {
	if ( isset( $GLOBALS['hooks'][ $name ] ) ) {
		call_user_func_array( $GLOBALS['hooks'][ $name ][0], $args );
	}
}
function __( $message, $domain = '' ) { return $message; }
function esc_html( $value ) { return htmlspecialchars( $value, ENT_QUOTES ); }
function esc_attr( $value ) { return esc_html( $value ); }
function esc_js( $value ) { return esc_html( $value ); }
function esc_html_e( $value, $domain ) { echo esc_html( $value ); }
function esc_attr_e( $value, $domain ) { echo esc_attr( $value ); }
function esc_html__( $value, $domain ) { return esc_html( $value ); }
function esc_url( $url, $protocols = array( 'https' ) ) {
	return in_array( (string) parse_url( $url, PHP_URL_SCHEME ), $protocols, true ) ? esc_attr( $url ) : '';
}
function get_bloginfo( $name ) { return 'Site &amp; Shop'; }
function wp_specialchars_decode( $name, $flags ) { return htmlspecialchars_decode( $name, $flags ); }
function wp_nonce_field( $action, $field = '_wpnonce' ) { echo '<input type="hidden" name="' . esc_attr( $field ) . '" value="' . esc_attr( $action ) . '">'; }
function check_admin_referer( $action, $field = '_wpnonce' ) {
	check( $action === ( $_POST[ $field ] ?? '' ), 'Unexpected nonce field or value.' );
}
function sanitize_text_field( $value ) { return trim( $value ); }
function sanitize_key( $value ) { return preg_replace( '/[^a-z0-9_\-]/', '', $value ); }
function wp_unslash( $value ) { return stripslashes( $value ); }
if ( ! function_exists( 'mb_strlen' ) ) {
	function mb_strlen( $value, $encoding ) { return preg_match_all( '/./us', $value ); }
}
function wp_salt( $scheme ) { return 'flow-fixture-' . $scheme; }
function is_wp_error( $value ) { return $value instanceof WP_Error; }
function wp_doing_ajax() { return false; }
function wp_doing_cron() { return false; }
function doing_action( $action ) { return ( $GLOBALS['current_action'] ?? '' ) === $action; }
function wp_get_current_user() { return $GLOBALS['fake_user']; }
function get_current_user_id() { return wp_get_current_user()->ID; }
function get_user_by( $field, $id ) { return empty( $GLOBALS['deleted_user'] ) ? wp_get_current_user() : false; }
function get_userdata( $id ) { return get_user_by( 'id', $id ); }
function is_user_logged_in() { return $GLOBALS['logged_in'] ?? true; }
function user_can( $user, $cap ) { return in_array( $cap, $user->caps, true ); }
function current_user_can( $cap ) { return user_can( wp_get_current_user(), $cap ); }
function get_user_meta( $id, $key, $single ) { return $GLOBALS['meta'][ $key ] ?? ''; }
function update_user_meta( $id, $key, $value ) { $GLOBALS['meta'][ $key ] = $value; }
function delete_user_meta( $id, $key ) { unset( $GLOBALS['meta'][ $key ] ); }
function get_option( $key, $default = false ) { return $GLOBALS['options'][ $key ] ?? $default; }
function add_option( $key, $value, ...$args ) {
	if ( isset( $GLOBALS['options'][ $key ] ) ) {
		return false;
	}
	$GLOBALS['options'][ $key ] = $value;
	return true;
}
function delete_option( $key ) { unset( $GLOBALS['options'][ $key ] ); }
function get_transient( $key ) { return $GLOBALS['transients'][ $key ] ?? false; }
function set_transient( $key, $value, $ttl ) { $GLOBALS['transients'][ $key ] = $value; }
function delete_transient( $key ) { unset( $GLOBALS['transients'][ $key ] ); }
function wp_cache_delete( ...$args ) {}
function wp_date( $format ) { return 'fixture time'; }
function wp_check_password( $candidate, $hash, $id = '' ) {
	check( '' === $id, 'Recovery-code verification passed the account ID to the password checker.' );
	return 'ABCD-EFGH' === $candidate && 'fixture-recovery-hash' === $hash;
}
function wp_generate_password( $length, ...$args ) { return str_repeat( 'A', $length ); }
function is_ssl() { return true; }
function wp_authenticate_spam_check( $user ) { return $GLOBALS['spam_error'] ?? $user; }
function wp_set_current_user( $id ) {}
function wp_set_auth_cookie( $id, $remember ) { $GLOBALS['auth_cookie_users'][] = $id; }
function admin_url( $path = '' ) { return 'https://test.example/wp-admin/' . $path; }
function home_url( $path = '' ) { return 'https://test.example' . $path; }
function wp_login_url() { return home_url( '/wp-login.php' ); }
function wc_get_page_permalink( $page ) { return $GLOBALS['my_account_url']; }
function get_edit_user_link( $id ) { return get_current_user_id() === $id ? admin_url( 'profile.php' ) : admin_url( 'user-edit.php?user_id=' . $id ); }
function wp_get_referer() { return admin_url( 'admin.php?page=adc-security' ); }
function wp_validate_redirect( $url, $fallback ) { return 0 === strpos( $url, 'https://test.example/' ) ? $url : $fallback; }
function wp_safe_redirect( $target ) { throw new Redirect( $target ); }
function add_query_arg( $args, $value, $url = null ) {
	if ( ! is_array( $args ) ) {
		$args = array( $args => $value );
	} else {
		$url = $value;
	}
	$pairs = array();
	foreach ( $args as $key => $val ) {
		$pairs[] = $key . '=' . $val;
	}
	return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . implode( '&', $pairs );
}
function login_header( $title, $message, $error = null ) { echo $message; }
function login_footer() { throw new FooterRendered( (string) $GLOBALS['interim_login'] ); }

require_once ABSPATH . 'includes/class-adc-security-2fa.php';
require_once ABSPATH . 'includes/class-adc-security-totp.php';
require_once ABSPATH . 'includes/class-adc-security-ip.php';

function check( $ok, $message ) {
	if ( ! $ok ) {
		fwrite( STDERR, $message . PHP_EOL );
		exit( 1 );
	}
}
function redirect_from( $callback ) {
	try {
		$callback();
	} catch ( Redirect $redirect ) {
		return $redirect->getMessage();
	}
	check( false, 'Expected a safe redirect.' );
}
function html_from( $callback ) {
	ob_start();
	$callback();
	return ob_get_clean();
}

$fake_user = new WP_User();
$my_account_url = home_url( '/my-account/' );
$options = array( ADC_Security_Settings::OPTION_NAME => array( '2fa_required_roles' => array( 'customer' ) ) );
$meta = array();
$transients = array();
$auth_cookie_users = array();
$two_factor = ADC_Security_2fa::instance();
check( 100 === $hooks['authenticate'][1], '2FA must run after core spam filtering.' );

$pagenow = 'index.php';
$expected = admin_url( 'profile.php?adc_2fa_required=1#adc-2fa' );
check( $expected === redirect_from( array( $two_factor, 'enforce_grace_period' ) ), 'Required customer 2FA points to an inaccessible page.' );
$fake_user->caps = array( 'manage_options' );
check( admin_url( 'admin.php?page=adc-security&tab=2fa&adc_2fa_required=1' ) === redirect_from( array( $two_factor, 'enforce_grace_period' ) ), 'Administrator enrollment no longer targets the plugin tab.' );
$fake_user->caps = array();
check( $two_factor->allow_required_2fa_profile( true ), 'WooCommerce should still block the rest of wp-admin.' );
$pagenow = 'profile.php';
$two_factor->enforce_grace_period();
check( ! $two_factor->allow_required_2fa_profile( true ), 'WooCommerce does not allow access to the required profile.' );

$_GET = array( 'adc_2fa_required' => '1' );
$profile = html_from( static function () use ( $two_factor, $fake_user ) { $two_factor->render_profile_section( $fake_user ); } );
$footer = html_from( array( $two_factor, 'render_profile_forms' ) );
check( false === strpos( $profile, '<form' ) && false !== strpos( $profile, 'requires two-factor authentication' ), 'Profile is missing the required notice or contains a nested form.' );
check( false !== strpos( $profile, 'form="adc_security_2fa_generate_5"' ) && false !== strpos( $footer, '<form id="adc_security_2fa_generate_5"' ), 'Profile enrollment button does not target a standalone form.' );
check( false !== strpos( $footer, 'name="adc_security_2fa_generate_5_nonce"' ) && false !== strpos( $footer, 'name="target_user_id" value="5"' ), 'Footer form lacks the action nonce or target.' );
$_POST = array( 'adc_2fa_from_profile' => '1', 'target_user_id' => '5', 'adc_security_2fa_generate_5_nonce' => 'adc_security_2fa_generate' );
check( admin_url( 'profile.php#adc-2fa' ) === redirect_from( array( $two_factor, 'handle_generate' ) ), 'Generate does not return to the profile section.' );

$profile = html_from( static function () use ( $two_factor, $fake_user ) { $two_factor->render_profile_section( $fake_user ); } );
$footer = html_from( array( $two_factor, 'render_profile_forms' ) );
check( false !== strpos( $profile, 'href="otpauth://totp/' ) && false !== strpos( $profile, 'issuer=Site%20%26%20Shop' ), 'Authenticator link is empty or the site name is double-encoded.' );
check( false === strpos( $profile, '<form' ) && 2 === substr_count( $profile, 'form="adc_security_2fa_confirm_5"' ) && false !== strpos( $footer, '<form id="adc_security_2fa_confirm_5"' ), 'Confirmation controls are not linked to the footer form.' );

$meta[ ADC_Security_2fa::META_ENABLED ] = 1;
$meta[ ADC_Security_2fa::META_RECOVERY_CODES ] = array( 'fixture-recovery-hash' );
$profile = html_from( static function () use ( $two_factor, $fake_user ) { $two_factor->render_profile_section( $fake_user ); } );
$footer = html_from( array( $two_factor, 'render_profile_forms' ) );
check( false === strpos( $profile, '<form' ) && 2 === substr_count( $profile, 'form="adc_security_2fa_disable_5"' ) && 2 === substr_count( $profile, 'form="adc_security_2fa_regenerate_codes_5"' ) && 2 === substr_count( $footer, '<form ' ), 'Enabled profile controls must use separate footer forms.' );
$other_user = clone $fake_user;
$other_user->ID = 6;
$fake_user->caps = array( 'manage_options' );
$profile = html_from( static function () use ( $two_factor, $other_user ) { $two_factor->render_profile_section( $other_user ); } );
$footer = html_from( array( $two_factor, 'render_profile_forms' ) );
check( false === strpos( $profile, '<form' ) && 2 === substr_count( $profile, 'form="adc_security_2fa_disable_6"' ) && false !== strpos( $footer, 'name="target_user_id" value="6"' ), 'Other-user profile still has a nested or misaddressed admin form.' );
$fake_user->caps = array();
check( $two_factor->allow_required_2fa_profile( true ), 'WooCommerce profile exception should end after setup.' );
set_transient( 'adc_2fa_new_codes_5', array( 'fixture' ), 60 );
check( ! $two_factor->allow_required_2fa_profile( true ), 'Customers must be able to view their just-generated recovery codes.' );

$_POST = array();
$_REQUEST = array();
check( $fake_user === $two_factor->maybe_challenge_2fa( $fake_user, '', '' ), 'Cookie authentication was challenged again.' );
$blocked = new WP_Error( 'blocked', 'blocked' );
check( $blocked === $two_factor->maybe_challenge_2fa( $blocked, 'customer', 'fixture' ), '2FA must not challenge a blocked first factor.' );

$_POST = array( 'redirect' => home_url( '/my-account/orders/?page=2&status=all' ) );
$_REQUEST = array( 'interim-login' => '1' );
$start = redirect_from( static function () use ( $two_factor, $fake_user ) { $two_factor->maybe_challenge_2fa( $fake_user, 'customer', 'fixture' ); } );
parse_str( parse_url( $start, PHP_URL_QUERY ), $query );
check( '1' === ( $query['interim-login'] ?? '' ) && $_POST['redirect'] === ( $query['redirect_to'] ?? '' ), 'Challenge lost the interim flag or split the posted Woo redirect.' );
$token_key = 'adc_2fa_pending_' . str_repeat( 'A', 32 );
$_COOKIE = array( ADC_Security_2fa::PENDING_COOKIE => str_repeat( 'A', 32 ) );
$_SERVER['REQUEST_METHOD'] = 'GET';
$_REQUEST = $query;
ob_start();
try {
	$two_factor->handle_2fa_challenge();
} catch ( FooterRendered $rendered ) {
	check( '1' === $rendered->getMessage(), 'Core login header/footer missed the interim state.' );
}
$challenge = ob_get_clean();
check( false !== strpos( $challenge, 'interim-login=1' ), 'Challenge form action does not preserve the interim flag.' );
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = array( '_wpnonce' => 'adc_security_2fa_verify', 'adc_2fa_recovery_code' => 'abcd efgh' );
ob_start();
try {
	$two_factor->handle_2fa_challenge();
} catch ( FooterRendered $rendered ) {
	check( 'success' === $rendered->getMessage(), 'Core interim success page was not rendered.' );
}
$success = ob_get_clean();
check( false !== strpos( $success, 'logged in successfully' ) && array( 5 ) === $auth_cookie_users, 'Interim 2FA did not sign the user in.' );
check( empty( $meta[ ADC_Security_2fa::META_RECOVERY_CODES ] ) && ! isset( $transients[ $token_key ] ), 'A successful recovery code should be consumed and the pending token invalidated.' );

$_REQUEST = array( 'redirect_to' => 'https://external.example/' );
$_POST = array( 'redirect' => 'https://external.example/' );
$begin = static function () use ( $two_factor, $fake_user ) { $two_factor->maybe_challenge_2fa( $fake_user, 'customer', 'fixture' ); };
foreach ( array( home_url( '/my-account/' ), home_url( '/' ) ) as $expected ) {
	parse_str( parse_url( redirect_from( $begin ), PHP_URL_QUERY ), $query );
	check( $expected === $query['redirect_to'], 'Customer fallback must be My Account when valid, then the home page.' );
	$my_account_url = '';
}
$deleted_user = true;
check( wp_login_url() === redirect_from( array( $two_factor, 'handle_2fa_challenge' ) ) && ! isset( $transients[ $token_key ] ) && array( 5 ) === $auth_cookie_users, 'A deleted user should restart login without issuing another auth cookie.' );
$deleted_user = false;

// The current API context must return an authentication result, not a redirect.
define( ( $argv[1] ?? '' ) === 'xmlrpc' ? 'XMLRPC_REQUEST' : 'REST_REQUEST', true );
$result = $two_factor->maybe_challenge_2fa( $fake_user, 'customer', 'fixture' );
check( $result instanceof WP_Error && 1 === count( $result->get_error_messages( 'adc_2fa_application_password_required' ) ), 'API password authentication did not request an application password.' );
do_action( 'application_password_did_authenticate', $other_user );
check( $two_factor->maybe_challenge_2fa( $fake_user, 'customer', 'fixture' ) instanceof WP_Error, 'An application password for another account must not waive 2FA.' );
do_action( 'application_password_did_authenticate', $fake_user );
check( $fake_user === $two_factor->maybe_challenge_2fa( $fake_user, 'customer', 'fixture' ), 'Successful application password authentication must not redirect.' );

$options[ ADC_Security_Settings::OPTION_NAME ]['password_min_length'] = 5;
$options[ ADC_Security_Settings::OPTION_NAME ]['password_block_common'] = 1;
$raw_user = (object) array( 'user_pass' => addslashes( "a'b!" ) );
$short = 'adc_security_password_too_short';
$errors = new WP_Error();
$two_factor->validate_password_policy_profile( $errors, true, $raw_user );
check( 1 === count( $errors->get_error_messages( $short ) ), 'Profile policy counted a slash added by WordPress.' );
$errors = new WP_Error();
check( isset( $hooks['woocommerce_save_account_details_errors'] ), 'WooCommerce account password hook is missing.' );
do_action( 'woocommerce_save_account_details_errors', $errors, $raw_user );
check( 1 === count( $errors->get_error_messages( $short ) ), 'WooCommerce account password did not run the policy.' );
$current_action = 'wp_loaded';
$_POST = array( 'wc_reset_password' => '1', 'pass1' => 'fixture-long', 'password_1' => $raw_user->user_pass );
$errors = new WP_Error();
$two_factor->validate_password_policy_reset( $errors, $fake_user );
$two_factor->validate_password_policy_reset( $errors, $fake_user );
check( 1 === count( $errors->get_error_messages( $short ) ), 'WooCommerce reset did not validate the actual new password exactly once.' );
$current_action = '';
$_POST = array( 'wc_reset_password' => '1', 'pass1' => $raw_user->user_pass, 'password_1' => 'fixture-long' );
$errors = new WP_Error();
$two_factor->validate_password_policy_reset( $errors, $fake_user );
check( 1 === count( $errors->get_error_messages( $short ) ), 'WordPress reset must still check pass1.' );
check( isset( $hooks['woocommerce_process_registration_errors'] ), 'WooCommerce registration password hook is missing.' );
$callback = $hooks['woocommerce_process_registration_errors'][0];
$errors = new WP_Error();
check( $errors === $callback( $errors, 'customer', 'password' ) && 1 === count( $errors->get_error_messages( 'adc_security_password_too_common' ) ), 'WooCommerce registration did not return the policy errors.' );
$errors = new WP_Error();
$callback( $errors, 'customer', '' );
check( ! $errors->get_error_messages( $short ), 'WooCommerce registration should allow a generated password.' );
$callback( $errors, 'customer', 'éêëè' );
check( 1 === count( $errors->get_error_messages( $short ) ), 'The policy counted UTF-8 bytes instead of characters.' );

// REST API enforcement of required 2FA after grace period.
check( isset( $hooks['rest_authentication_errors'] ) && $hooks['rest_authentication_errors'][1] > 100, 'REST 2FA grace enforcement must run at a late rest_authentication_errors priority.' );
$meta = array();
$options[ ADC_Security_Settings::OPTION_NAME ]['2fa_required_roles'] = array( 'customer' );
$options[ ADC_Security_Settings::OPTION_NAME ]['2fa_grace_days']     = 0;
$fake_user->caps = array();
// Reset application password tracking to another user so $fake_user is treated as cookie-authenticated.
do_action( 'application_password_did_authenticate', $other_user );

$GLOBALS['wp'] = (object) array( 'query_vars' => array( 'rest_route' => '/wp/v2/posts' ) );
$rest_blocked  = $two_factor->enforce_grace_period_rest( true );
check(
	$rest_blocked instanceof WP_Error
		&& 'adc_2fa_setup_required' === $rest_blocked->get_error_code()
		&& 403 === ( $rest_blocked->get_error_data()['status'] ?? 0 )
		&& false !== strpos( $rest_blocked->get_error_message(), 'profile.php#adc-2fa' ),
	'Overdue cookie-authenticated REST user was not blocked with 403 and setup location.'
);

$fake_user->caps = array( 'manage_options' );
$admin_blocked   = $two_factor->enforce_grace_period_rest( null );
check(
	$admin_blocked instanceof WP_Error
		&& 'adc_2fa_setup_required' === $admin_blocked->get_error_code()
		&& false !== strpos( $admin_blocked->get_error_message(), 'admin.php?page=adc-security&tab=2fa' ),
	'Overdue administrator REST error did not point to the 2FA tab.'
);
$fake_user->caps = array();

$earlier_error = new WP_Error( 'rest_cookie_invalid_nonce', 'bad nonce', array( 'status' => 403 ) );
check( $earlier_error === $two_factor->enforce_grace_period_rest( $earlier_error ), 'REST 2FA check overwrote an earlier authentication error.' );

$GLOBALS['logged_in'] = false;
check( null === $two_factor->enforce_grace_period_rest( null ), 'REST 2FA check ran for a logged-out visitor.' );
$GLOBALS['logged_in'] = true;

// Grace period window behaves identically on REST and wp-admin.
$meta = array();
$options[ ADC_Security_Settings::OPTION_NAME ]['2fa_grace_days'] = 7;
check( true === $two_factor->enforce_grace_period_rest( true ), 'User inside a new REST grace period was blocked early.' );
check( ! empty( $meta[ ADC_Security_2fa::META_REQUIRED_SINCE ] ), 'First REST sight did not start the grace clock.' );
$meta[ ADC_Security_2fa::META_REQUIRED_SINCE ] = time() - ( 8 * DAY_IN_SECONDS );
check( $two_factor->enforce_grace_period_rest( true ) instanceof WP_Error, 'User past the grace period on REST was not blocked.' );

// WooCommerce Store API routes are exempt (exact or /wc/store/ prefix only).
foreach ( array( '/wc/store', '/wc/store/', '/wc/store/v1/cart', '/wc/store/v1/checkout' ) as $store_route ) {
	$GLOBALS['wp'] = (object) array( 'query_vars' => array( 'rest_route' => $store_route ) );
	check( true === $two_factor->enforce_grace_period_rest( true ), 'WooCommerce Store API route was blocked: ' . $store_route );
}
foreach ( array( '/wc/store-extra', '/wc/storefront/v1/cart', '/wc/store/../../wp/v2/users', 'wc/store/v1/cart' ) as $non_store_route ) {
	$GLOBALS['wp'] = (object) array( 'query_vars' => array( 'rest_route' => $non_store_route ) );
	check( $two_factor->enforce_grace_period_rest( true ) instanceof WP_Error, 'Non-store route bypassed 2FA REST enforcement: ' . $non_store_route );
}

// Application password requests are exempt (plugin has its own application-password setting).
$GLOBALS['wp'] = (object) array( 'query_vars' => array( 'rest_route' => '/wp/v2/posts' ) );
do_action( 'application_password_did_authenticate', $fake_user );
check( true === $two_factor->enforce_grace_period_rest( true ), 'Application-password REST request was blocked by grace-period check.' );
do_action( 'application_password_did_authenticate', $other_user );

// Enrolled users pass REST, and admin-post/admin-ajax remain exempt from wp-admin redirect.
$meta[ ADC_Security_2fa::META_ENABLED ] = 1;
check( true === $two_factor->enforce_grace_period_rest( true ), 'Enrolled user was blocked on REST.' );
unset( $meta[ ADC_Security_2fa::META_ENABLED ] );
foreach ( array( 'admin-post.php', 'admin-ajax.php' ) as $exempt_page ) {
	$pagenow = $exempt_page;
	$two_factor->enforce_grace_period();
}

// Password policy enforcement on REST user endpoints (direct and /batch/v1 sub-requests).
check( isset( $hooks['rest_request_before_callbacks'] ), 'REST password policy hook is missing.' );
$options[ ADC_Security_Settings::OPTION_NAME ]['password_min_length']   = 8;
$options[ ADC_Security_Settings::OPTION_NAME ]['password_block_common'] = 1;

foreach ( array(
	array( 'POST', '/wp/v2/users' ),
	array( 'POST', '/wp/v2/users/42' ),
	array( 'PUT', '/wp/v2/users/42' ),
	array( 'PATCH', '/wp/v2/users/me' ),
	array( 'PATCH', '/wp/v2/users/me/' ),
	array( 'POST', '/wc/v3/customers' ),
	array( 'PUT', '/wc/v3/customers/42' ),
) as list( $method, $route ) ) {
	$req = new WP_REST_Request( $method, $route, array( 'password' => 'admin' ) );
	$res = $two_factor->validate_password_policy_rest( null, array(), $req );
	check(
		$res instanceof WP_Error
			&& 400 === ( $res->get_error_data( 'adc_security_password_too_short' )['status'] ?? 0 )
			&& 400 === ( $res->get_error_data( 'adc_security_password_too_common' )['status'] ?? 0 )
			&& 2 === count( $res->get_error_messages() ),
		"REST password policy failed to reject weak password on $method $route."
	);
}

foreach ( array( 'create', 'update' ) as $batch_key ) {
	$req = new WP_REST_Request( 'POST', '/wc/v3/customers/batch', array( $batch_key => array( array( 'password' => 'S3cure!Pass99' ), array( 'email' => 'no-password@example.test' ), array( 'password' => 'admin' ) ) ) );
	check( $two_factor->validate_password_policy_rest( null, array(), $req ) instanceof WP_Error, "Weak password in a WooCommerce customer batch ($batch_key) was accepted." );
}
check( null === $two_factor->validate_password_policy_rest( null, array(), new WP_REST_Request( 'POST', '/wc/v3/customers/batch', array( 'create' => array( array( 'password' => 'S3cure!Pass99' ) ), 'delete' => array( 7 ) ) ) ), 'A valid WooCommerce customer batch was refused.' );

// REST parameters are NOT slashed: a literal backslash counts as a real character.
$options[ ADC_Security_Settings::OPTION_NAME ]['password_min_length'] = 5;
$slash_req = new WP_REST_Request( 'POST', '/wp/v2/users/me', array( 'password' => "a\\'b!" ) );
check( null === $two_factor->validate_password_policy_rest( null, array(), $slash_req ), 'REST password policy wrongly unslashed a literal backslash.' );

// Strong password, empty password, non-write methods, other routes, and pre-existing responses pass through.
check( null === $two_factor->validate_password_policy_rest( null, array(), new WP_REST_Request( 'POST', '/wp/v2/users', array( 'password' => 'S3cure!Pass99' ) ) ), 'Strong REST password was rejected.' );
check( null === $two_factor->validate_password_policy_rest( null, array(), new WP_REST_Request( 'POST', '/wp/v2/users/me', array( 'password' => '' ) ) ), 'Empty REST password param was rejected.' );
check( null === $two_factor->validate_password_policy_rest( null, array(), new WP_REST_Request( 'GET', '/wp/v2/users/me', array( 'password' => '123' ) ) ), 'GET request should not run password policy.' );
check( null === $two_factor->validate_password_policy_rest( null, array(), new WP_REST_Request( 'POST', '/wp/v2/users/42/application-passwords', array( 'password' => '123' ) ) ), 'Unrelated sub-route should not run password policy.' );
check( null === $two_factor->validate_password_policy_rest( null, array(), new WP_REST_Request( 'POST', '/wp/v2/posts', array( 'password' => '123' ) ) ), 'Post password param should not trigger user password policy.' );
check( $earlier_error === $two_factor->validate_password_policy_rest( $earlier_error, array(), new WP_REST_Request( 'POST', '/wp/v2/users', array( 'password' => '123' ) ) ), 'REST password policy overwrote an earlier response error.' );

fwrite( STDOUT, "2FA flow tests passed.\n" );
