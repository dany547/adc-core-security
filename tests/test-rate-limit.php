<?php
/**
 * Token-bucket math and rate-limiter guard tests (no WordPress installation required).
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

class ADC_Test_Die_Exception extends Exception {
	public $code_status;
	public function __construct( $message, $status ) {
		$this->code_status = $status;
		parent::__construct( $message );
	}
}

$GLOBALS['test_rl_state'] = array(
	'options'        => array(
		'adc_security_options' => array(
			'rate_limiting_enabled' => 1,
			'custom_login_slug'     => 'secret-login',
		),
	),
	'transients'     => array(),
	'hooks'          => array(),
	'ip'             => '203.0.113.50',
	'allowlist'      => array(),
	'home_url'       => 'https://example.test',
	'is_admin'       => false,
	'is_logged_in'   => false,
	'status_headers' => array(),
	'events'         => array(),
);

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['test_rl_state']['options'] ) ? $GLOBALS['test_rl_state']['options'][ $name ] : $default;
}
function wp_using_ext_object_cache() {
	return false;
}
function wp_cache_delete( $key, $group ) {}
function wp_cache_get( $key, $group ) {
	return false;
}

function get_transient( $key ) {
	$state = $GLOBALS['test_rl_state']['transients'];
	if ( ! isset( $state[ $key ] ) ) {
		return false;
	}
	return $state[ $key ]['expires'] > time() ? $state[ $key ]['value'] : false;
}
function set_transient( $key, $value, $ttl = 0 ) {
	$GLOBALS['test_rl_state']['transients'][ $key ] = array(
		'value'   => $value,
		'expires' => time() + (int) $ttl,
	);
	return true;
}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['test_rl_state']['hooks'][ $hook ][] = array( $callback, $priority, $args );
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	add_action( $hook, $callback, $priority, $args );
}
function remove_action( $hook, $callback, $priority = 10 ) {
	return true;
}
function wp_unslash( $value ) {
	return is_string( $value ) ? stripslashes( $value ) : $value;
}
function home_url( $path = '', $scheme = null ) {
	$base = rtrim( $GLOBALS['test_rl_state']['home_url'], '/' );
	return '' === $path ? $base : $base . '/' . ltrim( $path, '/' );
}
function is_admin() {
	return ! empty( $GLOBALS['test_rl_state']['is_admin'] );
}
function is_user_logged_in() {
	return ! empty( $GLOBALS['test_rl_state']['is_logged_in'] );
}
function status_header( $code ) {
	$GLOBALS['test_rl_state']['status_headers'][] = (int) $code;
}
function nocache_headers() {}
function esc_html__( $text, $domain = '' ) {
	return $text;
}
function __( $text, $domain = '' ) {
	return $text;
}
function wp_die( $message = '', $title = '', $args = array() ) {
	$status = isset( $args['response'] ) ? (int) $args['response'] : (int) $title;
	throw new ADC_Test_Die_Exception( (string) $message, $status );
}

class WP_Error {
	public $errors = array();
	public $data   = array();
	public function __construct( $code = '', $message = '', $data = '' ) {
		if ( '' !== $code ) {
			$this->errors[ $code ][] = $message;
			$this->data[ $code ]     = $data;
		}
	}
	public function get_error_code() {
		$codes = array_keys( $this->errors );
		return $codes ? $codes[0] : '';
	}
	public function get_error_data( $code = '' ) {
		if ( '' === $code ) {
			$code = $this->get_error_code();
		}
		return isset( $this->data[ $code ] ) ? $this->data[ $code ] : null;
	}
}

class ADC_Security_Settings {
	const OPTION_NAME = 'adc_security_options';
}

class ADC_Security_Events {
	const SEVERITY_WARNING = 2;
	public static function log( $type, $severity, $data = array() ) {
		$GLOBALS['test_rl_state']['events'][] = array( $type, $severity, $data );
	}
}

class ADC_Security_Ip {
	public static function get_client_ip() {
		return $GLOBALS['test_rl_state']['ip'];
	}
	public static function is_allowlisted( $ip ) {
		return in_array( $ip, $GLOBALS['test_rl_state']['allowlist'], true );
	}
	public static function bucket_id( $ip ) {
		$packed = @inet_pton( $ip );
		if ( false === $packed ) {
			return '';
		}
		if ( 16 === strlen( $packed ) ) {
			$prefix = inet_ntop( substr( $packed, 0, 8 ) . str_repeat( "\0", 8 ) );
			return $prefix . '/64';
		}
		return inet_ntop( $packed );
	}
}

class ADC_Test_Rest_Server {
	public $headers = array();
	public function send_header( $key, $value ) {
		$this->headers[ $key ] = $value;
	}
}

class ADC_Test_Rest_Request {
	private $method;
	private $route;
	public function __construct( $method, $route ) {
		$this->method = $method;
		$this->route  = $route;
	}
	public function get_method() {
		return $this->method;
	}
	public function get_route() {
		return $this->route;
	}
}

require_once ABSPATH . 'includes/class-adc-security-login.php';
require_once ABSPATH . 'includes/class-adc-security-rate-limit.php';

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

// ---------------------------------------------------------------------------
// Token-bucket math tests
// ---------------------------------------------------------------------------

// No time elapsed: token count is unchanged.
$tokens = ADC_Security_Rate_Limit::refill( 5, 0, 20, 6 );
if ( abs( $tokens - 5.0 ) > 0.0001 ) {
	$fail( "Expected 5 tokens with no elapsed time, got $tokens." );
}

// Exactly one refill interval elapsed: gains exactly one token.
$tokens = ADC_Security_Rate_Limit::refill( 5, 6, 20, 6 );
if ( abs( $tokens - 6.0 ) > 0.0001 ) {
	$fail( "Expected 6 tokens after one refill interval, got $tokens." );
}

// Refilling never exceeds capacity.
$tokens = ADC_Security_Rate_Limit::refill( 19, 3600, 20, 6 );
if ( abs( $tokens - 20.0 ) > 0.0001 ) {
	$fail( "Expected refill to cap at capacity 20, got $tokens." );
}

// Negative elapsed time (clock skew) must not remove tokens.
$tokens = ADC_Security_Rate_Limit::refill( 5, -10, 20, 6 );
if ( abs( $tokens - 5.0 ) > 0.0001 ) {
	$fail( "Expected negative elapsed time to be treated as zero, got $tokens." );
}

// Partial refill: half an interval yields half a token.
$tokens = ADC_Security_Rate_Limit::refill( 0, 3, 20, 6 );
if ( abs( $tokens - 0.5 ) > 0.0001 ) {
	$fail( "Expected 0.5 tokens after half a refill interval, got $tokens." );
}

// Bucket step: a new bucket starts full and one token is taken.
$step = ADC_Security_Rate_Limit::step( null, 1000.0, 20, 3 );
if ( ! $step['allowed'] || abs( $step['bucket']['tokens'] - 19.0 ) > 0.0001 ) {
	$fail( 'Expected a new bucket to allow one request and keep 19 tokens.' );
}

// Less than one token available: refused, and the stored tokens are kept.
$step = ADC_Security_Rate_Limit::step( array( 'tokens' => 0.5, 'updated' => 1000.0 ), 1000.0, 20, 3 );
if ( $step['allowed'] || abs( $step['bucket']['tokens'] - 0.5 ) > 0.0001 ) {
	$fail( 'Expected an empty bucket to refuse a request without taking a token.' );
}

// One refill interval later the bucket allows one request again.
$step = ADC_Security_Rate_Limit::step( array( 'tokens' => 0.0, 'updated' => 1000.0 ), 1003.0, 20, 3 );
if ( ! $step['allowed'] || abs( $step['bucket']['tokens'] - 0.0 ) > 0.0001 ) {
	$fail( 'Expected one token after one refill interval.' );
}

// A burst of 20 is allowed from a new bucket, the 21st is refused.
$bucket = null;
for ( $i = 0; $i < 20; $i++ ) {
	$step   = ADC_Security_Rate_Limit::step( $bucket, 1000.0, 20, 3 );
	$bucket = $step['bucket'];
	if ( ! $step['allowed'] ) {
		$fail( 'Expected request ' . ( $i + 1 ) . ' of the burst to be allowed.' );
	}
}
if ( ADC_Security_Rate_Limit::step( $bucket, 1000.0, 20, 3 )['allowed'] ) {
	$fail( 'Expected the 21st request in a burst to be refused.' );
}

// ---------------------------------------------------------------------------
// Guard & bucket-key tests
// ---------------------------------------------------------------------------
$rl = new ADC_Security_Rate_Limit();

$expect_429_die = static function ( callable $fn, $label ) use ( $fail ) {
	try {
		$fn();
		$fail( "Expected 429 wp_die for: $label" );
	} catch ( ADC_Test_Die_Exception $e ) {
		if ( 429 !== $e->code_status ) {
			$fail( "Expected status 429 for $label, got {$e->code_status}." );
		}
	}
};

$exhaust_bucket = static function ( $scope, $ip ) {
	$key = 'adc_rl_' . $scope . '_' . md5( ADC_Security_Ip::bucket_id( $ip ) );
	set_transient( $key, array( 'tokens' => 0.0, 'updated' => microtime( true ) ), 120 );
};

// Custom login slug POST is rate-limited under 'login'.
$GLOBALS['test_rl_state']['transients'] = array();
$exhaust_bucket( 'login', $GLOBALS['test_rl_state']['ip'] );
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['REQUEST_URI']    = '/secret-login/';
$_POST                     = array();
$GLOBALS['pagenow']        = 'index.php';
$expect_429_die( array( $rl, 'guard_login_and_xmlrpc' ), 'POST to custom login slug' );

// WooCommerce login POST (username + password + login) is rate-limited under 'login'.
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['REQUEST_URI']    = '/my-account/';
$_POST                     = array(
	'username' => 'customer',
	'password' => 'secret',
	'login'    => 'Log in',
);
$expect_429_die( array( $rl, 'guard_login_and_xmlrpc' ), 'WooCommerce login POST' );
$_POST = array();

// XML-RPC substring in query or non-script slug must NOT trigger xmlrpc bucket.
$exhaust_bucket( 'xmlrpc', $GLOBALS['test_rl_state']['ip'] );
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI']    = '/blog/post/?ref=xmlrpc.php';
unset( $_SERVER['SCRIPT_NAME'] );
$rl->guard_login_and_xmlrpc(); // Must not throw.

$_SERVER['REQUEST_URI'] = '/blog/about-xmlrpc.php';
$rl->guard_login_and_xmlrpc(); // Must not throw.

// XML-RPC matched by script basename (case-insensitive).
$_SERVER['REQUEST_URI'] = '/XMLRPC.PHP';
$expect_429_die( array( $rl, 'guard_login_and_xmlrpc' ), 'case-insensitive XMLRPC.PHP path' );

$_SERVER['REQUEST_URI'] = '/anything';
$_SERVER['SCRIPT_NAME'] = '/xmlrpc.php';
$expect_429_die( array( $rl, 'guard_login_and_xmlrpc' ), 'xmlrpc.php SCRIPT_NAME' );
unset( $_SERVER['SCRIPT_NAME'] );

// Author scan: GET, POST, and author query var all trigger author_scan.
$exhaust_bucket( 'author_scan', $GLOBALS['test_rl_state']['ip'] );
$_GET  = array( 'author' => '1' );
$_POST = array();
$expect_429_die( array( $rl, 'guard_author_scan' ), 'GET author=1' );

$_GET  = array();
$_POST = array( 'author' => '1' );
$expect_429_die( array( $rl, 'guard_author_scan' ), 'POST author=1' );

$_POST          = array();
$wp             = new stdClass();
$wp->query_vars = array( 'author' => '2' );
$expect_429_die(
	static function () use ( $rl, $wp ) {
		$rl->guard_author_scan( $wp );
	},
	'author query var'
);

// REST sensitive read: case-insensitive route + HEAD method + WP_Error 429 + Retry-After (no wp_die).
$exhaust_bucket( 'rest_read', $GLOBALS['test_rl_state']['ip'] );
$server = new ADC_Test_Rest_Server();
$res    = $rl->guard_rest( null, $server, new ADC_Test_Rest_Request( 'GET', '/WP/v2/users' ) );
if ( ! ( $res instanceof WP_Error ) || 429 !== ( $res->get_error_data()['status'] ?? null ) ) {
	$fail( 'Expected WP_Error status 429 for case-insensitive GET /WP/v2/users.' );
}
if ( empty( $server->headers['Retry-After'] ) ) {
	$fail( 'Expected Retry-After header on REST 429 response.' );
}

$server_head = new ADC_Test_Rest_Server();
$res_head    = $rl->guard_rest( null, $server_head, new ADC_Test_Rest_Request( 'HEAD', '/wp/v2/users/1' ) );
if ( ! ( $res_head instanceof WP_Error ) || 429 !== ( $res_head->get_error_data()['status'] ?? null ) ) {
	$fail( 'Expected WP_Error status 429 for HEAD /wp/v2/users/1.' );
}
if ( empty( $server_head->headers['Retry-After'] ) ) {
	$fail( 'Expected Retry-After header on REST HEAD 429 response.' );
}

// REST write 429 returns WP_Error, while /adc-security/v1/csp-report remains exempt.
$exhaust_bucket( 'rest_write', $GLOBALS['test_rl_state']['ip'] );
$server_write = new ADC_Test_Rest_Server();
$res_write    = $rl->guard_rest( null, $server_write, new ADC_Test_Rest_Request( 'POST', '/wp/v2/posts' ) );
if ( ! ( $res_write instanceof WP_Error ) || 429 !== ( $res_write->get_error_data()['status'] ?? null ) ) {
	$fail( 'Expected WP_Error status 429 for POST /wp/v2/posts.' );
}

$server_csp = new ADC_Test_Rest_Server();
$res_csp    = $rl->guard_rest( null, $server_csp, new ADC_Test_Rest_Request( 'POST', '/adc-security/v1/csp-report' ) );
if ( null !== $res_csp ) {
	$fail( 'Expected /adc-security/v1/csp-report to remain exempt from rest_write rate limit.' );
}

// IPv6 /64 bucket sharing via ADC_Security_Ip::bucket_id().
$GLOBALS['test_rl_state']['transients'] = array();
if ( ! ADC_Security_Rate_Limit::consume_token( 'ipv6_test', '2001:db8:abcd:ef01::1', 2, 60 ) ) {
	$fail( 'Expected first IPv6 request in /64 to be allowed.' );
}
if ( ! ADC_Security_Rate_Limit::consume_token( 'ipv6_test', '2001:db8:abcd:ef01::2', 2, 60 ) ) {
	$fail( 'Expected second IPv6 request in /64 to be allowed.' );
}
if ( ADC_Security_Rate_Limit::consume_token( 'ipv6_test', '2001:db8:abcd:ef01::3', 2, 60 ) ) {
	$fail( 'Expected third IPv6 request in same /64 to be blocked.' );
}

// XMLRPC_REQUEST constant match (defined last so earlier tests are unaffected).
$exhaust_bucket( 'xmlrpc', $GLOBALS['test_rl_state']['ip'] );
define( 'XMLRPC_REQUEST', true );
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['REQUEST_URI']    = '/index.php';
$expect_429_die( array( $rl, 'guard_login_and_xmlrpc' ), 'XMLRPC_REQUEST constant' );

fwrite( STDOUT, "Rate limit tests passed.\n" );
