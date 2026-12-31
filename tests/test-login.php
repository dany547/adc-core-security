<?php
/**
 * Login protection, custom login URL, admin login alerts, and brute-force tests.
 * Runs in plain PHP without a WordPress installation by stubbing only the WP APIs used.
 */

$temp_abspath = sys_get_temp_dir() . '/adc_test_login_' . getmypid() . '/';
if ( ! is_dir( $temp_abspath ) ) {
	mkdir( $temp_abspath, 0700, true );
}
file_put_contents(
	$temp_abspath . 'wp-login.php',
	<<<'PHP'
<?php
$GLOBALS['test_state']['wp_login_included'] = true;
$GLOBALS['test_state']['wp_login_pagenow']  = isset( $GLOBALS['pagenow'] ) ? $GLOBALS['pagenow'] : null;
$error          = 'login_error_val';
$interim_login  = 'success';
$action         = 'lostpassword';
$user_login     = 'alice';
$errors         = 'errors_obj';
$redirect_to    = '/wp-admin/';
throw new ADC_Test_Wp_Login_Included_Exception();
PHP
);
register_shutdown_function(
	static function () use ( $temp_abspath ) {
		if ( file_exists( $temp_abspath . 'wp-login.php' ) ) {
			@unlink( $temp_abspath . 'wp-login.php' );
		}
		if ( is_dir( $temp_abspath ) ) {
			@rmdir( $temp_abspath );
		}
	}
);

define( 'ABSPATH', $temp_abspath );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'DOING_UPGRADE', true );

class ADC_Test_Redirect_Exception extends Exception {
	public $location;
	public function __construct( $location ) {
		$this->location = $location;
		parent::__construct( 'Redirect: ' . $location );
	}
}

class ADC_Test_Exit_Exception extends Exception {
	public $status;
	public function __construct( $status ) {
		$this->status = $status;
		parent::__construct( 'Exit: ' . $status );
	}
}

class ADC_Test_Wp_Login_Included_Exception extends Exception {}

$GLOBALS['test_state'] = array(
	'options'           => array(
		'adc_security_options' => array(),
		'admin_email'          => 'admin@example.test',
	),
	'transients'        => array(),
	'hooks'             => array(),
	'removed_hooks'     => array(),
	'actions_fired'     => array(),
	'mails'             => array(),
	'mail_result'       => true,
	'ip'                => '203.0.113.10',
	'allowlist'         => array(),
	'denylist'          => array(),
	'home_url'          => 'https://example.test',
	'is_logged_in'      => false,
	'is_admin'          => false,
	'is_multisite'      => false,
	'super_admins'      => array(),
	'doing_filters'     => array(),
	'status_headers'    => array(),
	'wp_login_included' => false,
	'wp_login_pagenow'  => null,
	'query_vars'        => array(),
	'throw_on_403'      => false,
);

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['test_state']['options'] ) ? $GLOBALS['test_state']['options'][ $name ] : $default;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['test_state']['options'][ $name ] = $value;
	return true;
}
function wp_using_ext_object_cache() {
	return false;
}
function wp_cache_delete( $key, $group ) {}
function wp_cache_get( $key, $group, $force = false ) {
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
		'ttl'     => (int) $ttl,
	);
	return true;
}
function delete_transient( $key ) {
	unset( $GLOBALS['test_state']['transients'][ $key ] );
	return true;
}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['test_state']['hooks'][ $hook ][] = array( $callback, $priority, $args );
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	add_action( $hook, $callback, $priority, $args );
}
function remove_action( $hook, $callback, $priority = 10 ) {
	$GLOBALS['test_state']['removed_hooks'][ $hook ][] = array( $callback, $priority );
	return true;
}
function do_action( $hook, ...$args ) {
	$GLOBALS['test_state']['actions_fired'][] = array( $hook, $args );
}
function doing_filter( $hook = null ) {
	return in_array( $hook, $GLOBALS['test_state']['doing_filters'], true );
}
function wp_unslash( $value ) {
	return is_string( $value ) ? stripslashes( $value ) : $value;
}
function sanitize_text_field( $value ) {
	return trim( (string) $value );
}
function is_user_logged_in() {
	return ! empty( $GLOBALS['test_state']['is_logged_in'] );
}
function is_admin() {
	return ! empty( $GLOBALS['test_state']['is_admin'] );
}
function is_multisite() {
	return ! empty( $GLOBALS['test_state']['is_multisite'] );
}
function user_can( $user, $cap ) {
	return ( $user instanceof WP_User ) && in_array( $cap, $user->caps, true );
}
function is_super_admin( $user_id ) {
	return in_array( $user_id, $GLOBALS['test_state']['super_admins'], true );
}
function wp_doing_cron() {
	return false;
}
function current_time( $type ) {
	return '2026-01-01 00:00:00';
}
function home_url( $path = '', $scheme = null ) {
	$base = rtrim( $GLOBALS['test_state']['home_url'], '/' );
	if ( '' === $path ) {
		return $base;
	}
	return $base . '/' . ltrim( $path, '/' );
}
function get_query_var( $var, $default = '' ) {
	return isset( $GLOBALS['test_state']['query_vars'][ $var ] ) ? $GLOBALS['test_state']['query_vars'][ $var ] : $default;
}
function status_header( $code ) {
	$GLOBALS['test_state']['status_headers'][] = (int) $code;
	if ( 403 === (int) $code && ! empty( $GLOBALS['test_state']['throw_on_403'] ) ) {
		throw new ADC_Test_Exit_Exception( 403 );
	}
}
function nocache_headers() {}
function flush_rewrite_rules() {}
function wp_safe_redirect( $location, $status = 302 ) {
	throw new ADC_Test_Redirect_Exception( $location );
}
function wp_mail( $to, $subject, $message ) {
	$GLOBALS['test_state']['mails'][] = array(
		'to'      => $to,
		'subject' => $subject,
		'message' => $message,
	);
	return $GLOBALS['test_state']['mail_result'];
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}

class WP_User {
	public $ID;
	public $user_login;
	public $display_name;
	public $caps = array();
	public function __construct( $id = 1, $login = 'admin', $caps = array( 'manage_options' ) ) {
		$this->ID           = $id;
		$this->user_login   = $login;
		$this->display_name = ucfirst( $login );
		$this->caps         = $caps;
	}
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
	public function get_error_message( $code = '' ) {
		if ( '' === $code ) {
			$code = $this->get_error_code();
		}
		return isset( $this->errors[ $code ][0] ) ? $this->errors[ $code ][0] : '';
	}
}

class ADC_Security_Logger {
	public static $instances = 0;
	public $logs             = array();
	public function __construct() {
		self::$instances++;
	}
	public function log( $message, $level = 'INFO' ) {
		$this->logs[] = array( $level, $message );
	}
}

$GLOBALS['test_core']         = new stdClass();
$GLOBALS['test_core']->logger = new ADC_Security_Logger();
function adc_security() {
	return $GLOBALS['test_core'];
}

class ADC_Security_Ip {
	public static function get_client_ip() {
		return $GLOBALS['test_state']['ip'];
	}
	public static function is_allowlisted( $ip ) {
		return in_array( $ip, $GLOBALS['test_state']['allowlist'], true );
	}
	public static function is_denylisted( $ip ) {
		return in_array( $ip, $GLOBALS['test_state']['denylist'], true );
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

require_once dirname( __DIR__ ) . '/includes/class-adc-security-login.php';
require_once dirname( __DIR__ ) . '/includes/class-adc-security-rate-limit.php';

$failures = 0;
$check    = static function ( $label, $condition ) use ( &$failures ) {
	if ( ! $condition ) {
		$failures++;
		fwrite( STDERR, 'FAIL: ' . $label . PHP_EOL );
	}
};

// ---------------------------------------------------------------------------
// 1. Admin login email (wp_login fires while is_user_logged_in() is false)
// ---------------------------------------------------------------------------
$GLOBALS['test_state']['options']['adc_security_options'] = array(
	'login_success_notification' => 1,
);
$GLOBALS['test_state']['is_logged_in'] = false;
$GLOBALS['test_state']['mails']        = array();
$login                                 = new ADC_Security_Login();

$admin_user = new WP_User( 1, 'admin', array( 'manage_options' ) );
$login->handle_login_success( 'admin', $admin_user );
$check( 'admin login sends email even when is_user_logged_in() is false', 1 === count( $GLOBALS['test_state']['mails'] ) );

// Non-admin does not trigger email.
$GLOBALS['test_state']['mails'] = array();
$subscriber                     = new WP_User( 2, 'sub', array( 'read' ) );
$login->handle_login_success( 'sub', $subscriber );
$check( 'non-admin login does not send admin alert email', 0 === count( $GLOBALS['test_state']['mails'] ) );

// Failed wp_mail uses shared adc_security()->logger without constructing a new logger.
$logger_count_before                 = ADC_Security_Logger::$instances;
$GLOBALS['test_state']['mail_result'] = false;
$GLOBALS['test_core']->logger->logs  = array();
$login->handle_login_success( 'admin', $admin_user );
$check( 'failed admin email reuses shared logger instance', ADC_Security_Logger::$instances === $logger_count_before );
$check( 'failed admin email logs ERROR to shared logger', 1 === count( $GLOBALS['test_core']->logger->logs ) && 'ERROR' === $GLOBALS['test_core']->logger->logs[0][0] );
$GLOBALS['test_state']['mail_result'] = true;

// ---------------------------------------------------------------------------
// 2. Custom login URL: no query var, no rewrite rule, path-only + globals
// ---------------------------------------------------------------------------
$GLOBALS['test_state']['hooks']         = array();
$GLOBALS['test_state']['removed_hooks'] = array();
$GLOBALS['test_state']['options']['adc_security_options'] = array(
	'custom_login_slug'      => 'secret-login',
	'brute_force_protection' => 1,
	'bf_max_attempts'        => 3,
	'bf_lockout_duration'    => 15,
);
$login = new ADC_Security_Login();

$check( 'public adc_login query_vars filter is not registered', empty( $GLOBALS['test_state']['hooks']['query_vars'] ) );

$init_methods = array();
foreach ( $GLOBALS['test_state']['hooks']['init'] as $entry ) {
	if ( is_array( $entry[0] ) ) {
		$init_methods[ $entry[0][1] ] = $entry[1];
	}
}
$check( 'add_login_rewrite_rule is not registered', ! isset( $init_methods['add_login_rewrite_rule'] ) );
$check( 'maybe_flush_rewrite_rules stays registered on init 999', isset( $init_methods['maybe_flush_rewrite_rules'] ) && 999 === $init_methods['maybe_flush_rewrite_rules'] );

$removed_tr = isset( $GLOBALS['test_state']['removed_hooks']['template_redirect'] ) ? $GLOBALS['test_state']['removed_hooks']['template_redirect'] : array();
$check( 'wp_redirect_admin_locations removed while slug active', in_array( array( 'wp_redirect_admin_locations', 1000 ), $removed_tr, true ) );

// /?adc_login=1 must NOT show the hidden login form even if query var is set.
$_SERVER['REQUEST_URI']                    = '/?adc_login=1';
$GLOBALS['test_state']['query_vars']       = array( 'adc_login' => 1 );
$GLOBALS['test_state']['wp_login_included'] = false;
$wp                                        = new stdClass();
$wp->query_vars                            = array( 'adc_login' => 1 );
$login->check_custom_login_request( $wp );
$login->handle_custom_login();
$check( '/?adc_login=1 does not serve wp-login.php', false === $GLOBALS['test_state']['wp_login_included'] );
$GLOBALS['test_state']['query_vars'] = array();

// Helper to test whether a URI serves wp-login.php through parse_request + template_redirect.
$run_custom_login = static function ( $uri, $home_url = 'https://example.test' ) use ( $login ) {
	$GLOBALS['test_state']['home_url']          = $home_url;
	$GLOBALS['test_state']['wp_login_included'] = false;
	$GLOBALS['test_state']['wp_login_pagenow']  = null;
	$GLOBALS['test_state']['status_headers']    = array();
	$GLOBALS['pagenow']                         = 'index.php';
	$GLOBALS['wp_query']                        = (object) array( 'is_404' => true );
	unset( $GLOBALS['interim_login'], $GLOBALS['errors'], $GLOBALS['redirect_to'] );
	$_SERVER['REQUEST_URI'] = $uri;

	$wp = new stdClass();
	$login->check_custom_login_request( $wp );
	try {
		$login->handle_custom_login();
	} catch ( ADC_Test_Wp_Login_Included_Exception $e ) {
		return true;
	}
	return false;
};

$check( 'exact slug path serves wp-login.php', $run_custom_login( '/secret-login' ) );
$check( 'status_header(200) called for custom login', in_array( 200, $GLOBALS['test_state']['status_headers'], true ) );
$check( '$pagenow set to wp-login.php inside custom login', 'wp-login.php' === $GLOBALS['test_state']['wp_login_pagenow'] );
$check( 'wp-login globals declared ($interim_login, $errors, $redirect_to)', isset( $GLOBALS['interim_login'], $GLOBALS['errors'], $GLOBALS['redirect_to'] ) && 'success' === $GLOBALS['interim_login'] && '/wp-admin/' === $GLOBALS['redirect_to'] );
$check( '404 flag cleared when serving custom login', false === $GLOBALS['wp_query']->is_404 );
$check( 'trailing slash + query serves wp-login.php', $run_custom_login( '/secret-login/?action=lostpassword' ) );
$check( 'URL-encoded slug serves wp-login.php', $run_custom_login( '/secret%2dlogin/' ) );
$check( 'subdirectory install serves wp-login.php', $run_custom_login( '/blog/secret-login/', 'https://example.test/blog' ) );
$check( 'subdirectory prefix collision (/blogger/...) rejected', ! $run_custom_login( '/blogger/secret-login/', 'https://example.test/blog' ) );
$check( 'non-matching path rejected', ! $run_custom_login( '/other-page/' ) );
$GLOBALS['test_state']['home_url'] = 'https://example.test';
$GLOBALS['pagenow']                = 'index.php';

// ---------------------------------------------------------------------------
// 3. Leaks: block_wp_login, block_wp_admin, wp-signup.php, replace_login_url
// ---------------------------------------------------------------------------
$triggers_redirect = static function ( callable $fn ) {
	try {
		$fn();
		return false;
	} catch ( ADC_Test_Redirect_Exception $e ) {
		return $e->location;
	}
};

// Direct /wp-login.php
$GLOBALS['pagenow']     = 'wp-login.php';
$_SERVER['REQUEST_URI'] = '/wp-login.php';
$check( 'block_wp_login redirects /wp-login.php', 'https://example.test' === $triggers_redirect( array( $login, 'block_wp_login' ) ) );

// URL-encoded /wp%2dlogin.php via $pagenow and via decoded URI
$GLOBALS['pagenow']     = 'wp-login.php';
$_SERVER['REQUEST_URI'] = '/wp%2dlogin.php';
$check( 'block_wp_login redirects /wp%2dlogin.php with pagenow', 'https://example.test' === $triggers_redirect( array( $login, 'block_wp_login' ) ) );

$GLOBALS['pagenow']     = 'index.php';
$_SERVER['REQUEST_URI'] = '/wp%2dlogin.php';
$check( 'block_wp_login redirects /wp%2dlogin.php even without pagenow', 'https://example.test' === $triggers_redirect( array( $login, 'block_wp_login' ) ) );

// Uppercase /WP-LOGIN.PHP
$GLOBALS['pagenow']     = 'WP-LOGIN.PHP';
$_SERVER['REQUEST_URI'] = '/WP-LOGIN.PHP';
$check( 'block_wp_login redirects /WP-LOGIN.PHP', 'https://example.test' === $triggers_redirect( array( $login, 'block_wp_login' ) ) );

// Single-site wp-signup.php redirects to home; multisite allows it.
$GLOBALS['test_state']['is_multisite'] = false;
$GLOBALS['pagenow']                    = 'wp-signup.php';
$_SERVER['REQUEST_URI']                = '/wp-signup.php';
$check( 'single-site wp-signup.php redirected to home', 'https://example.test' === $triggers_redirect( array( $login, 'block_wp_login' ) ) );

$GLOBALS['test_state']['is_multisite'] = true;
$check( 'multisite wp-signup.php not redirected', false === $triggers_redirect( array( $login, 'block_wp_login' ) ) );
$GLOBALS['test_state']['is_multisite'] = false;

// block_wp_admin: /wp-admin/?admin-post.php must NOT bypass block!
$GLOBALS['test_state']['is_admin']     = true;
$GLOBALS['test_state']['is_logged_in'] = false;
$GLOBALS['pagenow']                    = 'index.php';
$_SERVER['SCRIPT_NAME']                = '/wp-admin/index.php';
$_SERVER['REQUEST_URI']                = '/wp-admin/?admin-post.php';
$check( 'block_wp_admin blocks /wp-admin/?admin-post.php', 'https://example.test' === $triggers_redirect( array( $login, 'block_wp_admin' ) ) );

// Genuine admin-post.php is allowed.
$GLOBALS['pagenow']     = 'admin-post.php';
$_SERVER['SCRIPT_NAME'] = '/wp-admin/admin-post.php';
$_SERVER['REQUEST_URI'] = '/wp-admin/admin-post.php?action=contact';
$check( 'block_wp_admin allows real admin-post.php', false === $triggers_redirect( array( $login, 'block_wp_admin' ) ) );
$GLOBALS['test_state']['is_admin'] = false;
$GLOBALS['pagenow']                = 'index.php';
unset( $_SERVER['SCRIPT_NAME'] );

// replace_login_url: only rewrites when URL PATH ends in wp-login.php.
$check(
	'replace_login_url rewrites wp-login.php with query',
	'https://example.test/secret-login/?action=lostpassword' === $login->filter_site_url( 'https://example.test/wp-login.php?action=lostpassword', 'wp-login.php', 'login' )
);
$check(
	'replace_login_url rewrites relative wp-login.php redirect',
	'https://example.test/secret-login/?loggedout=true' === $login->filter_wp_redirect( 'wp-login.php?loggedout=true', 302 )
);
$check(
	'replace_login_url ignores wp-login.php in query string',
	'https://example.test/page/?ref=wp-login.php' === $login->filter_wp_redirect( 'https://example.test/page/?ref=wp-login.php', 302 )
);
$check(
	'replace_login_url ignores slug ending in -wp-login.php',
	'https://example.test/about-wp-login.php' === $login->filter_wp_redirect( 'https://example.test/about-wp-login.php', 302 )
);
$check(
	'replace_login_url ignores wp-login.php followed by extra path',
	'https://example.test/wp-login.php/extra' === $login->filter_wp_redirect( 'https://example.test/wp-login.php/extra', 302 )
);

// ---------------------------------------------------------------------------
// 4. ADC_Security_Login::is_login_request()
// ---------------------------------------------------------------------------
$GLOBALS['pagenow']     = 'wp-login.php';
$_SERVER['REQUEST_URI'] = '/anything';
$check( 'is_login_request true via $pagenow', ADC_Security_Login::is_login_request() );

$GLOBALS['pagenow']     = 'index.php';
$_SERVER['REQUEST_URI'] = '/wp%2dlogin.php';
$check( 'is_login_request true via encoded wp-login.php path', ADC_Security_Login::is_login_request() );

$_SERVER['REQUEST_URI'] = '/secret-login/';
$check( 'is_login_request true via custom login slug', ADC_Security_Login::is_login_request() );

$_SERVER['REQUEST_URI'] = '/?adc_login=1';
$check( 'is_login_request false for /?adc_login=1', ! ADC_Security_Login::is_login_request() );

$_SERVER['REQUEST_URI'] = '/contact/?ref=wp-login.php';
$check( 'is_login_request false for query param mention', ! ADC_Security_Login::is_login_request() );

// ---------------------------------------------------------------------------
// 5 & 7. Brute-force lockout, too_many_attempts no-extend, clear on wp_login,
//        application passwords, IPv6 /64 bucket + unblock_ip both forms
// ---------------------------------------------------------------------------
$auth_hooks = $GLOBALS['test_state']['hooks']['authenticate'];
$check_prio = null;
foreach ( $auth_hooks as $entry ) {
	if ( is_array( $entry[0] ) && 'check_login_attempts' === $entry[0][1] ) {
		$check_prio = $entry[1];
	}
}
$check( 'check_login_attempts remains at authenticate priority 30', 30 === $check_prio );

$GLOBALS['test_state']['ip']         = '198.51.100.5';
$GLOBALS['test_state']['transients'] = array();
$GLOBALS['test_state']['options']['adc_locked_ips'] = array();

// 3 failed logins lock out the IP (bf_max_attempts = 3).
$login->handle_failed_login( 'admin', new WP_Error( 'incorrect_password', 'Wrong' ) );
$login->handle_failed_login( 'admin', new WP_Error( 'incorrect_password', 'Wrong' ) );
$login->handle_failed_login( 'admin', new WP_Error( 'incorrect_password', 'Wrong' ) );

$bf_key = 'adc_bf_' . md5( '198.51.100.5' );
$check( 'locked out after 3 attempts', 3 === get_transient( $bf_key ) );
$check( 'check_login_attempts returns too_many_attempts', is_wp_error( $login->check_login_attempts( null, 'admin', 'pw' ) ) && 'too_many_attempts' === $login->check_login_attempts( null, 'admin', 'pw' )->get_error_code() );

// Application passwords disabled while locked out.
$check( 'application passwords disabled while IP is locked out', false === $login->filter_application_passwords_available( true ) );

// Retrying with too_many_attempts must NOT increment counter or extend expiry.
$GLOBALS['test_state']['transients'][ $bf_key ]['expires'] = time() + 123;
$login->handle_failed_login( 'admin', new WP_Error( 'too_many_attempts', 'Locked' ) );
$check( 'too_many_attempts does not increment attempt count', 3 === $GLOBALS['test_state']['transients'][ $bf_key ]['value'] );
$check( 'too_many_attempts does not extend lockout expiry', ( time() + 123 ) >= $GLOBALS['test_state']['transients'][ $bf_key ]['expires'] && ( time() + 120 ) <= $GLOBALS['test_state']['transients'][ $bf_key ]['expires'] );

// A successful login must not reset the counter: an attacker with an account of
// their own could otherwise log in between guesses and never be locked out.
$login_hooks = array();
foreach ( $GLOBALS['test_state']['hooks']['wp_login'] ?? array() as $hook ) {
	$login_hooks[] = is_array( $hook[0] ) ? $hook[0][1] : '';
}
$check( 'wp_login hooks are recorded by the stub', in_array( 'handle_login_success', $login_hooks, true ) );
$check( 'successful login does not reset the attempt counter', ! in_array( 'clear_login_attempts', $login_hooks, true ) && false !== get_transient( $bf_key ) );
delete_transient( $bf_key );
$check( 'application passwords available again once unlocked', true === $login->filter_application_passwords_available( true ) );

// Application password failure counts outside authenticate, skipped during authenticate.
$GLOBALS['test_state']['doing_filters'] = array( 'authenticate' );
$login->handle_failed_application_password( new WP_Error( 'incorrect_password', 'Bad app pass' ) );
$check( 'app password failure ignored during doing_filter(authenticate)', false === get_transient( $bf_key ) );

$GLOBALS['test_state']['doing_filters'] = array();
$_SERVER['PHP_AUTH_USER']               = 'apiuser';
$login->handle_failed_application_password( new WP_Error( 'incorrect_password', 'Bad app pass' ) );
$login->handle_failed_application_password( new WP_Error( 'incorrect_password', 'Bad app pass' ) );
$login->handle_failed_application_password( new WP_Error( 'incorrect_password', 'Bad app pass' ) );
$check( 'app password failures lock out IP on REST API', false === $login->filter_application_passwords_available( true ) );
unset( $_SERVER['PHP_AUTH_USER'] );

// IPv6 /64 sharing and unblock_ip clearing both old & new keys.
$ipv6_a    = '2001:db8:1234:5678::1';
$ipv6_b    = '2001:db8:1234:5678::2';
$ipv6_cidr = '2001:db8:1234:5678::/64';
$GLOBALS['test_state']['transients']                = array();
$GLOBALS['test_state']['options']['adc_locked_ips'] = array();

$GLOBALS['test_state']['ip'] = $ipv6_a;
$login->handle_failed_login( 'admin', new WP_Error( 'incorrect_password', 'Wrong' ) );
$login->handle_failed_login( 'admin', new WP_Error( 'incorrect_password', 'Wrong' ) );
$GLOBALS['test_state']['ip'] = $ipv6_b;
$login->handle_failed_login( 'admin', new WP_Error( 'incorrect_password', 'Wrong' ) );

$check( 'IPv6 addresses in same /64 share lockout counter', is_wp_error( $login->check_login_attempts( null, 'admin', 'pw' ) ) );

// Seed legacy key alongside new /64 key; unblock_ip($ipv6_a) must clear both.
set_transient( 'adc_bf_' . md5( $ipv6_a ), 5, 900 );
$locked             = get_option( 'adc_locked_ips', array() );
$locked[ $ipv6_a ]  = time() + 900;
update_option( 'adc_locked_ips', $locked );

$login->unblock_ip( $ipv6_a );
$check( 'unblock_ip clears legacy IPv6 transient', false === get_transient( 'adc_bf_' . md5( $ipv6_a ) ) );
$check( 'unblock_ip clears new /64 transient', false === get_transient( 'adc_bf_' . md5( $ipv6_cidr ) ) );
$locked_after = get_option( 'adc_locked_ips', array() );
$check( 'unblock_ip removes both old and new entries from adc_locked_ips', ! isset( $locked_after[ $ipv6_a ] ) && ! isset( $locked_after[ $ipv6_cidr ] ) );

// Unblocking directly by /64 CIDR entry (as rendered in Blocked IP Addresses UI) also clears it.
set_transient( 'adc_bf_' . md5( $ipv6_cidr ), 3, 900 );
update_option( 'adc_locked_ips', array( $ipv6_cidr => time() + 900 ) );
$login->unblock_ip( $ipv6_cidr );
$check( 'unblock_ip clears /64 CIDR transient directly', false === get_transient( 'adc_bf_' . md5( $ipv6_cidr ) ) );
$check( 'unblock_ip removes /64 CIDR from adc_locked_ips', ! isset( get_option( 'adc_locked_ips', array() )[ $ipv6_cidr ] ) );

// ---------------------------------------------------------------------------
// 8. Cleanup: normalize_ip_rule removed; DOING_UPGRADE + step no longer bypasses denylist
// ---------------------------------------------------------------------------
$check( 'normalize_ip_rule wrapper removed', ! method_exists( 'ADC_Security_Login', 'normalize_ip_rule' ) );

$GLOBALS['test_state']['ip']           = '192.0.2.99';
$GLOBALS['test_state']['denylist']     = array( '192.0.2.99' );
$GLOBALS['test_state']['throw_on_403'] = true;
$_GET['step']                          = '1';
$denied_403                            = false;
try {
	$login->evaluate_ip_access();
} catch ( ADC_Test_Exit_Exception $e ) {
	$denied_403 = ( 403 === $e->status );
}
unset( $_GET['step'] );
$check( 'denylisted IP blocked even with DOING_UPGRADE and step=1', $denied_403 );

if ( $failures > 0 ) {
	fwrite( STDERR, $failures . " check(s) failed.\n" );
	exit( 1 );
}

fwrite( STDOUT, "Login tests passed.\n" );
