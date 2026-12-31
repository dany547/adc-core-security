<?php
/**
 * Hardening tests: XML-RPC blocking, author enumeration blocking and
 * security header emission. Runs in plain PHP without WordPress.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

class ADC_Hardening_Redirect_Exception extends Exception {
	public $location;
	public $status;

	public function __construct( $location, $status ) {
		$this->location = $location;
		$this->status   = $status;
		parent::__construct( 'Redirect: ' . $location );
	}
}

class ADC_Hardening_Die_Exception extends Exception {
	public $status;

	public function __construct( $message, $status ) {
		$this->status = $status;
		parent::__construct( 'Die: ' . $message );
	}
}

$GLOBALS['h_state'] = array(
	'options'    => array(),
	'hooks'      => array(),
	'filters'    => array(),
	'removed'    => array(),
	'is_admin'   => false,
	'logged_in'  => false,
	'ssl'        => true,
	'doing_ajax' => false,
);

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public $code;
		public $message;
		public $data;

		public function __construct( $code = '', $message = '', $data = '' ) {
			$this->code    = $code;
			$this->message = $message;
			$this->data    = $data;
		}
	}
}

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['h_state']['options'] ) ? $GLOBALS['h_state']['options'][ $name ] : $default;
}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['h_state']['hooks'][ $hook ][] = array( 'callback' => $callback, 'priority' => $priority, 'args' => $args );
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	add_action( $hook, $callback, $priority, $args );
}
function apply_filters( $hook, $value ) {
	if ( empty( $GLOBALS['h_state']['filters'][ $hook ] ) ) {
		return $value;
	}
	$args = array_slice( func_get_args(), 1 );
	foreach ( $GLOBALS['h_state']['filters'][ $hook ] as $callback ) {
		$value   = call_user_func_array( $callback, $args );
		$args[0] = $value;
	}
	return $value;
}
function remove_action( $hook, $callback, $priority = 10 ) {
	$GLOBALS['h_state']['removed'][] = array( $hook, $callback, $priority );
	return true;
}
function is_admin() {
	return (bool) $GLOBALS['h_state']['is_admin'];
}
function is_user_logged_in() {
	return (bool) $GLOBALS['h_state']['logged_in'];
}
function is_ssl() {
	return (bool) $GLOBALS['h_state']['ssl'];
}
function wp_doing_ajax() {
	return (bool) $GLOBALS['h_state']['doing_ajax'];
}
function home_url( $path = '' ) {
	return 'https://example.test' . $path;
}
function rest_url( $path = '' ) {
	return 'https://example.test/wp-json/' . ltrim( $path, '/' );
}
function esc_html__( $text, $domain = null ) {
	return $text;
}
function __( $text, $domain = null ) {
	return $text;
}
function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function sanitize_text_field( $value ) {
	return trim( (string) $value );
}
function wp_unslash( $value ) {
	return $value;
}
function wp_safe_redirect( $location, $status = 302 ) {
	throw new ADC_Hardening_Redirect_Exception( $location, $status );
}
function status_header( $code ) {
	$GLOBALS['h_status'] = (int) $code;
}

function nocache_headers() {}

function wp_die( $message = '', $title = '', $args = array() ) {
	// For XML-RPC, WordPress ignores the response argument this early and prints nothing.
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
		throw new ADC_Hardening_Die_Exception( '', $GLOBALS['h_status'] ?? 200 );
	}
	$status = isset( $args['response'] ) ? (int) $args['response'] : 500;
	throw new ADC_Hardening_Die_Exception( (string) $message, $status );
}

require_once ABSPATH . 'includes/class-adc-security-csp.php';
require_once ABSPATH . 'includes/class-adc-security-csp-reports.php';
require_once ABSPATH . 'includes/class-adc-security-hardening.php';

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

$assert = static function ( $condition, $message ) use ( $fail ) {
	if ( ! $condition ) {
		$fail( $message );
	}
};

$reset = static function ( $options = array(), $state = array() ) {
	$GLOBALS['h_state'] = array_merge(
		array(
			'options'    => array( 'adc_security_options' => $options ),
			'hooks'      => array(),
			'filters'    => array(),
			'removed'    => array(),
			'is_admin'   => false,
			'logged_in'  => false,
			'ssl'        => true,
			'doing_ajax' => false,
		),
		$state
	);
	$_GET  = array();
	$_POST = array();
	unset( $GLOBALS['wp'], $_SERVER['REQUEST_URI'] );
};

$hooks = static function ( $hook ) {
	return isset( $GLOBALS['h_state']['hooks'][ $hook ] ) ? $GLOBALS['h_state']['hooks'][ $hook ] : array();
};

$find_hook = static function ( $hook, $callback ) use ( $hooks ) {
	foreach ( $hooks( $hook ) as $entry ) {
		if ( $entry['callback'] === $callback ) {
			return $entry;
		}
	}
	return null;
};

// ---------------------------------------------------------------------------
// User enumeration: block any non-empty author/author_name in GET and POST.
// ---------------------------------------------------------------------------

$reset( array( 'prevent_user_enumeration' => 1 ) );
$hardening = new ADC_Security_Hardening();

foreach ( array( 'rest_request_before_callbacks', 'wp_sitemaps_add_provider', 'oembed_response_data', 'wp_login_errors' ) as $hook ) {
	$assert( count( $hooks( $hook ) ) > 0, 'Enumeration filter missing: ' . $hook );
}
$assert( null !== $find_hook( 'parse_request', array( $hardening, 'block_author_enumeration' ) ), 'Author enumeration must run on the main query.' );
// "author" is the commenter name field of wp-comments-post.php, which never reaches parse_request.
$assert( null === $find_hook( 'init', array( $hardening, 'block_author_enumeration' ) ), 'Author enumeration must not run on init: it would swallow visitor comments.' );

$expect_redirect = static function ( $label, $get, $post = array() ) use ( $hardening, $reset, $assert ) {
	$GLOBALS['h_state']['options'] = array( 'adc_security_options' => array( 'prevent_user_enumeration' => 1 ) );
	$_GET  = $get;
	$_POST = $post;
	try {
		$hardening->block_author_enumeration();
	} catch ( ADC_Hardening_Redirect_Exception $e ) {
		$assert( 'https://example.test/' === $e->location && 302 === $e->status, 'Unexpected redirect for ' . $label );
		return;
	}
	$assert( false, 'Author enumeration was not blocked: ' . $label );
};

$expect_allowed = static function ( $label, $get, $post = array(), $state = array() ) use ( $hardening, $reset, $assert ) {
	$GLOBALS['h_state'] = array_merge(
		array(
			'options'    => array( 'adc_security_options' => array( 'prevent_user_enumeration' => 1 ) ),
			'hooks'      => array(),
			'removed'    => array(),
			'is_admin'   => false,
			'logged_in'  => false,
			'ssl'        => true,
			'doing_ajax' => false,
		),
		$state
	);
	$_GET  = $get;
	$_POST = $post;
	try {
		$hardening->block_author_enumeration();
	} catch ( ADC_Hardening_Redirect_Exception $e ) {
		$assert( false, 'Allowed request was redirected: ' . $label );
	}
	$assert( true, $label );
};

$expect_redirect( '?author=1', array( 'author' => '1' ) );
$expect_redirect( '?author=1,2', array( 'author' => '1,2' ) );
$expect_redirect( '?author=1abc', array( 'author' => '1abc' ) );
$expect_redirect( '?author[]=1', array( 'author' => array( '1' ) ) );
$expect_redirect( '?author_name=admin', array( 'author_name' => 'admin' ) );
$expect_redirect( '?author_name=0', array( 'author_name' => '0' ) );
$expect_redirect( 'POST author=1', array(), array( 'author' => '1' ) );
$expect_redirect( 'POST author=1abc', array(), array( 'author' => '1abc' ) );
$expect_redirect( 'POST author_name=admin', array(), array( 'author_name' => 'admin' ) );
$expect_redirect( 'POST author[]=1', array(), array( 'author' => array( '1' ) ) );

$expect_allowed( 'front-end /author/name/ archive', array() );
$expect_allowed( 'empty author', array( 'author' => '' ) );
$expect_allowed( 'blank author', array( 'author' => '   ' ) );
$expect_allowed( 'empty author array', array( 'author' => array() ) );
$expect_allowed( 'empty author_name', array( 'author_name' => '' ) );
$expect_allowed( 'unrelated query', array( 's' => 'author' ) );
$expect_allowed( 'logged-in author query', array( 'author' => '1' ), array(), array( 'logged_in' => true ) );
$expect_allowed( 'admin author query', array( 'author' => '1' ), array(), array( 'is_admin' => true ) );
$_GET  = array();
$_POST = array( 'author_name' => 'Visitor', 'content' => 'Hello' );
$rest_request             = new stdClass();
$rest_request->query_vars = array( 'rest_route' => '/wp/v2/comments' );
try {
	$hardening->block_author_enumeration( $rest_request );
} catch ( ADC_Hardening_Redirect_Exception $e ) {
	$assert( false, 'A visitor comment sent through REST was redirected.' );
}
$_POST = array();
$expect_allowed( 'POST empty author', array(), array( 'author' => '' ) );

// ---------------------------------------------------------------------------
// XML-RPC: empty methods, early 403, no pingback/RSD/wlwmanifest advert.
// ---------------------------------------------------------------------------

$reset( array( 'disable_xmlrpc' => 1 ) );
$hardening = new ADC_Security_Hardening();

$enabled_hook = $find_hook( 'xmlrpc_enabled', '__return_false' );
$assert( null !== $enabled_hook, 'xmlrpc_enabled filter was not registered.' );

$methods_hook = null;
foreach ( $hooks( 'xmlrpc_methods' ) as $entry ) {
	if ( is_array( $entry['callback'] ) && is_object( $entry['callback'][0] ) && 'disable_xmlrpc_methods' === $entry['callback'][1] ) {
		$methods_hook = $entry;
	}
}
$assert( null !== $methods_hook, 'xmlrpc_methods filter was not registered.' );
$assert( $methods_hook['priority'] >= 9999, 'xmlrpc_methods filter must run late.' );
$filtered = call_user_func(
	$methods_hook['callback'],
	array(
		'pingback.ping'            => 'this:pingback_ping',
		'pingback.extensions.getPingbacks' => 'this:pingback_extensions_getPingbacks',
		'demo.sayHello'            => 'this:sayHello',
		'system.multicall'         => 'this:multiCall',
	)
);
$assert( array() === $filtered, 'xmlrpc_methods filter did not return an empty method list.' );

$headers_hook = null;
foreach ( $hooks( 'wp_headers' ) as $entry ) {
	if ( is_array( $entry['callback'] ) && is_object( $entry['callback'][0] ) && 'remove_pingback_header' === $entry['callback'][1] ) {
		$headers_hook = $entry;
	}
}
$assert( null !== $headers_hook, 'X-Pingback header filter was not registered for disable_xmlrpc.' );
$headers = call_user_func( $headers_hook['callback'], array( 'X-Pingback' => 'https://example.test/xmlrpc.php', 'Content-Type' => 'text/html' ) );
$assert( ! isset( $headers['X-Pingback'] ) && isset( $headers['Content-Type'] ), 'remove_pingback_header did not remove only X-Pingback.' );

$removed = $GLOBALS['h_state']['removed'];
$removed_rsd = false;
$removed_wlw = false;
foreach ( $removed as $entry ) {
	if ( 'wp_head' === $entry[0] && 'rsd_link' === $entry[1] ) {
		$removed_rsd = true;
	}
	if ( 'wp_head' === $entry[0] && 'wlwmanifest_link' === $entry[1] ) {
		$removed_wlw = true;
	}
}
$assert( $removed_rsd, 'RSD link was not removed.' );
$assert( $removed_wlw, 'wlwmanifest link was not removed.' );

$blocker = $find_hook( 'init', array( $hardening, 'block_xmlrpc_requests' ) );
$assert( null !== $blocker, 'XML-RPC early blocker was not registered on init.' );
$assert( $blocker['priority'] <= 1, 'XML-RPC blocker should run early on init.' );

// Non-XML-RPC requests pass through.
call_user_func( $blocker['callback'] );
$assert( true, 'Non-XML-RPC request blocked unexpectedly.' );

// Keep disable_pingbacks working as before.
$reset( array( 'disable_pingbacks' => 1 ) );
$hardening = new ADC_Security_Hardening();
$assert( count( $hooks( 'option_default_ping_status' ) ) > 0, 'Pingback default status filter missing.' );
$assert( count( $hooks( 'option_default_pingback_flag' ) ) > 0, 'Pingback default flag filter missing.' );
$methods_hook = null;
foreach ( $hooks( 'xmlrpc_methods' ) as $entry ) {
	if ( is_array( $entry['callback'] ) && is_object( $entry['callback'][0] ) && 'remove_pingback_xmlrpc_methods' === $entry['callback'][1] ) {
		$methods_hook = $entry;
	}
}
$assert( null !== $methods_hook, 'Pingback xmlrpc_methods filter missing.' );
$left = call_user_func( $methods_hook['callback'], array( 'pingback.ping' => 'a', 'pingback.extensions.getPingbacks' => 'b', 'demo.sayHello' => 'c' ) );
$assert( array( 'demo.sayHello' => 'c' ) === $left, 'Pingback XML-RPC methods were not removed.' );
$assert( 'closed' === $hardening->force_default_ping_status_closed(), 'Pingback default status changed.' );

// ---------------------------------------------------------------------------
// Security headers: one builder, all request entry points, CSP front-end only.
// ---------------------------------------------------------------------------

$reset( array( 'security_headers' => 1, 'csp_mode' => 'standard' ) );
$hardening = new ADC_Security_Hardening();

foreach ( array( 'send_headers', 'login_init', 'admin_init', 'rest_pre_serve_request' ) as $hook ) {
	$assert( count( $hooks( $hook ) ) > 0, 'Security headers hook missing: ' . $hook );
}

$reflection = new ReflectionClass( 'ADC_Security_Hardening' );
$build      = $reflection->getMethod( 'build_security_headers' );
if ( PHP_VERSION_ID < 80100 ) {
	$build->setAccessible( true );
}
$sent_prop = $reflection->getProperty( 'sent_security_headers' );
if ( PHP_VERSION_ID < 80100 ) {
	$sent_prop->setAccessible( true );
}

$front = $build->invoke( $hardening, true );
$assert(
	array( 'X-Content-Type-Options', 'X-Frame-Options', 'X-XSS-Protection', 'Referrer-Policy', 'Content-Security-Policy', 'Permissions-Policy', 'Strict-Transport-Security' ) === array_keys( $front ),
	'Front-end security header list or order is wrong: ' . implode( ',', array_keys( $front ) )
);
$assert( 'nosniff' === $front['X-Content-Type-Options'], 'X-Content-Type-Options value changed.' );
$assert( 'SAMEORIGIN' === $front['X-Frame-Options'], 'X-Frame-Options value changed.' );
$assert( '1; mode=block' === $front['X-XSS-Protection'], 'X-XSS-Protection value changed.' );
$assert( 'strict-origin-when-cross-origin' === $front['Referrer-Policy'], 'Referrer-Policy value changed.' );
$assert( false !== strpos( $front['Content-Security-Policy'], 'default-src' ), 'CSP value missing default-src.' );

$no_csp = $build->invoke( $hardening, false );
$assert( ! isset( $no_csp['Content-Security-Policy'] ), 'CSP leaked into non-front-end header context.' );
$assert( isset( $no_csp['X-Content-Type-Options'], $no_csp['Strict-Transport-Security'] ), 'Non-CSP headers missing.' );

// Admin context never gets CSP, even if a caller asks for it.
$GLOBALS['h_state']['is_admin'] = true;
$admin_headers = $build->invoke( $hardening, true );
$assert( ! isset( $admin_headers['Content-Security-Policy'] ), 'CSP sent in wp-admin context.' );
$GLOBALS['h_state']['is_admin'] = false;

// Emit callbacks mark each header once and skip repeats.
call_user_func( $hooks( 'send_headers' )[0]['callback'] );
$after_send = $sent_prop->getValue( $hardening );
$assert( 7 === count( $after_send ) && isset( $after_send['content-security-policy'] ), 'send_headers did not emit the front-end header set.' );
call_user_func( $hooks( 'login_init' )[0]['callback'] );
call_user_func( $hooks( 'admin_init' )[0]['callback'] );
$served = call_user_func( $hooks( 'rest_pre_serve_request' )[0]['callback'], false );
$assert( false === $served, 'rest_pre_serve_request callback did not return $served.' );
$assert( $after_send === $sent_prop->getValue( $hardening ), 'Security headers were prepared more than once in one request.' );

// Report-Only CSP uses its own header name.
$reset( array( 'security_headers' => 1, 'csp_mode' => 'standard', 'csp_report_only' => 1 ) );
$hardening = new ADC_Security_Hardening();
$report_only = $build->invoke( $hardening, true );
$assert( isset( $report_only['Content-Security-Policy-Report-Only'] ) && ! isset( $report_only['Content-Security-Policy'] ), 'Report-Only CSP header name is wrong.' );

// HSTS is absent on HTTP.
$reset( array( 'security_headers' => 1, 'csp_mode' => 'off' ), array( 'ssl' => false ) );
$hardening = new ADC_Security_Hardening();
$http_headers = $build->invoke( $hardening, false );
$assert( ! isset( $http_headers['Strict-Transport-Security'] ), 'HSTS sent without HTTPS.' );
$assert( ! isset( $http_headers['Content-Security-Policy'] ), 'CSP sent with csp_mode off.' );

// ---------------------------------------------------------------------------
// Disable REST API (Public): Store API (when WooCommerce active), CSP report
// endpoint, strict prefix matching, traversal/spoofing rejection, and filter.
// ---------------------------------------------------------------------------

$set_rest_route = static function ( $route ) {
	$wp             = new stdClass();
	$wp->query_vars = array( 'rest_route' => $route );
	$GLOBALS['wp']  = $wp;
};

$reset( array( 'disable_rest_api' => 1 ) );
$hardening = new ADC_Security_Hardening();
$rest_hooks = $hooks( 'rest_authentication_errors' );
$assert( 1 === count( $rest_hooks ), 'rest_authentication_errors filter was not registered.' );
$rest_check = $rest_hooks[0]['callback'];

$is_401 = static function ( $res ) {
	return $res instanceof WP_Error && 'rest_not_logged_in' === $res->code && isset( $res->data['status'] ) && 401 === $res->data['status'];
};

// Without WooCommerce active, /wc/store stays blocked, while the exact CSP report route passes.
$set_rest_route( '/wc/store' );
$assert( $is_401( call_user_func( $rest_check, null ) ), '/wc/store must be blocked when WooCommerce is inactive.' );
$set_rest_route( '/wc/store/v1/cart' );
$assert( $is_401( call_user_func( $rest_check, null ) ), '/wc/store/v1/cart must be blocked when WooCommerce is inactive.' );

$csp_route = '/' . trim( ADC_Security_Csp_Reports::REST_NAMESPACE, '/' ) . '/' . ltrim( ADC_Security_Csp_Reports::REST_ROUTE, '/' );
$set_rest_route( $csp_route );
$assert( null === call_user_func( $rest_check, null ), 'CSP report route must pass through with null result.' );
$set_rest_route( $csp_route . '/' );
$assert( null === call_user_func( $rest_check, null ), 'CSP report route with trailing slash must pass through.' );
$set_rest_route( $csp_route . '/extra' );
$assert( $is_401( call_user_func( $rest_check, null ) ), 'Sub-path under CSP report route must stay blocked.' );
$set_rest_route( $csp_route . '2' );
$assert( $is_401( call_user_func( $rest_check, null ) ), 'Sibling prefix of CSP report route must stay blocked.' );

// Missing $GLOBALS['wp'], non-string rest_route, and REQUEST_URI/$_POST spoofing must stay blocked.
unset( $GLOBALS['wp'] );
$assert( $is_401( call_user_func( $rest_check, null ) ), 'Missing $GLOBALS[wp] must stay blocked.' );

$set_rest_route( array( $csp_route ) );
$assert( $is_401( call_user_func( $rest_check, null ) ), 'Non-string rest_route must stay blocked.' );

$set_rest_route( '/wp/v2/users' );
$_SERVER['REQUEST_URI'] = '/wp-json' . $csp_route;
$_POST['rest_route']    = $csp_route;
$assert( $is_401( call_user_func( $rest_check, null ) ), 'REQUEST_URI and $_POST must never bypass resolved rest_route.' );
unset( $_SERVER['REQUEST_URI'], $_POST['rest_route'] );

// Existing error/result and logged-in users pass through unchanged.
$existing_error = new WP_Error( 'other_error', 'Already failed', array( 'status' => 403 ) );
$set_rest_route( $csp_route );
$assert( $existing_error === call_user_func( $rest_check, $existing_error ), 'Existing WP_Error must be returned unchanged.' );
$set_rest_route( '/wp/v2/users' );
$assert( true === call_user_func( $rest_check, true ), 'Existing truthy auth result must be returned unchanged.' );
$GLOBALS['h_state']['logged_in'] = true;
$assert( null === call_user_func( $rest_check, null ), 'Logged-in users must pass through.' );
$GLOBALS['h_state']['logged_in'] = false;

// Activate WooCommerce and test Store API allowlist and blocked look-alikes.
if ( ! class_exists( 'WooCommerce' ) ) {
	class WooCommerce {}
}

foreach ( array( '/wc/store', '/wc/store/', '/wc/store/v1/cart', '/wc/store/v1/checkout', '/wc/store/v1/batch' ) as $allowed_route ) {
	$set_rest_route( $allowed_route );
	$assert( null === call_user_func( $rest_check, null ), 'Allowed WooCommerce Store API route was blocked: ' . $allowed_route );
}

foreach ( array(
	'/wc/storefront',
	'/wc/storefront/v1/items',
	'/wc/v3/orders',
	'/batch/v1',
	'/wp/v2/users',
	'//wc/store',
	'//wc/store/v1/cart',
	'/wc/store/../wp/v2/users',
	'/wc/store/v1/..',
	'/',
	'',
	'wc/store',
) as $blocked_route ) {
	$set_rest_route( $blocked_route );
	$assert( $is_401( call_user_func( $rest_check, null ) ), 'Disallowed REST route was not blocked: ' . $blocked_route );
}

// Filter adc_security_public_rest_routes: valid prefix allowed with exact-or-slash rule; invalid entries ignored.
$GLOBALS['h_state']['filters']['adc_security_public_rest_routes'] = array(
	static function ( $prefixes ) {
		$prefixes[] = '/contact-form-7/v1';
		$prefixes[] = '';
		$prefixes[] = '/';
		$prefixes[] = '///';
		$prefixes[] = null;
		$prefixes[] = 123;
		$prefixes[] = array( '/wp/v2' );
		$prefixes[] = 'wp/v2';
		$prefixes[] = '//wp/v2';
		$prefixes[] = '/wp/..';
		return $prefixes;
	},
);

foreach ( array( '/contact-form-7/v1', '/contact-form-7/v1/', '/contact-form-7/v1/contact-forms/1/feedback' ) as $allowed_route ) {
	$set_rest_route( $allowed_route );
	$assert( null === call_user_func( $rest_check, null ), 'Filtered public REST route was blocked: ' . $allowed_route );
}

foreach ( array( '/contact-form-7/v10/feedback', '/contact-form-7/v1/../wp/v2/users', '/wp/v2/users', '/wp/v2', '/' ) as $blocked_route ) {
	$set_rest_route( $blocked_route );
	$assert( $is_401( call_user_func( $rest_check, null ) ), 'Route bypassing filter rules was not blocked: ' . $blocked_route );
}

// Non-array filter return fails closed without warning.
$GLOBALS['h_state']['filters']['adc_security_public_rest_routes'] = array(
	static function () {
		return 'not-an-array';
	},
);
$set_rest_route( '/wc/store/v1/cart' );
$assert( $is_401( call_user_func( $rest_check, null ) ), 'Non-array filter return did not fail closed.' );
$GLOBALS['h_state']['filters'] = array();

// ---------------------------------------------------------------------------
// XML-RPC early 403 once XMLRPC_REQUEST is defined.
// ---------------------------------------------------------------------------

define( 'XMLRPC_REQUEST', true );
$blocked = false;
try {
	call_user_func( $blocker['callback'] );
} catch ( ADC_Hardening_Die_Exception $e ) {
	$blocked = ( 403 === $e->status );
}
$assert( $blocked, 'XML-RPC request was not refused with a 403.' );

fwrite( STDOUT, "Hardening tests passed.\n" );
