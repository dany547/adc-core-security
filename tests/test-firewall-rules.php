<?php
/**
 * End-to-end plain-PHP tests for ADC_Security_Firewall_Rules and
 * ADC_Security_Firewall_Admin (no WordPress installation required).
 *
 * Covers:
 * 1. Safe mode: logged-out forged Referer/cookie never trigger or downgrade;
 *    verified logged-in sessions count per user id; expired entries pruned on
 *    save and ignored by Site Health; clear-safe-mode button & handler.
 * 2. Batch rule: POST /wp-json/<other> with $_POST['rest_route']=/batch/v1
 *    (resolved via $request->get_route()) blocked; URL-derived batch blocked;
 *    logged-in rest_do_request() unaffected.
 * 3. pagename: parse_request:0 catches pretty permalinks, processes once.
 * 4. Author rule: logged-out admin-ajax.php / admin-post.php screened; REST
 *    author__in/author__not_in in JSON/body caught; separate query/body/JSON
 *    validation (benign body cannot mask bad query, including batch); valid
 *    int lists and REST "author" allowed.
 * 5. IP reliability: learn only from verified admins, keep IP enforcement
 *    independent of untrusted headers, and never write monitor_since.
 * 6. Probe paths: subdirectory home path stripped; IPv6 /64 bucketing.
 * 7. Comment shortcode escape (GHSA-cr2m-2j4r-3v3x): preprocess_comment
 *    (slashed) and rest_preprocess_comment (raw); 403 / WP_Error 403; logs
 *    only the matched escape, never the comment text.
 * 8. Admin screen bugs: .htaccess option lookup, block_vulnerability_probes
 *    forced-monitor badge, "Off" when firewall is off, allowlist notice text.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

if ( ! defined( 'DAY_IN_SECONDS' ) ) {
	define( 'DAY_IN_SECONDS', 86400 );
}
if ( ! defined( 'HOUR_IN_SECONDS' ) ) {
	define( 'HOUR_IN_SECONDS', 3600 );
}
if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}
if ( ! defined( 'ARRAY_A' ) ) {
	define( 'ARRAY_A', 'ARRAY_A' );
}

// -------------------------------------------------------------------------
// Lightweight WordPress stubs
// -------------------------------------------------------------------------

class ADC_Test_Die_Exception extends RuntimeException {
	public $status;
	public function __construct( $message, $status = 403 ) {
		parent::__construct( $message );
		$this->status = (int) $status;
	}
}

class WP_Query {
	public function is_main_query() {
		return true;
	}
	public function is_search() {
		return true;
	}
	public function get( $key ) {
		return 's' === $key ? 'sample query' : null;
	}
}

class ADC_Test_Redirect_Exception extends RuntimeException {
	public $url;
	public function __construct( $url ) {
		parent::__construct( $url );
		$this->url = (string) $url;
	}
}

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
		public function get_error_code() {
			return $this->code;
		}
		public function get_error_data() {
			return $this->data;
		}
	}
}

if ( ! class_exists( 'WP_REST_Request' ) ) {
	class WP_REST_Request {
		private $route;
		private $query_params;
		private $body_params;
		private $json_params;

		public function __construct( $route = '/', array $query = array(), array $body = array(), array $json = array() ) {
			$this->route        = $route;
			$this->query_params = $query;
			$this->body_params  = $body;
			$this->json_params  = $json;
		}
		public function get_route() {
			return $this->route;
		}
		public function get_query_params() {
			return $this->query_params;
		}
		public function get_body_params() {
			return $this->body_params;
		}
		public function get_json_params() {
			return $this->json_params;
		}
		public function get_params() {
			// Mirrors WP_REST_Request::get_params() precedence where body/JSON overwrite query.
			return array_merge( $this->query_params, $this->body_params, $this->json_params );
		}
		public function get_param( $key ) {
			$params = $this->get_params();
			return array_key_exists( $key, $params ) ? $params[ $key ] : null;
		}
	}
}

if ( ! class_exists( 'ADC_Security_Events' ) ) {
	class ADC_Security_Events {
		const SEVERITY_WARNING  = 2;
		const SEVERITY_CRITICAL = 3;
		public static $logged   = array();

		public static function log( $type, $severity, array $data = array() ) {
			self::$logged[] = array(
				'type'     => $type,
				'severity' => $severity,
				'ip'       => isset( $data['ip'] ) ? $data['ip'] : '',
				'object'   => isset( $data['object'] ) ? $data['object'] : '',
				'context'  => isset( $data['context'] ) ? $data['context'] : array(),
			);
		}
	}
}

if ( ! class_exists( 'ADC_Security_Htaccess' ) ) {
	class ADC_Security_Htaccess {
		public function get_status() {
			return array( 'supported' => true, 'managed' => true );
		}
	}
}

if ( ! class_exists( 'ADC_Security_Stats' ) ) {
	class ADC_Security_Stats {
		public static function get_firewall_stats( $days = 7 ) {
			unset( $days );
			return array( 'rule_blocks' => 0, 'rate_limited' => 0, 'lockout' => 0, 'ip_denied' => 0 );
		}
	}
}

if ( ! class_exists( 'ADC_Security_Help' ) ) {
	class ADC_Security_Help {
		public static function render_button( $topic ) {
			echo '<button type="button" data-help="' . htmlspecialchars( (string) $topic, ENT_QUOTES, 'UTF-8' ) . '">?</button>';
		}
	}
}

if ( ! class_exists( 'ADC_Security_Install' ) ) {
	class ADC_Security_Install {
		public static function events_table() {
			return 'wp_adc_security_events';
		}
	}
}

class ADC_Test_WPDB {
	public function prepare( $query ) {
		return $query;
	}
	public function get_results() {
		return array();
	}
}
$wpdb = new ADC_Test_WPDB();

$adc_state = array(
	'options'         => array(),
	'option_writes'   => 0,
	'transients'      => array(),
	'hooks'           => array(),
	'wp_version'      => '6.9.4',
	'home_url'        => 'https://example.com',
	'is_admin'        => false,
	'is_404'          => false,
	'logged_in'       => false,
	'user_id'         => 0,
	'caps'            => array(),
	'doing_ajax'      => false,
	'doing_cron'      => false,
	'nonce_valid'     => true,
	'settings_errors' => array(),
	'status_headers'  => array(),
);

function adc_test_reset( array $overrides = array() ) {
	global $adc_state, $pagenow;
	$adc_state = array_merge(
		array(
			'options'         => array(
				'adc_security_firewall_db' => 1,
				'adc_security_options'     => array(),
				'adc_security_firewall'    => array(
					'enabled' => 1,
					'mode'    => 'enforce',
					'rules'   => array(),
				),
			),
			'option_writes'   => 0,
			'transients'      => array(),
			'hooks'           => array(),
			'wp_version'      => '6.9.4',
			'home_url'        => 'https://example.com',
			'is_admin'        => false,
			'is_404'          => false,
			'logged_in'       => false,
			'user_id'         => 0,
			'caps'            => array(),
			'doing_ajax'      => false,
			'doing_cron'      => false,
			'nonce_valid'     => true,
			'settings_errors' => array(),
			'status_headers'  => array(),
		),
		$overrides
	);
	ADC_Security_Events::$logged = array();
	$_GET                        = array();
	$_POST                       = array();
	$_COOKIE                     = array();
	$_SERVER                     = array(
		'REMOTE_ADDR' => '8.8.4.4',
		'REQUEST_URI' => '/',
		'SCRIPT_NAME' => '/index.php',
		'PHP_SELF'    => '/index.php',
	);
	$pagenow                     = 'index.php';
}

function get_option( $name, $default = false ) {
	global $adc_state;
	return array_key_exists( $name, $adc_state['options'] ) ? $adc_state['options'][ $name ] : $default;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['adc_state']['option_autoload'][ $name ] = $autoload;
	global $adc_state;
	$adc_state['options'][ $name ] = $value;
	++$adc_state['option_writes'];
	return true;
}
function wp_using_ext_object_cache() {
	return false;
}
function wp_cache_delete( $key, $group ) {}
function wp_cache_get( $key, $group ) {
	return false;
}

function get_transient( $key ) {
	global $adc_state;
	return array_key_exists( $key, $adc_state['transients'] ) ? $adc_state['transients'][ $key ] : false;
}
function set_transient( $key, $value ) {
	global $adc_state;
	$adc_state['transients'][ $key ] = $value;
	return true;
}
function delete_transient( $key ) {
	global $adc_state;
	unset( $adc_state['transients'][ $key ] );
	return true;
}
function add_action( $tag, $callback, $priority = 10, $accepted_args = 1 ) {
	global $adc_state;
	$adc_state['hooks'][] = array( 'tag' => $tag, 'callback' => $callback, 'priority' => $priority, 'args' => $accepted_args );
}
function add_filter( $tag, $callback, $priority = 10, $accepted_args = 1 ) {
	add_action( $tag, $callback, $priority, $accepted_args );
}
function get_bloginfo( $show = '' ) {
	global $adc_state;
	return 'version' === $show ? $adc_state['wp_version'] : '';
}
function home_url( $path = '' ) {
	global $adc_state;
	return $adc_state['home_url'] . $path;
}
function admin_url( $path = '' ) {
	return 'https://example.com/wp-admin/' . ltrim( (string) $path, '/' );
}
function add_query_arg( array $args, $url ) {
	return $url . '?' . http_build_query( $args );
}
function is_admin() {
	global $adc_state;
	return ! empty( $adc_state['is_admin'] );
}
function is_404() {
	global $adc_state;
	return ! empty( $adc_state['is_404'] );
}
function is_user_logged_in() {
	global $adc_state;
	return ! empty( $adc_state['logged_in'] );
}
function get_current_user_id() {
	global $adc_state;
	return (int) $adc_state['user_id'];
}
function current_user_can( $cap ) {
	global $adc_state;
	return ! empty( $adc_state['caps'][ $cap ] );
}
function wp_doing_cron() {
	global $adc_state;
	return ! empty( $adc_state['doing_cron'] );
}
function wp_doing_ajax() {
	global $adc_state;
	return ! empty( $adc_state['doing_ajax'] );
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function wp_unslash( $value ) {
	if ( is_array( $value ) ) {
		return array_map( 'wp_unslash', $value );
	}
	return is_string( $value ) ? stripslashes( $value ) : $value;
}
function wp_slash( $value ) {
	if ( is_array( $value ) ) {
		return array_map( 'wp_slash', $value );
	}
	return is_string( $value ) ? addslashes( $value ) : $value;
}
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( (string) $url, $component );
}
function wp_json_encode( $data ) {
	return json_encode( $data );
}
function wp_date( $format, $timestamp = null ) {
	return gmdate( $format, null === $timestamp ? time() : (int) $timestamp );
}
function current_time( $type ) {
	return 'timestamp' === $type ? time() : gmdate( 'Y-m-d H:i:s' );
}
function status_header( $code ) {
	global $adc_state;
	$adc_state['status_headers'][] = (int) $code;
}
function nocache_headers() {}
function wp_die( $message = '', $title = '', $args = array() ) {
	$status = is_array( $args ) && isset( $args['response'] ) ? (int) $args['response'] : ( is_int( $title ) ? $title : 403 );
	throw new ADC_Test_Die_Exception( (string) $message, $status );
}
function __( $text ) {
	return (string) $text;
}
function esc_html__( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_attr__( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_html_e( $text ) {
	echo htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_attr( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_url( $url ) {
	return htmlspecialchars( (string) $url, ENT_QUOTES, 'UTF-8' );
}
function esc_url_raw( $url ) {
	return (string) $url;
}
function sanitize_key( $key ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
}
function sanitize_text_field( $str ) {
	return trim( (string) $str );
}
function sanitize_html_class( $cls ) {
	return preg_replace( '/[^A-Za-z0-9_-]/', '', (string) $cls );
}
function checked( $checked, $current = true ) {
	if ( (string) $checked === (string) $current ) {
		echo 'checked="checked"';
	}
}
function selected( $selected, $current = true ) {
	if ( (string) $selected === (string) $current ) {
		echo 'selected="selected"';
	}
}
function disabled( $disabled, $current = true ) {
	if ( (string) $disabled === (string) $current ) {
		echo 'disabled="disabled"';
	}
}
function number_format_i18n( $num ) {
	return number_format( (float) $num );
}
function submit_button( $text = 'Save' ) {
	echo '<button type="submit" class="button button-primary">' . esc_html( $text ) . '</button>';
}
function wp_nonce_field( $action, $name ) {
	echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="nonce-' . esc_attr( $action ) . '">';
}
function check_admin_referer( $action, $query_arg = '_wpnonce' ) {
	global $adc_state;
	if ( empty( $adc_state['nonce_valid'] ) ) {
		wp_die( 'Bad nonce for ' . $action . ' (' . $query_arg . ')', 403 );
	}
	return 1;
}
function add_settings_error( $setting, $code, $message, $type = 'error' ) {
	global $adc_state;
	$adc_state['settings_errors'][] = array(
		'setting' => $setting,
		'code'    => $code,
		'message' => $message,
		'type'    => $type,
	);
}
function get_settings_errors() {
	global $adc_state;
	return $adc_state['settings_errors'];
}
function wp_safe_redirect( $location ) {
	throw new ADC_Test_Redirect_Exception( $location );
}

require_once ABSPATH . 'includes/class-adc-security-ip.php';
require_once ABSPATH . 'includes/class-adc-security-rate-limit.php';
require_once ABSPATH . 'includes/class-adc-security-firewall-registry.php';
require_once ABSPATH . 'includes/class-adc-security-firewall-matchers.php';
require_once ABSPATH . 'includes/class-adc-security-firewall-engine.php';
require_once ABSPATH . 'includes/class-adc-security-firewall-rules.php';
require_once ABSPATH . 'includes/class-adc-security-firewall-admin.php';

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

$assert = static function ( $condition, $message ) use ( $fail ) {
	if ( ! $condition ) {
		$fail( $message );
	}
};

// -------------------------------------------------------------------------
// 1. Safe mode: forged Referer/cookie must NOT trigger safe mode or downgrade
// -------------------------------------------------------------------------

adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_PAGE_TEMPLATE => 'on',
);
$_COOKIE['wordpress_logged_in_forged'] = '1';
$_SERVER['HTTP_REFERER']               = 'https://example.com/about/';
$_GET['pagename']                      = 'templates%252E%252E%252Findex';

for ( $i = 1; $i <= 7; $i++ ) {
	$fw = new ADC_Security_Firewall_Rules();
	$fw->register();
	$blocked = false;
	try {
		$fw->guard_page_template_traversal();
	} catch ( ADC_Test_Die_Exception $e ) {
		$blocked = ( 403 === $e->status );
	}
	$assert( $blocked, 'Logged-out request #' . $i . ' with forged Referer/cookie must still be blocked.' );
}
$saved = get_option( ADC_Security_Firewall_Rules::OPTION_NAME );
$assert( empty( $saved['safe_mode'] ), 'Logged-out forged Referer/cookie must never activate safe_mode.' );

// Verified logged-in non-editor user: counted per user id, triggers on 5th block.
adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_AUTHOR => 'on',
);
$adc_state['logged_in'] = true;
$_GET['author__not_in'] = '1';

// 3 blocks from user 42 + 3 blocks from user 43 must NOT trigger safe mode.
foreach ( array( 42, 42, 42, 43, 43, 43 ) as $uid ) {
	$adc_state['user_id'] = $uid;
	$fw                   = new ADC_Security_Firewall_Rules();
	$fw->register();
	$blocked = false;
	try {
		$fw->guard_author_query_injection();
	} catch ( ADC_Test_Die_Exception $e ) {
		$blocked = ( 403 === $e->status );
	}
	$assert( $blocked, 'Block below per-user limit must block (uid ' . $uid . ').' );
}
$saved = get_option( ADC_Security_Firewall_Rules::OPTION_NAME );
$assert( empty( $saved['safe_mode'] ), 'Two users with 3 blocks each must not trigger safe_mode.' );

// 4th block for user 42 still blocks; 5th block triggers safe mode and downgrades.
$adc_state['user_id'] = 42;
$fw                   = new ADC_Security_Firewall_Rules();
$fw->register();
$blocked4 = false;
try {
	$fw->guard_author_query_injection();
} catch ( ADC_Test_Die_Exception $e ) {
	$blocked4 = ( 403 === $e->status );
}
$assert( $blocked4, '4th block for user 42 must still block.' );

$fw = new ADC_Security_Firewall_Rules();
$fw->register();
$blocked5 = false;
try {
	$fw->guard_author_query_injection();
} catch ( ADC_Test_Die_Exception $e ) {
	$blocked5 = true;
}
$assert( ! $blocked5, '5th verified logged-in block for user 42 must switch to safe mode.' );
$saved = get_option( ADC_Security_Firewall_Rules::OPTION_NAME );
$assert(
	isset( $saved['safe_mode'][ ADC_Security_Firewall_Rules::RULE_AUTHOR ] )
	&& $saved['safe_mode'][ ADC_Security_Firewall_Rules::RULE_AUTHOR ] > time(),
	'Safe mode expiry must be recorded for verified logged-in streak.'
);

// Expired safe_mode entries are ignored by Site Health and pruned on save.
adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules']     = array( ADC_Security_Firewall_Rules::RULE_AUTHOR => 'on' );
$adc_state['options']['adc_security_firewall']['safe_mode'] = array(
	ADC_Security_Firewall_Rules::RULE_AUTHOR => time() - 60,
);
$fw     = new ADC_Security_Firewall_Rules();
$health = $fw->site_health_test();
$assert( 'good' === $health['status'], 'Expired safe_mode entry must be ignored by Site Health (got ' . $health['status'] . ').' );

$adc_state['caps']['manage_options'] = true;
$_POST                               = array(
	'enabled' => '1',
	'mode'    => 'enforce',
	'rules'   => array( ADC_Security_Firewall_Rules::RULE_AUTHOR => 'on' ),
);
try {
	ADC_Security_Firewall_Admin::handle_save();
} catch ( ADC_Test_Redirect_Exception $e ) {
	unset( $e );
}
$saved = get_option( ADC_Security_Firewall_Rules::OPTION_NAME );
$assert( array() === $saved['safe_mode'], 'Expired safe_mode entries must be pruned on save.' );

// Active safe_mode entry: Site Health is recommended, button renders, handler clears it.
adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules']     = array( ADC_Security_Firewall_Rules::RULE_AUTHOR => 'on' );
$adc_state['options']['adc_security_firewall']['safe_mode'] = array(
	ADC_Security_Firewall_Rules::RULE_AUTHOR => time() + 3600,
);
$fw     = new ADC_Security_Firewall_Rules();
$health = $fw->site_health_test();
$assert( 'recommended' === $health['status'], 'Active safe_mode entry must make Site Health recommended.' );

ob_start();
ADC_Security_Firewall_Admin::render_tab();
$html = ob_get_clean();
$assert( false !== strpos( $html, 'Turn blocking back on now' ), 'Active safe mode must show "Turn blocking back on now" button.' );
$assert( false !== strpos( $html, 'adc_security_firewall_clear_safe_mode_nonce' ), 'Clear safe mode form must include nonce field.' );

// Handler rejects missing capability.
$adc_state['caps'] = array();
$_POST             = array( 'rule_id' => ADC_Security_Firewall_Rules::RULE_AUTHOR );
$cap_denied        = false;
try {
	ADC_Security_Firewall_Admin::handle_clear_safe_mode();
} catch ( ADC_Test_Die_Exception $e ) {
	$cap_denied = true;
}
$assert( $cap_denied, 'handle_clear_safe_mode() must reject users without manage_options.' );

// Handler clears safe mode with valid nonce + capability.
$adc_state['caps']['manage_options'] = true;
try {
	ADC_Security_Firewall_Admin::handle_clear_safe_mode();
} catch ( ADC_Test_Redirect_Exception $e ) {
	unset( $e );
}
$saved = get_option( ADC_Security_Firewall_Rules::OPTION_NAME );
$assert( empty( $saved['safe_mode'] ), 'handle_clear_safe_mode() must remove safe_mode for the rule.' );

// -------------------------------------------------------------------------
// 2. Batch rule: $_POST['rest_route']=/batch/v1 bypass closed; logged-in unaffected
// -------------------------------------------------------------------------

adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_BATCH => 'on',
);
$_SERVER['REQUEST_URI'] = '/wp-json/wp/v2/posts';
$_POST['rest_route']    = '/batch/v1';

$fw = new ADC_Security_Firewall_Rules();
$fw->register();
$req = new WP_REST_Request( '/batch/v1' );
$res = $fw->guard_rest( null, null, $req );
$assert( $res instanceof WP_Error && 403 === $res->get_error_data()['status'], 'POST /wp-json/<other> with resolved /batch/v1 route must be blocked with 403.' );

// URL-derived batch route must also be flagged.
$_SERVER['REQUEST_URI'] = '/wp-json/BATCH/v1/';
$req2                   = new WP_REST_Request( '/other' );
$res2                   = $fw->guard_rest( null, null, $req2 );
$assert( $res2 instanceof WP_Error && 403 === $res2->get_error_data()['status'], 'URL-derived batch route must also be blocked.' );

// Logged-in internal rest_do_request() to /batch/v1 must stay unaffected.
$adc_state['logged_in'] = true;
$adc_state['user_id']   = 7;
$res3                   = $fw->guard_rest( null, null, $req );
$assert( null === $res3, 'Logged-in internal rest_do_request() to /batch/v1 must stay unaffected.' );

// -------------------------------------------------------------------------
// 3. pagename: pretty permalinks at parse_request:0, screened only once
// -------------------------------------------------------------------------

adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_PAGE_TEMPLATE => 'on',
);
$fw = new ADC_Security_Firewall_Rules();
$fw->register();

$has_parse_request = false;
foreach ( $adc_state['hooks'] as $hook ) {
	if ( 'parse_request' === $hook['tag'] && 0 === $hook['priority'] ) {
		$has_parse_request = true;
	}
}
$assert( $has_parse_request, 'register() must attach parse_request at priority 0 for RULE_PAGE_TEMPLATE.' );

// Pretty permalink: $_GET/$_POST empty, $wp->query_vars['pagename'] holds traversal.
$fw->guard_page_template_traversal(); // init:0 finds nothing.
$wp_obj             = new stdClass();
$wp_obj->query_vars = array( 'pagename' => 'templates%252E%252E%252Findex' );
$blocked_pretty     = false;
try {
	$fw->guard_page_template_traversal_query_var( $wp_obj );
} catch ( ADC_Test_Die_Exception $e ) {
	$blocked_pretty = ( 403 === $e->status );
}
$assert( $blocked_pretty, 'Pretty-permalink pagename traversal at parse_request:0 must be blocked.' );

// Monitor mode: ?pagename=... matched at init:0 must NOT log a second time at parse_request:0.
adc_test_reset();
$adc_state['options']['adc_security_firewall']['mode']  = 'monitor';
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_PAGE_TEMPLATE => 'on',
);
$_GET['pagename']   = 'templates%252E%252E%252Findex';
$wp_obj             = new stdClass();
$wp_obj->query_vars = array( 'pagename' => 'templates%252E%252E%252Findex' );
$fw                 = new ADC_Security_Firewall_Rules();
$fw->register();
$fw->guard_page_template_traversal();
$fw->guard_page_template_traversal_query_var( $wp_obj );
$assert( 1 === count( ADC_Security_Events::$logged ), 'pagename traversal must only be processed/logged once per request (got ' . count( ADC_Security_Events::$logged ) . ').' );

// -------------------------------------------------------------------------
// 4. Author rule: admin-ajax/admin-post unauth, REST JSON/body, separate bags
// -------------------------------------------------------------------------

foreach ( array( 'admin-ajax.php', 'admin-post.php' ) as $endpoint ) {
	adc_test_reset();
	$adc_state['options']['adc_security_firewall']['rules'] = array(
		ADC_Security_Firewall_Rules::RULE_AUTHOR => 'on',
	);
	$adc_state['is_admin']  = true;
	$_SERVER['SCRIPT_NAME'] = '/wp-admin/' . $endpoint;
	$_SERVER['PHP_SELF']    = '/wp-admin/' . $endpoint;
	$_POST['author__not_in'] = "1) OR SLEEP(5)--";

	$fw = new ADC_Security_Firewall_Rules();
	$fw->register();
	$blocked_admin = false;
	try {
		$fw->guard_author_query_injection();
	} catch ( ADC_Test_Die_Exception $e ) {
		$blocked_admin = ( 403 === $e->status );
	}
	$assert( $blocked_admin, 'Logged-out ' . $endpoint . ' with author__not_in must be blocked.' );
}

// Logged-in admin-ajax.php is not blocked by guard_author_query_injection().
adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_AUTHOR => 'on',
);
$adc_state['is_admin']   = true;
$adc_state['logged_in']  = true;
$adc_state['user_id']    = 5;
$_SERVER['SCRIPT_NAME']  = '/wp-admin/admin-ajax.php';
$_POST['author__not_in'] = '1';
$fw                      = new ADC_Security_Firewall_Rules();
$fw->register();
$fw->guard_author_query_injection();
$assert( empty( ADC_Security_Events::$logged ), 'Logged-in admin-ajax.php must not be screened by guard_author_query_injection().' );

// REST author tests: JSON author__not_in, body author__in, query masked by benign body, batch sub-request.
adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_AUTHOR => 'on',
);
$fw = new ADC_Security_Firewall_Rules();
$fw->register();

// JSON body with author__not_in.
$r_json = new WP_REST_Request( '/wp/v2/posts', array(), array(), array( 'author__not_in' => "1) OR 1=1--" ) );
$res    = $fw->guard_rest( null, null, $r_json );
$assert( $res instanceof WP_Error && 403 === $res->get_error_data()['status'], 'REST JSON author__not_in must be blocked.' );

// Form body with author__in.
$r_body = new WP_REST_Request( '/wp/v2/posts', array(), array( 'author__in' => array( '1' ) ), array() );
$res    = $fw->guard_rest( null, null, $r_body );
$assert( $res instanceof WP_Error && 403 === $res->get_error_data()['status'], 'REST form body author__in must be blocked.' );

// Malicious query masked by benign JSON body (author_exclude: null) must STILL be blocked!
$r_masked = new WP_REST_Request(
	'/wp/v2/posts',
	array( 'author_exclude' => '1) OR 1=1--' ),
	array(),
	array( 'author_exclude' => null )
);
$res = $fw->guard_rest( null, null, $r_masked );
$assert( $res instanceof WP_Error && 403 === $res->get_error_data()['status'], 'Benign JSON body must not mask bad query author_exclude.' );

// Malicious query masked by benign form body (author_exclude: "1") must STILL be blocked!
$r_masked2 = new WP_REST_Request(
	'/wp/v2/posts',
	array( 'author_exclude' => '1) OR 1=1--' ),
	array( 'author_exclude' => '1' ),
	array()
);
$res = $fw->guard_rest( null, null, $r_masked2 );
$assert( $res instanceof WP_Error && 403 === $res->get_error_data()['status'], 'Benign form body must not mask bad query author_exclude.' );

// Batch sub-request: bad query masked by benign sub-request body must STILL be blocked!
$r_batch_masked = new WP_REST_Request(
	'/batch/v1',
	array(),
	array(),
	array(
		'requests' => array(
			array(
				'path' => '/wp/v2/posts?author_exclude=1)+OR+1=1--',
				'body' => array( 'author_exclude' => array( 1 ) ),
			),
		),
	)
);
$res = $fw->guard_rest( null, null, $r_batch_masked );
$assert( $res instanceof WP_Error && 403 === $res->get_error_data()['status'], 'Batch sub-request benign body must not mask bad query.' );

// Batch sub-request with author__not_in in body must be blocked!
$r_batch_author_in = new WP_REST_Request(
	'/batch/v1',
	array(),
	array(),
	array(
		'requests' => array(
			array(
				'path' => '/wp/v2/posts',
				'body' => array( 'author__not_in' => '1' ),
			),
		),
	)
);
$res = $fw->guard_rest( null, null, $r_batch_author_in );
$assert( $res instanceof WP_Error && 403 === $res->get_error_data()['status'], 'Batch sub-request body author__not_in must be blocked.' );

// Valid integer lists and REST "author" must NOT be blocked!
$r_valid = new WP_REST_Request(
	'/wp/v2/posts',
	array( 'author' => '3', 'author_exclude' => '1,2,3' ),
	array(),
	array( 'author' => 3, 'author_exclude' => array( 4, 5 ) )
);
$assert( null === $fw->guard_rest( null, null, $r_valid ), 'Valid integer lists and REST "author" must not be blocked.' );

// -------------------------------------------------------------------------
// 5. IP reliability: never persist monitor_since because of ip_unreliable
// -------------------------------------------------------------------------

adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_PROBE  => 'on',
	ADC_Security_Firewall_Rules::RULE_SEARCH => 'on',
);
$_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4'; // Spoofed forwarding header without proxy config.

$fw = new ADC_Security_Firewall_Rules();
$fw->register();
$assert( 0 === $adc_state['option_writes'], 'ip_unreliable must never trigger update_option() for monitor_since (writes=' . $adc_state['option_writes'] . ').' );
$saved = get_option( ADC_Security_Firewall_Rules::OPTION_NAME );
$assert( empty( $saved['monitor_since'] ), 'monitor_since must not be persisted due to ip_unreliable.' );
$eff = ADC_Security_Firewall_Rules::get_effective_status( ADC_Security_Firewall_Rules::RULE_PROBE );
$assert( 'monitor' === $eff['state'], 'Without a stored state, forwarding headers must still downgrade generic rules.' );

$learner = array( 'ADC_Security_Ip', 'learn_proxy_state' );
$admin_hooks = array_filter( $adc_state['hooks'], static function ( $hook ) {
	return 'admin_init' === $hook['tag'];
} );
$assert( in_array( $learner, array_column( $admin_hooks, 'callback' ), true ), 'The proxy learner must run on admin_init.' );
$pagenow = 'index.php';
$adc_state['caps']['manage_options'] = true;
$learner();
$assert( false === get_option( 'adc_security_proxy_state' ), 'An unauthenticated request cannot teach the proxy state.' );
$adc_state['logged_in'] = true;
$adc_state['caps']['manage_options'] = false;
$learner();
$assert( false === get_option( 'adc_security_proxy_state' ), 'A user without manage_options cannot teach the proxy state.' );
$adc_state['caps']['manage_options'] = true;
foreach ( array( 'admin-ajax.php', 'admin-post.php' ) as $endpoint ) {
	$pagenow = $endpoint;
	$learner();
	$assert( false === get_option( 'adc_security_proxy_state' ), 'The proxy learner must ignore ' . $endpoint );
}
$pagenow = 'index.php';
$learner();
$state = get_option( 'adc_security_proxy_state' );
$assert( false === $state['reliable'] && is_int( $state['checked_at'] ) && true === $adc_state['option_autoload']['adc_security_proxy_state'], 'A verified admin must learn and autoload the proxy state.' );
$learner();
$assert( 1 === $adc_state['option_writes'], 'Relearning an unchanged proxy state must not write the option.' );

unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );
$adc_state['logged_in'] = false;
$adc_state['is_404']   = true;
$_SERVER['REQUEST_URI'] = '/.env';
set_transient( ADC_Security_Firewall_Rules::PROBE_TRIP_TRANSIENT . md5( $_SERVER['REMOTE_ADDR'] ), 1 );
$fw = new ADC_Security_Firewall_Rules();
$fw->register();
$fw->guard_probe_paths();
$last_match = end( ADC_Security_Events::$logged );
$assert( 'monitor' === ( $last_match['context']['action'] ?? '' ), 'Stored unreliable state must log but not block even without forwarding headers.' );

$adc_state['logged_in'] = true;
$learner();
$adc_state['logged_in'] = false;
set_transient( 'adc_rl_search_' . md5( $_SERVER['REMOTE_ADDR'] ), array( 'tokens' => 0, 'updated' => microtime( true ) ) );
foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP' ) as $key ) {
	$_SERVER[ $key ] = '1.2.3.4';
	$fw = new ADC_Security_Firewall_Rules();
	$fw->register();
	$blocked = false;
	try {
		$fw->guard_probe_paths();
	} catch ( ADC_Test_Die_Exception $error ) {
		$blocked = 429 === $error->status;
	}
	$assert( $blocked, 'A visitor header must not disable probe blocking after learning: ' . $key );
	$blocked = false;
	try {
		$fw->guard_anonymous_search( new WP_Query() );
	} catch ( ADC_Test_Die_Exception $error ) {
		$blocked = 429 === $error->status;
	}
	$assert( $blocked, 'A visitor header must not disable search limiting after learning: ' . $key );
	unset( $_SERVER[ $key ] );
}

foreach ( array( '', '10.0.0.1', '::ffff:127.0.0.1', '203.0.113.1' ) as $remote ) {
	$_SERVER['REMOTE_ADDR'] = $remote;
	$assert( ! ADC_Security_Ip::is_client_ip_reliable(), 'Stored reliable state cannot override an unusable peer address.' );
}

$_SERVER['REMOTE_ADDR'] = '8.8.4.4';
$_SERVER['HTTP_X_REAL_IP'] = '1.2.3.4';
$adc_state['options']['adc_security_options'] = array( 'trusted_proxy_header' => 'X-Real-IP', 'trusted_proxies' => '10.0.0.0/8' );
$assert( ! ADC_Security_Ip::is_client_ip_reliable(), 'A changed proxy config invalidates the previously learned state.' );
$_SERVER['REMOTE_ADDR'] = '10.0.0.1';
$adc_state['logged_in'] = true;
$learner();
$assert( $state['config'] !== get_option( 'adc_security_proxy_state' )['config'] && ADC_Security_Ip::is_client_ip_reliable(), 'A trusted private proxy may resolve an address and teach the new config.' );
unset( $_SERVER['HTTP_X_REAL_IP'] );
$assert( ! ADC_Security_Ip::is_client_ip_reliable(), 'A trusted proxy without its configured header is still unreliable.' );

// -------------------------------------------------------------------------
// 6. Probe paths: subdirectory install + IPv6 /64 bucketing
// -------------------------------------------------------------------------

adc_test_reset();
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_PROBE => 'on',
);
$adc_state['home_url'] = 'https://example.com/blog';
$adc_state['is_404']   = true;
$_SERVER['REQUEST_URI'] = '/blog/.env';

$fw = new ADC_Security_Firewall_Rules();
$fw->register();

// 8 requests from distinct IPv6 host addresses inside the same /64 must share one bucket and trip!
for ( $i = 1; $i <= 8; $i++ ) {
	$_SERVER['REMOTE_ADDR'] = '2606:4700:abcd:1234::' . $i;
	$fw->guard_probe_paths();
}
// 9th request from yet another address in the same /64 must be blocked with 429!
$_SERVER['REMOTE_ADDR'] = '2606:4700:abcd:1234::999';
$blocked_probe          = false;
try {
	$fw->guard_probe_paths();
} catch ( ADC_Test_Die_Exception $e ) {
	$blocked_probe = ( 429 === $e->status );
}
$assert( $blocked_probe, 'Rotating IPv6 addresses in the same /64 on /blog/.env must trip and block with 429.' );

// -------------------------------------------------------------------------
// 7. New rule: block_comment_shortcode_escape (GHSA-cr2m-2j4r-3v3x)
// -------------------------------------------------------------------------

// Fixed version 7.1.5: hooks must not attach.
adc_test_reset();
$adc_state['wp_version']                                = '7.1.5';
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_COMMENT_SHORTCODE => 'on',
);
$fw = new ADC_Security_Firewall_Rules();
$fw->register();
foreach ( $adc_state['hooks'] as $hook ) {
	$assert( 'preprocess_comment' !== $hook['tag'] && 'rest_preprocess_comment' !== $hook['tag'], 'Shortcode escape hooks must not attach on fixed WP 7.1.5.' );
}

// Affected version 7.1.4: classic preprocess_comment (slashed) and REST rest_preprocess_comment (raw).
adc_test_reset();
$adc_state['wp_version']                                = '7.1.4';
$adc_state['options']['adc_security_firewall']['rules'] = array(
	ADC_Security_Firewall_Rules::RULE_COMMENT_SHORTCODE => 'on',
);
$fw = new ADC_Security_Firewall_Rules();
$fw->register();

$hook_tags = array_column( $adc_state['hooks'], 'tag' );
$assert( in_array( 'preprocess_comment', $hook_tags, true ), 'preprocess_comment must be hooked on WP 7.1.4.' );
$assert( in_array( 'rest_preprocess_comment', $hook_tags, true ), 'rest_preprocess_comment must be hooked on WP 7.1.4.' );

// Classic form (slashed, as passed by wp_new_comment).
$secret_classic = 'PRIVATE_CLASSIC_COMMENT_BODY';
$slashed_data   = wp_slash(
	array(
		'comment_content' => '[caption id="\x3cimg src=x onerror=alert(1)\x3e"]' . $secret_classic . '[/caption]',
	)
);
$blocked_classic = false;
try {
	$fw->guard_comment_shortcode_escape( $slashed_data );
} catch ( ADC_Test_Die_Exception $e ) {
	$blocked_classic = ( 403 === $e->status );
}
$assert( $blocked_classic, 'Slashed classic comment with shortcode hex escape must be blocked with 403.' );
$assert( 1 === count( ADC_Security_Events::$logged ), 'Blocked classic comment must log one event.' );
$log_json = json_encode( ADC_Security_Events::$logged[0] );
$assert( false === strpos( $log_json, $secret_classic ), 'Log must NEVER contain the comment text.' );
$assert( false === strpos( $log_json, 'onerror' ), 'Log must NEVER contain surrounding payload text.' );
$assert( false !== strpos( ADC_Security_Events::$logged[0]['context']['detail'], '\x3c' ), 'Log detail must contain the matched escape.' );
$assert( 'GHSA-cr2m-2j4r-3v3x' === ADC_Security_Events::$logged[0]['context']['cve'], 'Log must record GHSA-cr2m-2j4r-3v3x.' );

// REST API (raw/unslashed, as passed to rest_preprocess_comment).
ADC_Security_Events::$logged = array();
$secret_rest                 = 'PRIVATE_REST_COMMENT_BODY';
$rest_prepared               = array(
	'comment_content' => '[caption id="\074img src=x onerror=alert(1)\076"]' . $secret_rest . '[/caption]',
);
$rest_res = $fw->guard_rest_comment_shortcode_escape( $rest_prepared, new WP_REST_Request( '/wp/v2/comments' ) );
$assert( $rest_res instanceof WP_Error && 403 === $rest_res->get_error_data()['status'], 'REST comment with shortcode octal escape must return 403 WP_Error.' );
$assert( 1 === count( ADC_Security_Events::$logged ), 'Blocked REST comment must log one event.' );
$log_json = json_encode( ADC_Security_Events::$logged[0] );
$assert( false === strpos( $log_json, $secret_rest ), 'REST log must NEVER contain the comment text.' );
$assert( false !== strpos( ADC_Security_Events::$logged[0]['context']['detail'], '\074' ), 'REST log detail must contain the matched escape.' );

// Logged-in user posting the same comment is allowed (requires_unauth = true).
$adc_state['logged_in'] = true;
$adc_state['user_id']   = 9;
$assert( $slashed_data === $fw->guard_comment_shortcode_escape( $slashed_data ), 'Logged-in classic comment must be allowed.' );
$assert( $rest_prepared === $fw->guard_rest_comment_shortcode_escape( $rest_prepared ), 'Logged-in REST comment must be allowed.' );

// Benign comment from logged-out visitor is allowed.
$adc_state['logged_in'] = false;
$adc_state['user_id']   = 0;
$benign                 = array( 'comment_content' => 'Check C:\074\notes and [code]echo "\x3c";[/code]' );
$assert( $benign === $fw->guard_comment_shortcode_escape( wp_slash( $benign ) ) || is_array( $fw->guard_comment_shortcode_escape( wp_slash( $benign ) ) ), 'Benign classic comment must pass.' );
$assert( $benign === $fw->guard_rest_comment_shortcode_escape( $benign ), 'Benign REST comment must pass.' );

// -------------------------------------------------------------------------
// 8. Admin screen bugs
// -------------------------------------------------------------------------

// 8a. At-a-glance .htaccess reads adc_security_options['htaccess_rules'] AND
//     shows Off when firewall is disabled even if per-rule choices are 'on'.
adc_test_reset();
$adc_state['options']['adc_security_options'] = array(
	'htaccess_rules' => array( 'block_sensitive_files' ),
);
$adc_state['options']['adc_security_firewall'] = array(
	'enabled' => 0,
	'mode'    => 'enforce',
	'rules'   => array(
		ADC_Security_Firewall_Rules::RULE_BATCH => 'on',
		ADC_Security_Firewall_Rules::RULE_PROBE => 'on',
	),
);
$_SERVER['HTTP_X_FORWARDED_FOR'] = '1.2.3.4'; // Make IP unreliable for 8b check.

ob_start();
ADC_Security_Firewall_Admin::render_tab();
$admin_html = ob_get_clean();

$assert( false !== strpos( $admin_html, 'Sensitive-file group: On' ), 'At-a-glance .htaccess status must read adc_security_options[htaccess_rules].' );
$assert(
	1 === preg_match( '#Known WordPress vulnerabilities</strong></td>\s*<td[^>]*><span class="adc-fw-badge adc-fw-badge-off">Off</span>#', $admin_html ),
	'Known WordPress vulnerabilities must show Off when firewall is disabled.'
);
$assert(
	1 === preg_match( '#General protection rules</strong></td>\s*<td[^>]*><span class="adc-fw-badge adc-fw-badge-off">Off</span>#', $admin_html ),
	'General protection rules must show Off when firewall is disabled.'
);

// 8b. block_vulnerability_probes is in IP_BASED_RULES and shows forced-monitor badge.
$assert(
	in_array( ADC_Security_Firewall_Rules::RULE_PROBE, ADC_Security_Firewall_Admin::IP_BASED_RULES, true ),
	'IP_BASED_RULES must include block_vulnerability_probes.'
);
$assert(
	2 === substr_count( $admin_html, 'Log only (forced: visitor IP not reliable)' ),
	'Both generic rules (including block_vulnerability_probes) must show the forced-monitor badge when IP is unreliable.'
);

// 8c. Allowlist notice text must not falsely claim matches are still recorded.
adc_test_reset();
$adc_state['caps']['manage_options'] = true;
$_POST                               = array( 'fingerprint' => '0123456789abcdef' );
try {
	ADC_Security_Firewall_Admin::handle_allow();
} catch ( ADC_Test_Redirect_Exception $e ) {
	unset( $e );
}
$assert( ! empty( $adc_state['settings_errors'] ), 'handle_allow() must record a settings notice.' );
$notice_msg = $adc_state['settings_errors'][0]['message'];
$assert( false === strpos( $notice_msg, 'still recorded' ), 'Allowlist notice must not claim matches are still recorded: ' . $notice_msg );

echo 'Firewall rules and admin tests passed.' . PHP_EOL;
