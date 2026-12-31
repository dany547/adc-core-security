<?php
/**
 * Dashboard "Scan now" handler & UI, finding labels, core version notice,
 * help copy, and deactivation cron cleanup tests. Runs in plain PHP without WP.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

class ADC_Scan_Die_Exception extends Exception {
	public $status;

	public function __construct( $message, $status = 500 ) {
		$this->status = (int) $status;
		parent::__construct( (string) $message );
	}
}

class ADC_Scan_Redirect_Exception extends Exception {
	public $location;

	public function __construct( $location ) {
		$this->location = (string) $location;
		parent::__construct( 'Redirect: ' . $location );
	}
}

$GLOBALS['ds_state'] = array(
	'actions'            => array(),
	'deactivation_hooks' => array(),
	'cleared_hooks'      => array(),
	'can_manage'         => true,
	'valid_nonce'        => true,
	'wp_version'         => '6.8.1',
	'integrity_progress' => array(
		'status'     => 'idle',
		'stage'      => 'idle',
		'started_at' => 0,
	),
	'integrity_result'   => array(
		'completed_at'          => 0,
		'core_findings'         => array(),
		'plugin_theme_findings' => array(),
		'upload_findings'       => array(),
		'core_checked'          => true,
		'themes_checked'        => false,
	),
	'vuln_result'        => array(
		'scanned_at' => 0,
		'findings'   => array(),
	),
	'integrity_scans'    => 0,
	'component_scans'    => 0,
	'integrity_cleared'  => 0,
	'vuln_cleared'       => 0,
	'is_multisite'       => false,
	'sites'              => array(),
	'switched_blogs'     => array(),
);

function plugin_dir_path( $file ) {
	return dirname( $file ) . '/';
}
function plugin_dir_url( $file ) {
	return 'https://example.test/wp-content/plugins/adc-security/';
}
function register_deactivation_hook( $file, $callback ) {
	$GLOBALS['ds_state']['deactivation_hooks'][] = array(
		'file'     => $file,
		'callback' => $callback,
	);
}
function wp_clear_scheduled_hook( $hook ) {
	$GLOBALS['ds_state']['cleared_hooks'][] = $hook;
	return 1;
}
function is_multisite() {
	return (bool) $GLOBALS['ds_state']['is_multisite'];
}
function get_sites( $args = array() ) {
	return $GLOBALS['ds_state']['sites'];
}
function switch_to_blog( $blog_id ) {
	$GLOBALS['ds_state']['switched_blogs'][] = (int) $blog_id;
}
function restore_current_blog() {}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['ds_state']['actions'][ $hook ][] = $callback;
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	add_action( $hook, $callback, $priority, $args );
}
function apply_filters( $hook, $value ) {
	return $value;
}
function current_user_can( $cap ) {
	return 'manage_options' === $cap && ! empty( $GLOBALS['ds_state']['can_manage'] );
}
function check_admin_referer( $action, $query_arg = '_wpnonce' ) {
	if ( ! $GLOBALS['ds_state']['valid_nonce'] ) {
		throw new ADC_Scan_Die_Exception( 'Bad nonce', 403 );
	}
	if ( 'adc_security_scan_now' !== $action || 'adc_security_scan_nonce' !== $query_arg ) {
		throw new ADC_Scan_Die_Exception( 'Unexpected nonce action/field', 403 );
	}
	return 1;
}
function wp_nonce_field( $action = -1, $name = '_wpnonce', $referer = true, $display = true ) {
	$field = '<input type="hidden" name="' . esc_attr( $name ) . '" value="nonce-' . esc_attr( $action ) . '" />';
	if ( $display ) {
		echo $field;
	}
	return $field;
}
function wp_die( $message = '', $title = '', $args = array() ) {
	$status = is_int( $title ) ? $title : ( isset( $args['response'] ) ? (int) $args['response'] : 500 );
	throw new ADC_Scan_Die_Exception( (string) $message, $status );
}
function wp_safe_redirect( $location, $status = 302 ) {
	throw new ADC_Scan_Redirect_Exception( $location );
}
function admin_url( $path = '' ) {
	return 'https://example.test/wp-admin/' . ltrim( $path, '/' );
}
function add_query_arg( $args, $url ) {
	return $url . '?' . http_build_query( $args );
}
function sanitize_key( $key ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
}
function wp_unslash( $value ) {
	return $value;
}
function get_bloginfo( $show = '' ) {
	return $GLOBALS['ds_state']['wp_version'];
}
function is_ssl() {
	return true;
}
function __( $text, $domain = null ) {
	return $text;
}
function esc_html__( $text, $domain = null ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_html_e( $text, $domain = null ) {
	echo htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_attr__( $text, $domain = null ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_attr( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function esc_url( $url ) {
	return $url;
}
function _n( $single, $plural, $number, $domain = null ) {
	return 1 === (int) $number ? $single : $plural;
}
function human_time_diff( $from, $to = null ) {
	$diff = abs( ( null === $to ? time() : (int) $to ) - (int) $from );
	if ( $diff < 3600 ) {
		return max( 1, (int) round( $diff / 60 ) ) . ' mins';
	}
	return max( 1, (int) round( $diff / 3600 ) ) . ' hours';
}

// Stub adc_security() before loading adc-security.php so Core is not instantiated
// and module classes remain unloaded for the first deactivation check.
function adc_security() {
	return null;
}

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

$assert = static function ( $condition, $message ) use ( $fail ) {
	if ( ! $condition ) {
		$fail( $message );
	}
};

// ---------------------------------------------------------------------------
// 1. Deactivation hook in adc-security.php (classes unloaded first, then loaded)
// ---------------------------------------------------------------------------

require_once ABSPATH . 'adc-security.php';

$assert( 1 === count( $GLOBALS['ds_state']['deactivation_hooks'] ), 'register_deactivation_hook was not called.' );
$deact = $GLOBALS['ds_state']['deactivation_hooks'][0];
$assert( realpath( ABSPATH . 'adc-security.php' ) === realpath( $deact['file'] ), 'Deactivation hook registered for wrong file.' );
$assert( is_callable( $deact['callback'] ), 'Deactivation callback is not callable.' );
$assert( ! class_exists( 'ADC_Security_Integrity' ) && ! class_exists( 'ADC_Security_Vulnerabilities' ), 'Module classes should not be loaded yet.' );

call_user_func( $deact['callback'] );

$expected_hooks = array(
	'adc_security_prune_events',
	'adc_security_integrity_scan',
	'adc_security_integrity_tick',
	'adc_security_integrity_after_update',
	'adc_security_vuln_scan',
	'adc_security_vuln_scan_now',
);
foreach ( $expected_hooks as $hook ) {
	$assert( in_array( $hook, $GLOBALS['ds_state']['cleared_hooks'], true ), 'Deactivation did not clear cron hook when classes unloaded: ' . $hook );
}

// ---------------------------------------------------------------------------
// 2. Stub module classes (defined at runtime so section 1 ran with them unloaded)
// ---------------------------------------------------------------------------

if ( ! class_exists( 'ADC_Security_Integrity' ) ) {
	class ADC_Security_Htaccess {}
	class ADC_Security_Keys {}
	class ADC_Security_Csp_Admin {}
	class ADC_Security_Logger {
		public static function get_logs() {
			return array();
		}
	}
	class ADC_Security_Php_Status {
		const STATE_EOL      = 'eol';
		const STATE_OUTDATED = 'outdated';
		const CVES           = 'CVE-2026-109618';
		public static function assess( $v ) {
			return array( 'state' => 'ok', 'fixed' => '8.3' );
		}
		public static function needs_upgrade( $v ) {
			return false;
		}
		public static function enabled_command_functions( $list ) {
			return array();
		}
		public static function ini_is_on( $v ) {
			return false;
		}
	}
	class ADC_Security_Integrity {
		public static function get_last_result() {
			return $GLOBALS['ds_state']['integrity_result'];
		}
		public static function get_progress() {
			return $GLOBALS['ds_state']['integrity_progress'];
		}
		public static function request_scan() {
			++$GLOBALS['ds_state']['integrity_scans'];
		}
		public static function clear_schedules() {
			++$GLOBALS['ds_state']['integrity_cleared'];
		}
		public static function count_findings( array $result ) {
			$count = 0;
			foreach ( array( 'core_findings', 'plugin_theme_findings', 'upload_findings' ) as $key ) {
				$count += isset( $result[ $key ] ) ? count( $result[ $key ] ) : 0;
			}
			return $count;
		}
	}
	class ADC_Security_Vulnerabilities {
		public static function get_last_result() {
			return $GLOBALS['ds_state']['vuln_result'];
		}
		public static function request_scan() {
			++$GLOBALS['ds_state']['component_scans'];
		}
		public static function clear_schedules() {
			++$GLOBALS['ds_state']['vuln_cleared'];
		}
	}
}

// Re-run deactivation with module classes loaded to confirm clear_schedules() is called too.
$GLOBALS['ds_state']['cleared_hooks'] = array();
call_user_func( $deact['callback'] );
$assert( 1 === $GLOBALS['ds_state']['integrity_cleared'], 'Deactivation did not call ADC_Security_Integrity::clear_schedules().' );
$assert( 1 === $GLOBALS['ds_state']['vuln_cleared'], 'Deactivation did not call ADC_Security_Vulnerabilities::clear_schedules().' );

require_once ABSPATH . 'includes/class-adc-security-help.php';
require_once ABSPATH . 'includes/class-adc-security-settings.php';
require_once ABSPATH . 'includes/class-adc-security-dashboard.php';

// ---------------------------------------------------------------------------
// 3. admin-post handler registration and security checks
// ---------------------------------------------------------------------------

$settings = new ADC_Security_Settings( new ADC_Security_Htaccess(), new ADC_Security_Keys() );
$assert(
	! empty( $GLOBALS['ds_state']['actions']['admin_post_adc_security_scan_now'] ),
	'admin_post_adc_security_scan_now action was not registered in ADC_Security_Settings.'
);
$handler = $GLOBALS['ds_state']['actions']['admin_post_adc_security_scan_now'][0];

// Capability check.
$GLOBALS['ds_state']['can_manage'] = false;
$_SERVER['REQUEST_METHOD']         = 'POST';
$_POST                             = array( 'scan' => 'integrity' );
$died_403                          = false;
try {
	call_user_func( $handler );
} catch ( ADC_Scan_Die_Exception $e ) {
	$died_403 = ( 403 === $e->status );
}
$assert( $died_403 && 0 === $GLOBALS['ds_state']['integrity_scans'], 'Unauthorized user was not blocked with 403.' );
$GLOBALS['ds_state']['can_manage'] = true;

// Nonce check.
$GLOBALS['ds_state']['valid_nonce'] = false;
$died_nonce                         = false;
try {
	call_user_func( $handler );
} catch ( ADC_Scan_Die_Exception $e ) {
	$died_nonce = true;
}
$assert( $died_nonce && 0 === $GLOBALS['ds_state']['integrity_scans'], 'Invalid nonce was not rejected.' );
$GLOBALS['ds_state']['valid_nonce'] = true;

// GET method rejected.
$_SERVER['REQUEST_METHOD'] = 'GET';
$died_405                  = false;
try {
	call_user_func( $handler );
} catch ( ADC_Scan_Die_Exception $e ) {
	$died_405 = ( 405 === $e->status );
}
$assert( $died_405 && 0 === $GLOBALS['ds_state']['integrity_scans'], 'GET request was not rejected with 405.' );

// Valid POST scan=integrity.
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST                     = array( 'scan' => 'integrity' );
$redirect_url              = '';
try {
	call_user_func( $handler );
} catch ( ADC_Scan_Redirect_Exception $e ) {
	$redirect_url = $e->location;
}
$assert( 1 === $GLOBALS['ds_state']['integrity_scans'], 'integrity scan was not requested.' );
$assert( 0 === $GLOBALS['ds_state']['component_scans'], 'component scan was unexpectedly requested.' );
$assert( false !== strpos( $redirect_url, 'adc_scan_notice=integrity' ), 'Integrity redirect missing notice param: ' . $redirect_url );

// Valid POST scan=components.
$_POST        = array( 'scan' => 'components' );
$redirect_url = '';
try {
	call_user_func( $handler );
} catch ( ADC_Scan_Redirect_Exception $e ) {
	$redirect_url = $e->location;
}
$assert( 1 === $GLOBALS['ds_state']['component_scans'], 'component scan was not requested.' );
$assert( false !== strpos( $redirect_url, 'adc_scan_notice=components' ), 'Component redirect missing notice param: ' . $redirect_url );

// Unknown scan value runs nothing and emits no notice param.
$_POST        = array( 'scan' => 'unknown' );
$redirect_url = '';
try {
	call_user_func( $handler );
} catch ( ADC_Scan_Redirect_Exception $e ) {
	$redirect_url = $e->location;
}
$assert( 1 === $GLOBALS['ds_state']['integrity_scans'] && 1 === $GLOBALS['ds_state']['component_scans'], 'Unknown scan value triggered a scan.' );
$assert( false === strpos( $redirect_url, 'adc_scan_notice=' ), 'Unknown scan value added a notice param.' );

// ---------------------------------------------------------------------------
// 4. Dashboard System & Integrity card: buttons, running progress, labels, version
// ---------------------------------------------------------------------------

$dashboard   = new ADC_Security_Dashboard( new ADC_Security_Htaccess(), new ADC_Security_Keys() );
$render_card = new ReflectionMethod( 'ADC_Security_Dashboard', 'render_system_card' );
if ( PHP_VERSION_ID < 80100 ) {
	$render_card->setAccessible( true );
}

$render = static function () use ( $dashboard, $render_card ) {
	ob_start();
	$render_card->invoke( $dashboard, array( 'managed' => true, 'drift' => false ), array( 'has_backup' => false ) );
	return ob_get_clean();
};

// Idle state: both Scan now buttons present, matching core_version gives no mismatch warning.
$_GET                                   = array( 'adc_scan_notice' => 'integrity' );
$GLOBALS['ds_state']['integrity_result'] = array(
	'completed_at'          => time() - 7200,
	'core_version'          => '6.8.1',
	'core_findings'         => array(),
	'plugin_theme_findings' => array(),
	'upload_findings'       => array(),
	'core_checked'          => true,
	'themes_checked'        => false,
);
$GLOBALS['ds_state']['vuln_result'] = array(
	'scanned_at' => time() - 120,
	'findings'   => array(
		array( 'component' => 'WordPress 6.8.1', 'type' => 'core', 'active' => true, 'issue' => 'vulnerable', 'detail' => 'CVE-2026-1000' ),
		array( 'component' => 'Active Plugin', 'type' => 'plugin', 'active' => true, 'issue' => 'vulnerable', 'detail' => 'CVE-2026-1001' ),
		array( 'component' => 'Dormant Plugin', 'type' => 'plugin', 'active' => false, 'issue' => 'vulnerable', 'detail' => 'CVE-2026-1002' ),
		array( 'component' => 'Active Theme', 'type' => 'theme', 'active' => true, 'issue' => 'vulnerable', 'detail' => 'CVE-2026-1003' ),
		array( 'component' => 'Unused Theme', 'type' => 'theme', 'active' => false, 'issue' => 'vulnerable', 'detail' => 'CVE-2026-1004' ),
	),
);

$html = $render();
$assert( false !== strpos( $html, 'File integrity scan requested.' ), 'Integrity notice was not rendered.' );
$assert( false !== strpos( $html, 'name="action" value="adc_security_scan_now"' ), 'Scan now action missing.' );
$assert( false !== strpos( $html, 'name="scan" value="integrity"' ), 'Integrity Scan now button missing when idle.' );
$assert( false !== strpos( $html, 'name="scan" value="components"' ), 'Component Scan now button missing.' );
$assert( false !== strpos( $html, 'name="adc_security_scan_nonce"' ), 'Scan now nonce field missing.' );
$assert( false === strpos( $html, 'a new scan is due' ), 'Stale version warning shown when core_version matches.' );
$assert( 1 === preg_match( '/5 components flagged.{0,200}?2 mins/s', $html ), 'The component scan must show when it last ran.' );
$assert( false !== strpos( $html, '<strong>Dormant Plugin</strong>' ) && false !== strpos( $html, '(inactive)' ), 'Inactive plugin missing (inactive) label.' );
$assert( false !== strpos( $html, '<strong>Active Theme</strong>' ) && false !== strpos( $html, '(theme)' ), 'Active theme missing (theme) label.' );
$assert( false !== strpos( $html, '<strong>Unused Theme</strong>' ) && false !== strpos( $html, '(theme, inactive)' ), 'Inactive theme missing (theme, inactive) label.' );
$assert( false === strpos( $html, '<strong>Active Plugin</strong> <span class="description">' ), 'Active plugin should not show theme/inactive tag.' );

// Running integrity scan + outdated core_version: integrity button replaced with progress message.
$_GET                                     = array( 'adc_scan_notice' => 'components' );
$GLOBALS['ds_state']['integrity_progress'] = array(
	'status'     => 'running',
	'stage'      => 'plugins',
	'started_at' => time() - 300,
);
$GLOBALS['ds_state']['integrity_result']['core_version'] = '6.7.2';

$html = $render();
$assert( false !== strpos( $html, 'Component health scan requested.' ), 'Component notice was not rendered.' );
$assert( false === strpos( $html, 'name="scan" value="integrity"' ), 'Integrity Scan now button must be hidden while running.' );
$assert( false !== strpos( $html, 'name="scan" value="components"' ), 'Component Scan now button should remain visible.' );
$assert(
	false !== strpos( $html, 'Scan in progress, started 5 mins ago. It runs in the background and can take about half an hour; you can leave this page.' ),
	'Running progress message missing or wrong: ' . $html
);
$assert(
	false !== strpos( $html, 'This result is from WordPress 6.7.2; a new scan is due.' ),
	'Outdated core_version notice missing.'
);

// ---------------------------------------------------------------------------
// 5. Help text checks (REST API, vulnerability feed, HSTS)
// ---------------------------------------------------------------------------

$topics = ADC_Security_Help::topics();
$assert(
	false !== strpos( $topics['disable_rest_api']['what'], 'WooCommerce' )
	&& false !== strpos( $topics['disable_rest_api']['what'], 'CSP' )
	&& false !== strpos( $topics['disable_rest_api']['dev'], 'adc_security_public_rest_routes' ),
	'REST API help text is missing required details.'
);
$assert(
	false !== strpos( $topics['vulnerability_feed_enabled']['what'], 'all installed plugins and themes' )
	&& false !== strpos( $topics['vulnerability_feed_enabled']['what'], 'slugs' )
	&& false !== strpos( $topics['vulnerability_feed_enabled']['what'], 'WordPress version' )
	&& false !== strpos( $topics['vulnerability_feed_enabled']['what'], 'once for each new problem' ),
	'Vulnerability feed help text is missing required details.'
);
$assert(
	false !== strpos( $topics['hsts']['risk'], 'If the header appears twice, the server already sends it; turn it off here or there.' ),
	'HSTS help text is missing duplicate-header sentence.'
);

fwrite( STDOUT, "Dashboard scan and deactivation tests passed.\n" );
