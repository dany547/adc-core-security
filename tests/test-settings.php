<?php
/**
 * Lightweight settings, CSV export, CSP option shape and audit-log timezone
 * tests that do not require a WordPress installation.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'ARRAY_A', 'ARRAY_A' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'DAY_IN_SECONDS', 86400 );

if ( ! function_exists( 'mb_substr' ) ) {
	function mb_substr( $string, $start, $length = null ) {
		return null === $length ? substr( $string, $start ) : substr( $string, $start, $length );
	}
}

function wp_unslash( $value ) {
	return $value;
}

function sanitize_key( $key ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
}

function sanitize_text_field( $value ) {
	return trim( (string) $value );
}

function sanitize_title( $title ) {
	$title = strtolower( trim( (string) $title ) );
	$title = preg_replace( '/[^a-z0-9\-_]+/', '-', $title );
	return trim( $title, '-' );
}

function absint( $value ) {
	return abs( (int) $value );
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

function _n( $single, $plural, $number, $domain = null ) {
	return 1 === (int) $number ? $single : $plural;
}

function human_time_diff( $from, $to = null ) {
	return '1 hour';
}

function get_bloginfo( $show = '' ) {
	return '6.0';
}

function is_ssl() {
	return true;
}

function admin_url( $path = '' ) {
	return 'http://example.test/wp-admin/' . ltrim( $path, '/' );
}

function add_query_arg( $args, $url ) {
	return $url . '?' . http_build_query( $args );
}

function esc_url( $url ) {
	return $url;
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

function wp_nonce_field( $action = -1, $name = '_wpnonce', $referer = true, $display = true ) {
	$field = '<input type="hidden" name="' . esc_attr( $name ) . '" value="nonce-' . esc_attr( $action ) . '" />';
	if ( $display ) {
		echo $field;
	}
	return $field;
}

function wp_kses_post( $text ) {
	return $text;
}

function wp_json_encode( $value ) {
	return json_encode( $value );
}

function apply_filters( $hook, $value ) {
	return $value;
}

function wp_date( $format, $timestamp ) {
	// Deliberately non-UTC (+2h) so UTC/local mistakes are visible in assertions.
	return gmdate( $format, (int) $timestamp + 7200 );
}

function current_time( $type, $gmt = false ) {
	return '2024-01-01 00:00:00';
}

$test_options      = array();
$test_transients   = array();
$test_settings_errors = array();
$test_pages        = array();
$test_actor_id     = 0;
$test_role_names   = array(
	'administrator' => 'Administrator',
	'editor'        => 'Editor',
);

function get_option( $key, $default = false ) {
	global $test_options;
	return array_key_exists( $key, $test_options ) ? $test_options[ $key ] : $default;
}

function update_option( $key, $value, $autoload = null ) {
	global $test_options;
	$test_options[ $key ] = $value;
	return true;
}

function delete_option( $key ) {
	global $test_options;
	unset( $test_options[ $key ] );
	return true;
}

function set_transient( $key, $value, $expiration = 0 ) {
	global $test_transients;
	$test_transients[ $key ] = $value;
	return true;
}

function add_settings_error( $setting, $code, $message, $type = 'error' ) {
	global $test_settings_errors;
	$test_settings_errors[] = array(
		'setting' => $setting,
		'code'    => $code,
		'message' => $message,
		'type'    => $type,
	);
}

function get_page_by_path( $path ) {
	global $test_pages;
	return isset( $test_pages[ $path ] ) ? (object) array( 'post_name' => $path ) : null;
}

function get_current_user_id() {
	global $test_actor_id;
	return $test_actor_id;
}

function wp_roles() {
	return new Test_Roles();
}

class Test_Roles {
	public function get_names() {
		global $test_role_names;
		return $test_role_names;
	}
}

class ADC_Security_Install {
	public static function events_table() {
		return 'wp_adc_security_events';
	}
}

class ADC_Security_Logger {
	public static function get_logs() {
		global $test_logs;
		return $test_logs;
	}
}

class ADC_Security_Php_Status {
	const STATE_EOL = 'eol';
	const STATE_OUTDATED = 'outdated';
	const CVES = 'CVE-2026-109618';
	public static function assess( $version ) {
		return array( 'state' => 'ok', 'fixed' => '8.2' );
	}
	public static function needs_upgrade( $version ) {
		return false;
	}
	public static function enabled_command_functions( $list ) {
		return array();
	}
	public static function ini_is_on( $value ) {
		return false;
	}
}

class ADC_Security_Help {
	public static function button( $topic ) {
		return '';
	}
	public static function render_button( $topic ) {
	}
}

class ADC_Security_Integrity {
	public static function get_last_result() {
		global $test_integrity_result;
		return $test_integrity_result;
	}
	public static function get_scan_state() {
		global $test_integrity_state;
		return $test_integrity_state;
	}
	public static function count_findings( array $result ) {
		if ( isset( $result['total_count'] ) ) {
			return (int) $result['total_count'];
		}
		$count = 0;
		foreach ( array( 'core_findings', 'plugin_theme_findings', 'upload_findings' ) as $key ) {
			$count += isset( $result[ $key ] ) ? count( $result[ $key ] ) : 0;
		}
		return $count;
	}
}

class ADC_Security_Vulnerabilities {
	public static function get_last_result() {
		global $test_vulns_result;
		return $test_vulns_result;
	}
}

class Test_WPDB {
	public $inserts  = array();
	public $prepared = array();
	public $queries  = array();

	public function insert( $table, $data, $format = null ) {
		$this->inserts[] = array( 'table' => $table, 'data' => $data );
		return 1;
	}

	public function prepare( $query, ...$args ) {
		$this->prepared[] = array( 'query' => $query, 'args' => $args );
		return $query;
	}

	public function query( $sql ) {
		$this->queries[] = $sql;
		return 1;
	}

	public function get_var( $sql ) {
		$this->queries[] = $sql;
		return 0;
	}

	public function get_results( $sql, $output = null ) {
		$this->queries[] = $sql;
		return array();
	}
}

require_once ABSPATH . 'includes/class-adc-security-ip.php';
require_once ABSPATH . 'includes/class-adc-security-htaccess.php';
require_once ABSPATH . 'includes/class-adc-security-csp.php';
require_once ABSPATH . 'includes/class-adc-security-csp-admin.php';
require_once ABSPATH . 'includes/class-adc-security-hardening.php';
require_once ABSPATH . 'includes/class-adc-security-woo-rules.php';
require_once ABSPATH . 'includes/class-adc-security-settings.php';
require_once ABSPATH . 'includes/class-adc-security-events.php';
require_once ABSPATH . 'includes/class-adc-security-stats.php';
require_once ABSPATH . 'includes/class-adc-security-dashboard.php';

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

$settings = ( new ReflectionClass( 'ADC_Security_Settings' ) )->newInstanceWithoutConstructor();

$reset_state = static function ( array $stored = array() ) use ( &$test_options, &$test_transients, &$test_settings_errors ) {
	$test_options         = array( ADC_Security_Settings::OPTION_NAME => $stored );
	$test_transients      = array();
	$test_settings_errors = array();
};

// --- CSV cell neutralisation ------------------------------------------------

$csv_cases = array(
	'=SUM(A1)'        => "'=SUM(A1)",
	'+1+1'            => "'+1+1",
	'-1'              => "'-1",
	'@cmd'            => "'@cmd",
	'  =1+1'          => "'  =1+1",
	"\t=1+1"          => "'\t=1+1",
	"\r=1+1"          => "'\r=1+1",
	"  \tplain"       => "'  \tplain",
	'normal value'    => 'normal value',
	'alice@example.com' => 'alice@example.com',
	''                => '',
);
foreach ( $csv_cases as $input => $expected ) {
	$actual = ADC_Security_Settings::csv_cell( $input );
	if ( $actual !== $expected ) {
		$fail( 'csv_cell() returned ' . var_export( $actual, true ) . ' for ' . var_export( $input, true ) . '.' );
	}
}

// --- CSP option shape: list input, string input, idempotency ----------------

$reset_state();
$result = $settings->sanitize_settings(
	array(
		'csp_extra_sources' => array(
			'script-src' => array( 'https://cdn.example.com', 'not valid;', 'https://cdn.example.com' ),
			'img-src'    => array(),
		),
	)
);
$expected = array( 'script-src' => array( 'https://cdn.example.com' ), 'img-src' => array() );
if ( ! isset( $result['csp_extra_sources'] ) || $result['csp_extra_sources'] !== $expected ) {
	$fail( 'A list of CSP sources was not preserved and sanitised item by item: ' . var_export( isset( $result['csp_extra_sources'] ) ? $result['csp_extra_sources'] : null, true ) );
}

$reset_state();
$result = $settings->sanitize_settings(
	array(
		'csp_extra_sources' => array(
			'script-src' => "https://a.example, bad item, https://b.example\nhttps://a.example",
		),
	)
);
if ( $result['csp_extra_sources'] !== array( 'script-src' => array( 'https://a.example', 'https://b.example' ) ) ) {
	$fail( 'A textarea CSP source string was not sanitised into its directive list: ' . var_export( $result['csp_extra_sources'], true ) );
}

$reset_state();
$result = $settings->sanitize_settings(
	array(
		'csp_removed_defaults' => array( 'img-src' => array( 'data:', 'not-a-default' ) ),
	)
);
if ( $result['csp_removed_defaults'] !== array( 'img-src' => array( 'data:' ) ) ) {
	$fail( 'csp_removed_defaults did not keep only real defaults: ' . var_export( $result['csp_removed_defaults'], true ) );
}

$stored = array(
	'custom_login_slug'                => 'secret-login',
	'brute_force_protection'           => 1,
	'bf_max_attempts'                  => 5,
	'bf_lockout_duration'              => 60,
	'login_notification'               => 1,
	'login_success_notification'       => 1,
	'ip_allowlist'                     => '',
	'ip_denylist'                      => '',
	'rate_limiting_enabled'            => 1,
	'trusted_proxy_header'             => '',
	'trusted_proxies'                  => '',
	'admin_session_expiration_enabled' => 0,
	'admin_session_expiration_days'    => 7,
	'captcha_type'                     => 'turnstile',
	'turnstile_site_key'               => 'site-key',
	'turnstile_secret_key'             => 'secret-key',
	'shapes_ttl'                       => 40,
	'shapes_idle_cycles'               => 3,
	'shapes_rate_per_min'              => 10,
	'shapes_fallback_enabled'          => 0,
	'shapes_fallback_rate'             => 5,
	'login_honeypot'                   => 1,
	'hide_wp_version'                  => 0,
	'disable_xmlrpc'                   => 0,
	'disable_file_editor'              => 0,
	'htaccess_rules'                   => array_slice( ADC_Security_Htaccess::get_rule_keys(), 0, 2 ),
	'disable_rest_api'                 => 0,
	'vulnerability_feed_enabled'       => 0,
	'security_headers'                 => 1,
	'csp_mode'                         => 'standard',
	'csp_dynamic_scripts_compatibility' => 0,
	'csp_extra_sources'                => array(
		'script-src' => array( 'https://cdn.example.com' ),
		'img-src'    => array(),
	),
	'csp_removed_defaults'             => array( 'img-src' => array( 'data:' ) ),
	'security_headers_csp'             => '',
	'csp_report_only'                  => 0,
	'referrer_policy_value'            => 'strict-origin-when-cross-origin',
	'permissions_policy_mode'          => 'standard',
	'permissions_policy_custom'        => '',
	'hsts_max_age'                     => 31536000,
	'hsts_include_subdomains'          => 1,
	'hsts_preload'                     => 0,
	'prevent_user_enumeration'         => 0,
	'disable_pingbacks'                => 0,
	'disable_script_concat'            => 0,
	'alert_admin_username'             => 1,
	'auto_update_plugins'              => 'default',
	'auto_update_themes'               => 'default',
	'auto_update_core'                 => 'minor',
	'2fa_required_roles'               => array( 'administrator' ),
	'2fa_grace_days'                   => 7,
	'2fa_disable_application_passwords' => 0,
	'password_min_length'              => 12,
	'password_block_common'            => 1,
	'password_check_hibp'              => 0,
	'woo_checkout_protection'          => 1,
	'woo_monitor_mode'                 => 1,
	'woo_checkout_honeypot'            => 1,
	'woo_checkout_min_seconds'         => 3,
	'woo_checkout_referrer_check'      => 'off',
	'woo_checkout_rate_limit'          => 30,
	'woo_cart_write_limit'             => 60,
	'woo_order_window_minutes'         => 60,
	'woo_order_ip_limit'               => 10,
	'woo_order_email_limit'            => 20,
	'woo_order_phone_limit'            => 5,
	'woo_order_address_limit'          => 5,
	'woo_failed_order_limit'           => 5,
	'woo_checkout_turnstile'           => 0,
	'woo_registration_protection'      => 1,
	'woo_registration_honeypot'        => 1,
	'woo_registration_rate_limit'      => 10,
	'woo_registration_disable_checkout_accounts' => 0,
	'woo_registration_disable_myaccount_form'    => 0,
	'woo_registration_protect_wp_form' => 1,
	'woo_block_disposable_emails'      => 1,
	'woo_blocked_email_domains'        => "evil.test\nexample.org",
	'csp_presets'                      => array(),
	'security_header_toggles'          => array_values( array_diff( array_keys( ADC_Security_Hardening::get_security_header_definitions() ), array( 'csp' ) ) ),
	'virtual_patch_rules'              => array(),
	'virtual_patch_monitor'            => 0,
);

$reset_state( $stored );
$again = $settings->sanitize_settings( $stored );
if ( $again !== $stored ) {
	$fail( 'sanitize_settings() is not idempotent: ' . var_export( $again, true ) );
}

// --- custom_login_slug validation and rewrite flush ------------------------

$reset_state( array( 'custom_login_slug' => 'secret-login' ) );
$test_pages = array( 'about' => true );
foreach ( ADC_Security_Settings::RESERVED_LOGIN_SLUGS as $reserved ) {
	$reset_state( array( 'custom_login_slug' => 'secret-login' ) );
	$result = $settings->sanitize_settings( array( 'custom_login_slug' => $reserved ) );
	if ( 'secret-login' !== $result['custom_login_slug'] ) {
		$fail( 'Reserved login slug was accepted: ' . $reserved );
	}
	if ( 1 !== count( $test_settings_errors ) || 'error' !== $test_settings_errors[0]['type'] ) {
		$fail( 'Reserved login slug did not add a settings error: ' . $reserved );
	}
}

$reset_state( array( 'custom_login_slug' => 'secret-login' ) );
$test_pages = array( 'about' => true );
$result = $settings->sanitize_settings( array( 'custom_login_slug' => 'about' ) );
if ( 'secret-login' !== $result['custom_login_slug'] || 1 !== count( $test_settings_errors ) ) {
	$fail( 'A slug used by an existing page was accepted.' );
}

$reset_state( array( 'custom_login_slug' => 'secret-login' ) );
$test_pages = array();
$result = $settings->sanitize_settings( array( 'custom_login_slug' => 'new-login' ) );
if ( 'new-login' !== $result['custom_login_slug'] ) {
	$fail( 'A new, valid login slug was not saved cleanly.' );
}
if ( ! isset( $test_transients['adc_security_flush_rewrite_rules'] ) ) {
	$fail( 'Changing the login slug did not request a rewrite flush.' );
}

// A reserved slug saved by an older version stays valid when other settings are saved.
$reset_state( array( 'custom_login_slug' => 'login' ) );
$result = $settings->sanitize_settings( array( 'custom_login_slug' => 'login' ) );
if ( 'login' !== $result['custom_login_slug'] || 0 !== count( $test_settings_errors ) ) {
	$fail( 'An already saved login slug was reported as an error.' );
}

// First ever save (old option has no custom_login_slug key) must flush too.
$reset_state( array() );
$test_pages = array();
$result = $settings->sanitize_settings( array( 'custom_login_slug' => 'first-login' ) );
if ( 'first-login' !== $result['custom_login_slug'] || ! isset( $test_transients['adc_security_flush_rewrite_rules'] ) ) {
	$fail( 'First save of the login slug did not request a rewrite flush.' );
}

// --- brute-force numeric minimums ------------------------------------------

$reset_state();
$result = $settings->sanitize_settings(
	array(
		'bf_max_attempts'     => 0,
		'bf_lockout_duration' => 0,
	)
);
if ( 1 !== $result['bf_max_attempts'] || 1 !== $result['bf_lockout_duration'] ) {
	$fail( 'Brute-force numeric settings accepted 0: ' . var_export( array( $result['bf_max_attempts'], $result['bf_lockout_duration'] ), true ) );
}

// --- Turnstile secret keeps its stored value when left blank ---------------

$reset_state( array( 'turnstile_secret_key' => 'stored-secret' ) );
$result = $settings->sanitize_settings( array( 'turnstile_secret_key' => '' ) );
if ( 'stored-secret' !== $result['turnstile_secret_key'] ) {
	$fail( 'An empty Turnstile secret field wiped the stored key.' );
}
$reset_state( array( 'turnstile_secret_key' => 'stored-secret' ) );
$result = $settings->sanitize_settings( array( 'turnstile_secret_key' => 'new-secret' ) );
if ( 'new-secret' !== $result['turnstile_secret_key'] ) {
	$fail( 'A new Turnstile secret value was not saved.' );
}

// --- Shape puzzle fields are tied to captcha_type in the admin script --------

$admin_js = file_get_contents( ABSPATH . 'assets/js/adc-admin-settings.js' );
if ( false === strpos( $admin_js, 'shapes_ttl' ) || false === strpos( $admin_js, 'shapes_fallback_rate' ) || false === strpos( $admin_js, "val === 'shapes'" ) ) {
	$fail( 'The admin script does not show shape puzzle fields only for the shapes captcha type.' );
}

$reset_state( array( 'turnstile_secret_key' => 'stored-secret' ) );
ob_start();
$settings->render_password_field(
	array(
		'label_for'   => 'turnstile_secret_key',
		'description' => 'Required.',
	)
);
$html = ob_get_clean();
if ( false === strpos( $html, 'type="password"' ) || false === strpos( $html, 'autocomplete="new-password"' ) ) {
	$fail( 'Turnstile secret field is not a password input with autocomplete="new-password".' );
}
if ( false !== strpos( $html, 'stored-secret' ) ) {
	$fail( 'Turnstile secret field printed the stored secret value.' );
}

// --- Audit log local time helper, stats and prune use local time -----------

$expected_local = gmdate( 'Y-m-d H:i:s', 1700000000 + 7200 );
if ( ADC_Security_Events::local_time( 1700000000 ) !== $expected_local ) {
	$fail( 'local_time() did not use the site timezone.' );
}

$wpdb = new Test_WPDB();
ADC_Security_Stats::count_types_since( array( 'login_failed' ), 1700000000 );
$prepared = end( $wpdb->prepared );
$prepared_args = $prepared ? $prepared['args'] : array();
$last_param = end( $prepared_args );
if ( ! $prepared || $last_param !== $expected_local ) {
	$fail( 'Stats compared event_time in UTC instead of site local time.' );
}

$wpdb = new Test_WPDB();
$events = ( new ReflectionClass( 'ADC_Security_Events' ) )->newInstanceWithoutConstructor();
$before_prune = ADC_Security_Events::local_time( time() - ADC_Security_Events::DEFAULT_RETENTION_DAYS * DAY_IN_SECONDS );
$events->prune();
$after_prune = ADC_Security_Events::local_time( time() - ADC_Security_Events::DEFAULT_RETENTION_DAYS * DAY_IN_SECONDS );
$cutoff = isset( $wpdb->prepared[0]['args'][0] ) ? $wpdb->prepared[0]['args'][0] : '';
if ( $cutoff !== $before_prune && $cutoff !== $after_prune ) {
	$fail( 'Event prune compared event_time in UTC instead of site local time: ' . var_export( $cutoff, true ) );
}

// --- Admin events record the actor user id and IP ---------------------------

$wpdb = new Test_WPDB();
$test_actor_id = 42;
$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
$events->on_plugin_activated( 'foo/foo.php' );
$insert = end( $wpdb->inserts );
if ( ! $insert || 42 !== (int) $insert['data']['user_id'] || '203.0.113.9' !== $insert['data']['ip'] ) {
	$fail( 'Admin event did not record the actor user id and IP.' );
}

// --- Dashboard integrity findings, running state, closed plugins and points ---

$test_logs = array();
$test_integrity_state = array( 'status' => 'running', 'started_at' => time() - 300 );
$integrity_findings = array(
	array( 'path' => 'wp-content/uploads/<b>x</b>.php', 'reason' => 'bad<tag>' ),
);
for ( $i = 1; $i <= 24; $i++ ) {
	$integrity_findings[] = array(
		'path'   => 'wp-admin/finding-' . $i . '.php',
		'reason' => 'modified',
	);
}
$test_integrity_result = array(
	'completed_at'          => time() - 3600,
	'core_version'          => '5.9',
	'core_findings'         => $integrity_findings,
	'plugin_theme_findings' => array(),
	'upload_findings'       => array(),
	'core_checked'          => false,
	'themes_checked'        => false,
	'total_count'           => 25,
);
$test_vulns_result = array(
	'scanned_at' => time() - 100,
	'findings'   => array(
		array( 'component' => 'Closed Plugin', 'issue' => 'closed', 'detail' => 'Closed on WordPress.org.', 'type' => 'plugin', 'active' => false ),
		array( 'component' => 'Old Theme', 'issue' => 'vulnerable', 'detail' => 'CVE-2026-0001 — fixed in a newer release.', 'type' => 'theme', 'active' => false ),
	),
);

$dashboard = ( new ReflectionClass( 'ADC_Security_Dashboard' ) )->newInstanceWithoutConstructor();
$render_system_card = new ReflectionMethod( 'ADC_Security_Dashboard', 'render_system_card' );
if ( PHP_VERSION_ID < 80100 ) {
	$render_system_card->setAccessible( true );
}
ob_start();
$render_system_card->invoke( $dashboard, array( 'managed' => true, 'drift' => false ), array( 'has_backup' => false ) );
$card = ob_get_clean();

if ( false === strpos( $card, 'id="adc-sec-system"' ) ) {
	$fail( 'System card is missing its anchor id.' );
}
if ( false === strpos( $card, 'Scan running' ) || false === strpos( $card, 'Scan in progress, started 1 hour ago. It runs in the background and can take about half an hour; you can leave this page.' ) ) {
	$fail( 'Dashboard does not show that an integrity scan is running with its progress note.' );
}
if ( false === strpos( $card, 'This result is from WordPress 5.9; a new scan is due.' ) ) {
	$fail( 'Dashboard does not warn when integrity result core_version differs from running WordPress.' );
}
if ( false === strpos( $card, 'could not check core files' ) ) {
	$fail( 'Dashboard does not show that the last scan could not check core files.' );
}
if ( false === strpos( $card, 'Themes are not checked.' ) ) {
	$fail( 'Dashboard does not say that themes are not checked.' );
}
if ( false === strpos( $card, 'wp-admin/finding-1.php' ) || false !== strpos( $card, 'wp-admin/finding-20.php' ) || false === strpos( $card, 'and 5 more.' ) ) {
	$fail( 'Integrity findings were not limited to the first 20 with a remainder count.' );
}
if ( false === strpos( $card, 'wp-content/uploads/&lt;b&gt;x&lt;/b&gt;.php' ) || false !== strpos( $card, 'bad<tag>' ) || false === strpos( $card, 'bad&lt;tag&gt;' ) ) {
	$fail( 'Integrity findings were not escaped.' );
}
if ( false === strpos( $card, 'Closed Plugin' ) || false === strpos( $card, '(inactive)' ) || false === strpos( $card, 'Closed on WordPress.org.' ) ) {
	$fail( 'Closed/inactive plugins were not listed with inactive label on the dashboard.' );
}
if ( false === strpos( $card, 'Old Theme' ) || false === strpos( $card, '(theme, inactive)' ) ) {
	$fail( 'Inactive theme finding did not display theme and inactive labels.' );
}

$render_step = new ReflectionMethod( 'ADC_Security_Dashboard', 'render_step' );
if ( PHP_VERSION_ID < 80100 ) {
	$render_step->setAccessible( true );
}
ob_start();
$render_step->invoke(
	$dashboard,
	array( 'id' => 'brute_force_protection', 'label' => 'Brute force', 'weight' => 6, 'tab' => 'login' ),
	array( 'brute_force_protection' => array( 'Turn on brute force', 'brute_force_protection', 'brute_force_protection' ) ),
	120
);
$step_html = ob_get_clean();
if ( false === strpos( $step_html, '+5 points' ) || false !== strpos( $step_html, '+6 points' ) ) {
	$fail( 'Step points are not the real share of 100: ' . $step_html );
}

fwrite( STDOUT, "Settings and admin tests passed.\n" );
