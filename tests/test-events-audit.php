<?php
/**
 * Plain-PHP audit log tests for firewall settings, security keys, .htaccess rules
 * and Activity log event labels / table rendering.
 */

define( 'ABSPATH', sys_get_temp_dir() . '/adc-security-events-audit-' . uniqid( '', true ) . '/' );
mkdir( ABSPATH, 0700, true );
define( 'DAY_IN_SECONDS', 86400 );

$GLOBALS['test_hooks']    = array();
$GLOBALS['test_options']  = array();
$GLOBALS['test_events']   = array();
$GLOBALS['test_actor_id'] = 7;
$GLOBALS['test_users']    = array(
	7 => (object) array( 'ID' => 7, 'user_login' => 'siteadmin' ),
	9 => (object) array( 'ID' => 9, 'user_login' => 'secops' ),
);
$GLOBALS['test_ip']       = '198.51.100.42';

final class ADC_Security_Settings {
	const OPTION_NAME = 'adc_security_options';
}

final class ADC_Security_Install {
	public static function events_table() {
		return 'wp_adc_security_events';
	}
}

final class ADC_Security_Ip {
	public static function get_client_ip() {
		return $GLOBALS['test_ip'];
	}
}

class WP_Error {
	private $code;
	private $message;
	public function __construct( $code = '', $message = '' ) {
		$this->code    = $code;
		$this->message = $message;
	}
	public function get_error_code() { return $this->code; }
	public function get_error_message() { return $this->message; }
}

class WP_List_Table {
	public function __construct( $args = array() ) {}
}

function is_wp_error( $value ) { return $value instanceof WP_Error; }
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['test_hooks'][ $hook ][] = $callback;
}
function do_action( $hook, ...$args ) {
	foreach ( $GLOBALS['test_hooks'][ $hook ] ?? array() as $callback ) {
		call_user_func_array( $callback, $args );
	}
}
function wp_next_scheduled( $hook ) { return time() + 3600; }
function wp_schedule_event( ...$args ) {}
function current_time( $type, $gmt = false ) { return '2026-12-31 12:00:00'; }
function wp_json_encode( $data ) { return json_encode( $data ); }
function sanitize_key( $value ) { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $value ) ); }
function sanitize_text_field( $value ) { return trim( (string) $value ); }
function wp_unslash( $value ) { return $value; }
if ( ! function_exists( 'mb_substr' ) ) {
	function mb_substr( $value, $start, $length = null ) {
		return null === $length ? substr( $value, $start ) : substr( $value, $start, $length );
	}
}
function trailingslashit( $value ) { return rtrim( $value, '/\\' ) . '/'; }
function esc_html( $value ) { return htmlspecialchars( (string) $value, ENT_QUOTES ); }
function esc_attr( $value ) { return esc_html( $value ); }
function __( $text, $domain = '' ) { return $text; }
function esc_html_e( $text, $domain = '' ) { echo esc_html( $text ); }
function get_current_user_id() { return $GLOBALS['test_actor_id']; }
function wp_get_current_user() {
	return $GLOBALS['test_users'][ $GLOBALS['test_actor_id'] ] ?? (object) array( 'ID' => 0, 'user_login' => '' );
}
function get_userdata( $id ) {
	return $GLOBALS['test_users'][ (int) $id ] ?? false;
}
function get_home_path() { return ABSPATH; }
function get_option( $key, $default = false ) {
	return array_key_exists( $key, $GLOBALS['test_options'] ) ? $GLOBALS['test_options'][ $key ] : $default;
}
function update_option( $key, $value, $autoload = null ) {
	$GLOBALS['test_options'][ $key ] = $value;
	return true;
}
function delete_option( $key ) {
	unset( $GLOBALS['test_options'][ $key ] );
	return true;
}
function apply_filters( $name, $value, ...$args ) { return $value; }
function wp_salt( $scheme ) { return 'audit-test-salt-' . $scheme; }
function wp_generate_password( $length, $special = true, $extra = false ) {
	static $counter = 0;
	return str_pad( 'K' . ( ++$counter ) . 'SecretVal', $length, 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789' );
}
function update_metadata_by_mid( $type, $id, $value ) { return true; }

$wpdb = new class {
	public $usermeta   = 'wp_usermeta';
	public $last_error = '';
	public function insert( $table, $data, $format = null ) {
		$GLOBALS['test_events'][] = $data;
		return 1;
	}
	public function prepare( $query, ...$args ) { return $query; }
	public function get_results( $query ) { return array(); }
};

require_once dirname( __DIR__ ) . '/includes/class-adc-security-events.php';
require_once dirname( __DIR__ ) . '/includes/class-adc-security-events-table.php';
require_once dirname( __DIR__ ) . '/includes/class-adc-security-2fa.php';
require_once dirname( __DIR__ ) . '/includes/class-adc-security-keys.php';
require_once dirname( __DIR__ ) . '/includes/class-adc-security-htaccess.php';

function audit_check( $ok, $message ) {
	if ( ! $ok ) {
		fwrite( STDERR, 'FAIL: ' . $message . PHP_EOL );
		exit( 1 );
	}
}

$events_mgr = new ADC_Security_Events();

// 1. Plain-language labels in ADC_Security_Events::label() and ADC_Security_Events_Table.
$expected_labels = array(
	'firewall_settings_changed' => 'Firewall settings changed',
	'keys_regenerated'          => 'Security keys regenerated',
	'keys_restored'             => 'Security keys restored',
	'htaccess_applied'          => '.htaccess rules applied',
	'htaccess_reverted'         => '.htaccess rules reverted',
);
$table = new ADC_Security_Events_Table();
foreach ( $expected_labels as $slug => $label ) {
	audit_check( $label === ADC_Security_Events::label( $slug ), "Label mismatch for $slug" );
	$cell = $table->column_default( array( 'event_type' => $slug ), 'event_type' );
	audit_check( false !== strpos( $cell, esc_html( $label ) ), "Table cell missing plain-language label for $slug" );
}
audit_check( 'secops' === $table->column_default( array( 'username' => '', 'user_id' => 9 ), 'username' ), 'Events table did not fall back to user_id when username was empty.' );

// 2. Firewall settings changes hooked via adc_security_firewall option.
audit_check( isset( $GLOBALS['test_hooks']['add_option_adc_security_firewall'] ), 'Missing add_option_adc_security_firewall hook.' );
audit_check( isset( $GLOBALS['test_hooks']['update_option_adc_security_firewall'] ), 'Missing update_option_adc_security_firewall hook.' );

$GLOBALS['test_events'] = array();
$initial_fw = array(
	'enabled' => 1,
	'mode'    => 'enforce',
	'rules'   => array(
		'block_rest_batch_unauth' => 'on',
		'limit_anonymous_search'  => 'monitor',
	),
);
do_action( 'add_option_adc_security_firewall', 'adc_security_firewall', $initial_fw );
audit_check( 1 === count( $GLOBALS['test_events'] ), 'Adding enabled firewall settings did not log one event.' );
$ev = $GLOBALS['test_events'][0];
audit_check( 'firewall_settings_changed' === $ev['event_type'], 'Unexpected event type for firewall add.' );
audit_check( ADC_Security_Events::SEVERITY_NOTICE === $ev['severity'], 'Enabling firewall should log NOTICE severity.' );
audit_check( 7 === $ev['user_id'] && 'siteadmin' === $ev['username'] && '198.51.100.42' === $ev['ip'], 'Firewall event missing acting user or IP.' );
$ctx = json_decode( $ev['context'], true );
audit_check( true === $ctx['enabled'] && 'enforce' === $ctx['mode'] && 'on' === $ctx['changed_rules']['block_rest_batch_unauth']['to'], 'Firewall context missing enabled/mode/changed_rules.' );

// Internal bookkeeping updates (monitor_since, safe_mode, allowlist_patterns) must NOT log.
$GLOBALS['test_events'] = array();
$bookkeeping = $initial_fw;
$bookkeeping['monitor_since']      = array( 'limit_anonymous_search' => 1700000000 );
$bookkeeping['safe_mode']          = array( 'block_rest_batch_unauth' => 1700086400 );
$bookkeeping['allowlist_patterns'] = array( '0123456789abcdef' );
do_action( 'update_option_adc_security_firewall', $initial_fw, $bookkeeping );
audit_check( empty( $GLOBALS['test_events'] ), 'Internal firewall bookkeeping/safe-mode updates must not log duplicate settings events.' );

// Turning a rule off logs SEVERITY_WARNING and names the changed rule.
$GLOBALS['test_events'] = array();
$rule_off = $initial_fw;
$rule_off['rules']['block_rest_batch_unauth'] = 'off';
do_action( 'update_option_adc_security_firewall', $initial_fw, $rule_off );
audit_check( 1 === count( $GLOBALS['test_events'] ), 'Turning off a firewall rule did not log an event.' );
$ev  = $GLOBALS['test_events'][0];
$ctx = json_decode( $ev['context'], true );
audit_check( ADC_Security_Events::SEVERITY_WARNING === $ev['severity'], 'Turning off a firewall rule must log WARNING severity.' );
audit_check( array( 'block_rest_batch_unauth' ) === array_keys( $ctx['changed_rules'] ) && 'on' === $ctx['changed_rules']['block_rest_batch_unauth']['from'] && 'off' === $ctx['changed_rules']['block_rest_batch_unauth']['to'], 'Changed rules diff inaccurate.' );

// Downgrading global mode enforce -> monitor logs SEVERITY_WARNING.
$GLOBALS['test_events'] = array();
$monitor_mode = $initial_fw;
$monitor_mode['mode'] = 'monitor';
do_action( 'update_option_adc_security_firewall', $initial_fw, $monitor_mode );
audit_check( 1 === count( $GLOBALS['test_events'] ) && ADC_Security_Events::SEVERITY_WARNING === $GLOBALS['test_events'][0]['severity'], 'Downgrading firewall mode to monitor must log WARNING.' );

// Turning firewall off logs SEVERITY_WARNING.
$GLOBALS['test_events'] = array();
$fw_off = $initial_fw;
$fw_off['enabled'] = 0;
do_action( 'update_option_adc_security_firewall', $initial_fw, $fw_off );
audit_check( 1 === count( $GLOBALS['test_events'] ) && ADC_Security_Events::SEVERITY_WARNING === $GLOBALS['test_events'][0]['severity'], 'Turning firewall off must log WARNING.' );

// 3. Security keys regenerated / restored (no secrets or key material in context).
$config_path = ABSPATH . 'wp-config.php';
$key_lines   = array( '<?php', "define( 'DB_PASSWORD', 'super-secret-db-pass' );" );
foreach ( ADC_Security_Keys::get_key_names() as $name ) {
	$key_lines[] = "define( '$name', 'original-secret-$name' );";
}
file_put_contents( $config_path, implode( "\n", $key_lines ) . "\n" );

$keys_mgr               = new ADC_Security_Keys();
$GLOBALS['test_events'] = array();
$res = $keys_mgr->regenerate();
audit_check( true === $res, 'Keys regenerate failed in audit test.' );
audit_check( 1 === count( $GLOBALS['test_events'] ), 'Keys regenerate did not log an event.' );
$ev = $GLOBALS['test_events'][0];
audit_check( 'keys_regenerated' === $ev['event_type'] && ADC_Security_Events::SEVERITY_NOTICE === $ev['severity'], 'Keys regenerate logged wrong type or severity.' );
audit_check( 7 === $ev['user_id'] && 'siteadmin' === $ev['username'] && '198.51.100.42' === $ev['ip'], 'Keys regenerate event missing actor or IP.' );
$serialized = json_encode( $ev );
foreach ( array( 'super-secret-db-pass', 'original-secret', 'SecretVal', 'AUTH_KEY', ABSPATH ) as $forbidden ) {
	audit_check( false === strpos( $serialized, $forbidden ), 'Keys regenerate event leaked sensitive material: ' . $forbidden );
}

$GLOBALS['test_events'] = array();
$res = $keys_mgr->restore();
audit_check( true === $res, 'Keys restore failed in audit test.' );
audit_check( 1 === count( $GLOBALS['test_events'] ), 'Keys restore did not log an event.' );
$ev = $GLOBALS['test_events'][0];
audit_check( 'keys_restored' === $ev['event_type'] && ADC_Security_Events::SEVERITY_WARNING === $ev['severity'], 'Keys restore must log keys_restored with WARNING severity.' );
$serialized = json_encode( $ev );
foreach ( array( 'super-secret-db-pass', 'original-secret', 'SecretVal', 'AUTH_KEY', ABSPATH ) as $forbidden ) {
	audit_check( false === strpos( $serialized, $forbidden ), 'Keys restore event leaked sensitive material: ' . $forbidden );
}

// Failed key regeneration must not log.
file_put_contents( $config_path, "<?php\n// incomplete\n" );
$GLOBALS['test_events'] = array();
audit_check( is_wp_error( $keys_mgr->regenerate() ), 'Incomplete wp-config.php should fail regeneration.' );
audit_check( empty( $GLOBALS['test_events'] ), 'Failed key regeneration must not log an audit event.' );

// 4. .htaccess rules applied / reverted.
$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
file_put_contents( ABSPATH . '.htaccess', "# WordPress\n" );
$htaccess_mgr           = new ADC_Security_Htaccess();
$GLOBALS['test_events'] = array();
$res = $htaccess_mgr->apply( array( 'block_xmlrpc_endpoint', 'disable_upload_php' ) );
audit_check( true === $res, '.htaccess apply failed in audit test.' );
audit_check( 1 === count( $GLOBALS['test_events'] ), '.htaccess apply did not log an event.' );
$ev  = $GLOBALS['test_events'][0];
$ctx = json_decode( $ev['context'], true );
audit_check( 'htaccess_applied' === $ev['event_type'] && ADC_Security_Events::SEVERITY_NOTICE === $ev['severity'], 'Initial .htaccess apply should log NOTICE.' );
audit_check( 7 === $ev['user_id'] && 'siteadmin' === $ev['username'] && '198.51.100.42' === $ev['ip'], '.htaccess apply missing actor or IP.' );
audit_check( array( 'block_xmlrpc_endpoint', 'disable_upload_php' ) === $ctx['rules'], '.htaccess apply context missing rules.' );

// Removing a previously enabled .htaccess rule via apply() logs WARNING.
$GLOBALS['test_events'] = array();
$res = $htaccess_mgr->apply( array( 'block_xmlrpc_endpoint' ) );
audit_check( true === $res, 'Second .htaccess apply failed.' );
audit_check( 1 === count( $GLOBALS['test_events'] ), 'Second .htaccess apply did not log an event.' );
$ev  = $GLOBALS['test_events'][0];
$ctx = json_decode( $ev['context'], true );
audit_check( 'htaccess_applied' === $ev['event_type'] && ADC_Security_Events::SEVERITY_WARNING === $ev['severity'], 'Removing an .htaccess rule must log WARNING.' );
audit_check( array( 'disable_upload_php' ) === $ctx['removed'], '.htaccess apply context did not record removed rule.' );

// Reverting .htaccess rules logs htaccess_reverted with WARNING severity.
$GLOBALS['test_events'] = array();
$res = $htaccess_mgr->revert();
audit_check( true === $res, '.htaccess revert failed.' );
audit_check( 1 === count( $GLOBALS['test_events'] ), '.htaccess revert did not log an event.' );
$ev  = $GLOBALS['test_events'][0];
$ctx = json_decode( $ev['context'], true );
audit_check( 'htaccess_reverted' === $ev['event_type'] && ADC_Security_Events::SEVERITY_WARNING === $ev['severity'], '.htaccess revert must log WARNING.' );
audit_check( array( 'block_xmlrpc_endpoint' ) === $ctx['removed_rules'], '.htaccess revert context did not record removed rules.' );

// Failed .htaccess apply must not log.
$_SERVER['SERVER_SOFTWARE'] = 'nginx';
$GLOBALS['test_events']     = array();
audit_check( is_wp_error( $htaccess_mgr->apply( array( 'block_xmlrpc_endpoint' ) ) ), 'Unsupported server should fail .htaccess apply.' );
audit_check( empty( $GLOBALS['test_events'] ), 'Failed .htaccess apply must not log an audit event.' );

unlink( $config_path );
unlink( ABSPATH . '.htaccess' );
rmdir( ABSPATH );

fwrite( STDOUT, "Events audit tests passed.\n" );
