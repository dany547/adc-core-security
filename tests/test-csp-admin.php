<?php
/**
 * "Allow" button of the blocked sources panel: every saved source must survive,
 * and the directive names browsers report must map to the ones the policy has.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

class ADC_Csp_Admin_Redirect extends Exception {}

$GLOBALS['csp_options'] = array();
$GLOBALS['csp_notices'] = array();

class ADC_Security_Settings {
	const OPTION_NAME = 'adc_security_options';
}

function check_admin_referer( $action, $name ) { return 1; }
function current_user_can( $cap ) { return true; }
function sanitize_text_field( $value ) { return trim( strip_tags( (string) $value ) ); }
function wp_unslash( $value ) { return $value; }
function esc_html( $value ) { return htmlspecialchars( (string) $value, ENT_QUOTES ); }
function esc_html__( $value, $domain = '' ) { return esc_html( $value ); }
function __( $value, $domain = '' ) { return $value; }
function get_option( $name, $default = false ) { return $GLOBALS['csp_options'][ $name ] ?? $default; }
function update_option( $name, $value ) { $GLOBALS['csp_options'][ $name ] = $value; return true; }
function add_settings_error( $setting, $code, $message, $type = 'error' ) { $GLOBALS['csp_notices'][] = $code; }
function get_settings_errors() { return $GLOBALS['csp_notices']; }
function set_transient( $name, $value, $ttl = 0 ) { return true; }
function add_action( ...$args ) { return true; }
function admin_url( $path = '' ) { return 'https://example.test/wp-admin/' . $path; }
function add_query_arg( ...$args ) { return 'https://example.test/wp-admin/'; }
function wp_safe_redirect( $url ) { throw new ADC_Csp_Admin_Redirect( $url ); }

require_once ABSPATH . 'includes/class-adc-security-csp.php';
require_once ABSPATH . 'includes/class-adc-security-csp-admin.php';

$admin    = ( new ReflectionClass( 'ADC_Security_Csp_Admin' ) )->newInstanceWithoutConstructor();
$failures = array();

$allow = static function ( $directive, $source ) use ( $admin ) {
	$GLOBALS['csp_notices'] = array();
	$GLOBALS['csp_options'] = array(
		'adc_security_options' => array(
			'csp_extra_sources' => array(
				'script-src' => array( 'https://a.example' ),
				'style-src'  => array( 'https://b.example' ),
			),
		),
	);
	$_POST = array( 'directive' => $directive, 'source' => $source );
	try {
		$admin->handle_csp_allow_source();
	} catch ( ADC_Csp_Admin_Redirect $e ) {
		unset( $e );
	}
	return $GLOBALS['csp_options']['adc_security_options']['csp_extra_sources'];
};

$cases = array(
	'script-src'      => 'script-src',
	'script-src-elem' => 'script-src',
	'script-src-attr' => 'script-src',
	'style-src'       => 'style-src',
	'style-src-elem'  => 'style-src',
	'img-src'         => 'img-src',
);
foreach ( $cases as $reported => $stored ) {
	$saved = $allow( $reported, 'https://new.example' );
	if ( ! in_array( 'https://new.example', $saved[ $stored ] ?? array(), true ) || array( 'adc_security_csp_allowed' ) !== $GLOBALS['csp_notices'] ) {
		$failures[] = "$reported was not saved under $stored.";
	}
	if ( ! in_array( 'https://a.example', $saved['script-src'], true ) || ! in_array( 'https://b.example', $saved['style-src'], true ) ) {
		$failures[] = "Allowing a $reported source lost saved sources.";
	}
}

foreach ( array( 'form-action', 'object-src', 'img-src-elem', 'x-script-src-elem' ) as $refused ) {
	$allow( $refused, 'https://new.example' );
	if ( array( 'adc_security_csp_allow_failed' ) !== $GLOBALS['csp_notices'] ) {
		$failures[] = "$refused must be refused.";
	}
}

if ( $failures ) {
	fwrite( STDERR, implode( "\n", $failures ) . "\n" );
	exit( 1 );
}

fwrite( STDOUT, "CSP admin tests passed.\n" );
