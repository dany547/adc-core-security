<?php
/**
 * Lightweight security score tests that do not require a WordPress installation.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
require_once ABSPATH . 'includes/class-adc-security-hardening.php';
require_once ABSPATH . 'includes/class-adc-security-score.php';
require_once ABSPATH . 'includes/class-adc-security-dashboard.php';

if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = null ) {
		return $text;
	}
}

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

$check_by_id = static function ( array $result, $id ) use ( $fail ) {
	foreach ( $result['checks'] as $check ) {
		if ( $check['id'] === $id ) {
			return $check;
		}
	}
	$fail( 'Score check not found: ' . $id );
};

// Nothing configured: score should be 0 and every check should fail.
$empty = ADC_Security_Score::calculate( array(), array(), array(), array( 'https' => false, 'default_admin_user' => true, 'admins_without_2fa' => 1 ) );
if ( 0 !== $empty['score'] ) {
	$fail( 'Empty configuration should score 0, got ' . $empty['score'] . '.' );
}
if ( 'F' !== $empty['grade'] ) {
	$fail( 'Empty configuration should grade F, got ' . $empty['grade'] . '.' );
}
foreach ( $empty['checks'] as $check ) {
	if ( $check['passed'] ) {
		$fail( 'Check "' . $check['id'] . '" unexpectedly passed with no configuration.' );
	}
}

// Everything enabled plus a healthy htaccess/keys status: score should be 100.
$full_options = array(
	'custom_login_slug'                => 'secret-login',
	'brute_force_protection'           => 1,
	'disable_xmlrpc'                   => 1,
	'disable_file_editor'              => 1,
	'prevent_user_enumeration'         => 1,
	'security_headers'                 => 1,
	'security_header_toggles'          => array( 'hsts', 'frame_options' ),
	'captcha_type'                     => 'math',
	'disable_pingbacks'                => 1,
	'admin_session_expiration_enabled' => 1,
);
$full = ADC_Security_Score::calculate(
	$full_options,
	array( 'managed' => true ),
	array( 'has_backup' => true ),
	array(
		'https'              => true,
		'default_admin_user' => false,
		'admins_without_2fa' => 0,
	)
);
if ( 100 !== $full['score'] ) {
	$fail( 'Fully hardened configuration should score 100, got ' . $full['score'] . '.' );
}
if ( 'A' !== $full['grade'] ) {
	$fail( 'Fully hardened configuration should grade A, got ' . $full['grade'] . '.' );
}

// A default "admin" account with manage_options should fail its own check
// regardless of everything else being enabled.
$with_default_admin = ADC_Security_Score::calculate(
	$full_options,
	array( 'managed' => true ),
	array( 'has_backup' => true ),
	array(
		'https'              => true,
		'default_admin_user' => true,
		'admins_without_2fa' => 0,
	)
);
if ( $with_default_admin['score'] >= $full['score'] ) {
	$fail( 'A default admin username should reduce the score below the fully hardened baseline.' );
}

// On a WooCommerce site the store check is added, and it must be satisfiable.
$woo_hardened = ADC_Security_Score::calculate(
	array_merge( $full_options, array( 'woo_checkout_protection' => 1 ) ),
	array( 'managed' => true ),
	array( 'has_backup' => true ),
	array(
		'https'              => true,
		'default_admin_user' => false,
		'admins_without_2fa' => 0,
		'woocommerce_active' => true,
	)
);
if ( 100 !== $woo_hardened['score'] ) {
	$fail( 'A hardened WooCommerce site should score 100, got ' . $woo_hardened['score'] . '.' );
}

$woo_unprotected = ADC_Security_Score::calculate(
	$full_options,
	array( 'managed' => true ),
	array( 'has_backup' => true ),
	array(
		'https'              => true,
		'default_admin_user' => false,
		'admins_without_2fa' => 0,
		'woocommerce_active' => true,
	)
);
if ( $woo_unprotected['score'] >= $woo_hardened['score'] ) {
	$fail( 'Disabling WooCommerce checkout protection should lower the score.' );
}

$grade_map = array(
	100 => 'A',
	90  => 'A',
	89  => 'B',
	75  => 'B',
	74  => 'C',
	60  => 'C',
	59  => 'D',
	40  => 'D',
	39  => 'F',
	0   => 'F',
);
foreach ( $grade_map as $score => $expected_grade ) {
	$grade = ADC_Security_Score::grade_for_score( $score );
	if ( $expected_grade !== $grade ) {
		$fail( "Score $score should grade $expected_grade, got $grade." );
	}
}

// PHP version check: only counts when the caller knows the answer.
$php_unknown = ADC_Security_Score::calculate( $full_options, array( 'managed' => true ), array( 'has_backup' => true ), array( 'https' => true, 'default_admin_user' => false, 'admins_without_2fa' => 0 ) );
$php_old     = ADC_Security_Score::calculate( $full_options, array( 'managed' => true ), array( 'has_backup' => true ), array( 'https' => true, 'default_admin_user' => false, 'admins_without_2fa' => 0, 'php_needs_upgrade' => true ) );
if ( $php_old['score'] >= $php_unknown['score'] ) {
	$fail( 'An unpatched PHP version should lower the score.' );
}

// Missing security_header_toggles uses the same defaults as the hardening class.
$default_headers = ADC_Security_Score::calculate(
	array(
		'security_headers' => 1,
		'captcha_type'     => 'none',
	),
	array( 'supported' => true, 'managed' => false ),
	array(),
	array( 'https' => false, 'default_admin_user' => true, 'admins_without_2fa' => 1 )
);
if ( ! $check_by_id( $default_headers, 'security_headers' )['passed'] ) {
	$fail( 'Security headers check failed when security_header_toggles is missing; hardening emits the default headers.' );
}

// HSTS is only credited when the site actually serves HTTPS.
$http_hsts = ADC_Security_Score::calculate(
	array_merge( $full_options, array( 'security_header_toggles' => array( 'hsts' ) ) ),
	array( 'supported' => true, 'managed' => true ),
	array( 'has_backup' => true ),
	array( 'https' => false, 'default_admin_user' => false, 'admins_without_2fa' => 0 )
);
if ( $check_by_id( $http_hsts, 'hsts' )['passed'] ) {
	$fail( 'HSTS passed on an HTTP-only site.' );
}

// Unsupported servers omit the .htaccess check instead of capping the score.
$unsupported = ADC_Security_Score::calculate(
	$full_options,
	array( 'supported' => false, 'managed' => false ),
	array( 'has_backup' => true ),
	array( 'https' => true, 'default_admin_user' => false, 'admins_without_2fa' => 0 )
);
$has_htaccess_check = false;
foreach ( $unsupported['checks'] as $check ) {
	if ( 'htaccess_rules' === $check['id'] ) {
		$has_htaccess_check = true;
	}
}
if ( $has_htaccess_check ) {
	$fail( 'The htaccess check was kept on an unsupported server.' );
}
if ( 100 !== $unsupported['score'] ) {
	$fail( 'An unsupported server should still be able to score 100, got ' . $unsupported['score'] . '.' );
}

// Turnstile needs both keys to count as a working captcha.
$turnstile_missing = ADC_Security_Score::calculate(
	array_merge( $full_options, array( 'captcha_type' => 'turnstile' ) ),
	array( 'supported' => true, 'managed' => true ),
	array( 'has_backup' => true ),
	array( 'https' => true, 'default_admin_user' => false, 'admins_without_2fa' => 0 )
);
if ( $check_by_id( $turnstile_missing, 'captcha' )['passed'] ) {
	$fail( 'Turnstile captcha passed without site and secret keys.' );
}
$turnstile_ok = ADC_Security_Score::calculate(
	array_merge( $full_options, array( 'captcha_type' => 'turnstile', 'turnstile_site_key' => 'site', 'turnstile_secret_key' => 'secret' ) ),
	array( 'supported' => true, 'managed' => true ),
	array( 'has_backup' => true ),
	array( 'https' => true, 'default_admin_user' => false, 'admins_without_2fa' => 0 )
);
if ( ! $check_by_id( $turnstile_ok, 'captcha' )['passed'] ) {
	$fail( 'Turnstile captcha failed with both keys present.' );
}

// Monitor mode blocks nothing, so WooCommerce protection does not count.
$woo_monitor = ADC_Security_Score::calculate(
	array_merge( $full_options, array( 'woo_checkout_protection' => 1, 'woo_monitor_mode' => 1 ) ),
	array( 'supported' => true, 'managed' => true ),
	array( 'has_backup' => true ),
	array( 'https' => true, 'default_admin_user' => false, 'admins_without_2fa' => 0, 'woocommerce_active' => true )
);
if ( $check_by_id( $woo_monitor, 'woo_checkout_protection' )['passed'] ) {
	$fail( 'WooCommerce protection passed while monitor mode was on.' );
}

// Integrity and vulnerability Fix links point to the Dashboard card.
$scan_checks = ADC_Security_Score::calculate(
	$full_options,
	array( 'supported' => true, 'managed' => true ),
	array( 'has_backup' => true ),
	array( 'https' => true, 'default_admin_user' => false, 'admins_without_2fa' => 0, 'integrity_issues' => 1, 'vulnerability_issues' => 1 )
);
if ( 'overview' !== $check_by_id( $scan_checks, 'integrity_clean' )['tab'] || 'overview' !== $check_by_id( $scan_checks, 'no_abandoned_plugins' )['tab'] ) {
	$fail( 'Integrity/vulnerability Fix links do not point to the Dashboard card.' );
}

// Headline and grade share the same thresholds (75 is B, 74 is C; 60 is C, 59 is D).
$dashboard = ( new ReflectionClass( 'ADC_Security_Dashboard' ) )->newInstanceWithoutConstructor();
$headline  = new ReflectionMethod( 'ADC_Security_Dashboard', 'score_headline' );
if ( PHP_VERSION_ID < 80100 ) {
	$headline->setAccessible( true );
}
if ( $headline->invoke( $dashboard, 74 ) === $headline->invoke( $dashboard, 75 ) ) {
	$fail( 'Headline uses a different threshold from the grade at 74/75.' );
}
if ( $headline->invoke( $dashboard, 59 ) === $headline->invoke( $dashboard, 60 ) ) {
	$fail( 'Headline uses a different threshold from the grade at 59/60.' );
}

fwrite( STDOUT, "Security score tests passed.\n" );
