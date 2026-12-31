<?php
/**
 * PHP version status tests that do not require a WordPress installation.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
require_once ABSPATH . 'includes/class-adc-security-php-status.php';

// Test before PHP 8.2 EOL (2026-12-31).
$before_eol = '2026-12-31';
$cases      = array(
	// CVE-2026-109618 / CVE-2026-109619 vulnerable versions.
	array( '8.5.11', 'vulnerable', $before_eol ),
	array( '8.4.26', 'vulnerable', $before_eol ),
	array( '8.3.35', 'vulnerable', $before_eol ),
	array( '8.2.34', 'vulnerable', $before_eol ),
	// Patched for the two CVEs but below the 17 Dec 2026 security release table -> outdated.
	array( '8.5.12', 'outdated', $before_eol ),
	array( '8.5.13', 'outdated', $before_eol ),
	array( '8.4.27', 'outdated', $before_eol ),
	array( '8.4.28', 'outdated', $before_eol ),
	array( '8.3.36-1ubuntu1', 'outdated', $before_eol ),
	array( '8.3.37', 'outdated', $before_eol ),
	array( '8.2.35', 'outdated', $before_eol ),
	array( '8.2.36', 'outdated', $before_eol ),
	array( '8.6.0', 'outdated', $before_eol ),
	// Current security releases (17 Dec 2026) and newer point releases -> patched.
	array( '8.5.14', 'patched', $before_eol ),
	array( '8.5.15', 'patched', $before_eol ),
	array( '8.4.29', 'patched', $before_eol ),
	array( '8.3.38-1ubuntu1', 'patched', $before_eol ),
	array( '8.2.37', 'patched', $before_eol ),
	array( '8.6.1', 'patched', $before_eol ),
	array( '8.6.2', 'patched', $before_eol ),
	// Branch 8.2 becomes EOL from 2027-01-01 (inclusive).
	array( '8.2.37', 'eol', '2027-01-01' ),
	array( '8.2.35', 'eol', '2027-01-01' ),
	array( '8.2.34', 'eol', '2027-01-01' ),
	array( '8.3.38', 'patched', '2027-01-01' ),
	// Always EOL branches.
	array( '8.1.30', 'eol', $before_eol ),
	array( '7.4.33', 'eol', $before_eol ),
	array( '5.6.40', 'eol', $before_eol ),
	// Unknown newer branches stay unknown (not guessed as patched).
	array( '8.7.0', 'unknown', $before_eol ),
	array( '9.0.0', 'unknown', $before_eol ),
	// Unparseable values stay unknown.
	array( 'garbage', 'unknown', $before_eol ),
	array( '', 'unknown', $before_eol ),
);

foreach ( $cases as $case ) {
	$assessment = ADC_Security_Php_Status::assess( $case[0], $case[2] );
	if ( $assessment['state'] !== $case[1] ) {
		fwrite( STDERR, 'PHP ' . $case[0] . ' on ' . $case[2] . ' expected ' . $case[1] . ', got ' . $assessment['state'] . PHP_EOL );
		exit( 1 );
	}
}

$outdated = ADC_Security_Php_Status::assess( '8.4.28', $before_eol );
if ( '8.4.29' !== $outdated['latest'] || false === stripos( $outdated['advice'], 'newer security release' ) ) {
	fwrite( STDERR, 'Outdated assessment should report latest release and advice.' . PHP_EOL );
	exit( 1 );
}

// needs_upgrade() stays true for vulnerable/eol and false for outdated/patched/unknown
// so existing CVE/EOL notices and score checks do not misreport outdated versions.
if (
	! ADC_Security_Php_Status::needs_upgrade( '8.1.0', $before_eol ) ||
	! ADC_Security_Php_Status::needs_upgrade( '8.5.11', $before_eol ) ||
	! ADC_Security_Php_Status::needs_upgrade( '8.2.37', '2027-01-01' ) ||
	ADC_Security_Php_Status::needs_upgrade( '8.2.37', $before_eol ) ||
	ADC_Security_Php_Status::needs_upgrade( '8.5.12', $before_eol ) ||
	ADC_Security_Php_Status::needs_upgrade( '8.6.0', $before_eol ) ||
	ADC_Security_Php_Status::needs_upgrade( '8.5.14', $before_eol ) ||
	ADC_Security_Php_Status::needs_upgrade( '9.0.0', $before_eol ) ||
	ADC_Security_Php_Status::needs_upgrade( 'x', $before_eol )
) {
	fwrite( STDERR, 'needs_upgrade() mismatch.' . PHP_EOL );
	exit( 1 );
}

$all = ADC_Security_Php_Status::command_functions();
if ( $all !== ADC_Security_Php_Status::enabled_command_functions( '' ) ) {
	fwrite( STDERR, 'Empty disable_functions should leave every command function enabled.' . PHP_EOL );
	exit( 1 );
}
if ( array( 'popen' ) !== ADC_Security_Php_Status::enabled_command_functions( 'exec, passthru , SHELL_EXEC,system,proc_open,mail' ) ) {
	fwrite( STDERR, 'disable_functions parsing mismatch.' . PHP_EOL );
	exit( 1 );
}
if ( ! ADC_Security_Php_Status::ini_is_on( 'On' ) || ! ADC_Security_Php_Status::ini_is_on( '1' ) || ADC_Security_Php_Status::ini_is_on( '' ) || ADC_Security_Php_Status::ini_is_on( '0' ) || ADC_Security_Php_Status::ini_is_on( false ) ) {
	fwrite( STDERR, 'ini_is_on() mismatch.' . PHP_EOL );
	exit( 1 );
}

echo "ok\n";
