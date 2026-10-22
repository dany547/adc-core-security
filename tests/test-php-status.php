<?php
/**
 * PHP version status tests that do not require a WordPress installation.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
require_once ABSPATH . 'includes/class-adc-security-php-status.php';

$cases = array(
	array( '8.5.11', 'vulnerable' ),
	array( '8.5.12', 'patched' ),
	array( '8.4.26', 'vulnerable' ),
	array( '8.4.27', 'patched' ),
	array( '8.3.35', 'vulnerable' ),
	array( '8.3.36-1ubuntu1', 'patched' ),
	array( '8.2.34', 'vulnerable' ),
	array( '8.2.35', 'patched' ),
	array( '8.1.30', 'eol' ),
	array( '7.4.33', 'eol' ),
	array( '5.6.40', 'eol' ),
	array( '8.6.0', 'patched' ),
	array( '9.0.0', 'patched' ),
	array( 'garbage', 'unknown' ),
	array( '', 'unknown' ),
);

foreach ( $cases as $case ) {
	$state = ADC_Security_Php_Status::assess( $case[0] )['state'];
	if ( $state !== $case[1] ) {
		fwrite( STDERR, 'PHP ' . $case[0] . ' expected ' . $case[1] . ', got ' . $state . PHP_EOL );
		exit( 1 );
	}
}

if ( ! ADC_Security_Php_Status::needs_upgrade( '8.1.0' ) || ADC_Security_Php_Status::needs_upgrade( '8.5.12' ) || ADC_Security_Php_Status::needs_upgrade( 'x' ) ) {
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
