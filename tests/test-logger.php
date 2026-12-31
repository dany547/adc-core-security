<?php
/** Plain-PHP regression tests for error and exception handling. */

error_reporting( E_ALL ); // Do not depend on the php.ini of the machine.
define( 'ABSPATH', dirname( __DIR__ ) . '/' );
require_once ABSPATH . 'includes/class-adc-security-logger.php';

function get_option( $key, $default ) {
	return $GLOBALS['logs'] ?? $default;
}
function update_option( $key, $value, $autoload ) {
	$GLOBALS['logs'] = $value;
}
function current_time( $type ) {
	return '2026-01-01 00:00:00';
}
function adc_logger_assert( $condition, $message ) {
	if ( ! $condition ) {
		fwrite( STDERR, $message . PHP_EOL );
		exit( 1 );
	}
}

if ( 'fatal' === ( $argv[1] ?? '' ) ) {
	new ADC_Security_Logger();
	register_shutdown_function( static function () {
		$logs = ADC_Security_Logger::get_logs();
		if ( 'FATAL' === ( $logs[0]['level'] ?? '' ) && false !== strpos( $logs[0]['message'], 'plugin fatal fixture' ) && false === strpos( $logs[0]['message'], 'Stack trace:' ) ) {
			echo 'FATAL recorded';
		}
	} );
	throw new RuntimeException( 'plugin fatal fixture' );
}

$exception_handler = static function ( $exception ) {};
set_exception_handler( $exception_handler );
$chained = 0;
set_error_handler( static function () use ( &$chained ) {
	++$chained;
	return true;
} );
$logger = new ADC_Security_Logger();
new ADC_Security_Logger();

adc_logger_assert( $exception_handler === set_exception_handler( $exception_handler ), 'Logger replaced the existing exception handler.' );
restore_exception_handler();
trigger_error( 'logged once', E_USER_WARNING );
adc_logger_assert( 1 === count( ADC_Security_Logger::get_logs() ), 'Creating a second logger duplicated the error.' );
@trigger_error( 'suppressed', E_USER_WARNING );
adc_logger_assert( 1 === count( ADC_Security_Logger::get_logs() ), 'A suppressed warning was logged.' );
adc_logger_assert( 2 === $chained, 'The previous error handler did not receive both warnings.' );
$logger->handle_error( E_USER_WARNING, 'Another plugin warning', '/plugins/not-adc-security/log.php', 10 );
adc_logger_assert( 1 === count( ADC_Security_Logger::get_logs() ) && 3 === $chained, 'Warnings from another plugin must go only to the previous handler.' );

exec( escapeshellarg( PHP_BINARY ) . ' -d display_errors=0 -d log_errors=0 ' . escapeshellarg( __FILE__ ) . ' fatal', $output, $status );
adc_logger_assert( 255 === $status && array( 'FATAL recorded' ) === $output, 'Plugin exception must stay uncaught and be logged at shutdown.' );
echo 'Logger tests passed.' . PHP_EOL;
