<?php
/**
 * ADC Security Logger Class
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Logger {

    /**
     * Option Name
     */
    const OPTION_NAME = 'adc_security_error_log';

    /**
     * Max entries to keep
     */
    const MAX_ENTRIES = 50;

    /**
     * Previous error handler, if any.
     *
     * @var callable|false
     */
    private $previous_error_handler = false;

    /**
     * Constructor.
     */
	public function __construct() {
		static $registered = false;
		if ( $registered ) {
			return;
		}

		// Chain error handlers and leave uncaught exceptions to PHP and WordPress.
		$this->previous_error_handler = set_error_handler( array( $this, 'handle_error' ) );
		register_shutdown_function( array( $this, 'handle_fatal' ) );
		$registered = true;
	}

	/**
	 * Handle PHP errors.
	 */
	public function handle_error( $errno, $errstr, $errfile, $errline ) {
		if ( ( error_reporting() & $errno ) && $this->is_plugin_file( $errfile ) ) {
			$this->log( sprintf( 'PHP Error [%d]: %s in %s on line %d', $errno, $errstr, $errfile, $errline ), 'ERROR' );
		}

		// Chain to the previously registered error handler if one exists.
		if ( $this->previous_error_handler && is_callable( $this->previous_error_handler ) ) {
			return call_user_func( $this->previous_error_handler, $errno, $errstr, $errfile, $errline );
		}

		return false;
	}

	private function is_plugin_file( $file ) {
		return 0 === strpos( str_replace( '\\', '/', $file ), str_replace( '\\', '/', dirname( __DIR__ ) ) . '/' );
	}

	/**
	 * Handle fatal errors on shutdown.
	 */
	public function handle_fatal() {
		$error = error_get_last();
		if ( $error && in_array( $error['type'], array( E_ERROR, E_PARSE, E_COMPILE_ERROR ), true ) && $this->is_plugin_file( $error['file'] ) ) {
			// Uncaught exceptions include a trace that can contain sensitive arguments.
			$message = explode( "\nStack trace:", $error['message'], 2 )[0];
			$this->log( sprintf( 'Fatal Error: %s in %s on line %d', $message, $error['file'], $error['line'] ), 'FATAL' );
		}
	}

    /**
     * Log a message
     * 
     * @param string $message The message to log.
     * @param string $level   Log level (INFO, ERROR, etc).
     */
    public function log( $message, $level = 'INFO' ) {
        $logs = get_option( self::OPTION_NAME, array() );
        
        $entry = array(
            'timestamp' => current_time( 'mysql' ),
            'level'     => $level,
            'message'   => $message,
            'url'       => isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : 'CLI',
        );

        array_unshift( $logs, $entry );

        // Keep only the last X entries
        if ( count( $logs ) > self::MAX_ENTRIES ) {
            $logs = array_slice( $logs, 0, self::MAX_ENTRIES );
        }

        update_option( self::OPTION_NAME, $logs, false );
    }

    /**
     * Get all logs
     * 
     * @return array
     */
    public static function get_logs() {
        return get_option( self::OPTION_NAME, array() );
    }

    /**
     * Clear all logs
     */
    public static function clear_logs() {
        delete_option( self::OPTION_NAME );
    }
}
