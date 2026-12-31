<?php
/** Regression tests for serialized counter updates and WordPress cache refreshes. */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'DB_NAME', 'adc_test' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );

class ADC_Test_Lock_DB {
	public $prefix = 'test_';
	public $queries = array();
	public $result = '1';
	public $suppressed = false;
	public $held = false;
	public $before_acquire = null;

	public function suppress_errors( $suppress = true ) {
		$previous = $this->suppressed;
		$this->suppressed = $suppress;
		return $previous;
	}

	public function prepare( $query, $name ) {
		return str_replace( '%s', "'$name'", $query );
	}

	public function get_var( $query ) {
		adc_assert( $this->suppressed, 'Lock queries must suppress database error output.' );
		$this->queries[] = $query;
		if ( 0 === strpos( $query, 'SELECT RELEASE_LOCK(' ) ) {
			$this->held = false;
			return '1';
		}

		if ( null !== $this->before_acquire ) {
			$callback = $this->before_acquire;
			$this->before_acquire = null;
			$callback();
		}
		if ( 'error' === $this->result ) {
			throw new RuntimeException( 'Mock DB error' );
		}
		$this->held = '1' === $this->result;
		return $this->result;
	}
}

$wpdb       = new ADC_Test_Lock_DB();
$external   = false;
$values     = array();
$cache      = array();
$writes     = 0;
$lockouts   = 0;
$options    = array( 'adc_security_options' => array( 'bf_max_attempts' => 2 ) );

function adc_assert( $ok, $message ) {
	if ( ! $ok ) {
		fwrite( STDERR, $message . "\n" );
		exit( 1 );
	}
}

function wp_using_ext_object_cache() {
	return $GLOBALS['external'];
}

function wp_cache_delete( $key, $group ) {
	unset( $GLOBALS['cache'][ $group ][ $key ] );
}

function wp_cache_set( $key, $value, $group ) {
	$GLOBALS['cache'][ $group ][ $key ] = $value;
}

function wp_cache_get( $key, $group, $force = false ) {
	if ( 'transient' === $group && $force ) {
		wp_cache_set( $key, $GLOBALS['values'][ $key ] ?? false, $group );
	}
	return $GLOBALS['cache'][ $group ][ $key ] ?? false;
}

function get_option( $key, $default = false ) {
	$missing = wp_cache_get( 'notoptions', 'options' );
	if ( isset( $missing[ $key ] ) ) {
		return $default;
	}
	$value = wp_cache_get( $key, 'options' );
	if ( false !== $value ) {
		return $value;
	}
	$value = $GLOBALS['options'][ $key ] ?? $default;
	wp_cache_set( $key, $value, 'options' );
	return $value;
}

function update_option( $key, $value, $autoload ) {
	adc_assert( $GLOBALS['wpdb']->held, 'Counter option writes must happen under the lock.' );
	$GLOBALS['options'][ $key ] = $value;
	wp_cache_set( $key, $value, 'options' );
}

function get_transient( $key ) {
	if ( wp_using_ext_object_cache() ) {
		return wp_cache_get( $key, 'transient' );
	}
	if ( get_option( '_transient_timeout_' . $key ) < time() ) {
		return false;
	}
	return get_option( '_transient_' . $key );
}

function adc_seed( $key, $value ) {
	$GLOBALS['values'][ $key ] = $value;
	$GLOBALS['options'][ '_transient_' . $key ] = $value;
	$GLOBALS['options'][ '_transient_timeout_' . $key ] = time() + 60;
}

function set_transient( $key, $value, $expiration ) {
	adc_assert( $GLOBALS['wpdb']->held, 'Counter transient writes must happen under the lock.' );
	++$GLOBALS['writes'];
	adc_seed( $key, $value );
	wp_cache_set( $key, $value, 'transient' );
	wp_cache_set( '_transient_' . $key, $value, 'options' );
	wp_cache_set( '_transient_timeout_' . $key, time() + $expiration, 'options' );
}

function delete_transient( $key ) {
	adc_assert( $GLOBALS['wpdb']->held, 'Counter transient deletes must happen under the lock.' );
	unset( $GLOBALS['values'][ $key ], $GLOBALS['options'][ '_transient_' . $key ], $GLOBALS['options'][ '_transient_timeout_' . $key ] );
}

class WP_Error {
	public $code;
	public function __construct( $code ) { $this->code = $code; }
}

function add_action( ...$args ) {}
function is_wp_error( $value ) { return false; }
function wp_unslash( $value ) { return $value; }
function do_action( $hook, ...$args ) {
	adc_assert( ! $GLOBALS['wpdb']->held, 'Login notification hooks must run outside the lock.' );
	if ( 'adc_security_lockout' === $hook ) {
		++$GLOBALS['lockouts'];
	}
}

require_once ABSPATH . 'includes/class-adc-security-ip.php';
require_once ABSPATH . 'includes/class-adc-security-rate-limit.php';
require_once ABSPATH . 'includes/class-adc-security-woo-rules.php';
require_once ABSPATH . 'includes/class-adc-security-woocommerce.php';
require_once ABSPATH . 'includes/class-adc-security-login.php';
require_once ABSPATH . 'includes/class-adc-security-firewall-rules.php';
require_once ABSPATH . 'includes/class-adc-security-csp-reports.php';

$result = ADC_Security_Rate_Limit::with_lock( 'outer', static function () use ( $wpdb ) {
	adc_assert( $wpdb->held && ! $wpdb->suppressed, 'The callback must run under the lock with normal error handling.' );
	return ADC_Security_Rate_Limit::with_lock( 'inner', static function () {
		return 'callback value';
	} );
} );
$name = 'adc_' . md5( DB_NAME . $wpdb->prefix . 'outer' );
adc_assert( 'callback value' === $result && array( "SELECT GET_LOCK('$name', 1)", "SELECT RELEASE_LOCK('$name')" ) === $wpdb->queries, 'Use one correctly named lock; a nested call must not acquire another.' );

try {
	ADC_Security_Rate_Limit::with_lock( 'throw', static function () {
		throw new LogicException( 'callback' );
	} );
	adc_assert( false, 'Callback errors must propagate.' );
} catch ( LogicException $error ) {
	adc_assert( ! $wpdb->held && ! $wpdb->suppressed && 'callback' === $error->getMessage(), 'Release the lock and restore error handling on exceptions.' );
}

foreach ( array( '0', null, 'error' ) as $fallback ) {
	$wpdb->queries = array();
	$wpdb->result  = $fallback;
	$result        = ADC_Security_Rate_Limit::with_lock( 'fallback', static function () use ( $wpdb ) {
		return ! $wpdb->held && ! $wpdb->suppressed;
	} );
	adc_assert( $result && 1 === count( $wpdb->queries ), 'Timeout, null and DB errors must call back unlocked without releasing.' );
}
$old_db = $wpdb;
$wpdb   = null;
adc_assert( 42 === ADC_Security_Rate_Limit::with_lock( 'no-db', static function () { return 42; } ), 'No database must still run the callback.' );
$wpdb         = $old_db;
$wpdb->result = '1';

foreach ( array( false, true ) as $external ) {
	// The waiter sees one slot left. The winner spends it before the waiter acquires the lock.
	$key = 'adc_rl_test_' . md5( '8.8.8.8' );
	adc_seed( $key, array( 'tokens' => 1, 'updated' => microtime( true ) ) );
	$cache = array();
	wp_cache_set( $key, $values[ $key ], 'transient' );
	$wpdb->before_acquire = static function () use ( $key ) {
		adc_seed( $key, array( 'tokens' => 0, 'updated' => microtime( true ) ) );
	};
	adc_assert( ! ADC_Security_Rate_Limit::consume_token( 'test', '8.8.8.8', 1, 60 ) && 0 === $writes, 'A stale peek must not spend the winning request\'s token.' );
	$queries = count( $wpdb->queries );
	adc_assert( ! ADC_Security_Rate_Limit::consume_token( 'test', '8.8.8.8', 1, 60 ) && $queries === count( $wpdb->queries ), 'An exhausted token bucket must skip the lock.' );
}
$external = false;

$key = 'negatively_cached';
adc_seed( $key, 7 );
wp_cache_set( 'notoptions', array( '_transient_' . $key => true, '_transient_timeout_' . $key => true, 'unrelated' => true ), 'options' );
wp_cache_set( '_transient_timeout_' . $key, time() - 10, 'options' );
adc_assert( 7 === ADC_Security_Rate_Limit::get_fresh_transient( $key ), 'Refresh both option entries and their negative cache marks.' );
adc_assert( array( 'unrelated' => true ) === wp_cache_get( 'notoptions', 'options' ), 'Preserve unrelated negative cache marks.' );

$woo     = ( new ReflectionClass( 'ADC_Security_Woocommerce' ) )->newInstanceWithoutConstructor();
$consume = new ReflectionMethod( $woo, 'consume_attempt' );
if ( PHP_VERSION_ID < 80100 ) {
	$consume->setAccessible( true );
}
$wpdb->before_acquire = static function () {
	adc_seed( 'woo', array( 'count' => 1, 'start' => microtime( true ) ) );
};
$now = microtime( true ) - 1;
adc_assert( array( 'exceeded' => true, 'count' => 1 ) === $consume->invoke( $woo, 'woo', $now, 60, 1 ), 'Woo must reread the window inside the lock and use a timestamp after the previous writer.' );
$bump = new ReflectionMethod( $woo, 'bump_counter' );
if ( PHP_VERSION_ID < 80100 ) {
	$bump->setAccessible( true );
}
$wpdb->before_acquire = static function () {
	adc_seed( 'woo', array( 'count' => 2, 'start' => microtime( true ) ) );
};
$state = $bump->invoke( $woo, 'woo', 60 );
adc_assert( 3 === $state['count'], 'Woo velocity counters must not overwrite an intervening increment.' );

$email_key = new ReflectionMethod( $woo, 'email_counter_key' );
if ( PHP_VERSION_ID < 80100 ) {
	$email_key->setAccessible( true );
}
foreach ( array( 'name+tag@example.com' => 'name@example.com', 'n.a.m.e+tag@gmail.com' => 'name@gmail.com', 'n.a.m.e+tag@googlemail.com' => 'name@googlemail.com', 'n.a.m.e+tag@example.com' => 'n.a.m.e@example.com' ) as $alias => $canonical ) {
	adc_assert( 'email_' . md5( $canonical ) === $email_key->invoke( $woo, 'email_', $alias ), 'Email counter key normalization failed for ' . $alias );
}

$_SERVER['REMOTE_ADDR'] = '8.8.8.8';
$login = new ADC_Security_Login();
$key   = 'adc_bf_' . md5( $_SERVER['REMOTE_ADDR'] );
$wpdb->before_acquire = static function () use ( $key ) {
	adc_seed( $key, 1 );
	$GLOBALS['options']['adc_locked_ips'] = array( '1.1.1.1' => time() + 60 );
};
wp_cache_set( 'adc_locked_ips', array(), 'options' );
$login->handle_failed_login( 'tester' );
adc_assert( 2 === $values[ $key ] && 1 === $lockouts && 2 === count( $options['adc_locked_ips'] ), 'Count the parallel login failure and preserve the other IP in the lockout list.' );
$queries = count( $wpdb->queries );
$login->handle_failed_login( 'tester' );
adc_assert( 1 === $lockouts && $queries === count( $wpdb->queries ), 'Already locked clients must not lock or send duplicate notifications.' );
// This request cached the count before parallel failures reached the limit.
wp_cache_set( '_transient_' . $key, 1, 'options' );
$refused = $login->check_login_attempts( null, 'tester', 'password' );
adc_assert( $refused instanceof WP_Error && 'too_many_attempts' === $refused->code, 'The lockout check must read the current count, not the one cached earlier in the request.' );

$fw    = new ADC_Security_Firewall_Rules();
$probe = new ReflectionMethod( $fw, 'record_probe_hit' );
if ( PHP_VERSION_ID < 80100 ) {
	$probe->setAccessible( true );
}
$bucket = '8.8.8.8';
$key    = ADC_Security_Firewall_Rules::PROBE_HITS_TRANSIENT . md5( $bucket );
$trip   = ADC_Security_Firewall_Rules::PROBE_TRIP_TRANSIENT . md5( $bucket );
$wpdb->before_acquire = static function () use ( $key ) {
	adc_seed( $key, array_fill( 0, ADC_Security_Firewall_Rules::PROBE_THRESHOLD - 1, time() ) );
};
adc_assert( ADC_Security_Firewall_Rules::PROBE_THRESHOLD === $probe->invoke( $fw, $bucket, $trip ) && 1 === $values[ $trip ], 'The threshold-crossing hit must set the trip marker while holding the same lock.' );
wp_cache_set( '_transient_timeout_' . $trip, time() - 1, 'options' );
adc_assert( null === $probe->invoke( $fw, $bucket, $trip ) && ! isset( $values[ $key ] ), 'A waiter must see the fresh trip marker instead of starting a new window.' );

$csp = new ADC_Security_Csp_Reports();
$within = new ReflectionMethod( $csp, 'within_rate_limit' );
if ( PHP_VERSION_ID < 80100 ) {
	$within->setAccessible( true );
}
$_SERVER['REMOTE_ADDR'] = '2606:4700::1234';
$key = 'adc_rl_csp_report_' . md5( $_SERVER['REMOTE_ADDR'] );
$wpdb->before_acquire = static function () use ( $key ) {
	adc_seed( $key, array( 'tokens' => 0, 'updated' => microtime( true ) ) );
};
adc_assert( ! $within->invoke( $csp ), 'CSP must refuse when another request takes the last token from the same address.' );
$_SERVER['REMOTE_ADDR'] = '2606:4700::1235';
adc_assert( $within->invoke( $csp ), 'CSP must preserve its separate buckets for distinct IPv6 addresses.' );

fwrite( STDOUT, "Counter lock tests passed.\n" );
