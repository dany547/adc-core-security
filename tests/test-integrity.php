<?php
/** Plain-PHP integrity scan tests with a temporary WordPress tree. */

define( 'ABSPATH', sys_get_temp_dir() . '/adc-integrity-' . bin2hex( random_bytes( 8 ) ) . '/' );
define( 'WP_PLUGIN_DIR', ABSPATH . 'plugins' );
define( 'DAY_IN_SECONDS', 86400 );
define( 'WEEK_IN_SECONDS', 7 * DAY_IN_SECONDS );
require_once dirname( __DIR__ ) . '/includes/class-adc-security-integrity.php';

function add_filter( ...$args ) {}
function add_action( ...$args ) {}
function wp_next_scheduled( $hook ) {
	return true;
}
function get_option( $key, $default = false ) {
	return $GLOBALS['options'][ $key ] ?? $default;
}
function update_option( $key, $value, $autoload ) {
	$GLOBALS['options'][ $key ] = $value;
}
function get_core_checksums( $version, $locale ) {
	$GLOBALS['checksum_calls'][] = $version;
	return count( $GLOBALS['checksum_calls'] ) % 2 && is_array( $GLOBALS['checksums'] ) ? array_reverse( $GLOBALS['checksums'], true ) : $GLOBALS['checksums'];
}
function get_plugins() {
	return $GLOBALS['plugins'] ?? array();
}
function trailingslashit( $path ) {
	return rtrim( $path, '/' ) . '/';
}
function get_transient( $key ) {
	return false;
}
function set_transient( ...$args ) {}
function wp_remote_get( $url, $args ) {
	$GLOBALS['package_urls'][] = $url;
	if ( 1 === count( $GLOBALS['package_urls'] ) ) {
		usleep( 30000 );
	}
	return array( 'files' => array( 'main.php' => array( 'md5' => md5( 'fixture' ) ) ) );
}
function is_wp_error( $response ) {
	return false;
}
function wp_remote_retrieve_response_code( $response ) {
	return 200;
}
function wp_remote_retrieve_body( $response ) {
	return json_encode( $response );
}
function wp_get_upload_dir() {
	return array( 'basedir' => $GLOBALS['upload_base'] ?? ABSPATH . 'wp-content/uploads' );
}
function wp_mail( $to, $subject, $message ) {
	$GLOBALS['alerts'][] = $message;
}
function __( $message, $domain ) {
	return $message;
}
function adc_integrity_assert( $condition, $message ) {
	if ( ! $condition ) {
		fwrite( STDERR, $message . PHP_EOL );
		exit( 1 );
	}
}
function adc_integrity_finish( $scanner ) {
	for ( $i = 0; $i < 25 && 'running' === ADC_Security_Integrity::get_scan_state()['status']; ++$i ) {
		$scanner->run_tick();
	}
	adc_integrity_assert( 'idle' === ADC_Security_Integrity::get_scan_state()['status'], 'Scan did not finish in 25 ticks.' );
	return ADC_Security_Integrity::get_last_result();
}

mkdir( ABSPATH . 'wp-admin/nested', 0700, true );
mkdir( ABSPATH . 'wp-includes', 0700, true );
mkdir( ABSPATH . 'wp-content/uploads/sub', 0700, true );
file_put_contents( ABSPATH . 'index.php', 'modified' );
file_put_contents( ABSPATH . 'wp-admin/nested/unknown.php', 'fixture' );
file_put_contents( ABSPATH . 'wp-includes/unknown.php', 'fixture' );
for ( $i = 0; $i < ADC_Security_Integrity::FILES_PER_TICK + 10; ++$i ) {
	file_put_contents( ABSPATH . 'wp-admin/nested/ordinary-' . $i . '.txt', 'fixture' );
}
foreach ( array( 'php', 'php3', 'PHP4', 'php5', 'php6', 'php7', 'php8', 'phtml', 'pht', 'phar' ) as $extension ) {
	file_put_contents( ABSPATH . 'wp-content/uploads/upload.' . $extension, 'fixture' );
}
file_put_contents( ABSPATH . 'wp-content/uploads/pattern.pht', '<?php base64_decode( "fixture" );' );
file_put_contents( ABSPATH . 'wp-content/uploads/index.php', "<?php\n// Silence is golden.\n" );
file_put_contents( ABSPATH . 'wp-content/uploads/sub/index.php', '' );
file_put_contents( ABSPATH . 'wp-content/uploads/sub/index.phtml', '<?php echo "fixture";' );

$scanner = new ADC_Security_Integrity();
$wp_version = '1.0';
$checksum_calls = array();
$alerts = array();
$checksums = array_fill_keys( array( 'index.php', 'license.txt', 'readme.html', 'wp-config-sample.php', 'wp-content/missing.php' ), md5( 'fixture' ) );
$valid_checksums = $checksums;
for ( $i = 0; $i < ADC_Security_Integrity::FILES_PER_TICK + 30; ++$i ) {
	$checksums[ sprintf( 'wp-admin/missing-%04d.php', $i ) ] = md5( 'fixture' );
}
$key = ADC_Security_Integrity::STATE_OPTION;
$legacy = array( 'status' => 'running', 'stage' => 'core', 'started_at' => time(), 'core_findings' => array_fill( 0, 600, array( 'path' => 'old.php', 'reason' => 'missing' ) ) );
$options[ $key ] = $legacy;
$scanner->start_scan();
adc_integrity_assert( array() === ADC_Security_Integrity::get_scan_state()['core_findings'], 'Starting must replace a legacy running state and its bloated findings.' );
$options[ $key ] = $legacy;
$scanner->run_tick();
adc_integrity_assert( ! in_array( 'old.php', array_column( ADC_Security_Integrity::get_scan_state()['core_findings'], 'path' ), true ), 'A cron tick must recover a legacy state.' );
$scanner->run_tick();
$state = ADC_Security_Integrity::get_scan_state();
adc_integrity_assert( 'core' === $state['stage'] && $state['core_offset'] > 0, 'Core must resume from a saved offset after a bounded batch.' );
$tick_core = new ReflectionMethod( $scanner, 'tick_core_checksums' );
$tick_core->setAccessible( true );
$expired = $tick_core->invoke( $scanner, $state, microtime( true ) - 1 );
adc_integrity_assert( $state['core_offset'] + 1 === $expired['core_offset'], 'An expired deadline must still allow one path of progress.' );
$scanner->run_tick();
$scanner->run_tick();
$state = ADC_Security_Integrity::get_scan_state();
adc_integrity_assert( 'core_added' === $state['stage'] && ! empty( $state['queue'] ), 'The added-file walk must save its queue after the file limit.' );
$result = adc_integrity_finish( $scanner );
$core = array_column( $result['core_findings'], 'reason', 'path' );
adc_integrity_assert( ADC_Security_Integrity::FILES_PER_TICK + 33 === count( $core ) && count( $core ) === count( $result['core_findings'] ), 'Expected every missing, one modified and two added core files, without duplicates.' );
adc_integrity_assert( 'modified' === $core['index.php'] && 'added' === $core['wp-admin/nested/unknown.php'] && 'added' === $core['wp-includes/unknown.php'], 'Root checksums and added PHP must be checked.' );
adc_integrity_assert( true === $result['core_checked'] && false === $result['themes_checked'], 'Core and theme coverage must be explicit.' );
$uploads = array_column( $result['upload_findings'], 'pattern', 'path' );
adc_integrity_assert( 12 === count( $uploads ) && 'php-file' === $uploads['wp-content/uploads/upload.PHP4'] && 'php-file' !== $uploads['wp-content/uploads/pattern.pht'], 'Flag PHP-like uploads with signatures or php-file, except harmless index.php.' );
$alert_count = count( $alerts );
$scanner->start_scan();
adc_integrity_finish( $scanner );
adc_integrity_assert( $alert_count === count( $alerts ), 'Unchanged findings must not send another alert.' );
unset( $checksums['wp-admin/missing-000.php'] );
$checksums['wp-admin/replacement.php'] = md5( 'fixture' );
$scanner->start_scan();
adc_integrity_finish( $scanner );
adc_integrity_assert( $alert_count + 1 === count( $alerts ), 'Replacing a finding without changing the count must alert.' );

$scanner->start_scan();
$scanner->run_tick();
$wp_version = '2.0';
$checksums = $valid_checksums;
$result = adc_integrity_finish( $scanner );
adc_integrity_assert( 3 === count( $result['core_findings'] ) && in_array( '2.0', $checksum_calls, true ), 'A WordPress version change must discard partial core results and start over.' );

$scanner->start_scan();
$options[ $key ]['started_at'] = time() - WEEK_IN_SECONDS - 1;
$options[ $key ]['core_findings'] = $legacy['core_findings'];
$scanner->start_scan();
adc_integrity_assert( array() === $options[ $key ]['core_findings'], 'A scan older than a week must be restarted.' );
$checksums = false;
$result = adc_integrity_finish( $scanner );
adc_integrity_assert( false === $result['core_checked'] && array() === $result['core_findings'], 'A checksum API failure must not report core as checked.' );

$checksums = $valid_checksums;
for ( $i = 0; $i < 505; ++$i ) {
	$checksums[ sprintf( 'wp-admin/capped-%03d.php', $i ) ] = md5( 'fixture' );
}
$scanner->start_scan();
$result = adc_integrity_finish( $scanner );
adc_integrity_assert( 500 === count( $result['core_findings'] ) && 520 === ADC_Security_Integrity::count_findings( $result ), 'Capped results must retain an accurate total.' );
$alert_count = count( $alerts );
unset( $checksums['wp-admin/capped-504.php'] );
$checksums['wp-admin/capped-replacement.php'] = md5( 'fixture' );
$scanner->start_scan();
adc_integrity_finish( $scanner );
adc_integrity_assert( $alert_count + 1 === count( $alerts ), 'Changing only an overflow finding must still alert.' );

mkdir( WP_PLUGIN_DIR . '/a', 0700, true );
mkdir( WP_PLUGIN_DIR . '/b', 0700, true );
$plugins = array( 'a/main.php' => array( 'Version' => '1' ), 'b/main.php' => array( 'Version' => '1' ) );
$package_urls = array();
$scanner->start_scan();
$state = ADC_Security_Integrity::get_scan_state();
$state['stage'] = 'plugins';
$tick = new ReflectionMethod( $scanner, 'tick_package_checksums' );
$tick->setAccessible( true );
$state = $tick->invoke( $scanner, $state, microtime( true ) + 0.02 );
adc_integrity_assert( 1 === count( $package_urls ) && 'plugins' === $state['stage'], 'A slow package must prevent a second package from starting in the same tick.' );
$state = $tick->invoke( $scanner, $state, microtime( true ) + 1 );
adc_integrity_assert( 2 === count( $package_urls ) && 'uploads' === $state['stage'], 'Package scanning must resume and skip the unsupported theme stage.' );

$upload_base = '';
$checksums = false;
$plugins = array();
$alert_count = count( $alerts );
$result = adc_integrity_finish( $scanner );
adc_integrity_assert( 0 === ADC_Security_Integrity::count_findings( $result ) && $alert_count + 1 === count( $alerts ) && false !== strpos( end( $alerts ), 'scan coverage' ), 'An empty result after findings must notify without claiming unchecked files are clean.' );

echo 'Integrity tests passed.' . PHP_EOL;
