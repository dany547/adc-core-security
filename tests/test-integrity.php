<?php
/** Plain-PHP integrity scan tests with a temporary WordPress tree. */

define( 'ABSPATH', sys_get_temp_dir() . '/adc-integrity-' . bin2hex( random_bytes( 8 ) ) . '/' );
define( 'WP_PLUGIN_DIR', ABSPATH . 'plugins' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );
define( 'WEEK_IN_SECONDS', 7 * DAY_IN_SECONDS );
require_once dirname( __DIR__ ) . '/includes/class-adc-security-integrity.php';

function add_filter( ...$args ) {}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['hooks'][ $hook ] = array( $callback, $args );
}
function wp_next_scheduled( $hook ) {
	return $GLOBALS['schedule'][ $hook ] ?? false;
}
function wp_schedule_event( $when, $interval, $hook ) {
	$GLOBALS['schedule'][ $hook ] = $when;
}
function wp_schedule_single_event( $when, $hook ) {
	if ( isset( $GLOBALS['schedule'][ $hook ] ) && abs( $GLOBALS['schedule'][ $hook ] - $when ) < 600 ) {
		return false;
	}
	$GLOBALS['schedule'][ $hook ] = $when;
	$GLOBALS['single_calls'][] = $hook;
	return true;
}
function wp_unschedule_event( $when, $hook ) {
	if ( $when === ( $GLOBALS['schedule'][ $hook ] ?? false ) ) {
		unset( $GLOBALS['schedule'][ $hook ] );
	}
}
function wp_clear_scheduled_hook( $hook ) {
	unset( $GLOBALS['schedule'][ $hook ] );
}
function spawn_cron() {
	$GLOBALS['spawned'][] = $GLOBALS['schedule'][ ADC_Security_Integrity::TICK_HOOK ] ?? false;
}
function get_option( $key, $default = false ) {
	return $GLOBALS['options'][ $key ] ?? $default;
}
function update_option( $key, $value, $autoload ) {
	$GLOBALS['options'][ $key ] = $value;
}
function get_core_checksums( $version, $locale ) {
	if ( ! empty( $GLOBALS['die_in_checksums'] ) ) {
		throw new RuntimeException( 'Simulated crash' );
	}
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
	if ( ! empty( $GLOBALS['die_on_url'] ) && false !== strpos( $url, $GLOBALS['die_on_url'] ) ) {
		throw new RuntimeException( 'Simulated crash' );
	}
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
/** Uploads folder a.php to d.php in which reading c.php kills the request. */
class ADC_Test_Dying_Uploads {
	public $context;
	private $entries;
	private $data;
	public function dir_opendir( $path, $options ) {
		$this->entries = array( 'a.php', 'b.php', 'c.php', 'd.php' );
		return true;
	}
	public function dir_readdir() {
		return $this->entries ? array_shift( $this->entries ) : false;
	}
	public function dir_closedir() {
		return true;
	}
	public function dir_rewinddir() {
		return $this->dir_opendir( '', 0 );
	}
	public function url_stat( $path, $flags ) {
		return array( 'mode' => '.php' === substr( $path, -4 ) ? 0100644 : 0040755, 'size' => 1 );
	}
	public function stream_open( $path, $mode, $options, &$opened ) {
		if ( 'c.php' === basename( $path ) ) {
			throw new RuntimeException( 'Simulated crash' );
		}
		$this->data = 'fixture';
		return true;
	}
	public function stream_read( $count ) {
		$data       = $this->data;
		$this->data = '';
		return $data;
	}
	public function stream_eof() {
		return '' === $this->data;
	}
	public function stream_stat() {
		return array( 'mode' => 0100644, 'size' => 7 );
	}
}
stream_wrapper_register( 'adcdying', 'ADC_Test_Dying_Uploads' );

/** Run ticks like cron would: a dead tick is retried from the saved state. */
function adc_integrity_finish_with_crashes( $scanner ) {
	$crashes = 0;
	for ( $i = 0; $i < 30 && 'running' === ADC_Security_Integrity::get_scan_state()['status']; ++$i ) {
		try {
			$scanner->run_tick();
		} catch ( RuntimeException $e ) {
			++$crashes;
		}
	}
	adc_integrity_assert( ADC_Security_Integrity::MAX_TICK_TRIES === $crashes, 'A crashing item must be tried a fixed number of times, got ' . $crashes );
	return ADC_Security_Integrity::get_last_result();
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
for ( $i = 0; $i < 430; ++$i ) {
	$checksums[ sprintf( 'wp-admin/missing-%04d.php', $i ) ] = md5( 'fixture' );
}
// Unchanged files push the core stage past one tick without reaching the findings cap.
for ( $i = 0; $i < ADC_Security_Integrity::FILES_PER_TICK; ++$i ) {
	$checksums[ 'wp-admin/nested/ordinary-' . $i . '.txt' ] = md5( 'fixture' );
}
$key = ADC_Security_Integrity::STATE_OPTION;
$tick_hook = ADC_Security_Integrity::TICK_HOOK;
$update_hook = ADC_Security_Integrity::AFTER_UPDATE_HOOK;
$now = time();
adc_integrity_assert( array( 'status' => 'idle', 'stage' => '', 'started_at' => 0 ) === ADC_Security_Integrity::get_progress(), 'The idle progress shape should not expose scan state.' );
$schedule[ $tick_hook ] = $now + 50;
ADC_Security_Integrity::request_scan();
ADC_Security_Integrity::request_scan();
$progress = ADC_Security_Integrity::get_progress();
adc_integrity_assert( array( 'status', 'stage', 'started_at' ) === array_keys( $progress ) && 'running' === $progress['status'] && 'core' === $progress['stage'] && $progress['started_at'] >= $now, 'Manual requests start scanning and expose only public progress.' );
adc_integrity_assert( array( $tick_hook ) === $single_calls && 2 === count( $spawned ) && $spawned[0] <= time() && $spawned[0] === $spawned[1], 'Manual scans must replace a future tick with one due now and spawn cron.' );

$upgrade = $hooks['upgrader_process_complete'][0];
adc_integrity_assert( 2 === $hooks['upgrader_process_complete'][1], 'Upgrade handling must receive the operation details.' );
$upgrade( null, array( 'action' => 'install', 'type' => 'plugin' ) );
$upgrade( null, array( 'action' => 'update', 'type' => 'theme' ) );
adc_integrity_assert( ! isset( $schedule[ $update_hook ] ), 'Plugin installation and theme updates should not rescan.' );
$upgrade( null, array( 'action' => 'update', 'type' => 'plugin' ) );
$upgrade( null, array( 'action' => 'update', 'type' => 'core' ) );
adc_integrity_assert( array( $tick_hook, $update_hook ) === $single_calls && $schedule[ $update_hook ] >= $now + 300 && $schedule[ $update_hook ] <= time() + 300, 'Core and plugin updates schedule one delayed restart.' );
$options[ $key ]['core_offset'] = 1;
$options[ $key ]['stage'] = 'plugins';
$schedule[ $tick_hook ] = time() + 50;
$restart = $hooks[ $update_hook ][0];
$restart();
adc_integrity_assert( 0 === $options[ $key ]['core_offset'] && 'core' === ADC_Security_Integrity::get_progress()['stage'] && $schedule[ $tick_hook ] <= time(), 'A delayed restart must discard partial pre-update work and make the first tick due immediately.' );
unset( $schedule[ $tick_hook ] );
ADC_Security_Integrity::get_progress();
adc_integrity_assert( isset( $schedule[ $tick_hook ] ), 'Viewing a running scan whose tick was lost must resume it.' );
ADC_Security_Integrity::clear_schedules();
adc_integrity_assert( array() === $schedule, 'Deactivation must clear weekly, tick and post-update hooks.' );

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
adc_integrity_assert( 0 === $state['tries'] && $schedule[ $tick_hook ] <= time() + 45, 'A finished tick must reset the retry count and replace the retry with the next turn.' );
$saved = array( $options, $schedule, $checksum_calls, $alerts );
$die_in_checksums = true;
for ( $try = 1; $try <= ADC_Security_Integrity::MAX_TICK_TRIES; ++$try ) {
	unset( $schedule[ $tick_hook ] );
	try {
		$scanner->run_tick();
		adc_integrity_assert( false, 'The simulated crash did not happen.' );
	} catch ( RuntimeException $e ) {
		adc_integrity_assert( $try === ADC_Security_Integrity::get_scan_state()['tries'] && isset( $schedule[ $tick_hook ] ), 'A tick that dies must leave a retry queued and be counted.' );
	}
}
$scanner->run_tick();
$skipped = ADC_Security_Integrity::get_scan_state();
adc_integrity_assert( ! in_array( $skipped['stage'] ?? '', array( 'core', 'core_added' ), true ), 'Work that keeps crashing must be skipped.' );
$die_in_checksums = false;
adc_integrity_assert( true === adc_integrity_finish( $scanner )['incomplete'], 'A result with skipped work must say so.' );
list( $options, $schedule, $checksum_calls, $alerts ) = $saved;
$tick_core = new ReflectionMethod( $scanner, 'tick_core_checksums' );
if ( PHP_VERSION_ID < 80100 ) {
	$tick_core->setAccessible( true );
}
$expired = $tick_core->invoke( $scanner, $state, microtime( true ) - 1 );
adc_integrity_assert( $state['core_offset'] + 1 === $expired['core_offset'], 'An expired deadline must still allow one path of progress.' );
$scanner->run_tick();
$scanner->run_tick();
$state = ADC_Security_Integrity::get_scan_state();
adc_integrity_assert( 'core_added' === $state['stage'] && ! empty( $state['queue'] ), 'The added-file walk must save its queue after the file limit.' );
$result = adc_integrity_finish( $scanner );
$core = array_column( $result['core_findings'], 'reason', 'path' );
adc_integrity_assert( 433 === count( $core ) && count( $core ) === count( $result['core_findings'] ), 'Expected every missing, one modified and two added core files, without duplicates.' );
adc_integrity_assert( 'modified' === $core['index.php'] && 'added' === $core['wp-admin/nested/unknown.php'] && 'added' === $core['wp-includes/unknown.php'], 'Root checksums and added PHP must be checked.' );
adc_integrity_assert( true === $result['core_checked'] && false === $result['themes_checked'] && '1.0' === $result['core_version'], 'Coverage and the scanned core version must be explicit.' );
adc_integrity_assert( 'idle' === ADC_Security_Integrity::get_progress()['status'], 'Finalization must reset scan progress.' );
adc_integrity_assert( false === $result['incomplete'] && ! isset( $schedule[ $tick_hook ] ), 'A complete scan must not be marked incomplete or leave a retry behind.' );
$alert_lines = explode( "\n", trim( $alerts[0] ) );
adc_integrity_assert( 22 === count( $alert_lines ) && 'index.php — modified' === $alert_lines[2] && 'wp-admin/missing-0018.php — missing' === $alert_lines[21], 'The integrity email must list the first 20 findings with each path and kind.' );
$uploads = array_column( $result['upload_findings'], 'pattern', 'path' );
adc_integrity_assert( 12 === count( $uploads ) && 'php-file' === $uploads['wp-content/uploads/upload.PHP4'] && 'php-file' !== $uploads['wp-content/uploads/pattern.pht'], 'Flag PHP-like uploads with signatures or php-file, except harmless index.php.' );
$alert_count = count( $alerts );
$scanner->start_scan();
adc_integrity_finish( $scanner );
adc_integrity_assert( $alert_count === count( $alerts ), 'Unchanged findings must not send another alert.' );
unset( $checksums['wp-admin/missing-0000.php'] );
$checksums['wp-admin/replacement.php'] = md5( 'fixture' );
$scanner->start_scan();
adc_integrity_finish( $scanner );
adc_integrity_assert( $alert_count + 1 === count( $alerts ), 'Replacing a finding without changing the count must alert.' );

$scanner->start_scan();
$scanner->run_tick();
$wp_version = '2.0';
$checksums = $valid_checksums;
$result = adc_integrity_finish( $scanner );
adc_integrity_assert( '2.0' === $result['core_version'] && 3 === count( $result['core_findings'] ) && in_array( '2.0', $checksum_calls, true ), 'A WordPress version change must discard partial core results and start over.' );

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
if ( PHP_VERSION_ID < 80100 ) {
	$tick->setAccessible( true );
}
$state = $tick->invoke( $scanner, $state, microtime( true ) + 0.02 );
adc_integrity_assert( 1 === count( $package_urls ) && 'plugins' === $state['stage'], 'A slow package must prevent a second package from starting in the same tick.' );
$state = $tick->invoke( $scanner, $state, microtime( true ) + 1 );
adc_integrity_assert( 2 === count( $package_urls ) && 'uploads' === $state['stage'], 'Package scanning must resume and skip the unsupported theme stage.' );

$upload_base = '';
$checksums = false;
$plugins = array();
$alert_count = count( $alerts );
$scanner->start_scan( true );
$result = adc_integrity_finish( $scanner );
adc_integrity_assert( 0 === ADC_Security_Integrity::count_findings( $result ) && $alert_count + 1 === count( $alerts ) && false !== strpos( end( $alerts ), 'scan coverage' ), 'An empty result after findings must notify without claiming unchecked files are clean.' );

foreach ( array( 'c', 'd' ) as $slug ) {
	mkdir( WP_PLUGIN_DIR . '/' . $slug, 0700, true );
}
foreach ( array( 'a', 'b', 'c', 'd' ) as $slug ) {
	$plugins[ $slug . '/main.php' ] = array( 'Name' => $slug, 'Version' => '1' );
}
$die_on_url = '/c/';
$scanner->start_scan();
$result = adc_integrity_finish_with_crashes( $scanner );
adc_integrity_assert( array( 'plugin: a — main.php', 'plugin: b — main.php', 'plugin: d — main.php' ) === array_column( $result['plugin_theme_findings'], 'path' ) && true === $result['incomplete'], 'Only the plugin that kills the scan may be skipped.' );
$die_on_url = '';
$plugins    = array();
$scanner->start_scan();
adc_integrity_finish( $scanner );

$upload_base = 'adcdying://uploads';
$scanner->start_scan();
$result = adc_integrity_finish_with_crashes( $scanner );
adc_integrity_assert( array( 'a.php', 'b.php', 'd.php' ) === array_map( 'basename', array_column( $result['upload_findings'], 'path' ) ) && true === $result['incomplete'], 'Only the upload that kills the scan may be skipped.' );

$upload_base = '';
$plugins     = array( 'c/main.php' => array( 'Name' => 'c', 'Version' => '1' ) );
$die_on_url  = '/c/';
$scanner->start_scan();
$result = adc_integrity_finish_with_crashes( $scanner );
adc_integrity_assert( 0 === ADC_Security_Integrity::count_findings( $result ) && false !== strpos( end( $alerts ), 'could not check all files' ), 'An incomplete scan must not be reported as all clear.' );

echo 'Integrity tests passed.' . PHP_EOL;
