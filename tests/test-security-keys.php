<?php
/**
 * Lightweight policy tests for wp-config.php security key regeneration
 * that do not require a WordPress installation.
 */

define( 'ABSPATH', sys_get_temp_dir() . '/adc-security-keys-test-' . uniqid( '', true ) . '/' );
mkdir( ABSPATH, 0700, true );

class WP_Error {
	private $code;
	private $message;

	public function __construct( $code, $message ) {
		$this->code = $code;
		$this->message = $message;
	}

	public function get_error_code() {
		return $this->code;
	}

	public function get_error_message() {
		return $this->message;
	}
}

function is_wp_error( $value ) {
	return $value instanceof WP_Error;
}

function current_time( $type, $gmt = false ) {
	return gmdate( 'Y-m-d H:i:s' );
}

$test_options = array();
function get_option( $key, $default = false ) {
	global $test_options;
	return array_key_exists( $key, $test_options ) ? $test_options[ $key ] : $default;
}

function update_option( $key, $value ) {
	global $test_options, $backup_written_after_rotation;
	if ( isset( $value['lines']['AUTH_KEY'] ) ) {
		$backup_written_after_rotation = false === strpos( file_get_contents( ABSPATH . 'wp-config.php' ), $value['lines']['AUTH_KEY'] );
	}
	$test_options[ $key ] = $value;
	return true;
}

function delete_option( $key ) {
	global $test_options;
	unset( $test_options[ $key ] );
	return true;
}

function wp_generate_password( $length, $special, $extra ) {
	global $generated_value;
	static $counter = 0;
	if ( 64 !== $length || true !== $special || true !== $extra ) {
		throw new RuntimeException( 'Incorrect salt generator arguments.' );
	}
	return $generated_value ?? str_pad( (string) ++$counter, 64, '!@#$^*();' );
}

function __( $message, $domain = '' ) {
	return $message;
}

function apply_filters( $name, $value, ...$args ) {
	return $value;
}

function wp_salt( $scheme ) {
	global $active_salts;
	$prefix = strtoupper( $scheme );
	return $active_salts[ $prefix . '_KEY' ] . $active_salts[ $prefix . '_SALT' ];
}

function update_metadata_by_mid( $type, $id, $value ) {
	global $wpdb;
	$wpdb->rows[ $id ]->meta_value = $value;
	++$wpdb->writes;
	return true;
}

$wpdb = new class {
	public $usermeta = 'wp_usermeta';
	public $last_error = '';
	public $rows = array();
	public $writes = 0;
	public $before_read;
	public function prepare( $query, ...$keys ) {
		if ( array( 'adc_security_totp_secret', 'adc_security_totp_pending_secret' ) !== $keys ) {
			throw new RuntimeException( 'Rotation did not query both 2FA secret types.' );
		}
		return $query;
	}
	public function get_results( $query ) {
		if ( $this->before_read ) {
			( $this->before_read )();
		}
		return $this->rows;
	}
};

require_once dirname( __DIR__ ) . '/includes/class-adc-security-keys.php';
require_once dirname( __DIR__ ) . '/includes/class-adc-security-2fa.php';

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

$key_names = ADC_Security_Keys::get_key_names();
if ( 8 !== count( $key_names ) ) {
	$fail( 'Expected exactly eight key names.' );
}

$build_config = static function ( $suffix ) use ( $key_names ) {
	$lines = array( '<?php', "define( 'DB_NAME', 'wp' );", "define( 'DB_PASSWORD', 'fixture-db-secret' );" );
	foreach ( $key_names as $name ) {
		$lines[] = "define('" . $name . "', 'old-" . $suffix . "-" . $name . "');";
	}
	$lines[] = "\$table_prefix = 'wp_';";
	$lines[] = '/* That\'s all, stop editing! Happy publishing. */';
	return implode( "\n", $lines ) . "\n";
};

$config_path = ABSPATH . 'wp-config.php';
file_put_contents( $config_path, $build_config( 'orig' ) );

$manager = new ADC_Security_Keys();

$resolved = $manager->get_wp_config_path();
if ( is_wp_error( $resolved ) || realpath( $config_path ) !== $resolved ) {
	$fail( 'wp-config.php path was not resolved correctly.' );
}

// Successful regeneration replaces every key definition in place and retains 2FA.
foreach ( $key_names as $name ) {
	$active_salts[ $name ] = 'old-orig-' . $name;
}
$original_salts = $active_salts;
$secret = 'JBSWY3DPEHPK3PXP';
$pending_secret = 'GEZDGNBVGY3TQOJQ';
$original_ciphertext = ADC_Security_2fa::encrypt( $secret );
$legacy_key = hash( 'sha256', wp_salt( 'auth' ) . '|' . wp_salt( 'secure_auth' ) . '|adc-security-totp', true );
$iv = str_repeat( "\x11", 16 );
$wpdb->rows = array(
	1 => (object) array( 'umeta_id' => 1, 'meta_value' => $original_ciphertext ),
	2 => (object) array( 'umeta_id' => 2, 'meta_value' => 'openssl:' . base64_encode( $iv . openssl_encrypt( $pending_secret, 'aes-256-cbc', $legacy_key, OPENSSL_RAW_DATA, $iv ) ) ),
	3 => (object) array( 'umeta_id' => 3, 'meta_value' => 'invalid fixture' ),
);
chmod( $config_path, 0640 );
$check_opcache = function_exists( 'opcache_is_script_cached' ) && 1 === (int) ini_get( 'opcache.enable_cli' ) && 0 === (int) ini_get( 'opcache.file_update_protection' );
if ( $check_opcache && ( ! opcache_compile_file( $config_path ) || ! opcache_is_script_cached( $config_path ) ) ) {
	$fail( 'The fixture could not be cached for the OPcache regression test.' );
}
$result = $manager->regenerate();
if ( is_wp_error( $result ) ) {
	$fail( 'Regeneration failed unexpectedly: ' . $result->get_error_message() );
}

$updated = file_get_contents( $config_path );
foreach ( $key_names as $name ) {
	if ( ! preg_match( "/^define\\( '$name', '([^']{64})' \\);$/m", $updated, $match ) || strpbrk( $match[1], "'\"\\" ) ) {
		$fail( 'Regeneration did not produce a safe 64-character literal for ' . $name );
	}
	$active_salts[ $name ] = $match[1];
}
if ( 8 !== count( array_unique( $active_salts ) ) || ! $backup_written_after_rotation || 0640 !== ( fileperms( $config_path ) & 0777 ) ) {
	$fail( 'Rotation must generate eight distinct values, preserve permissions and back up only after writing.' );
}
if ( $secret !== ADC_Security_2fa::decrypt( $wpdb->rows[1]->meta_value ) || $pending_secret !== ADC_Security_2fa::decrypt( $wpdb->rows[2]->meta_value ) || 'invalid fixture' !== $wpdb->rows[3]->meta_value || 2 !== $wpdb->writes ) {
	$fail( 'Rotation did not preserve readable active and legacy pending secrets while leaving invalid data alone.' );
}
if ( false === strpos( $updated, "define( 'DB_NAME', 'wp' );" ) ) {
	$fail( 'Regeneration altered unrelated wp-config.php content.' );
}

if ( $check_opcache && opcache_is_script_cached( $config_path ) ) {
	$fail( 'Regeneration did not invalidate the cached wp-config.php.' );
}

// Restore reverts to the exact pre-regeneration contents.
if ( $check_opcache && ( ! opcache_compile_file( $config_path ) || ! opcache_is_script_cached( $config_path ) ) ) {
	$fail( 'The rotated fixture could not be cached for the restore test.' );
}
$restore_result = $manager->restore();
if ( $check_opcache && opcache_is_script_cached( $config_path ) ) {
	$fail( 'Restore did not invalidate the cached wp-config.php.' );
}
if ( is_wp_error( $restore_result ) ) {
	$fail( 'Restore failed unexpectedly: ' . $restore_result->get_error_message() );
}
if ( $build_config( 'orig' ) !== file_get_contents( $config_path ) ) {
	$fail( 'Restore did not return wp-config.php to its original contents.' );
}

$active_salts = $original_salts;
if ( $secret !== ADC_Security_2fa::decrypt( $wpdb->rows[1]->meta_value ) || $pending_secret !== ADC_Security_2fa::decrypt( $wpdb->rows[2]->meta_value ) || 4 !== $wpdb->writes ) {
	$fail( 'Restore did not re-encrypt both 2FA secrets under the restored keys.' );
}

// Invalid backup values cannot be restored while any TOTP secret exists.
$original_config = file_get_contents( $config_path );
foreach ( array( "'put your unique phrase here'", "''", "'0'", "'old-orig-NONCE_SALT'", "getenv( 'ADC_TEST_SALT' )" ) as $bad_value ) {
	$lines = array();
	foreach ( $key_names as $name ) {
		$lines[ $name ] = "define('$name', 'old-orig-$name');";
	}
	$lines['AUTH_KEY'] = "define('AUTH_KEY', $bad_value);";
	$test_options[ ADC_Security_Keys::BACKUP_OPTION ] = array( 'path' => realpath( $config_path ), 'lines' => $lines );
	$unsafe = $manager->restore();
	if ( ! is_wp_error( $unsafe ) || 'adc_keys_2fa_invalid_salts' !== $unsafe->get_error_code() || $original_config !== file_get_contents( $config_path ) || 4 !== $wpdb->writes ) {
		$fail( 'An ambiguous restore must leave config and 2FA metadata unchanged.' );
	}
}
$wpdb->rows = array();
if ( true !== $manager->restore() ) {
	$fail( 'Restore without any 2FA secrets should still allow an original non-literal definition.' );
}
file_put_contents( $config_path, $original_config );

$no_backup_result = $manager->restore();
if ( ! is_wp_error( $no_backup_result ) || 'adc_keys_no_backup' !== $no_backup_result->get_error_code() ) {
	$fail( 'Restoring without a backup was not rejected.' );
}

// Filtered random_password output cannot inject PHP or repeat a salt.
$before = file_get_contents( $config_path );
foreach ( array( str_repeat( 'x', 63 ) . "'", str_repeat( 'x', 63 ) . '\\', str_repeat( 'x', 64 ) ) as $generated_value ) {
	$invalid = $manager->regenerate();
	if ( ! is_wp_error( $invalid ) || 'adc_keys_generation_failed' !== $invalid->get_error_code() || $before !== file_get_contents( $config_path ) ) {
		$fail( 'Unsafe or repeated generated keys were not rejected without a write.' );
	}
}
unset( $generated_value );

// Simulate failure at rename after migration has been prepared, by putting
// a directory at the destination between the initial read and the write.
$wpdb->rows[1] = (object) array( 'umeta_id' => 1, 'meta_value' => ADC_Security_2fa::encrypt( $secret ) );
$wpdb->before_read = static function () use ( $config_path ) {
	rename( $config_path, $config_path . '.saved' );
	mkdir( $config_path, 0700 );
};
$temporary_php_seen = false;
set_error_handler( static function ( $level, $message ) use ( &$temporary_php_seen ) {
	if ( 0 !== strpos( $message, 'rename(' ) ) {
		return false;
	}
	$temporary_php_seen = 1 === count( glob( ABSPATH . '.adc-security-keys-*.php' ) );
	return true;
}, E_WARNING );
$write_failed = $manager->regenerate();
restore_error_handler();
rmdir( $config_path );
rename( $config_path . '.saved', $config_path );
$wpdb->before_read = null;
$wpdb->rows = array();
if ( ! is_wp_error( $write_failed ) || 'adc_keys_rename_failed' !== $write_failed->get_error_code() || ! $temporary_php_seen || 4 !== $wpdb->writes || get_option( ADC_Security_Keys::BACKUP_OPTION ) || glob( ABSPATH . '.adc-security-keys-*' ) ) {
	$fail( 'A failed rename must not update metadata, write a backup or leave the temporary file behind.' );
}

// A config file missing one of the expected definitions is rejected without a partial write.
file_put_contents( $config_path, "<?php\ndefine('AUTH_KEY', 'old');\n" );
$missing_definition_result = $manager->regenerate();
if ( ! is_wp_error( $missing_definition_result ) || 'adc_keys_definition_not_found' !== $missing_definition_result->get_error_code() ) {
	$fail( 'A wp-config.php missing key definitions was not rejected.' );
}
if ( "<?php\ndefine('AUTH_KEY', 'old');\n" !== file_get_contents( $config_path ) ) {
	$fail( 'wp-config.php was partially modified despite missing definitions.' );
}

// A commented-out define() earlier in the file must never be the line that
// gets replaced -- only the live, uncommented definition may be touched.
$commented_config = "<?php\n// define('AUTH_KEY', 'stale-commented-value');\n";
foreach ( $key_names as $name ) {
	$commented_config .= "define('" . $name . "', 'live-" . $name . "');\n";
}
file_put_contents( $config_path, $commented_config );
$comment_result = $manager->regenerate();
if ( is_wp_error( $comment_result ) ) {
	$fail( 'Regeneration failed unexpectedly with a commented-out definition present: ' . $comment_result->get_error_message() );
}
$after_comment = file_get_contents( $config_path );
if ( false === strpos( $after_comment, "// define('AUTH_KEY', 'stale-commented-value');" ) ) {
	$fail( 'The commented-out define() line was modified; it must be left untouched.' );
}
$live_auth_key_lines = preg_grep( "/^define\\( 'AUTH_KEY',/", explode( "\n", $after_comment ) );
if ( 1 !== count( $live_auth_key_lines ) ) {
	$fail( 'Regeneration produced more than one live AUTH_KEY definition.' );
}
if ( false !== strpos( $after_comment, 'live-AUTH_KEY' ) ) {
	$fail( 'The live AUTH_KEY definition was not updated.' );
}

// Restoring after two consecutive regenerations must still recover the
// original, pre-regeneration keys -- not the intermediate rotated set.
delete_option( ADC_Security_Keys::BACKUP_OPTION );
$original_config = $build_config( 'first' );
file_put_contents( $config_path, $original_config );
if ( is_wp_error( $manager->regenerate() ) ) {
	$fail( 'First of two consecutive regenerations failed unexpectedly.' );
}
if ( is_wp_error( $manager->regenerate() ) ) {
	$fail( 'Second of two consecutive regenerations failed unexpectedly.' );
}
if ( is_wp_error( $manager->restore() ) ) {
	$fail( 'Restore after two consecutive regenerations failed unexpectedly.' );
}
if ( $original_config !== file_get_contents( $config_path ) ) {
	$fail( 'Restore after two consecutive regenerations did not recover the true original keys.' );
}

// The stored backup holds only the key define() lines, never the whole file,
// so database credentials from wp-config.php never reach the options table.
delete_option( ADC_Security_Keys::BACKUP_OPTION );
file_put_contents( $config_path, $build_config( 'lines-only' ) );
if ( is_wp_error( $manager->regenerate() ) ) {
	$fail( 'Regeneration failed unexpectedly while checking the backup format.' );
}
$stored_backup = get_option( ADC_Security_Keys::BACKUP_OPTION, array() );
$stored_json   = json_encode( $stored_backup );
foreach ( array( 'DB_PASSWORD', 'DB_NAME', 'fixture-db-secret' ) as $needle ) {
	if ( false !== strpos( $stored_json, $needle ) ) {
		$fail( 'The stored backup contains database credential text: ' . $needle );
	}
}
if ( array_key_exists( 'content', $stored_backup ) ) {
	$fail( 'The stored backup still contains a full-file content copy.' );
}
if ( ! isset( $stored_backup['lines'] ) || 8 !== count( $stored_backup['lines'] ) ) {
	$fail( 'The stored backup does not contain exactly eight key lines.' );
}
foreach ( $key_names as $name ) {
	if ( ! isset( $stored_backup['lines'][ $name ] ) ) {
		$fail( 'The stored backup is missing the original line for ' . $name );
	}
}

// Restore after regeneration returns the key lines to their originals while
// keeping an unrelated edit made to wp-config.php in the meantime.
delete_option( ADC_Security_Keys::BACKUP_OPTION );
file_put_contents( $config_path, $build_config( 'edit' ) );
if ( is_wp_error( $manager->regenerate() ) ) {
	$fail( 'Regeneration failed unexpectedly before the unrelated-edit restore test.' );
}
$unrelated_old = "\$table_prefix = 'wp_';";
$unrelated_new = "\$table_prefix = 'wp_edited_';";
$after_regen   = file_get_contents( $config_path );
if ( false === strpos( $after_regen, $unrelated_old ) ) {
	$fail( 'Unrelated line was not present before the simulated edit.' );
}
file_put_contents( $config_path, str_replace( $unrelated_old, $unrelated_new, $after_regen ) );
if ( is_wp_error( $manager->restore() ) ) {
	$fail( 'Restore after regeneration with an unrelated edit failed unexpectedly.' );
}
$expected_edited = str_replace( $unrelated_old, $unrelated_new, $build_config( 'edit' ) );
if ( $expected_edited !== file_get_contents( $config_path ) ) {
	$fail( 'Restore did not keep the unrelated edit or did not restore the original key lines.' );
}

// A legacy backup holding the full file is converted to lines-only format and
// the full copy is removed; restore() then works from the converted backup.
delete_option( ADC_Security_Keys::BACKUP_OPTION );
$legacy_content = $build_config( 'legacy' );
update_option(
	ADC_Security_Keys::BACKUP_OPTION,
	array(
		'path'       => realpath( $config_path ),
		'content'    => $legacy_content,
		'created_at' => '2025-01-01 00:00:00',
	),
	false
);
ADC_Security_Keys::scrub_legacy_backup();
$converted = get_option( ADC_Security_Keys::BACKUP_OPTION, array() );
if ( array_key_exists( 'content', $converted ) || false !== strpos( json_encode( $converted ), 'fixture-db-secret' ) ) {
	$fail( 'A legacy backup still contains the full wp-config.php copy after scrubbing.' );
}
if ( empty( $converted['lines'] ) || 8 !== count( $converted['lines'] ) ) {
	$fail( 'A converted legacy backup does not contain the eight key lines.' );
}
file_put_contents( $config_path, $build_config( 'current' ) );
if ( is_wp_error( $manager->restore() ) ) {
	$fail( 'Restore from a converted legacy backup failed unexpectedly.' );
}
if ( $legacy_content !== file_get_contents( $config_path ) ) {
	$fail( 'Restore from a converted legacy backup did not return wp-config.php to its original contents.' );
}

// A legacy backup whose full copy has no key lines is simply removed.
delete_option( ADC_Security_Keys::BACKUP_OPTION );
update_option(
	ADC_Security_Keys::BACKUP_OPTION,
	array(
		'path'       => realpath( $config_path ),
		'content'    => "<?php\ndefine('DB_PASSWORD', 'legacy-only-secret');\n",
		'created_at' => '2025-01-01 00:00:00',
	),
	false
);
$empty_scrub = ADC_Security_Keys::scrub_legacy_backup();
if ( array() !== $empty_scrub || 'none' !== get_option( ADC_Security_Keys::BACKUP_OPTION, 'none' ) ) {
	$fail( 'A legacy backup without key lines was not deleted.' );
}

unlink( $config_path );
rmdir( ABSPATH );

fwrite( STDOUT, "Security key regeneration policy tests passed.\n" );
