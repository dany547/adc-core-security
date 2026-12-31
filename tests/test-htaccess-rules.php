<?php
/**
 * Lightweight policy tests that do not require a WordPress installation.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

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

function sanitize_key( $key ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
}

function wp_unslash( $value ) {
	return $value;
}

function sanitize_text_field( $value ) {
	return trim( (string) $value );
}

function trailingslashit( $value ) {
	return rtrim( $value, '/\\' ) . '/';
}

$test_home = sys_get_temp_dir() . '/adc-security-htaccess-test-' . uniqid( '', true );
mkdir( $test_home, 0700, true );

function get_home_path() {
	global $test_home;
	return trailingslashit( $test_home );
}

$test_options = array();
function get_option( $key, $default = false ) {
	global $test_options;
	return array_key_exists( $key, $test_options ) ? $test_options[ $key ] : $default;
}

function update_option( $key, $value ) {
	global $test_options;
	$test_options[ $key ] = $value;
	return true;
}

function delete_option( $key ) {
	global $test_options;
	unset( $test_options[ $key ] );
	return true;
}

function current_time( $type, $gmt = false ) {
	return gmdate( 'Y-m-d H:i:s' );
}

require_once ABSPATH . 'includes/class-adc-security-htaccess.php';

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

$definitions = ADC_Security_Htaccess::get_rule_definitions();
$expected_keys = array(
	'block_xmlrpc_endpoint',
	'block_sensitive_files',
	'disable_upload_php',
	'disable_upgrade_php',
	'disable_includes_php',
	'disable_cache_php',
	'limit_request_body',
	'block_directory_browsing',
);

if ( $expected_keys !== array_keys( $definitions ) ) {
	$fail( 'Fixed .htaccess rule keys changed unexpectedly.' );
}

$manager = new ADC_Security_Htaccess();
$block = $manager->build_block( $expected_keys );

if ( false === strpos( $block, ADC_Security_Htaccess::BEGIN_MARKER ) || false === strpos( $block, ADC_Security_Htaccess::END_MARKER ) ) {
	$fail( 'Generated .htaccess block is missing its markers.' );
}

foreach ( $expected_keys as $key ) {
	foreach ( $definitions[ $key ]['lines'] as $line ) {
		if ( false === strpos( $block, $line ) ) {
			$fail( 'Generated .htaccess block is missing a fixed rule line.' );
		}
	}
}

$untrusted = $manager->build_block( array( 'block_xmlrpc_endpoint', 'RewriteRule evil' ) );
if ( false !== strpos( $untrusted, 'RewriteRule evil' ) ) {
	$fail( 'Untrusted directive text was included in the generated block.' );
}

if ( false !== strpos( $block, "\r" ) ) {
	$fail( 'Generated .htaccess block contains unexpected carriage returns.' );
}

// Sensitive-file group: the block is only generated when the rule is selected.
$without_sensitive = $manager->build_block( array( 'block_xmlrpc_endpoint' ) );
if ( false !== strpos( $without_sensitive, 'debug\.log' ) || false !== strpos( $without_sensitive, 'swp)' ) ) {
	$fail( 'Sensitive-file rules appeared without the block_sensitive_files option.' );
}

$with_sensitive = $manager->build_block( array( 'block_sensitive_files' ) );
$begin_pos      = strpos( $with_sensitive, ADC_Security_Htaccess::BEGIN_MARKER );
$end_pos        = strpos( $with_sensitive, ADC_Security_Htaccess::END_MARKER );
$debug_pos      = strpos( $with_sensitive, 'debug\.log' );
if ( false === $begin_pos || false === $end_pos || false === $debug_pos || $debug_pos < $begin_pos || $debug_pos > $end_pos ) {
	$fail( 'Sensitive-file rules are not wrapped inside the ADC Security markers.' );
}

if ( false !== strpos( $with_sensitive, '.well-known' ) ) {
	$fail( 'The sensitive-file block must not reference /.well-known/.' );
}

// PHP execution rules: new upgrade rule is opt-in and every rule blocks the
// full PHP extension list, including pht.
$without_upgrade = $manager->build_block( array( 'block_xmlrpc_endpoint' ) );
if ( false !== strpos( $without_upgrade, 'wp-content/upgrade' ) ) {
	$fail( 'Upgrade-directory rule appeared without disable_upgrade_php selected.' );
}

if ( false === strpos( $upgrade_block = $manager->build_block( array( 'disable_upgrade_php' ) ), 'wp-content/upgrade/' ) ) {
	$fail( 'Upgrade-directory rule did not include the wp-content/upgrade path.' );
}
foreach ( array( 'wp-content/uploads/', 'wp-content/upgrade/', 'wp-content/cache/', 'wp-includes/' ) as $segment ) {
	$matched_rule = null;
	foreach ( $definitions as $definition ) {
		foreach ( $definition['lines'] as $line ) {
			$trimmed_line = ltrim( $line );
			if ( 0 === strpos( $trimmed_line, 'RewriteRule ^' . $segment ) ) {
				$matched_rule = $trimmed_line;
			}
		}
	}
	if ( null === $matched_rule ) {
		$fail( 'Missing PHP blocking rule for ' . $segment );
	}
	if ( 1 !== preg_match( '/^RewriteRule (\S+) /', $matched_rule, $matches ) ) {
		$fail( 'Could not extract rewrite pattern for ' . $segment );
	}
	$rewrite_pattern = $matches[1];
	foreach ( array( '.php', '.php3', '.php5', '.php7', '.php8', '.phtml', '.pht', '.phar' ) as $extension ) {
		if ( 1 !== preg_match( '#' . $rewrite_pattern . '#', $segment . 'evil' . $extension ) ) {
			$fail( 'PHP blocking rule for ' . $segment . ' missed ' . $extension );
		}
	}
	if ( 0 !== preg_match( '#' . $rewrite_pattern . '#', $segment . 'photo.jpg' ) ) {
		$fail( 'PHP blocking rule for ' . $segment . ' blocked a normal image.' );
	}
}

foreach ( array( 'disable_upload_php', 'disable_upgrade_php', 'disable_cache_php' ) as $php_rule ) {
	$lines = implode( "\n", $definitions[ $php_rule ]['lines'] );
	if ( false === strpos( $lines, '<IfModule mod_rewrite.c>' ) || false === strpos( $lines, '[F,L,NC]' ) ) {
		$fail( $php_rule . ' must use the mod_rewrite rule format.' );
	}
}

// Equivalent nginx snippet is static reference text.
$snippet = ADC_Security_Htaccess::nginx_snippet();
if ( ! is_string( $snippet ) || '' === trim( $snippet ) ) {
	$fail( 'nginx_snippet() returned empty text.' );
}
foreach ( array( 'location ~*', 'deny all;', 'wp-content/(?:uploads|upgrade|cache)', 'wp-config\.php', '(?:git|svn)', 'debug\.log' ) as $needle ) {
	if ( false === strpos( $snippet, $needle ) ) {
		$fail( 'nginx_snippet() is missing: ' . $needle );
	}
}
if ( $snippet !== ADC_Security_Htaccess::nginx_snippet() ) {
	$fail( 'nginx_snippet() is not deterministic.' );
}

// Extract the new FilesMatch pattern and run it the way Apache does (PCRE on the basename).
$sensitive_pattern = null;
foreach ( $definitions['block_sensitive_files']['lines'] as $line ) {
	if ( preg_match( '/^<FilesMatch "(.*)">$/', $line, $matches ) && false !== strpos( $matches[1], 'debug' ) ) {
		$sensitive_pattern = $matches[1];
	}
}
if ( null === $sensitive_pattern ) {
	$fail( 'The sensitive-file FilesMatch pattern is missing.' );
}

$should_block = array(
	'debug.log',
	'error_log',
	'php_errorlog',
	'wp-config.php.bak',
	'wp-config.php.orig',
	'.user.ini',
	'dump.sql',
	'site.sql.gz',
	'site.sql.zip',
	'index.php.bak',
	'page.old',
	'page.orig',
	'page.save',
	'.index.php.swp',
	'functions.php~',
);
$should_allow = array(
	'wp-config-docs.html',
	'dumpster.jpg',
	'mysql-notes.txt',
	'sql-guide.html',
	'backup.zip',
	'archive.tar.gz',
	'bakery.png',
	'old-photo.jpg',
	'swapped.html',
	'save.html',
	'.well-known',
	'index.php',
);

foreach ( $should_block as $name ) {
	if ( 1 !== preg_match( '#' . $sensitive_pattern . '#', $name ) ) {
		$fail( 'Sensitive-file pattern did not block: ' . $name );
	}
}
foreach ( $should_allow as $name ) {
	if ( 0 !== preg_match( '#' . $sensitive_pattern . '#', $name ) ) {
		$fail( 'Sensitive-file pattern blocked a legitimate name: ' . $name );
	}
}

$_SERVER['SERVER_SOFTWARE'] = 'LiteSpeed';
$original = "# WordPress rules\nRewriteEngine On\n";
file_put_contents( $test_home . '/.htaccess', $original );

$result = $manager->apply( $expected_keys );
if ( is_wp_error( $result ) ) {
	$fail( 'Applying fixed .htaccess rules failed: ' . $result->get_error_message() );
}

$updated = file_get_contents( $test_home . '/.htaccess' );
if ( false === strpos( $updated, ADC_Security_Htaccess::BEGIN_MARKER ) || false === strpos( $updated, '# WordPress rules' ) ) {
	$fail( 'Applying fixed .htaccess rules did not preserve the external content.' );
}

$result = $manager->apply( array( 'block_xmlrpc_endpoint', 'untrusted-directive' ) );
if ( ! is_wp_error( $result ) || 'adc_htaccess_unknown_rule' !== $result->get_error_code() ) {
	$fail( 'Unknown .htaccess rules were not rejected.' );
}

$result = $manager->revert();
if ( is_wp_error( $result ) || $original !== file_get_contents( $test_home . '/.htaccess' ) ) {
	$fail( 'Revert did not restore the original .htaccess contents.' );
}

$result = $manager->apply( $expected_keys );
if ( is_wp_error( $result ) ) {
	$fail( 'Applying fixed rules before drift testing failed.' );
}
file_put_contents( $test_home . '/.htaccess', file_get_contents( $test_home . '/.htaccess' ) . "# External rule\n" );
$result = $manager->revert();
if ( is_wp_error( $result ) || "# WordPress rules\nRewriteEngine On\n# External rule\n" !== file_get_contents( $test_home . '/.htaccess' ) ) {
	$fail( 'Revert did not preserve an external .htaccess change.' );
}

$_SERVER['SERVER_SOFTWARE'] = 'nginx';
$result = $manager->apply( $expected_keys );
if ( ! is_wp_error( $result ) || 'adc_htaccess_unsupported_server' !== $result->get_error_code() ) {
	$fail( 'Unsupported server families were not rejected.' );
}

$_SERVER['SERVER_SOFTWARE'] = 'LiteSpeed';
file_put_contents( $test_home . '/.htaccess', "# BEGIN ADC Security\nmalformed\n" );
$result = $manager->apply( $expected_keys );
if ( ! is_wp_error( $result ) || 'adc_htaccess_invalid_markers' !== $result->get_error_code() ) {
	$fail( 'Malformed marker blocks were not rejected.' );
}

// Backup stays the original file on a second apply, and revert removes only
// the managed block even across repeated apply/revert cycles.
$_SERVER['SERVER_SOFTWARE'] = 'LiteSpeed';
delete_option( ADC_Security_Htaccess::STATE_OPTION );
delete_option( ADC_Security_Htaccess::BACKUP_OPTION );
$original = "# Original rules\nRewriteEngine On\n";
file_put_contents( $test_home . '/.htaccess', $original );

$result = $manager->apply( $expected_keys );
if ( is_wp_error( $result ) ) {
	$fail( 'Initial apply for backup test failed: ' . $result->get_error_message() );
}
$backup = get_option( ADC_Security_Htaccess::BACKUP_OPTION );
if ( ! is_array( $backup ) || ! isset( $backup['content'] ) || $original !== $backup['content'] ) {
	$fail( 'Initial apply did not back up the original .htaccess.' );
}

file_put_contents( $test_home . '/.htaccess', file_get_contents( $test_home . '/.htaccess' ) . "# Other plugin\n" );
$result = $manager->apply( array( 'disable_upload_php' ) );
if ( is_wp_error( $result ) ) {
	$fail( 'Second apply failed: ' . $result->get_error_message() );
}
$backup = get_option( ADC_Security_Htaccess::BACKUP_OPTION );
if ( ! is_array( $backup ) || ! isset( $backup['content'] ) || $original !== $backup['content'] ) {
	$fail( 'Second apply overwrote the original backup with a modified file.' );
}

file_put_contents( $test_home . '/.htaccess', file_get_contents( $test_home . '/.htaccess' ) . "# Third party\n" );
$result = $manager->revert();
$expected = $original . "# Other plugin\n# Third party\n";
if ( is_wp_error( $result ) || $expected !== file_get_contents( $test_home . '/.htaccess' ) ) {
	$fail( 'Revert did not remove only the managed block after a second apply.' );
}

$result = $manager->apply( $expected_keys );
if ( is_wp_error( $result ) ) {
	$fail( 'Apply after revert failed: ' . $result->get_error_message() );
}
file_put_contents( $test_home . '/.htaccess', file_get_contents( $test_home . '/.htaccess' ) . "# Added between cycles\n" );
$result = $manager->revert();
if ( is_wp_error( $result ) || $expected . "# Added between cycles\n" !== file_get_contents( $test_home . '/.htaccess' ) ) {
	$fail( 'Revert restored a stale backup over newer external edits.' );
}

unlink( $test_home . '/.htaccess' );
rmdir( $test_home );

fwrite( STDOUT, "Fixed .htaccess policy tests passed.\n" );
