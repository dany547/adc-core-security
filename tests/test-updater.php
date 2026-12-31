<?php
/**
 * Plain-PHP tests for ADC_Security_Updater (no WordPress required).
 *
 * Covers fail-closed checksum verification, allowed asset hosts/schemes,
 * sha256sum parsing, temp file cleanup on mismatch, incomplete release
 * handling during tag-before-asset windows, and passthrough for other plugins.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'ADC_SECURITY_VERSION', '1.16.1' );
define( 'ADC_SECURITY_FILE', ABSPATH . 'adc-security.php' );
define( 'ADC_SECURITY_URL', 'https://example.com/wp-content/plugins/adc-security/' );
define( 'ADC_SECURITY_GITHUB_REPO', 'dany547/adc-core-security' );
define( 'ADC_SECURITY_UPDATE_URL', 'https://api.github.com/repos/' . ADC_SECURITY_GITHUB_REPO . '/releases/latest' );
define( 'MINUTE_IN_SECONDS', 60 );

class WP_Error {
	public $code;
	public $message;

	public function __construct( $code = '', $message = '' ) {
		$this->code    = $code;
		$this->message = $message;
	}

	public function get_error_code() {
		return $this->code;
	}

	public function get_error_message() {
		return $this->message;
	}
}

$GLOBALS['adc_test_http']       = array();
$GLOBALS['adc_test_http_calls'] = array();
$GLOBALS['adc_test_transients'] = array();
$GLOBALS['adc_test_downloads']  = array();
$GLOBALS['adc_test_deleted']    = array();

function add_filter( ...$args ) {}
function plugin_basename( $file ) {
	return 'adc-security/adc-security.php';
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}
function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}
function get_transient( $key ) {
	return array_key_exists( $key, $GLOBALS['adc_test_transients'] ) ? $GLOBALS['adc_test_transients'][ $key ] : false;
}
function set_transient( $key, $value, $expiration = 0 ) {
	$GLOBALS['adc_test_transients'][ $key ] = $value;
	return true;
}
function wp_remote_get( $url, $args = array() ) {
	$GLOBALS['adc_test_http_calls'][] = $url;
	if ( isset( $GLOBALS['adc_test_http'][ $url ] ) ) {
		$resp = $GLOBALS['adc_test_http'][ $url ];
		return is_callable( $resp ) ? $resp( $url, $args ) : $resp;
	}
	return new WP_Error( 'http_request_failed', 'No stub configured for ' . $url );
}
function wp_remote_retrieve_response_code( $response ) {
	return is_array( $response ) && isset( $response['code'] ) ? (int) $response['code'] : 0;
}
function wp_remote_retrieve_body( $response ) {
	return is_array( $response ) && isset( $response['body'] ) ? (string) $response['body'] : '';
}
function download_url( $url ) {
	if ( isset( $GLOBALS['adc_test_downloads'][ $url ] ) ) {
		$target = $GLOBALS['adc_test_downloads'][ $url ];
		return is_callable( $target ) ? $target( $url ) : $target;
	}
	return new WP_Error( 'download_failed', 'No download stub for ' . $url );
}
function wp_delete_file( $file ) {
	$GLOBALS['adc_test_deleted'][] = $file;
	if ( is_file( $file ) ) {
		unlink( $file );
	}
}

require_once ABSPATH . 'includes/class-adc-security-updater.php';

function adc_updater_assert( $condition, $message ) {
	if ( ! $condition ) {
		fwrite( STDERR, 'FAIL: ' . $message . PHP_EOL );
		exit( 1 );
	}
}

function adc_updater_reset() {
	$GLOBALS['adc_test_http']       = array();
	$GLOBALS['adc_test_http_calls'] = array();
	$GLOBALS['adc_test_transients'] = array();
	$GLOBALS['adc_test_downloads']  = array();
	$GLOBALS['adc_test_deleted']    = array();
}

function adc_updater_make_temp( $content ) {
	$file = tempnam( sys_get_temp_dir(), 'adc-upd-' );
	file_put_contents( $file, $content );
	return $file;
}

function adc_updater_release_json( $tag, $assets ) {
	return array(
		'code' => 200,
		'body' => json_encode(
			array(
				'tag_name' => $tag,
				'html_url' => 'https://github.com/' . ADC_SECURITY_GITHUB_REPO . '/releases/tag/' . $tag,
				'body'     => "Tested up to: 7.1\nRelease notes.",
				'assets'   => $assets,
			)
		),
	);
}

$zip_url = 'https://github.com/' . ADC_SECURITY_GITHUB_REPO . '/releases/download/v1.17.0/adc-security.zip';
$sha_url = 'https://github.com/' . ADC_SECURITY_GITHUB_REPO . '/releases/download/v1.17.0/adc-security.zip.sha256';

// 1. Other plugin packages pass through untouched without calling GitHub API.
adc_updater_reset();
$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, 'https://downloads.wordpress.org/plugin/akismet.5.3.zip', null );
adc_updater_assert( false === $res, 'WordPress.org package should pass through untouched.' );
adc_updater_assert( empty( $GLOBALS['adc_test_http_calls'] ), 'Other plugin package should not trigger GitHub API call.' );

$res2 = $updater->verify_package_checksum( false, 'https://github.com/other-org/other-plugin/releases/download/v1.0.0/other.zip', null );
adc_updater_assert( false === $res2, 'Other GitHub repo package should pass through untouched.' );
adc_updater_assert( empty( $GLOBALS['adc_test_http_calls'] ), 'Other GitHub repo should not trigger GitHub API call.' );

// 2. Own package with valid "HASH  adc-security.zip" checksum succeeds.
adc_updater_reset();
$payload   = 'valid-zip-bytes-1.17.0';
$hash      = hash( 'sha256', $payload );
$temp_file = adc_updater_make_temp( $payload );

$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $zip_url ),
		array( 'name' => 'adc-security.zip.sha256', 'browser_download_url' => $sha_url ),
	)
);
$GLOBALS['adc_test_http'][ $sha_url ] = array(
	'code' => 200,
	'body' => strtoupper( $hash ) . "  adc-security.zip\n",
);
$GLOBALS['adc_test_downloads'][ $zip_url ] = $temp_file;

$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, $zip_url, null );
adc_updater_assert( $temp_file === $res, 'Valid checksum should return downloaded temp file path.' );
adc_updater_assert( is_file( $temp_file ), 'Valid temp file must still exist.' );
unlink( $temp_file );

// 3. Own package when checksum mismatches deletes temp file and returns WP_Error.
adc_updater_reset();
$temp_file = adc_updater_make_temp( 'tampered-zip-bytes' );
$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $zip_url ),
		array( 'name' => 'adc-security.zip.sha256', 'browser_download_url' => $sha_url ),
	)
);
$GLOBALS['adc_test_http'][ $sha_url ] = array(
	'code' => 200,
	'body' => hash( 'sha256', 'expected-other-bytes' ) . "  adc-security.zip\n",
);
$GLOBALS['adc_test_downloads'][ $zip_url ] = $temp_file;

$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, $zip_url, null );
adc_updater_assert( is_wp_error( $res ) && 'adc_update_checksum_mismatch' === $res->get_error_code(), 'Checksum mismatch must return WP_Error.' );
adc_updater_assert( ! is_file( $temp_file ) && in_array( $temp_file, $GLOBALS['adc_test_deleted'], true ), 'Temp file must be deleted on checksum mismatch.' );

// 4. Own package when .sha256 asset is missing fails closed (WP_Error).
adc_updater_reset();
$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $zip_url ),
	)
);
$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, $zip_url, null );
adc_updater_assert( is_wp_error( $res ) && 'adc_update_checksum_missing' === $res->get_error_code(), 'Missing .sha256 asset must fail closed with WP_Error.' );

// 5. Own package when GitHub API fails fails closed (WP_Error).
adc_updater_reset();
$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = array( 'code' => 403, 'body' => 'rate limited' );
$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, $zip_url, null );
adc_updater_assert( is_wp_error( $res ) && 'adc_update_release_unavailable' === $res->get_error_code(), 'GitHub API failure must fail closed with WP_Error.' );

// 6. Own package when release drifted (package URL != latest release asset) fails closed.
adc_updater_reset();
$old_zip_url = 'https://github.com/' . ADC_SECURITY_GITHUB_REPO . '/releases/download/v1.16.0/adc-security.zip';
$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $zip_url ),
		array( 'name' => 'adc-security.zip.sha256', 'browser_download_url' => $sha_url ),
	)
);
$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, $old_zip_url, null );
adc_updater_assert( is_wp_error( $res ) && 'adc_update_package_mismatch' === $res->get_error_code(), 'Stale release package URL must fail closed with WP_Error.' );

// 7. Own package when .sha256 download fails (404) or is malformed fails closed.
adc_updater_reset();
$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $zip_url ),
		array( 'name' => 'adc-security.zip.sha256', 'browser_download_url' => $sha_url ),
	)
);
$GLOBALS['adc_test_http'][ $sha_url ] = array( 'code' => 404, 'body' => 'Not Found' );
$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, $zip_url, null );
adc_updater_assert( is_wp_error( $res ) && 'adc_update_checksum_unavailable' === $res->get_error_code(), 'Unreadable .sha256 must fail closed with WP_Error.' );

$GLOBALS['adc_test_http'][ $sha_url ] = array( 'code' => 200, 'body' => str_repeat( 'a', 64 ) . "  wrong-file.zip\n" );
$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, $zip_url, null );
adc_updater_assert( is_wp_error( $res ) && 'adc_update_checksum_invalid' === $res->get_error_code(), 'Checksum for wrong filename must fail closed with WP_Error.' );

// 8. Disallowed URL schemes / hosts fail closed; allowed GitHub CDN hosts pass.
adc_updater_reset();
$http_zip = 'http://github.com/' . ADC_SECURITY_GITHUB_REPO . '/releases/download/v1.17.0/adc-security.zip';
$updater  = new ADC_Security_Updater();
$res      = $updater->verify_package_checksum( false, $http_zip, null );
adc_updater_assert( is_wp_error( $res ) && 'adc_update_invalid_package_url' === $res->get_error_code(), 'Plain HTTP URL for our repo must fail closed.' );

$res = $updater->verify_package_checksum( false, 'https://evil.example/adc-security.zip', null, array( 'plugin' => 'adc-security/adc-security.php' ) );
adc_updater_assert( is_wp_error( $res ) && 'adc_update_invalid_package_url' === $res->get_error_code(), 'Disallowed host for our plugin must fail closed.' );

adc_updater_assert( ! $updater->is_allowed_asset_url( 'https://github.com/other/repo/releases/download/v1.17.0/adc-security.zip' ), 'Other repo on github.com must be rejected.' );
adc_updater_assert( ! $updater->is_allowed_asset_url( 'https://github.com/' . ADC_SECURITY_GITHUB_REPO . '/releases/download/../evil.zip' ), 'Path traversal in asset URL must be rejected.' );
adc_updater_assert( $updater->is_allowed_asset_url( 'https://objects.githubusercontent.com/github-production-release-asset/1/adc-security.zip' ), 'objects.githubusercontent.com HTTPS asset should be allowed.' );
adc_updater_assert( $updater->is_allowed_asset_url( 'https://release-assets.githubusercontent.com/github-production-release-asset/1/adc-security.zip' ), 'release-assets.githubusercontent.com HTTPS asset should be allowed.' );

// CDN asset end-to-end verification.
adc_updater_reset();
$cdn_zip   = 'https://release-assets.githubusercontent.com/github-production-release-asset/12345/adc-security.zip';
$cdn_sha   = 'https://objects.githubusercontent.com/github-production-release-asset/12345/adc-security.zip.sha256';
$payload   = 'cdn-zip-bytes';
$temp_file = adc_updater_make_temp( $payload );

$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $cdn_zip ),
		array( 'name' => 'adc-security.zip.sha256', 'browser_download_url' => $cdn_sha ),
	)
);
$GLOBALS['adc_test_http'][ $cdn_sha ] = array( 'code' => 200, 'body' => hash( 'sha256', $payload ) . "  adc-security.zip\n" );
$GLOBALS['adc_test_downloads'][ $cdn_zip ] = $temp_file;

$updater = new ADC_Security_Updater();
$res     = $updater->verify_package_checksum( false, $cdn_zip, null );
adc_updater_assert( $temp_file === $res, 'Valid CDN asset should pass verification.' );
unlink( $temp_file );

// 9. check_update() does NOT offer a release missing .sha256 and does NOT cache it.
adc_updater_reset();
$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $zip_url ),
	)
);
$transient          = new stdClass();
$transient->checked = array( 'adc-security/adc-security.php' => '1.16.1' );
$updater            = new ADC_Security_Updater();
$out                = $updater->check_update( $transient );
adc_updater_assert( empty( $out->response['adc-security/adc-security.php'] ), 'Release without .sha256 must not be offered by check_update().' );
adc_updater_assert( false === get_transient( ADC_Security_Updater::RELEASE_CACHE_KEY ), 'Incomplete release must not be persisted in transient cache.' );

// 10. check_update() offers a complete release and ignores pre-release tags.
adc_updater_reset();
$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0-rc1',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $zip_url ),
		array( 'name' => 'adc-security.zip.sha256', 'browser_download_url' => $sha_url ),
	)
);
$transient          = new stdClass();
$transient->checked = array( 'adc-security/adc-security.php' => '1.16.1' );
$updater            = new ADC_Security_Updater();
$out                = $updater->check_update( $transient );
adc_updater_assert( empty( $out->response['adc-security/adc-security.php'] ), 'Pre-release tag must not be offered.' );

adc_updater_reset();
$GLOBALS['adc_test_http'][ ADC_SECURITY_UPDATE_URL ] = adc_updater_release_json(
	'v1.17.0',
	array(
		array( 'name' => 'adc-security.zip', 'browser_download_url' => $zip_url ),
		array( 'name' => 'adc-security.zip.sha256', 'browser_download_url' => $sha_url ),
	)
);
$transient          = new stdClass();
$transient->checked = array( 'adc-security/adc-security.php' => '1.16.1' );
$updater            = new ADC_Security_Updater();
$out                = $updater->check_update( $transient );
adc_updater_assert(
	isset( $out->response['adc-security/adc-security.php'] ) && '1.17.0' === $out->response['adc-security/adc-security.php']->new_version,
	'Complete stable release with .sha256 should be offered.'
);
adc_updater_assert( is_object( get_transient( ADC_Security_Updater::RELEASE_CACHE_KEY ) ), 'Complete release should be cached in transient.' );

// 11. check_info() handles missing slug safely and requires .sha256.
adc_updater_assert( false === $updater->check_info( false, 'plugin_information', new stdClass() ), 'check_info() must handle missing slug cleanly.' );

// 12. parse_checksum() accepts bare hash, "HASH  filename", and "HASH *filename".
$sample_hash = str_repeat( '0a', 32 );
adc_updater_assert( $sample_hash === ADC_Security_Updater::parse_checksum( $sample_hash ), 'Bare hash should parse.' );
adc_updater_assert( $sample_hash === ADC_Security_Updater::parse_checksum( $sample_hash . "  adc-security.zip\n" ), 'Standard sha256sum output should parse.' );
adc_updater_assert( $sample_hash === ADC_Security_Updater::parse_checksum( $sample_hash . " *adc-security.zip\n" ), 'Binary-mode sha256sum output should parse.' );
adc_updater_assert( false === ADC_Security_Updater::parse_checksum( $sample_hash . "  other.zip\n" ), 'Mismatched filename must be rejected.' );
adc_updater_assert( false === ADC_Security_Updater::parse_checksum( 'not-a-hash  adc-security.zip' ), 'Non-hex hash must be rejected.' );

echo "ok\n";
