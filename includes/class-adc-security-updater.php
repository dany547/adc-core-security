<?php
/**
 * ADC Security Updater Class
 *
 * Pulls update information from GitHub Releases.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Updater {

	/**
	 * Transient key for caching the latest complete GitHub release.
	 */
	const RELEASE_CACHE_KEY = 'adc_update_latest_release';

	/**
	 * Expected release archive and checksum asset names.
	 */
	const ZIP_ASSET_NAME      = 'adc-security.zip';
	const CHECKSUM_ASSET_NAME = 'adc-security.zip.sha256';

	/**
	 * In-memory GitHub API response cache (null = uninitialized, false = failed).
	 *
	 * @var object|false|null
	 */
	private $release = null;

	/**
	 * Constructor.
	 */
	public function __construct() {
		add_filter( 'pre_set_site_transient_update_plugins', array( $this, 'check_update' ) );
		add_filter( 'plugins_api', array( $this, 'check_info' ), 10, 3 );
		add_filter( 'upgrader_pre_download', array( $this, 'verify_package_checksum' ), 10, 4 );
	}

	/**
	 * Inject update data into the plugins transient.
	 *
	 * Two keys matter to WordPress core here, exactly as they do for a plugin
	 * hosted on WordPress.org:
	 *
	 * - `response`  an available update.
	 * - `no_update` the plugin supports updates and is already current. Leaving
	 *   this out makes the plugin absent from both keys, which sets
	 *   `update-supported` to false on the Plugins screen: the per-plugin
	 *   "Auto-updates" control then has nothing to attach to, Site Health reports
	 *   the plugin as not auto-updatable, and core has no installed-version data
	 *   to confirm the plugin is on the latest release with.
	 *
	 * @param object $transient Plugin update transient.
	 * @return object
	 */
	public function check_update( $transient ) {
		if ( empty( $transient->checked ) ) {
			return $transient;
		}

		$release = $this->get_latest_release();

		if ( ! $release ) {
			return $transient;
		}

		$remote_version = $this->parse_version( $release->tag_name );

		if ( ! $remote_version ) {
			return $transient;
		}

		// A release without both the installable archive and its SHA-256 checksum
		// asset is incomplete (for example, during the brief window after a tag
		// is created before release assets are uploaded), so leave both keys
		// untouched and do not offer the update.
		$download_url = $this->find_release_asset( $release, self::ZIP_ASSET_NAME );
		$checksum_url = $this->find_release_asset( $release, self::CHECKSUM_ASSET_NAME );

		if ( ! $download_url || ! $checksum_url ) {
			return $transient;
		}

		if ( ! isset( $transient->response ) || ! is_array( $transient->response ) ) {
			$transient->response = array();
		}
		if ( ! isset( $transient->no_update ) || ! is_array( $transient->no_update ) ) {
			$transient->no_update = array();
		}

		$plugin_file = plugin_basename( ADC_SECURITY_FILE );

		if ( version_compare( ADC_SECURITY_VERSION, $remote_version, '<' ) ) {
			$res                = new stdClass();
			$res->slug          = 'adc-security';
			$res->plugin        = $plugin_file;
			$res->new_version   = $remote_version;
			$res->package       = $download_url;
			$res->tested        = $this->get_wp_tested_version( $release );
			$res->requires      = '5.8';
			$res->requires_php  = '7.4';
			$res->icons         = $this->get_plugin_icons();
			$res->icon          = $res->icons['svg'];

			$transient->response[ $plugin_file ] = $res;
			unset( $transient->no_update[ $plugin_file ] );

			return $transient;
		}

		// Installed version is current (or ahead of the published release, e.g. a
		// site running an unreleased build). Report it as update-supported.
		$current                 = new stdClass();
		$current->slug           = 'adc-security';
		$current->plugin         = $plugin_file;
		$current->new_version    = ADC_SECURITY_VERSION;
		$current->url            = isset( $release->html_url ) ? $release->html_url : 'https://github.com/' . ADC_SECURITY_GITHUB_REPO;
		$current->package        = '';
		$current->tested         = $this->get_wp_tested_version( $release );
		$current->requires       = '5.8';
		$current->requires_php   = '7.4';
		$current->icons          = $this->get_plugin_icons();
		$current->banners        = array();
		$current->banners_rtl    = array();

		$transient->no_update[ $plugin_file ] = $current;
		unset( $transient->response[ $plugin_file ] );

		return $transient;
	}

	/**
	 * Provide plugin info for the "View version details" popup.
	 *
	 * @param false|object $result Existing result or false.
	 * @param string       $action API action.
	 * @param object       $args   API arguments.
	 * @return false|object
	 */
	public function check_info( $result, $action, $args ) {
		if ( 'plugin_information' !== $action ) {
			return $result;
		}

		if ( ! is_object( $args ) || empty( $args->slug ) || 'adc-security' !== $args->slug ) {
			return $result;
		}

		$release = $this->get_latest_release();

		if ( ! $release ) {
			return $result;
		}

		$remote_version = $this->parse_version( $release->tag_name );
		$download_url   = $this->find_release_asset( $release, self::ZIP_ASSET_NAME );
		$checksum_url   = $this->find_release_asset( $release, self::CHECKSUM_ASSET_NAME );

		if ( ! $remote_version || ! $download_url || ! $checksum_url ) {
			return $result;
		}

		$res                 = new stdClass();
		$res->name           = 'ADcelerum Core Security';
		$res->slug           = 'adc-security';
		$res->version        = $remote_version;
		$res->author         = 'Dan Mutu - adcelerum.ro';
		$res->author_profile = 'https://adcelerum.ro';
		$res->requires       = '5.8';
		$res->requires_php   = '7.4';
		$res->download_link  = $download_url;
		$res->trunk          = $download_url;
		$res->last_updated   = isset( $release->published_at ) ? $release->published_at : '';
		$res->tested         = $this->get_wp_tested_version( $release );
		$res->icons          = $this->get_plugin_icons();

		$res->sections = array(
			'description'  => $this->get_release_body_html( $release ),
			'changelog'    => $this->get_release_body_html( $release ),
		);

		return $res;
	}

	/**
	 * Fetch and cache the latest GitHub release.
	 *
	 * Complete releases (those shipping both adc-security.zip and
	 * adc-security.zip.sha256) are cached in a short transient to avoid GitHub
	 * API rate limits. Incomplete releases (such as the few seconds after a tag
	 * is pushed before release assets finish uploading) are never persisted to
	 * the transient so the update is picked up promptly once assets appear.
	 *
	 * @param bool $force_refresh Skip caches and query GitHub directly.
	 * @return object|false
	 */
	private function get_latest_release( $force_refresh = false ) {
		if ( ! $force_refresh && null !== $this->release ) {
			return $this->release;
		}

		if ( ! $force_refresh && function_exists( 'get_transient' ) ) {
			$cached = get_transient( self::RELEASE_CACHE_KEY );
			if ( is_object( $cached ) && isset( $cached->tag_name ) ) {
				$this->release = $cached;
				return $this->release;
			}
		}

		if ( ! defined( 'ADC_SECURITY_UPDATE_URL' ) ) {
			$this->release = false;
			return false;
		}

		$request = wp_remote_get( ADC_SECURITY_UPDATE_URL, array(
			'timeout'    => 15,
			'sslverify'  => true,
			'user-agent' => 'ADC-Security-Plugin/' . ADC_SECURITY_VERSION,
			'headers'    => array(
				'Accept' => 'application/vnd.github.v3+json',
			),
		) );

		if ( is_wp_error( $request ) || 200 !== (int) wp_remote_retrieve_response_code( $request ) ) {
			$this->release = false;
			return false;
		}

		$body    = wp_remote_retrieve_body( $request );
		$release = json_decode( $body );

		if ( ! is_object( $release ) || ! isset( $release->tag_name ) ) {
			$this->release = false;
			return false;
		}

		$this->release = $release;

		if (
			function_exists( 'set_transient' ) &&
			$this->find_release_asset( $release, self::ZIP_ASSET_NAME ) &&
			$this->find_release_asset( $release, self::CHECKSUM_ASSET_NAME )
		) {
			$ttl = defined( 'MINUTE_IN_SECONDS' ) ? 15 * MINUTE_IN_SECONDS : 900;
			set_transient( self::RELEASE_CACHE_KEY, $release, $ttl );
		}

		return $this->release;
	}

	/**
	 * Strip a leading "v" from a tag name and return the semver string.
	 *
	 * @param string $tag_name e.g. "v1.4.0".
	 * @return string|false
	 */
	private function parse_version( $tag_name ) {
		$version = preg_replace( '/^v/i', '', trim( (string) $tag_name ) );

		if ( preg_match( '/^\d+\.\d+\.\d+$/', $version ) ) {
			return $version;
		}

		return false;
	}

	/**
	 * Return the configured GitHub repository slug (owner/repo).
	 *
	 * @return string
	 */
	private function get_github_repo() {
		return defined( 'ADC_SECURITY_GITHUB_REPO' ) ? trim( (string) ADC_SECURITY_GITHUB_REPO, '/' ) : '';
	}

	/**
	 * Check whether a URL is an allowed HTTPS release asset URL for this repo.
	 *
	 * Accepts only https:// URLs on github.com (scoped to this repository's
	 * releases/download path), objects.githubusercontent.com, or
	 * release-assets.githubusercontent.com.
	 *
	 * @param string $url Asset URL.
	 * @return bool
	 */
	public function is_allowed_asset_url( $url ) {
		if ( ! is_string( $url ) || '' === $url ) {
			return false;
		}

		$parts = parse_url( $url );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return false;
		}

		if ( 'https' !== strtolower( $parts['scheme'] ) ) {
			return false;
		}

		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return false;
		}

		$host = strtolower( $parts['host'] );
		$path = isset( $parts['path'] ) ? $parts['path'] : '';

		if ( '' === $path || false !== strpos( $path, '..' ) ) {
			return false;
		}

		$repo = strtolower( $this->get_github_repo() );
		if ( '' === $repo ) {
			return false;
		}

		if ( 'github.com' === $host ) {
			$prefix = '/' . $repo . '/releases/download/';
			return 0 === strpos( strtolower( $path ), $prefix );
		}

		if ( 'objects.githubusercontent.com' === $host || 'release-assets.githubusercontent.com' === $host ) {
			return true;
		}

		return false;
	}

	/**
	 * Determine whether a package URL points to this repository's release asset
	 * (regardless of scheme, so non-HTTPS attempts for our repo fail closed).
	 *
	 * @param string $package Package URL.
	 * @return bool
	 */
	private function is_own_package_url( $package ) {
		if ( ! is_string( $package ) || '' === $package ) {
			return false;
		}

		$parts = parse_url( $package );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
			return false;
		}

		$host = strtolower( $parts['host'] );
		$path = isset( $parts['path'] ) ? strtolower( $parts['path'] ) : '';
		$repo = strtolower( $this->get_github_repo() );

		if ( '' === $repo ) {
			return false;
		}

		if ( 'github.com' === $host ) {
			return 0 === strpos( $path, '/' . $repo . '/' );
		}

		if ( 'objects.githubusercontent.com' === $host || 'release-assets.githubusercontent.com' === $host ) {
			if ( false !== strpos( $path, '/' . $repo . '/' ) ) {
				return true;
			}
			$suffix = '/' . self::ZIP_ASSET_NAME;
			if ( substr( $path, -strlen( $suffix ) ) === $suffix ) {
				return true;
			}
			$query = isset( $parts['query'] ) ? strtolower( $parts['query'] ) : '';
			if ( false !== strpos( $query, self::ZIP_ASSET_NAME ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Determine whether an upgrader download belongs to this plugin.
	 *
	 * @param string $package    Package URL.
	 * @param array  $hook_extra Extra arguments passed by WP_Upgrader.
	 * @return bool
	 */
	private function is_own_plugin_package( $package, $hook_extra = array() ) {
		if (
			is_array( $hook_extra ) &&
			! empty( $hook_extra['plugin'] ) &&
			defined( 'ADC_SECURITY_FILE' ) &&
			function_exists( 'plugin_basename' )
		) {
			if ( plugin_basename( ADC_SECURITY_FILE ) === $hook_extra['plugin'] ) {
				return true;
			}
			if ( ! $this->is_own_package_url( $package ) ) {
				return false;
			}
		}

		if ( $this->is_own_package_url( $package ) ) {
			return true;
		}

		if ( is_string( $package ) && '' !== $package ) {
			$parts = parse_url( $package );
			$host  = is_array( $parts ) && ! empty( $parts['host'] ) ? strtolower( $parts['host'] ) : '';
			if ( 'objects.githubusercontent.com' === $host || 'release-assets.githubusercontent.com' === $host ) {
				$release = $this->get_latest_release();
				if ( $release && $this->find_release_asset( $release, self::ZIP_ASSET_NAME ) === $package ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Find a named asset in a GitHub release object and validate its URL.
	 *
	 * @param object $release  GitHub release object.
	 * @param string $filename Exact asset filename.
	 * @return string|false Allowed HTTPS download URL, or false.
	 */
	private function find_release_asset( $release, $filename ) {
		if ( empty( $release->assets ) || ! is_array( $release->assets ) ) {
			return false;
		}

		foreach ( $release->assets as $asset ) {
			if ( isset( $asset->name, $asset->browser_download_url ) && $filename === $asset->name ) {
				if ( $this->is_allowed_asset_url( $asset->browser_download_url ) ) {
					return $asset->browser_download_url;
				}
				return false;
			}
		}

		return false;
	}

	/**
	 * Parse a sha256sum file body ("HASH  adc-security.zip" or bare "HASH").
	 *
	 * @param string $body     Raw .sha256 file contents.
	 * @param string $filename Expected archive filename.
	 * @return string|false Lowercase 64-char hex SHA-256 digest, or false.
	 */
	public static function parse_checksum( $body, $filename = self::ZIP_ASSET_NAME ) {
		$body = trim( (string) $body );
		if ( '' === $body ) {
			return false;
		}

		$lines = preg_split( '/\r\n|\r|\n/', $body );
		$lines = array_values( array_filter( array_map( 'trim', $lines ), 'strlen' ) );

		if ( empty( $lines ) ) {
			return false;
		}

		if ( 1 === count( $lines ) && preg_match( '/^([a-f0-9]{64})$/i', $lines[0], $m ) ) {
			return strtolower( $m[1] );
		}

		foreach ( $lines as $line ) {
			if ( preg_match( '/^([a-f0-9]{64})\s+\*?([^\s]+)$/i', $line, $m ) ) {
				if ( basename( $m[2] ) === $filename ) {
					return strtolower( $m[1] );
				}
			}
		}

		return false;
	}

	/**
	 * Verify the downloaded plugin package against the release's published
	 * SHA-256 checksum before WordPress installs it.
	 *
	 * Other plugins' packages pass through untouched. For this plugin's own
	 * package, every failure mode fails closed with a WP_Error: disallowed URL,
	 * GitHub API failure, release mismatch, missing or unreadable .sha256 asset,
	 * malformed digest, or hash mismatch (deleting the temporary file).
	 *
	 * @param bool|WP_Error $reply      Short-circuit value from other filters.
	 * @param string        $package    Package URL WordPress is about to download.
	 * @param WP_Upgrader   $upgrader   Upgrader instance.
	 * @param array         $hook_extra Extra arguments passed by WP_Upgrader.
	 * @return bool|WP_Error|string
	 */
	public function verify_package_checksum( $reply, $package, $upgrader, $hook_extra = array() ) {
		if ( false !== $reply ) {
			return $reply;
		}

		if ( ! $this->is_own_plugin_package( $package, $hook_extra ) ) {
			return $reply;
		}

		if ( ! $this->is_allowed_asset_url( $package ) ) {
			return new WP_Error( 'adc_update_invalid_package_url', 'ADC Security: the update package URL is not an allowed HTTPS release asset for this repository. Update aborted.' );
		}

		$release = $this->get_latest_release();
		if ( ! $release ) {
			return new WP_Error( 'adc_update_release_unavailable', 'ADC Security: release metadata could not be retrieved from GitHub to verify the update. Update aborted.' );
		}

		$download_url = $this->find_release_asset( $release, self::ZIP_ASSET_NAME );
		if ( ! $download_url || $download_url !== $package ) {
			// Bypass transient cache once in case a newer release was just published.
			$release = $this->get_latest_release( true );
			if ( ! $release ) {
				return new WP_Error( 'adc_update_release_unavailable', 'ADC Security: release metadata could not be retrieved from GitHub to verify the update. Update aborted.' );
			}
			$download_url = $this->find_release_asset( $release, self::ZIP_ASSET_NAME );
			if ( ! $download_url || $download_url !== $package ) {
				return new WP_Error( 'adc_update_package_mismatch', 'ADC Security: the update package URL does not match the latest verified release. Check for updates again and retry.' );
			}
		}

		$checksum_url = $this->find_release_asset( $release, self::CHECKSUM_ASSET_NAME );
		if ( ! $checksum_url ) {
			return new WP_Error( 'adc_update_checksum_missing', 'ADC Security: the release does not provide a valid SHA-256 checksum asset. Update aborted.' );
		}

		$checksum_request = wp_remote_get( $checksum_url, array(
			'timeout'   => 15,
			'sslverify' => true,
		) );

		if ( is_wp_error( $checksum_request ) || 200 !== (int) wp_remote_retrieve_response_code( $checksum_request ) ) {
			return new WP_Error( 'adc_update_checksum_unavailable', 'ADC Security: the release checksum could not be retrieved. Update aborted.' );
		}

		$expected = self::parse_checksum( wp_remote_retrieve_body( $checksum_request ), self::ZIP_ASSET_NAME );
		if ( false === $expected ) {
			return new WP_Error( 'adc_update_checksum_invalid', 'ADC Security: the release checksum has an unexpected format. Update aborted.' );
		}

		if ( ! function_exists( 'download_url' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}

		$temp_file = download_url( $package );
		if ( is_wp_error( $temp_file ) ) {
			return $temp_file;
		}

		$actual = ( is_string( $temp_file ) && is_readable( $temp_file ) ) ? hash_file( 'sha256', $temp_file ) : false;
		if ( ! is_string( $actual ) || ! hash_equals( $expected, strtolower( $actual ) ) ) {
			if ( is_string( $temp_file ) && '' !== $temp_file ) {
				if ( function_exists( 'wp_delete_file' ) ) {
					wp_delete_file( $temp_file );
				} elseif ( is_file( $temp_file ) ) {
					@unlink( $temp_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				}
			}
			return new WP_Error( 'adc_update_checksum_mismatch', 'ADC Security: the downloaded update package failed checksum verification. Update aborted.' );
		}

		return $temp_file;
	}

	/**
	 * Extract the WP "Tested up to" version from the release body.
	 *
	 * Looks for patterns like "Tested up to: 6.7" or "Tested: 6.7".
	 *
	 * @param object $release GitHub release object.
	 * @return string
	 */
	private function get_wp_tested_version( $release ) {
		$body = isset( $release->body ) ? $release->body : '';

		if ( preg_match( '/Tested\s+(?:up\s+to)?\s*:?\s*(\d+\.\d+(?:\.\d+)?)/i', $body, $m ) ) {
			return $m[1];
		}

		return '';
	}

	/**
	 * Format the plain-text release body as safe HTML for the details popup.
	 *
	 * @param object $release GitHub release object.
	 * @return string
	 */
	private function get_release_body_html( $release ) {
		$body = isset( $release->body ) ? $release->body : '';

		if ( '' === $body ) {
			return '<p>No release notes available.</p>';
		}

		return nl2br( esc_html( $body ) );
	}

	/**
	 * Return icon metadata for WordPress update and plugin-information views.
	 *
	 * @return array<string,string>
	 */
	private function get_plugin_icons() {
		$icon_url = ADC_SECURITY_URL . 'assets/svg/icon-menu.svg';

		return array(
			'1x'  => $icon_url,
			'2x'  => $icon_url,
			'svg' => $icon_url,
		);
	}
}
