<?php
/**
 * ADC Security Vulnerabilities Class
 *
 * Zero-configuration component health scan with two independent signals:
 *
 * 1. Plugin maintenance health (always on): flags installed plugins that are
 *    closed in the WordPress.org directory or haven't shipped an update in
 *    over two years. Checks rotate and use only the WordPress.org plugins API.
 * 2. Known-vulnerability cross-reference (opt-in): matches the installed
 *    WordPress core version and installed plugins and themes against the
 *    public WPVulnerability database API (https://www.wpvulnerability.net),
 *    which is free and needs no API key. Only the core version and component
 *    slugs are sent — never site URLs, users or content.
 *
 * The feed is a cross-reference, not a proof of cleanliness: an empty result
 * does not mean a component is safe (coverage is only as complete as the
 * upstream database), so it never replaces installing updates.
 *
 * The result set is intentionally plain data (array of findings, each with
 * 'component', 'issue' and 'detail') so it can be rendered, counted by the
 * security score, or extended by another provider. The
 * 'adc_security_vulnerability_findings' filter remains the extension point for
 * a paid feed (WPScan, Patchstack, ...) on top of the free data.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Vulnerabilities {

	const CRON_HOOK       = 'adc_security_vuln_scan';
	const SCAN_NOW_HOOK   = 'adc_security_vuln_scan_now';
	const RESULT_OPTION   = 'adc_security_vuln_result';
	const ALERTED_OPTION  = 'adc_security_vuln_alerted';
	const ABANDONED_YEARS = 2;
	const MAINTENANCE_LOOKUPS_PER_SCAN = 25;

	/**
	 * Base URL of the free WPVulnerability API.
	 */
	const FEED_BASE = 'https://www.wpvulnerability.net';

	/**
	 * How long a component response is cached before it is fetched again.
	 */
	const FEED_CACHE_TTL = 12 * HOUR_IN_SECONDS;

	/**
	 * Component lookups performed per scan run. Core goes first, and the
	 * remaining slots rotate through plugins and themes.
	 */
	const FEED_LOOKUPS_PER_SCAN = 25;

	public function __construct() {
		add_action( self::CRON_HOOK, array( $this, 'run_scan' ) );
		add_action( self::SCAN_NOW_HOOK, array( $this, 'run_scan' ) );

		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK );
		}
	}

	public static function request_scan(): void {
		$now       = time();
		$scheduled = wp_next_scheduled( self::CRON_HOOK );
		if ( ( false === $scheduled || $scheduled > $now + 60 ) && ! wp_next_scheduled( self::SCAN_NOW_HOOK ) ) {
			// Use a separate hook so core's 10-minute duplicate window does not block this request.
			wp_schedule_single_event( $now, self::SCAN_NOW_HOOK );
		}
	}

	public static function clear_schedules(): void {
		wp_clear_scheduled_hook( self::CRON_HOOK );
		wp_clear_scheduled_hook( self::SCAN_NOW_HOOK );
	}

	/**
	 * Run the scan and store results.
	 */
	public function run_scan() {
		if ( class_exists( 'ADC_Security_Cron_Health' ) ) {
			ADC_Security_Cron_Health::record( self::CRON_HOOK );
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( ! function_exists( 'plugins_api' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin-install.php';
		}

		$active_plugins = get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$active_plugins = array_merge( $active_plugins, array_keys( get_site_option( 'active_sitewide_plugins', array() ) ) );
		}
		$active  = array_fill_keys( $active_plugins, true );
		$plugins = get_plugins();
		ksort( $plugins, SORT_STRING );
		$plugins = array_intersect_key( $plugins, $active ) + $plugins;

		$components  = $this->installed_components( $plugins, $active );
		$previous    = get_option( self::RESULT_OPTION, array() );
		$previous    = is_array( $previous ) ? $previous : array();
		$maintenance = $this->refresh_maintenance( $plugins, $active, $previous );
		$findings    = array_values( $maintenance['maintenance_findings'] );
		$feed        = $this->refresh_feed( $components, $previous );

		if ( ! empty( $feed['findings'] ) ) {
			$findings = array_merge( $findings, $feed['findings'] );
		}

		/**
		 * Let an optional external provider add its own findings, e.g.
		 * matched CVEs from a paid feed. Each entry should look like the
		 * ones this class produces: array( 'component', 'issue', 'detail' ).
		 *
		 * @param array $findings       Findings so far.
		 * @param array $active_plugins Active plugin files.
		 */
		$findings = apply_filters( 'adc_security_vulnerability_findings', $findings, $active_plugins );
		$alert_components = $this->send_digest( $findings, $components, $previous['alert_components'] ?? array() );

		update_option(
			self::RESULT_OPTION,
			array_merge(
				$maintenance,
				array(
					'scanned_at'       => time(),
					'findings'         => $findings,
					'feed_checked_at'  => $feed['feed_checked_at'],
					'feed_offset'      => $feed['feed_offset'],
					'feed_cache'       => $feed['feed_cache'],
					'alert_components' => $alert_components,
				)
			),
			false
		);
	}

	// -------------------------------------------------------------------------
	// Signal 1: plugin maintenance health
	// -------------------------------------------------------------------------

	/**
	 * @param array $plugins  Installed plugin headers, active first.
	 * @param array $active   Active plugin files keyed by path.
	 * @param array $previous Previous stored result.
	 * @return array Maintenance findings and next batch offset.
	 */
	private function refresh_maintenance( array $plugins, array $active, array $previous ) {
		$queue = array_filter(
			$plugins,
			static function ( $plugin ) {
				return '' !== (string) ( $plugin['Version'] ?? '' );
			}
		);
		$findings = array_intersect_key( $previous['maintenance_findings'] ?? array(), $queue );
		$files  = array_keys( $queue );
		$count  = count( $files );
		$offset = (int) ( $previous['maintenance_offset'] ?? 0 );
		if ( $offset < 0 || $offset >= $count ) {
			$offset = 0;
		}

		$limit = min( self::MAINTENANCE_LOOKUPS_PER_SCAN, $count );
		for ( $i = 0; $i < $limit; ++$i ) {
			$plugin_file = $files[ ( $offset + $i ) % $count ];
			$finding     = $this->check_plugin( $plugin_file, $queue[ $plugin_file ] );
			if ( $finding ) {
				$findings[ $plugin_file ] = $finding;
			} elseif ( null === $finding ) {
				unset( $findings[ $plugin_file ] );
			}
		}

		foreach ( $findings as $file => &$finding ) {
			$finding['type']    = 'plugin';
			$finding['slug']    = self::plugin_slug( $file );
			$finding['version'] = (string) $queue[ $file ]['Version'];
			$finding['active']  = isset( $active[ $file ] );
		}
		unset( $finding );

		return array(
			'maintenance_findings' => $findings,
			'maintenance_offset'   => $count ? ( $offset + $limit ) % $count : 0,
		);
	}

	/**
	 * @param string $plugin_file Relative plugin file.
	 * @return string WordPress.org slug.
	 */
	private static function plugin_slug( $plugin_file ) {
		$slash = strpos( $plugin_file, '/' );
		return false === $slash ? basename( $plugin_file, '.php' ) : substr( $plugin_file, 0, $slash );
	}

	/**
	 * @param string $plugin_file Relative plugin file, e.g. "foo/foo.php".
	 * @param array  $plugin_data Plugin header data from get_plugins().
	 * @return array|false|null Finding, false on failure, or null if clear.
	 */
	private function check_plugin( $plugin_file, array $plugin_data ) {
		$slug = self::plugin_slug( $plugin_file );
		if ( 'adc-security' === $slug ) {
			return null; // Not hosted on WordPress.org; the name could belong to someone else there.
		}

		$response = plugins_api(
			'plugin_information',
			array(
				'slug'   => $slug,
				'fields' => array( 'last_updated' => true ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return $this->check_closed_plugin( $slug, $plugin_data['Name'] ?? $slug, $response );
		}

		if ( ! isset( $response->last_updated ) || ! is_string( $response->last_updated ) ) {
			return false;
		}

		$last_updated = strtotime( $response->last_updated );
		if ( ! $last_updated ) {
			return false;
		}

		$age_years = ( time() - $last_updated ) / YEAR_IN_SECONDS;
		if ( $age_years < self::ABANDONED_YEARS ) {
			return null;
		}

		return array(
			'component' => isset( $plugin_data['Name'] ) ? $plugin_data['Name'] : $slug,
			'plugin'    => isset( $plugin_data['Name'] ) ? $plugin_data['Name'] : $slug,
			'issue'     => 'abandoned',
			'detail'    => sprintf(
				/* translators: %s: human-readable time since last update, e.g. "2 years" */
				__( 'No update on WordPress.org in over %s.', 'adc-security' ),
				human_time_diff( $last_updated )
			),
		);
	}

	/**
	 * Check for a directory closure after plugins_api() fails.
	 *
	 * @param string   $slug     WordPress.org slug.
	 * @param string   $name     Plugin display name.
	 * @param WP_Error $response Plugin information error.
	 * @return array|false|null Closure finding, false on failure, or null if not listed.
	 */
	private function check_closed_plugin( $slug, $name, $response ) {
		$message = $response->get_error_message();
		if ( in_array( $message, array( 'Plugin not found.', 'Plugin not found' ), true ) ) {
			return null; // Premium/custom plugin, not a confirmed closure.
		}

		$data   = (array) $response->get_error_data();
		$closed = 'closed' === $message || 'closed' === ( $data['error'] ?? null );
		$date   = $closed && is_string( $data['closed_date'] ?? null ) ? $data['closed_date'] : '';

		if ( '' === $date ) {
			// Core retains the "closed" error message but discards the closed_date field.
			$key     = 'adc_vuln_' . md5( 'wordpress.org/plugin/' . $slug );
			$details = get_transient( $key );
			if ( ! is_array( $details ) ) {
				$raw = wp_remote_get( 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&slug=' . rawurlencode( $slug ), array( 'timeout' => 5 ) );
				$details = array();
				if ( ! is_wp_error( $raw ) && in_array( (int) wp_remote_retrieve_response_code( $raw ), array( 200, 404, 410 ), true ) ) {
					$payload = json_decode( wp_remote_retrieve_body( $raw ), true );
					if ( 'closed' === ( $payload['error'] ?? null ) ) {
						$details = array( 'closed_date' => is_string( $payload['closed_date'] ?? null ) ? $payload['closed_date'] : '' );
					}
				}
				set_transient( $key, $details, self::FEED_CACHE_TTL );
			}
			$closed = $closed || isset( $details['closed_date'] );
			$date   = $details['closed_date'] ?? '';
		}

		if ( ! $closed ) {
			return false;
		}

		$finding = array(
			'component' => $name,
			'plugin'    => $name,
			'issue'     => 'closed',
			'detail'    => __( 'Closed on WordPress.org.', 'adc-security' ),
		);
		if ( '' !== $date ) {
			$finding['closed_date'] = $date;
			/* translators: %s: date the plugin was closed. */
			$finding['detail'] = sprintf( __( 'Closed on WordPress.org on %s.', 'adc-security' ), $date );
		}

		return $finding;
	}

	// -------------------------------------------------------------------------
	// Signal 2: known-vulnerability cross-reference (opt-in)
	// -------------------------------------------------------------------------

	/**
	 * @return bool Whether the external vulnerability feed is enabled.
	 */
	public function is_feed_enabled() {
		$options = get_option( ADC_Security_Settings::OPTION_NAME, array() );
		return ! empty( $options['vulnerability_feed_enabled'] );
	}

	/**
	 * Build the installed component queue, with active plugins before inactive ones.
	 */
	private function installed_components( array $plugins, array $active ) {
		$components = array(
			'core:wordpress' => array(
				'type'    => 'core',
				'slug'    => 'wordpress',
				'name'    => 'WordPress',
				'version' => (string) get_bloginfo( 'version' ),
				'active'  => true,
			),
		);

		foreach ( $plugins as $file => $plugin ) {
			$slug = self::plugin_slug( $file );
			if ( ! $slug || 'adc-security' === $slug || isset( $components[ 'plugin:' . $slug ] ) ) {
				continue;
			}
			$components[ 'plugin:' . $slug ] = array(
				'type'    => 'plugin',
				'slug'    => $slug,
				'name'    => $plugin['Name'] ?? $slug,
				'version' => (string) ( $plugin['Version'] ?? '' ),
				'active'  => isset( $active[ $file ] ),
			);
		}

		$stylesheet = get_stylesheet();
		$template   = get_template();
		$themes     = wp_get_themes();
		ksort( $themes, SORT_STRING );
		foreach ( $themes as $slug => $theme ) {
			$slug = (string) $slug;
			$components[ 'theme:' . $slug ] = array(
				'type'    => 'theme',
				'slug'    => $slug,
				'name'    => $theme->get( 'Name' ) ?: $slug,
				'version' => (string) $theme->get( 'Version' ),
				'active'  => $slug === $stylesheet || $slug === $template,
			);
		}

		return $components;
	}

	/**
	 * Refresh core and one rotating batch. A failed request never invalidates
	 * a past answer for the same installed version.
	 */
	private function refresh_feed( array $components, array $previous ) {
		if ( ! $this->is_feed_enabled() ) {
			return array(
				'feed_cache'      => array(),
				'feed_offset'     => 0,
				'feed_checked_at' => 0,
				'findings'        => array(),
			);
		}

		$core     = $components['core:wordpress'];
		$core_key = 'core:' . $core['version'];
		unset( $components['core:wordpress'] );
		$queue  = array_filter(
			$components,
			static function ( $component ) {
				return '' !== $component['version'];
			}
		);
		$keys   = array_keys( $queue );
		$count  = count( $keys );
		$offset = max( 0, (int) ( $previous['feed_offset'] ?? 0 ) );
		if ( $offset >= $count ) {
			$offset = 0;
		}

		$installed  = array( $core_key => $core ) + $queue;
		$cache      = array_intersect_key( $previous['feed_cache'] ?? array(), $installed );
		$checked_at = (int) ( $previous['feed_checked_at'] ?? 0 );
		$limit      = (int) apply_filters( 'adc_security_vulnerability_feed_lookups_per_scan', self::FEED_LOOKUPS_PER_SCAN );
		$batch      = '' !== $core['version'] ? array( $core_key => $core ) : array();
		$limit      = min( $count, max( 1, min( $limit, self::FEED_LOOKUPS_PER_SCAN - count( $batch ) ) ) );
		for ( $i = 0; $i < $limit; ++$i ) {
			$key           = $keys[ ( $offset + $i ) % $count ];
			$batch[ $key ] = $queue[ $key ];
		}

		foreach ( $batch as $key => $component ) {
			$identifier = 'core' === $component['type'] ? $component['version'] : $component['slug'];
			$payload    = $this->fetch_component( $component['type'] . '/' . rawurlencode( $identifier ) );
			if ( null !== $payload ) {
				$checked_at    = time();
				$cache[ $key ] = array(
					'checked_at' => $checked_at,
					'version'    => $component['version'],
					'findings'   => $this->build_findings( $component, $payload ),
				);
			}
		}

		$findings = array();
		foreach ( $installed as $key => $component ) {
			$entry = $cache[ $key ] ?? array();
			// Pre-upgrade plugin cache entries have no trustworthy installed version.
			$version = $entry['version'] ?? ( $key === $core_key ? $core['version'] : '' );
			if ( '' !== $version && $version !== $component['version'] ) {
				continue;
			}
			foreach ( $entry['findings'] ?? array() as $finding ) {
				$finding['type']    = $component['type'];
				$finding['slug']    = $component['slug'];
				$finding['active']  = $component['active'];
				$finding['version'] = $version;
				$findings[]         = $finding;
			}
		}

		return array(
			'feed_cache'      => $cache,
			'feed_offset'     => $count ? ( $offset + $limit ) % $count : 0,
			'feed_checked_at' => $checked_at,
			'findings'        => $findings,
		);
	}

	/**
	 * Turn a feed payload into findings for one installed version.
	 */
	private function build_findings( array $component, array $payload ) {
		$findings = array();
		$label    = 'core' === $component['type'] ? 'WordPress ' . $component['version'] : $component['name'];

		foreach ( self::match_vulnerabilities( $payload, $component['version'] ) as $match ) {
			$findings[] = array(
				'component'     => $label,
				'plugin'        => $label,
				'issue'         => 'vulnerable',
				'detail'        => self::describe_match( $match ),
				'cve'           => $match['cve'],
				'severity'      => $match['severity'],
				'score'         => $match['score'],
				'fixed_version' => $match['fixed_version'],
				'unfixed'       => $match['unfixed'],
			);
		}

		return $findings;
	}

	/**
	 * Fetch and cache one component, distinguishing a request failure from a
	 * successful answer with no vulnerabilities.
	 *
	 * @param string $path Path below the API base, e.g. "plugin/woocommerce".
	 * @return array|null Decoded response, or null on failure.
	 */
	private function fetch_component( $path ) {
		$key    = 'adc_vuln_' . md5( $path );
		$cached = get_transient( $key );

		if ( '' === $cached ) {
			return null;
		}
		if ( self::is_feed_payload( $cached ) ) {
			return $cached;
		}

		$response = wp_remote_get(
			self::FEED_BASE . '/' . $path . '/',
			array(
				'timeout'    => 15,
				'sslverify'  => true,
				'user-agent' => 'ADC-Security-Plugin/' . ( defined( 'ADC_SECURITY_VERSION' ) ? ADC_SECURITY_VERSION : '0' ),
				'headers'    => array( 'Accept' => 'application/json' ),
			)
		);

		$payload = ! is_wp_error( $response ) && 200 === (int) wp_remote_retrieve_response_code( $response )
			? json_decode( wp_remote_retrieve_body( $response ), true ) : null;
		if ( ! self::is_feed_payload( $payload ) ) {
			set_transient( $key, '', HOUR_IN_SECONDS );
			return null;
		}

		set_transient( $key, $payload, self::FEED_CACHE_TTL );

		return $payload;
	}

	/**
	 * Only accept a successful envelope with a list or explicit null.
	 */
	private static function is_feed_payload( $payload ): bool {
		if ( ! in_array( $payload['error'] ?? null, array( 0, '0' ), true )
			|| ! is_array( $payload['data'] ?? null )
			|| ! array_key_exists( 'vulnerability', $payload['data'] ) ) {
			return false;
		}

		$list = $payload['data']['vulnerability'];
		return null === $list || ( is_array( $list ) && array_values( $list ) === $list );
	}

	/**
	 * Send one digest, returning the component index for the bounded hash list.
	 * The index lets us prune uninstalled components without deleting history
	 * when a CVE disappears from the feed or a version changes.
	 */
	private function send_digest( array $findings, array $components, array $previous_index ): array {
		$stored  = (array) get_option( self::ALERTED_OPTION, array() );
		$alerted = array_intersect_key( $previous_index, array_fill_keys( $stored, true ) );
		$alerted = array_intersect( $alerted, array_keys( $components ) );
		$pending = array();
		$lines   = array();

		foreach ( $findings as $finding ) {
			$key = ( $finding['type'] ?? '' ) . ':' . ( $finding['slug'] ?? '' );
			if ( ! isset( $components[ $key ] ) || '' === ( $finding['version'] ?? '' ) || $components[ $key ]['version'] !== $finding['version'] ) {
				continue;
			}

			$closed = 'closed' === ( $finding['issue'] ?? '' );
			$ids    = $closed ? array( 'closed' ) : ( 'vulnerable' === ( $finding['issue'] ?? '' ) ? (array) ( $finding['cve'] ?? array() ) : array() );
			$new    = array();
			foreach ( $ids as $id ) {
				if ( ! $closed && ( ! is_string( $id ) || ! preg_match( '/^CVE-\d{4}-\d{4,}$/D', $id ) ) ) {
					continue;
				}
				$hash = md5( $finding['type'] . '|' . $finding['slug'] . '|' . $id . '|' . $finding['version'] );
				if ( ! isset( $alerted[ $hash ] ) && ! isset( $pending[ $hash ] ) ) {
					$pending[ $hash ] = $key;
					$new[]            = $id;
				}
			}
			if ( ! $new ) {
				continue;
			}

			$detail = $closed ? __( 'Closed on WordPress.org', 'adc-security' ) : implode( ', ', $new );
			if ( '' !== ( $finding['score'] ?? '' ) ) {
				/* translators: 1: CVE identifiers, 2: CVSS score. */
				$detail = sprintf( __( '%1$s (CVSS %2$s)', 'adc-security' ), $detail, $finding['score'] );
			}
			if ( $closed ) {
				$fix = __( 'no more updates; replace it', 'adc-security' );
			} elseif ( ! empty( $finding['unfixed'] ) ) {
				$fix = __( 'no fix yet', 'adc-security' );
			} else {
				$fix = __( 'install the latest update', 'adc-security' );
			}
			if ( ! empty( $finding['fixed_version'] ) ) {
				/* translators: %s: first version outside the affected range. */
				$fix = sprintf( __( 'fixed in %s', 'adc-security' ), $finding['fixed_version'] );
			}

			$lines[] = sprintf(
				/* translators: 1: component name, 2: installed version, 3: activity status, 4: vulnerability details, 5: fix information. */
				__( '%1$s %2$s (%3$s): %4$s — %5$s.', 'adc-security' ),
				$components[ $key ]['name'],
				$finding['version'],
				$components[ $key ]['active'] ? __( 'active', 'adc-security' ) : __( 'inactive', 'adc-security' ),
				$detail,
				$fix
			);
		}

		if ( $lines ) {
			/**
			 * Filter recipients for the vulnerability digest; return an empty list to disable it.
			 *
			 * @param string[] $recipients Admin email address by default.
			 */
			$recipients = array_filter( (array) apply_filters( 'adc_security_vulnerability_alert_recipients', array( get_option( 'admin_email' ) ) ) );
			if ( $recipients ) {
				$site = wp_strip_all_tags( get_bloginfo( 'name' ), true );
				/* translators: 1: number of new findings, 2: site name. */
				$subject = sprintf( __( 'ADC Security: %1$d new known vulnerabilities on %2$s', 'adc-security' ), count( $lines ), $site );
				$message = $site . "\n\n" . implode( "\n", $lines ) . "\n\n"
					. __( 'WordPress Updates:', 'adc-security' ) . ' ' . network_admin_url( 'update-core.php' );
				if ( true === wp_mail( $recipients, $subject, wp_strip_all_tags( $message ) ) ) {
					$alerted += $pending;
				}
			}
		}

		$alerted = array_slice( $alerted, -500, null, true );
		$hashes  = array_keys( $alerted );
		if ( $hashes !== $stored ) {
			update_option( self::ALERTED_OPTION, $hashes, false );
		}
		return $alerted;
	}

	// -------------------------------------------------------------------------
	// Pure matchers (unit tested without WordPress)
	// -------------------------------------------------------------------------

	/**
	 * Whether one feed entry applies to the installed version.
	 *
	 * The API expresses affected ranges with PHP version_compare() operators
	 * ("lt", "le", "eq", "ne", "gt", "ge"). An entry without bounds applies to
	 * every version — which is how the core endpoint reports, since it is
	 * already scoped to the version that was requested.
	 *
	 * @param array  $vulnerability Feed entry.
	 * @param string $version       Installed version.
	 * @return bool
	 */
	public static function matches_version( array $vulnerability, $version ) {
		$operators = isset( $vulnerability['operator'] ) && is_array( $vulnerability['operator'] ) ? $vulnerability['operator'] : array();

		$min = isset( $operators['min_version'] ) && is_string( $operators['min_version'] ) && '' !== $operators['min_version'] ? $operators['min_version'] : null;
		$max = isset( $operators['max_version'] ) && is_string( $operators['max_version'] ) && '' !== $operators['max_version'] ? $operators['max_version'] : null;

		if ( null === $min && null === $max ) {
			return true;
		}

		if ( '' === (string) $version ) {
			return false; // Unknown installed version: never claim a match.
		}

		$map = array(
			'lt' => '<',
			'le' => '<=',
			'eq' => '=',
			'ne' => '!=',
			'gt' => '>',
			'ge' => '>=',
		);

		if ( null !== $min ) {
			$raw    = isset( $operators['min_operator'] ) ? strtolower( (string) $operators['min_operator'] ) : 'ge';
			$symbol = isset( $map[ $raw ] ) ? $map[ $raw ] : '>=';

			if ( ! version_compare( (string) $version, $min, $symbol ) ) {
				return false;
			}
		}

		if ( null !== $max ) {
			$raw    = isset( $operators['max_operator'] ) ? strtolower( (string) $operators['max_operator'] ) : 'lt';
			$symbol = isset( $map[ $raw ] ) ? $map[ $raw ] : '<';

			if ( ! version_compare( (string) $version, $max, $symbol ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Extract every feed entry that applies to the installed version.
	 *
	 * @param array  $payload Decoded API response.
	 * @param string $version Installed version.
	 * @return array<int,array{cve:string[],title:string,score:string,severity:string,unfixed:bool,fixed_version:string}>
	 */
	public static function match_vulnerabilities( array $payload, $version ) {
		if ( isset( $payload['error'] ) && 0 !== (int) $payload['error'] ) {
			return array();
		}

		$data = isset( $payload['data'] ) && is_array( $payload['data'] ) ? $payload['data'] : array();
		$list = isset( $data['vulnerability'] ) && is_array( $data['vulnerability'] ) ? $data['vulnerability'] : array();

		$matches = array();

		foreach ( $list as $vulnerability ) {
			if ( ! is_array( $vulnerability ) || ! self::matches_version( $vulnerability, $version ) ) {
				continue;
			}

			$matches[] = self::summarize( $vulnerability );
		}

		return $matches;
	}

	/**
	 * Reduce one feed entry to the fields the finding needs.
	 *
	 * @param array $vulnerability Feed entry.
	 * @return array{cve:string[],title:string,score:string,severity:string,unfixed:bool,fixed_version:string}
	 */
	private static function summarize( array $vulnerability ) {
		$cve = array();

		if ( isset( $vulnerability['source'] ) && is_array( $vulnerability['source'] ) ) {
			foreach ( $vulnerability['source'] as $source ) {
				$id = isset( $source['id'] ) && is_string( $source['id'] ) ? trim( $source['id'] ) : '';

				if ( '' !== $id && preg_match( '/^CVE-\d{4}-\d{4,}$/i', $id ) ) {
					$cve[] = strtoupper( $id );
				}
			}
		}

		$score    = '';
		$severity = '';
		$impact   = isset( $vulnerability['impact'] ) && is_array( $vulnerability['impact'] ) ? $vulnerability['impact'] : array();

		foreach ( array( 'cvss3', 'cvss4', 'cvss' ) as $key ) {
			if ( isset( $impact[ $key ]['score'] ) && '' !== (string) $impact[ $key ]['score'] ) {
				$score    = (string) $impact[ $key ]['score'];
				$severity = isset( $impact[ $key ]['severity'] ) ? (string) $impact[ $key ]['severity'] : '';
				break;
			}
		}

		$operator = $vulnerability['operator'] ?? array();
		$unfixed  = ! empty( $operator['unfixed'] );
		// Only a strict upper bound identifies a specific version outside the range.
		$fixed = ! $unfixed && 'lt' === ( $operator['max_operator'] ?? null ) ? ( $operator['max_version'] ?? '' ) : '';

		return array(
			'cve'           => array_values( array_unique( $cve ) ),
			'title'         => isset( $vulnerability['name'] ) ? (string) $vulnerability['name'] : '',
			'score'         => $score,
			'severity'      => $severity,
			'unfixed'       => $unfixed,
			'fixed_version' => is_string( $fixed ) ? $fixed : '',
		);
	}

	/**
	 * Build the human-readable finding detail from a summary.
	 *
	 * @param array $match Summary from summarize().
	 * @return string
	 */
	private static function describe_match( array $match ) {
		$ids = ! empty( $match['cve'] ) ? implode( ', ', $match['cve'] ) : $match['title'];

		if ( '' === $ids ) {
			$ids = __( 'Known vulnerability', 'adc-security' );
		}

		if ( '' !== $match['fixed_version'] ) {
			/* translators: %s: first version outside the affected range. */
			$suffix = sprintf( __( 'fixed in %s', 'adc-security' ), $match['fixed_version'] );
		} elseif ( $match['unfixed'] ) {
			$suffix = __( 'no fixed version published yet', 'adc-security' );
		} else {
			$suffix = __( 'install the latest update', 'adc-security' );
		}

		if ( '' !== $match['score'] ) {
			/* translators: 1: CVE identifiers, 2: CVSS score, 3: remediation note. */
			return sprintf( __( '%1$s (CVSS %2$s) — %3$s.', 'adc-security' ), $ids, $match['score'], $suffix );
		}

		/* translators: 1: CVE identifiers, 2: remediation note. */
		return sprintf( __( '%1$s — %2$s.', 'adc-security' ), $ids, $suffix );
	}

	/**
	 * @return array{scanned_at:int,findings:array}
	 */
	public static function get_last_result() {
		return get_option(
			self::RESULT_OPTION,
			array(
				'scanned_at' => 0,
				'findings'   => array(),
			)
		);
	}
}
