<?php
/**
 * ADC Security Integrity Class
 *
 * Integrity checks, all budgeted so they don't time out on shared hosting:
 *  1. Core file checksums and unexpected PHP files under wp-admin and
 *     wp-includes, compared against the official list for this WP version.
 *  2. Installed plugin file checksums where WordPress.org publishes them.
 *     Themes are not verified; there is no equivalent theme checksum API.
 *  3. PHP-like files and common webshell patterns in the uploads directory.
 *
 * A full pass is kicked off weekly and processes a bounded batch of files
 * per invocation, rescheduling itself via wp_schedule_single_event() until
 * the whole tree has been covered.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Integrity {

	const WEEKLY_HOOK    = 'adc_security_integrity_scan';
	const TICK_HOOK       = 'adc_security_integrity_tick';
	const STATE_OPTION    = 'adc_security_integrity_state';
	const RESULT_OPTION   = 'adc_security_integrity_result';
	const FILES_PER_TICK   = 400;
	const PACKAGES_PER_TICK = 5;
	const TIME_BUDGET_SEC  = 4;
	const CHECKSUM_CACHE_TTL = DAY_IN_SECONDS;
	const STATE_SCHEMA = 1;
	const MAX_FINDINGS_PER_LIST = 500;
	const FINDING_LISTS = array( 'core_findings', 'plugin_theme_findings', 'upload_findings' );

	/**
	 * Regexes flagging common webshell / obfuscation idioms. Intentionally
	 * broad; results are for a human to review, not to auto-delete.
	 *
	 * @var string[]
	 */
	private static $suspicious_patterns = array(
		'/\beval\s*\(/i',
		'/\bbase64_decode\s*\(/i',
		'/\bgzinflate\s*\(/i',
		'/\bgzuncompress\s*\(/i',
		'/\bstr_rot13\s*\(/i',
		'/\bassert\s*\(\s*\$/i',
		'/\bcreate_function\s*\(/i',
		'/\bpreg_replace\s*\([^)]*\/e[\'"]/i',
	);

	public function __construct() {
		add_filter( 'cron_schedules', array( $this, 'register_weekly_schedule' ) ); // phpcs:ignore WordPress.WP.CronInterval.CronSchedulesInterval
		add_action( self::WEEKLY_HOOK, array( $this, 'start_scan' ) );
		add_action( self::TICK_HOOK, array( $this, 'run_tick' ) );

		if ( ! wp_next_scheduled( self::WEEKLY_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'weekly', self::WEEKLY_HOOK );
		}
	}

	/**
	 * Register a 'weekly' interval; WP core only ships hourly/twicedaily/daily.
	 *
	 * @param array $schedules Existing cron schedules.
	 * @return array
	 */
	public function register_weekly_schedule( $schedules ) {
		if ( ! isset( $schedules['weekly'] ) ) {
			$schedules['weekly'] = array(
				'interval' => 7 * DAY_IN_SECONDS,
				'display'  => __( 'Once Weekly', 'adc-security' ),
			);
		}
		return $schedules;
	}

	/**
	 * Kick off a fresh scan pass (called weekly, or on demand from the admin UI).
	 */
	public function start_scan() {
		$state = get_option(
			self::STATE_OPTION,
			array(
				'status' => 'idle',
			)
		);

		if ( 'running' === ( $state['status'] ?? '' ) && $this->is_current_state( $state ) ) {
			// A pass is already in progress; let it finish, even if its tick was lost.
			$this->schedule_tick();
			return;
		}

		global $wp_version;
		update_option(
			self::STATE_OPTION,
			array(
				'status'                => 'running',
				'started_at'            => time(),
				'schema'                => self::STATE_SCHEMA,
				'stage'                 => 'core',
				'core_version'          => $wp_version,
				'core_offset'           => 0,
				'core_checked'          => false,
				'queue'                 => array(),
				'core_findings'         => array(),
				'plugin_theme_findings' => array(),
				'upload_findings'       => array(),
			),
			false
		);

		if ( class_exists( 'ADC_Security_Cron_Health' ) ) {
			ADC_Security_Cron_Health::record( self::WEEKLY_HOOK );
		}

		$this->schedule_tick();
	}

	private function is_current_state( array $state ) {
		global $wp_version;
		return self::STATE_SCHEMA === ( $state['schema'] ?? null )
			&& isset( $state['core_offset'] )
			&& $wp_version === ( $state['core_version'] ?? null )
			&& ( $state['started_at'] ?? 0 ) >= time() - WEEK_IN_SECONDS;
	}

	/**
	 * Process one bounded batch of work, then reschedule or finalize.
	 */
	public function run_tick() {
		$state = get_option( self::STATE_OPTION, array() );
		if ( empty( $state ) || 'running' !== ( isset( $state['status'] ) ? $state['status'] : '' ) ) {
			return;
		}

		if ( ! $this->is_current_state( $state ) ) {
			$this->start_scan();
			return;
		}

		$deadline = microtime( true ) + self::TIME_BUDGET_SEC;

		if ( 'core' === $state['stage'] || 'core_added' === $state['stage'] ) {
			$state = $this->tick_core_checksums( $state, $deadline );
		} elseif ( 'plugins' === $state['stage'] ) {
			$state = $this->tick_package_checksums( $state, $deadline );
		} elseif ( 'uploads' === $state['stage'] ) {
			$state = $this->tick_uploads_scan( $state, $deadline );
		}

		if ( 'done' === $state['stage'] ) {
			$this->finalize( $state );
			return;
		}

		update_option( self::STATE_OPTION, $state, false );
		$this->schedule_tick();
	}

	private function schedule_tick() {
		if ( ! wp_next_scheduled( self::TICK_HOOK ) ) {
			wp_schedule_single_event( time() + 60, self::TICK_HOOK );
		}
	}

	// -------------------------------------------------------------------------
	// Stage 1: core checksums
	// -------------------------------------------------------------------------

	/**
	 * @param array $state    Current scan state.
	 * @param float $deadline microtime() budget to stop by.
	 * @return array Updated state.
	 */
	private function tick_core_checksums( array $state, $deadline ) {
		if ( ! function_exists( 'get_core_checksums' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}

		global $wp_local_package;
		$checksums = get_core_checksums( $state['core_version'], $wp_local_package ?? 'en_US' );

		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			$state['stage'] = 'plugins';
			$state['queue'] = array();
			return $state; // Core coverage remains false, even if some files were checked.
		}

		if ( 'core_added' === $state['stage'] ) {
			return $this->tick_added_core_files( $state, $checksums, $deadline );
		}

		$paths = array_keys( $checksums );
		sort( $paths, SORT_STRING );
		$count    = count( $paths );
		$optional = array( 'readme.html', 'license.txt', 'wp-config-sample.php' );

		// Always process at least one path, even if the request used up the budget.
		for ( $processed = 0; $state['core_offset'] < $count && $processed < self::FILES_PER_TICK; ++$processed ) {
			if ( $processed > 0 && microtime( true ) > $deadline ) {
				return $state;
			}

			$relative_path = $paths[ $state['core_offset']++ ];
			if ( 0 === strpos( $relative_path, 'wp-content/' ) ) {
				continue;
			}

			$full_path = ABSPATH . $relative_path;
			if ( ! file_exists( $full_path ) ) {
				if ( ! in_array( $relative_path, $optional, true ) ) {
					$this->record_finding( $state, 'core_findings', $relative_path, 'missing' );
				}
			} elseif ( ! is_file( $full_path ) || @md5_file( $full_path ) !== $checksums[ $relative_path ] ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				$this->record_finding( $state, 'core_findings', $relative_path, 'modified' );
			}
		}

		if ( $state['core_offset'] >= $count ) {
			$state['stage'] = 'core_added';
			$state['queue'] = array( 'wp-includes', 'wp-admin' );
		}

		return $state;
	}

	/**
	 * Walk core directories incrementally; don't follow directory symlinks.
	 *
	 * @param array $state     Current scan state.
	 * @param array $checksums Core checksum map.
	 * @param float $deadline  Tick deadline.
	 * @return array Updated state.
	 */
	private function tick_added_core_files( array $state, array $checksums, $deadline ) {
		for ( $processed = 0; $state['queue'] && $processed < self::FILES_PER_TICK; ++$processed ) {
			if ( $processed > 0 && microtime( true ) > $deadline ) {
				return $state;
			}

			$path = array_pop( $state['queue'] );
			$full = ABSPATH . $path;
			if ( is_dir( $full ) && ! is_link( $full ) ) {
				$children = @scandir( $full, SCANDIR_SORT_DESCENDING ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( false === $children ) {
					$state['core_walk_failed'] = true;
					continue;
				}
				foreach ( $children as $child ) {
					if ( '.' !== $child && '..' !== $child ) {
						$state['queue'][] = $path . '/' . $child;
					}
				}
			} elseif ( ! isset( $checksums[ $path ] ) && preg_match( '/\.php$/i', $path ) && is_file( $full ) ) {
				$this->record_finding( $state, 'core_findings', $path, 'added' );
			}
		}

		if ( ! $state['queue'] ) {
			$state['stage']        = 'plugins';
			$state['core_checked'] = empty( $state['core_walk_failed'] );
		}
		return $state;
	}

	// -------------------------------------------------------------------------
	// Stage 2: per-plugin checksums
	// -------------------------------------------------------------------------

	/**
	 * @param array $state    Current scan state.
	 * @param float $deadline microtime() budget to stop by.
	 * @return array Updated state.
	 */
	private function tick_package_checksums( array $state, $deadline ) {
		if ( empty( $state['queue_built'] ) ) {
			$state['queue']       = $this->build_plugin_queue();
			$state['queue_built'] = true;
		}

		$processed = 0;
		while ( ! empty( $state['queue'] ) ) {
			if ( $processed >= self::PACKAGES_PER_TICK || ! $this->check_package( reset( $state['queue'] ), $state, $deadline ) ) {
				return $state;
			}

			array_shift( $state['queue'] );
			++$processed;
		}

		$state['stage']       = 'uploads';
		$state['queue_built'] = false;
		return $state;
	}

	/**
	 * @return array List of {slug, version, dir, label} for installed plugins.
	 */
	private function build_plugin_queue() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$queue   = array();
		$plugins = get_plugins();
		ksort( $plugins, SORT_STRING );
		foreach ( $plugins as $plugin_file => $data ) {
			if ( false === strpos( $plugin_file, '/' ) ) {
				continue; // Single-file plugin; no reliable checksum path mapping.
			}

			$slug    = strtok( $plugin_file, '/' );
			$version = $data['Version'] ?? '';
			$key     = $slug . '/' . $version;
			if ( isset( $queue[ $key ] ) ) {
				continue;
			}

			$queue[ $key ] = array(
				'slug'    => $slug,
				'version' => $version,
				'dir'     => trailingslashit( WP_PLUGIN_DIR ) . $slug,
				'label'   => isset( $data['Name'] ) ? $data['Name'] : $slug,
			);
		}
		return $queue;
	}

	/**
	 * Compare a plugin against its published checksums, if available.
	 *
	 * @param array $item     {slug, version, dir, label}.
	 * @param array $state    State array, updated by reference.
	 * @param float $deadline Tick deadline.
	 * @return bool Whether the package was processed or skipped (false means deferred).
	 */
	private function check_package( array $item, array &$state, $deadline ) {
		if ( microtime( true ) > $deadline ) {
			return false;
		}
		if ( '' === $item['version'] || ! is_dir( $item['dir'] ) ) {
			return true;
		}

		$checksums = $this->get_package_checksums( $item['slug'], $item['version'] );
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			return true;
		}

		ksort( $checksums, SORT_STRING );
		foreach ( $checksums as $relative_path => $hashes ) {
			$full_path = trailingslashit( $item['dir'] ) . ltrim( $relative_path, '/' );

			// A path can have more than one valid hash (e.g. readme.txt is
			// sometimes rewritten during packaging), so normalize to a list.
			$expected = isset( $hashes['md5'] ) ? (array) $hashes['md5'] : array();
			$expected = array_filter( $expected );
			if ( empty( $expected ) ) {
				continue;
			}

			$path = 'plugin: ' . $item['label'] . ' — ' . $relative_path;
			if ( ! file_exists( $full_path ) ) {
				$this->record_finding( $state, 'plugin_theme_findings', $path, 'missing' );
			} elseif ( ! is_file( $full_path ) || ! in_array( @md5_file( $full_path ), $expected, true ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				$this->record_finding( $state, 'plugin_theme_findings', $path, 'modified' );
			}
		}
		return true;
	}

	/**
	 * @param string $slug    Plugin slug.
	 * @param string $version Installed version.
	 * @return array|null Map of relative path => {md5, sha256}, or null if unavailable.
	 */
	private function get_package_checksums( $slug, $version ) {
		$cache_key = 'adc_cksum_plugin_' . md5( $slug . '|' . $version );
		$cached    = get_transient( $cache_key );
		if ( false !== $cached ) {
			return '' === $cached ? null : $cached;
		}

		$url = sprintf( 'https://downloads.wordpress.org/plugin-checksums/%s/%s.json', rawurlencode( $slug ), rawurlencode( $version ) );

		$response = wp_remote_get( $url, array( 'timeout' => 8 ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			set_transient( $cache_key, '', self::CHECKSUM_CACHE_TTL );
			return null;
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		$files = isset( $data['files'] ) && is_array( $data['files'] ) ? $data['files'] : null;

		set_transient( $cache_key, null === $files ? '' : $files, self::CHECKSUM_CACHE_TTL );

		return $files;
	}

	// -------------------------------------------------------------------------
	// Stage 3: uploads scan
	// -------------------------------------------------------------------------

	/**
	 * @param array $state    Current scan state.
	 * @param float $deadline microtime() budget to stop by.
	 * @return array Updated state.
	 */
	private function tick_uploads_scan( array $state, $deadline ) {
		if ( empty( $state['queue'] ) && empty( $state['queue_built'] ) ) {
			$state['queue']       = array_reverse( $this->find_php_files_in_uploads() );
			$state['queue_built'] = true;
		}

		$processed = 0;
		while ( ! empty( $state['queue'] ) ) {
			if ( microtime( true ) > $deadline || $processed >= self::FILES_PER_TICK ) {
				return $state;
			}

			$path = array_pop( $state['queue'] );
			$this->scan_file_for_suspicious_content( $path, $state );
			++$processed;
		}

		$state['stage'] = 'done';
		return $state;
	}

	/**
	 * @return string[] Absolute paths to PHP-like files under uploads.
	 */
	private function find_php_files_in_uploads() {
		$upload_dir = wp_get_upload_dir();
		$base       = isset( $upload_dir['basedir'] ) ? $upload_dir['basedir'] : '';
		if ( '' === $base || ! is_dir( $base ) ) {
			return array();
		}

		$files = array();
		try {
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY,
				RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $iterator as $file ) {
				if ( $file->isFile() && preg_match( '/\.(php[3-8]?|phtml|pht|phar)$/i', $file->getFilename() ) ) {
					$files[] = $file->getPathname();
				}
			}
		} catch ( UnexpectedValueException $e ) {
			// Retain the paths found before an unreadable directory.
		}

		sort( $files, SORT_STRING );
		return $files;
	}

	/**
	 * @param string $path  Absolute file path.
	 * @param array  $state State array, updated by reference.
	 */
	private function scan_file_for_suspicious_content( $path, array &$state ) {
		$contents = @file_get_contents( $path, false, null, 0, 200001 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$relative = 0 === strpos( $path, ABSPATH ) ? substr( $path, strlen( ABSPATH ) ) : $path;
		if ( false !== $contents ) {
			if ( 0 === strcasecmp( basename( $path ), 'index.php' ) && strlen( $contents ) <= 200000 && $this->is_empty_upload_index( $contents ) ) {
				return;
			}

			foreach ( self::$suspicious_patterns as $pattern ) {
				if ( preg_match( $pattern, $contents ) ) {
					$this->record_finding( $state, 'upload_findings', $relative, $pattern );
					return;
				}
			}
		}

		$this->record_finding( $state, 'upload_findings', $relative, 'php-file' );
	}

	/**
	 * @param string $contents Complete contents of an uploads index.php.
	 * @return bool Whether the file is a harmless directory placeholder.
	 */
	private function is_empty_upload_index( $contents ) {
		if ( '' === trim( $contents ) || preg_match( '/^Silence is golden\.?$/i', trim( $contents ) ) ) {
			return true;
		}
		if ( ! function_exists( 'token_get_all' ) ) {
			return false;
		}

		foreach ( token_get_all( $contents ) as $token ) {
			if ( ! is_array( $token ) ) {
				return false;
			}
			if ( ! in_array( $token[0], array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) && ( T_INLINE_HTML !== $token[0] || '' !== trim( $token[1] ) ) ) {
				return false;
			}
		}
		return true;
	}

	// -------------------------------------------------------------------------
	// Finalization
	// -------------------------------------------------------------------------

	/**
	 * Store bounded details and keep a count and order-independent fingerprint
	 * of overflow entries so changes beyond the display limit still alert.
	 *
	 * @param array  $state  Current scan state.
	 * @param string $list   Finding list name.
	 * @param string $path   Display path.
	 * @param string $reason Finding reason or upload pattern.
	 */
	private function record_finding( array &$state, $list, $path, $reason ) {
		if ( count( $state[ $list ] ) < self::MAX_FINDINGS_PER_LIST ) {
			$state[ $list ][] = array(
				'path' => $path,
				'upload_findings' === $list ? 'pattern' : 'reason' => $reason,
			);
			return;
		}

		$state['overflow_count'] = ( $state['overflow_count'] ?? 0 ) + 1;
		$digest                  = hash( 'sha256', serialize( array( $list, $path, $reason ) ), true );
		$combined                = isset( $state['overflow_hash'] ) ? hex2bin( $state['overflow_hash'] ) ^ $digest : $digest;
		$state['overflow_hash']  = bin2hex( $combined );
	}

	/**
	 * @param array $result Stored result (or a result being finalized).
	 * @return int Total findings, including any omitted by the detail cap.
	 */
	public static function count_findings( array $result ): int {
		if ( isset( $result['total_count'] ) ) {
			return (int) $result['total_count'];
		}

		$count = 0;
		foreach ( self::FINDING_LISTS as $list ) {
			$count += count( $result[ $list ] ?? array() );
		}
		return $count;
	}

	/**
	 * @param array $result Scan result.
	 * @return string Digest of the sorted path/reason tuples and any overflow.
	 */
	private static function findings_hash( array $result ) {
		$entries = array();
		foreach ( self::FINDING_LISTS as $list ) {
			foreach ( $result[ $list ] ?? array() as $finding ) {
				$entries[] = serialize( array( $list, $finding['path'], $finding['reason'] ?? $finding['pattern'] ) );
			}
		}
		sort( $entries, SORT_STRING );
		return hash( 'sha256', serialize( array( $entries, $result['overflow_hash'] ?? '', self::count_findings( $result ) ) ) );
	}

	/**
	 * @param array $state Completed scan state.
	 */
	private function finalize( array $state ) {
		$previous = get_option( self::RESULT_OPTION, array() );

		$result = array(
			'completed_at'          => time(),
			'core_findings'         => $state['core_findings'],
			'plugin_theme_findings' => $state['plugin_theme_findings'],
			'upload_findings'       => $state['upload_findings'],
			'core_checked'          => $state['core_checked'],
			'themes_checked'        => false,
		);

		if ( ! empty( $state['overflow_count'] ) ) {
			$result['total_count']   = self::count_findings( $result ) + $state['overflow_count'];
			$result['overflow_hash'] = $state['overflow_hash'];
		}
		$result['findings_hash'] = self::findings_hash( $result );

		update_option( self::RESULT_OPTION, $result, false );
		update_option( self::STATE_OPTION, array( 'status' => 'idle' ), false );

		$current_count = self::count_findings( $result );
		$previous_hash = $previous['findings_hash'] ?? self::findings_hash( $previous );
		if ( $result['findings_hash'] !== $previous_hash ) {
			$this->send_alert( $result );
		}

		if ( $current_count > 0 && class_exists( 'ADC_Security_Events' ) ) {
			ADC_Security_Events::log(
				'integrity_alert',
				ADC_Security_Events::SEVERITY_CRITICAL,
				array( 'context' => array( 'findings' => $current_count ) )
			);
		}
	}

	/**
	 * @param array $result Finalized scan result.
	 */
	private function send_alert( array $result ) {
		$admin_email = get_option( 'admin_email' );
		$count       = self::count_findings( $result );

		if ( 0 === $count ) {
			$message = __( 'The latest file integrity scan reported no findings. Review the System & Integrity dashboard card for scan coverage.', 'adc-security' );
		} else {
			$message = sprintf(
				/* translators: %d: number of findings */
				__( 'ADC Security found %d file integrity issue(s) on your site. Review the System & Integrity dashboard card for details.', 'adc-security' ),
				$count
			);
		}

		wp_mail( $admin_email, __( 'ADC Security: file integrity alert', 'adc-security' ), $message );
	}

	/**
	 * @return array Last completed scan result, or an empty shape if none yet.
	 */
	public static function get_last_result() {
		return get_option(
			self::RESULT_OPTION,
			array(
				'completed_at'          => 0,
				'core_findings'         => array(),
				'plugin_theme_findings' => array(),
				'upload_findings'       => array(),
				'core_checked'          => false,
				'themes_checked'        => false,
			)
		);
	}

	/**
	 * @return array Current scan state (for the admin UI to show progress).
	 */
	public static function get_scan_state() {
		return get_option( self::STATE_OPTION, array( 'status' => 'idle' ) );
	}
}
