<?php
/**
 * Security key (salt) regeneration for wp-config.php.
 *
 * Generates fresh values locally and replaces the existing key/salt defines
 * in place. Never accepts administrator-provided key values or inserts new
 * defines into an unrecognized wp-config.php structure.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Keys {

	const MAX_FILE_SIZE = 1048576;
	const BACKUP_OPTION = 'adc_security_keys_backup';

	/**
	 * The eight standard WordPress authentication key/salt constants.
	 *
	 * @return string[]
	 */
	public static function get_key_names() {
		return array(
			'AUTH_KEY',
			'SECURE_AUTH_KEY',
			'LOGGED_IN_KEY',
			'NONCE_KEY',
			'AUTH_SALT',
			'SECURE_AUTH_SALT',
			'LOGGED_IN_SALT',
			'NONCE_SALT',
		);
	}

	/**
	 * Locate wp-config.php without accepting a path from input.
	 *
	 * @return string|WP_Error
	 */
	public function get_wp_config_path() {
		if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
			$path = ABSPATH . 'wp-config.php';
		} elseif ( file_exists( dirname( ABSPATH ) . '/wp-config.php' ) && ! file_exists( dirname( ABSPATH ) . '/wp-settings.php' ) ) {
			$path = dirname( ABSPATH ) . '/wp-config.php';
		} else {
			return new WP_Error( 'adc_keys_missing_config', 'wp-config.php could not be located.' );
		}

		if ( is_link( $path ) ) {
			return new WP_Error( 'adc_keys_symlink', 'wp-config.php is a symlink and will not be modified.' );
		}

		$real = realpath( $path );
		if ( false === $real ) {
			return new WP_Error( 'adc_keys_invalid_path', 'wp-config.php could not be resolved.' );
		}

		return $real;
	}

	/**
	 * Return current manager state for the admin UI.
	 *
	 * @return array<string,mixed>
	 */
	public function get_status() {
		$path = $this->get_wp_config_path();
		$status = array(
			'path'       => $path,
			'writable'   => false,
			'has_backup' => false,
			'backed_up_at' => '',
		);

		if ( is_wp_error( $path ) ) {
			$status['error'] = $path->get_error_message();
			return $status;
		}

		$status['writable'] = is_writable( $path );

		$backup = self::scrub_legacy_backup();
		if ( ! empty( $backup['lines'] ) ) {
			$status['has_backup']   = true;
			$status['backed_up_at'] = isset( $backup['created_at'] ) ? $backup['created_at'] : '';
		}

		return $status;
	}

	/**
	 * Generate new keys locally and apply them in place.
	 *
	 * @return true|WP_Error
	 */
	public function regenerate() {
		$path = $this->get_wp_config_path();
		if ( is_wp_error( $path ) ) {
			return $path;
		}

		if ( ! is_writable( $path ) ) {
			return new WP_Error( 'adc_keys_not_writable', 'wp-config.php is not writable.' );
		}

		$contents = $this->read_file( $path );
		if ( is_wp_error( $contents ) ) {
			return $contents;
		}

		$updated    = $contents;
		$new_values = array();
		foreach ( self::get_key_names() as $key_name ) {
			$value = wp_generate_password( 64, true, true );
			if ( ! is_string( $value ) || 64 !== strlen( $value ) || strpbrk( $value, "'\"\\\r\n\0" ) || in_array( $value, $new_values, true ) ) {
				return new WP_Error( 'adc_keys_generation_failed', 'WordPress did not generate distinct, safe security keys. No changes were made.' );
			}
			$new_values[ $key_name ] = $value;
			$new_line                = "define( '$key_name', '$value' );";
			// Anchored to (optional leading whitespace +) "define(" so commented-out
			// lines such as "// define('AUTH_KEY', ...)" are never matched.
			$pattern = '/^[ \t]*define\(\s*[\'"]' . preg_quote( $key_name, '/' ) . '[\'"]\s*,.*\);.*$/m';
			if ( ! preg_match( $pattern, $updated ) ) {
				return new WP_Error(
					'adc_keys_definition_not_found',
					sprintf( 'The %s definition could not be found in wp-config.php. No changes were made.', $key_name )
				);
			}
			$updated = preg_replace_callback(
				$pattern,
				static function () use ( $new_line ) {
					return $new_line;
				},
				$updated,
				1
			);
		}

		if ( $updated === $contents ) {
			return new WP_Error( 'adc_keys_no_change', 'No key definitions were changed.' );
		}

		$prepared = ADC_Security_2fa::prepare_salt_rotation( $new_values );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}

		$result = $this->write_file( $path, $updated );
		if ( is_wp_error( $result ) ) {
			return $result;
		}

		$result = ADC_Security_2fa::apply_salt_rotation( $prepared );

		// Only keep the true pre-regeneration backup; a later regenerate() must
		// not overwrite it with an already-rotated set of keys, or "Restore"
		// would silently stop being able to recover the original values.
		// Only the key/salt define() lines are stored, never the whole file, so the
		// database never holds DB credentials from wp-config.php.
		$existing_backup = self::scrub_legacy_backup();
		if ( ! is_array( $existing_backup ) || empty( $existing_backup ) ) {
			update_option(
				self::BACKUP_OPTION,
				array(
					'path'       => $path,
					'lines'      => self::extract_key_lines( $contents ),
					'created_at' => current_time( 'mysql', true ),
				),
				false
			);
		}

		if ( class_exists( 'ADC_Security_Events' ) ) {
			$severity = is_wp_error( $result ) ? ADC_Security_Events::SEVERITY_WARNING : ADC_Security_Events::SEVERITY_NOTICE;
			$context  = array( 'keys_count' => count( $new_values ) );
			if ( is_wp_error( $result ) ) {
				$context['2fa_update_failed'] = true;
			}
			$this->log_event( 'keys_regenerated', $severity, $context );
		}

		return $result;
	}

	/**
	 * Restore wp-config.php from the last backup taken by this manager.
	 *
	 * @return true|WP_Error
	 */
	public function restore() {
		$path = $this->get_wp_config_path();
		if ( is_wp_error( $path ) ) {
			return $path;
		}

		$backup = self::scrub_legacy_backup( false );
		if ( empty( $backup['lines'] ) || ! isset( $backup['path'] ) || $backup['path'] !== $path ) {
			return new WP_Error( 'adc_keys_no_backup', 'No matching security key backup is available.' );
		}

		$contents = $this->read_file( $path );
		if ( is_wp_error( $contents ) ) {
			return $contents;
		}

		$restored   = $contents;
		$new_values = array();
		foreach ( $backup['lines'] as $key_name => $line ) {
			$new_values[ $key_name ] = self::parse_key_value( $key_name, $line );
			$pattern = '/^[ \t]*define\(\s*[\'"]' . preg_quote( $key_name, '/' ) . '[\'"]\s*,.*\);.*$/m';
			if ( ! preg_match( $pattern, $restored ) ) {
				return new WP_Error( 'adc_keys_definition_not_found', sprintf( 'The %s definition could not be found in wp-config.php. No changes were made.', $key_name ) );
			}
			$restored = preg_replace_callback(
				$pattern,
				static function () use ( $line ) {
					return $line;
				},
				$restored,
				1
			);
		}

		$prepared = ADC_Security_2fa::prepare_salt_rotation( $new_values );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}

		$result = $this->write_file( $path, $restored );
		if ( is_wp_error( $result ) ) {
			return $result;
		}

		$result = ADC_Security_2fa::apply_salt_rotation( $prepared );
		if ( is_wp_error( $result ) ) {
			if ( class_exists( 'ADC_Security_Events' ) ) {
				$this->log_event(
					'keys_restored',
					ADC_Security_Events::SEVERITY_WARNING,
					array(
						'keys_count'        => count( $new_values ),
						'2fa_update_failed' => true,
					)
				);
			}
			return $result;
		}

		delete_option( self::BACKUP_OPTION );
		if ( class_exists( 'ADC_Security_Events' ) ) {
			$this->log_event(
				'keys_restored',
				ADC_Security_Events::SEVERITY_WARNING,
				array( 'keys_count' => count( $new_values ) )
			);
		}
		return true;
	}

	/**
	 * Record a key rotation or restore event without including any key or salt material.
	 *
	 * @param string $type     Event type slug.
	 * @param int    $severity ADC_Security_Events::SEVERITY_* constant.
	 * @param array  $context  Non-sensitive metadata only.
	 */
	private function log_event( $type, $severity, array $context = array() ) {
		$user_id  = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		$username = '';
		if ( $user_id > 0 && function_exists( 'wp_get_current_user' ) ) {
			$user = wp_get_current_user();
			if ( $user && isset( $user->user_login ) && is_string( $user->user_login ) ) {
				$username = $user->user_login;
			}
		}

		ADC_Security_Events::log(
			$type,
			$severity,
			array(
				'user_id'  => $user_id,
				'username' => $username,
				'ip'       => class_exists( 'ADC_Security_Ip' ) ? ADC_Security_Ip::get_client_ip() : '',
				'object'   => 'wp-config.php',
				'context'  => $context,
			)
		);
	}

	/**
	 * Pull only the eight key/salt define() lines out of a wp-config.php body.
	 *
	 * @param string $contents wp-config.php contents.
	 * @return array<string,string> Key name => full original line.
	 */
	private static function extract_key_lines( $contents ) {
		$lines = array();
		foreach ( self::get_key_names() as $key_name ) {
			$pattern = '/^[ \t]*define\(\s*[\'"]' . preg_quote( $key_name, '/' ) . '[\'"]\s*,.*\);.*$/m';
			if ( preg_match( $pattern, (string) $contents, $match ) ) {
				$lines[ $key_name ] = rtrim( $match[0], "\r\n" );
			}
		}
		return $lines;
	}

	/**
	 * Convert a pre-1.12.1 backup (which stored the whole wp-config.php, including
	 * database credentials) to the lines-only format and drop the full copy.
	 *
	 * @param bool $persist Whether to update the stored backup immediately.
	 * @return array The normalized backup, or an empty array.
	 */
	public static function scrub_legacy_backup( $persist = true ) {
		$backup = get_option( self::BACKUP_OPTION, array() );
		if ( ! is_array( $backup ) ) {
			return array();
		}

		if ( isset( $backup['content'] ) ) {
			$backup['lines'] = self::extract_key_lines( (string) $backup['content'] );
			unset( $backup['content'] );
			if ( empty( $backup['lines'] ) ) {
				if ( $persist ) {
					delete_option( self::BACKUP_OPTION );
				}
				return array();
			}
			if ( $persist ) {
				update_option( self::BACKUP_OPTION, $backup, false );
			}
		}

		return $backup;
	}

	/**
	 * Parse a literal backup value without executing the definition.
	 *
	 * @param string $name Expected constant name.
	 * @param string $line Definition as stored in the backup.
	 * @return string|null Null for non-literals or unsupported syntax.
	 */
	private static function parse_key_value( $name, $line ) {
		$pattern = <<<'REGEX'
~^\s*define\(\s*(['"])%s\1\s*,\s*(?:'((?:[^'\\]|\\.)*)'|"([^"\\$]*)")\s*\)\s*;\s*(?://.*|\#.*)?$~D
REGEX;
		if ( ! preg_match( sprintf( $pattern, preg_quote( $name, '~' ) ), $line, $match, PREG_UNMATCHED_AS_NULL ) ) {
			return null;
		}
		return null === $match[2] ? $match[3] : strtr( $match[2], array( "\\'" => "'", '\\\\' => '\\' ) );
	}

	/**
	 * Read a bounded file without following a symlink.
	 *
	 * @param string $path Trusted path from get_wp_config_path().
	 * @return string|WP_Error
	 */
	private function read_file( $path ) {
		if ( is_link( $path ) ) {
			return new WP_Error( 'adc_keys_symlink', 'wp-config.php is a symlink and will not be modified.' );
		}

		$size = filesize( $path );
		if ( false === $size || $size > self::MAX_FILE_SIZE ) {
			return new WP_Error( 'adc_keys_too_large', 'wp-config.php is larger than the safe processing limit.' );
		}

		$contents = file_get_contents( $path );
		if ( false === $contents ) {
			return new WP_Error( 'adc_keys_unreadable', 'wp-config.php could not be read.' );
		}

		return $contents;
	}

	/**
	 * Write atomically in the existing directory, preserving permissions.
	 *
	 * @param string $path Trusted path from get_wp_config_path().
	 * @param string $contents File contents.
	 * @return true|WP_Error
	 */
	private function write_file( $path, $contents ) {
		$directory = dirname( $path );
		if ( ! is_dir( $directory ) || ! is_writable( $directory ) ) {
			return new WP_Error( 'adc_keys_dir_not_writable', 'The wp-config.php directory is not writable.' );
		}

		if ( is_link( $path ) ) {
			return new WP_Error( 'adc_keys_symlink', 'wp-config.php is a symlink and will not be modified.' );
		}

		$temp_path = $directory . '/.adc-security-keys-' . bin2hex( random_bytes( 16 ) ) . '.php';
		$old_umask = umask( 0077 );
		try {
			$handle = fopen( $temp_path, 'xb' );
		} finally {
			umask( $old_umask );
		}
		if ( false === $handle ) {
			return new WP_Error( 'adc_keys_temp_failed', 'A temporary wp-config.php file could not be created.' );
		}

		$renamed = false;
		try {
			// Confirm private permissions before putting any credentials on disk.
			if ( ! chmod( $temp_path, 0600 ) ) {
				fclose( $handle );
				return new WP_Error( 'adc_keys_temp_failed', 'The temporary wp-config.php file could not be made private.' );
			}
			$bytes  = fwrite( $handle, $contents );
			$closed = fclose( $handle );
			if ( strlen( $contents ) !== $bytes || ! $closed ) {
				return new WP_Error( 'adc_keys_write_failed', 'The temporary wp-config.php file could not be written completely.' );
			}

			$permissions = fileperms( $path );
			if ( false === $permissions || ! chmod( $temp_path, $permissions & 0777 ) ) {
				return new WP_Error( 'adc_keys_permissions_failed', 'The temporary wp-config.php file permissions could not be set.' );
			}

			$renamed = rename( $temp_path, $path );
			if ( ! $renamed ) {
				return new WP_Error( 'adc_keys_rename_failed', 'The updated wp-config.php file could not replace the existing file.' );
			}
		} finally {
			if ( ! $renamed ) {
				unlink( $temp_path );
			}
		}

		if ( function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $path, true );
		}
		return true;
	}
}
