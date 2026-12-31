<?php
/**
 * ADC Security Events Class
 *
 * Records security-relevant events into the {$wpdb->prefix}adc_security_events
 * table and prunes old rows on a daily cron. This is the write side of the
 * audit log; ADC_Security_Stats reads it back for the dashboard, and
 * ADC_Security_Events_Table renders it for the Activity tab.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Events {

	const SEVERITY_INFO     = 0;
	const SEVERITY_NOTICE   = 1;
	const SEVERITY_WARNING  = 2;
	const SEVERITY_CRITICAL = 3;

	/**
	 * Cron hook used to prune old events.
	 */
	const CRON_HOOK = 'adc_security_prune_events';

	/**
	 * Default retention window, in days.
	 */
	const DEFAULT_RETENTION_DAYS = 90;

	/**
	 * Row cap enforced alongside the age-based retention.
	 */
	const MAX_ROWS = 20000;

	/**
	 * Format a Unix timestamp in the site's local timezone.
	 *
	 * event_time is written with current_time('mysql'), so every comparison
	 * must use the same local wall-clock time, not UTC.
	 *
	 * @param int    $timestamp Unix timestamp.
	 * @param string $format    Date format.
	 * @return string
	 */
	public static function local_time( $timestamp, $format = 'Y-m-d H:i:s' ) {
		$formatted = wp_date( $format, (int) $timestamp );
		return is_string( $formatted ) ? $formatted : '';
	}

	/**
	 * Return a human-readable label for an event type.
	 *
	 * @param string $type Event type slug.
	 * @return string
	 */
	public static function label( $type ) {
		$labels = array(
			'login_success'       => 'Successful login',
			'login_failed'        => 'Failed login',
			'lockout'             => 'IP locked out',
			'ip_denied'           => 'IP denied',
			'user_created'        => 'User created',
			'user_deleted'        => 'User deleted',
			'role_changed'        => 'User role changed',
			'plugin_activated'    => 'Plugin activated',
			'plugin_deactivated'  => 'Plugin deactivated',
			'theme_switched'      => 'Theme switched',
			'settings_changed'    => 'Settings changed',
			'core_updated'        => 'WordPress updated',
			'2fa_enabled'         => 'Two-factor authentication enabled',
			'2fa_disabled'        => 'Two-factor authentication disabled',
			'2fa_success'         => 'Two-factor authentication successful',
			'2fa_failed'          => 'Two-factor authentication failed',
			'2fa_locked'          => 'Two-factor authentication locked',
			'2fa_recovery_used'   => 'Two-factor recovery code used',
			'2fa_reauth_failed'   => 'Two-factor reauthentication failed',
			'rate_limited'        => 'Rate limit reached',
			'captcha_failed'      => 'Captcha failed',
			'integrity_alert'     => 'File integrity alert',
			'virtual_patch'       => 'Firewall rule matched',
			'firewall_settings_changed'  => 'Firewall settings changed',
			'keys_regenerated'           => 'Security keys regenerated',
			'keys_restored'              => 'Security keys restored',
			'htaccess_applied'           => '.htaccess rules applied',
			'htaccess_reverted'          => '.htaccess rules reverted',
			'woo_checkout_blocked'       => 'WooCommerce checkout blocked',
			'woo_checkout_flagged'       => 'WooCommerce checkout flagged',
			'woo_registration_blocked'   => 'WooCommerce registration blocked',
			'woo_registration_flagged'   => 'WooCommerce registration flagged',
			'woo_lost_password_blocked'  => 'WooCommerce password reset blocked',
			'woo_lost_password_flagged'  => 'WooCommerce password reset flagged',
		);

		return isset( $labels[ $type ] ) ? $labels[ $type ] : ucfirst( str_replace( '_', ' ', $type ) );
	}

	public function __construct() {
		add_action( 'wp_login_failed', array( $this, 'on_login_failed' ), 20, 1 );
		add_action( 'wp_login', array( $this, 'on_login_success' ), 20, 2 );
		add_action( 'adc_security_lockout', array( $this, 'on_lockout' ), 10, 3 );
		add_action( 'adc_security_ip_denied', array( $this, 'on_ip_denied' ), 10, 1 );

		add_action( 'user_register', array( $this, 'on_user_created' ), 10, 1 );
		add_action( 'delete_user', array( $this, 'on_user_deleted' ), 10, 1 );
		add_action( 'set_user_role', array( $this, 'on_role_changed' ), 10, 3 );

		add_action( 'activated_plugin', array( $this, 'on_plugin_activated' ), 10, 1 );
		add_action( 'deactivated_plugin', array( $this, 'on_plugin_deactivated' ), 10, 1 );
		add_action( 'switch_theme', array( $this, 'on_theme_switched' ), 10, 1 );
		add_action( 'update_option_' . ADC_Security_Settings::OPTION_NAME, array( $this, 'on_settings_changed' ), 10, 2 );
		add_action( 'add_option_adc_security_firewall', array( $this, 'on_firewall_option_added' ), 10, 2 );
		add_action( 'update_option_adc_security_firewall', array( $this, 'on_firewall_settings_changed' ), 10, 2 );
		add_action( '_core_updated_successfully', array( $this, 'on_core_updated' ), 10, 1 );

		add_action( self::CRON_HOOK, array( $this, 'prune' ) );
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time(), 'daily', self::CRON_HOOK );
		}
	}

	// -------------------------------------------------------------------------
	// Hook callbacks
	// -------------------------------------------------------------------------

	public function on_login_failed( $username ) {
		self::log(
			'login_failed',
			self::SEVERITY_NOTICE,
			array(
				'username' => $username,
				'ip'       => ADC_Security_Ip::get_client_ip(),
			)
		);
	}

	public function on_login_success( $user_login, $user = null ) {
		self::log(
			'login_success',
			self::SEVERITY_INFO,
			array(
				'username' => $user_login,
				'user_id'  => $user instanceof WP_User ? $user->ID : 0,
				'ip'       => ADC_Security_Ip::get_client_ip(),
			)
		);
	}

	public function on_lockout( $ip, $username, $expiration ) {
		self::log(
			'lockout',
			self::SEVERITY_WARNING,
			array(
				'username' => $username,
				'ip'       => $ip,
				'context'  => array( 'expiration' => (int) $expiration ),
			)
		);
	}

	public function on_ip_denied( $ip ) {
		self::log(
			'ip_denied',
			self::SEVERITY_WARNING,
			array( 'ip' => $ip )
		);
	}

	public function on_user_created( $user_id ) {
		$user = get_userdata( $user_id );
		self::log(
			'user_created',
			self::SEVERITY_NOTICE,
			array(
				'user_id'  => $user_id,
				'username' => $user ? $user->user_login : '',
				'ip'       => ADC_Security_Ip::get_client_ip(),
				'context'  => array( 'actor_user_id' => get_current_user_id() ),
			)
		);
	}

	public function on_user_deleted( $user_id ) {
		$user = get_userdata( $user_id );
		self::log(
			'user_deleted',
			self::SEVERITY_NOTICE,
			array(
				'user_id'  => $user_id,
				'username' => $user ? $user->user_login : '',
				'ip'       => ADC_Security_Ip::get_client_ip(),
				'context'  => array( 'actor_user_id' => get_current_user_id() ),
			)
		);
	}

	public function on_role_changed( $user_id, $role, $old_roles ) {
		self::log(
			'role_changed',
			self::SEVERITY_NOTICE,
			array(
				'user_id' => $user_id,
				'ip'      => ADC_Security_Ip::get_client_ip(),
				'context' => array(
					'new_role'      => $role,
					'old_roles'     => $old_roles,
					'actor_user_id' => get_current_user_id(),
				),
			)
		);
	}

	public function on_plugin_activated( $plugin ) {
		self::log(
			'plugin_activated',
			self::SEVERITY_NOTICE,
			array(
				'object'  => $plugin,
				'user_id' => get_current_user_id(),
				'ip'      => ADC_Security_Ip::get_client_ip(),
			)
		);
	}

	public function on_plugin_deactivated( $plugin ) {
		self::log(
			'plugin_deactivated',
			self::SEVERITY_NOTICE,
			array(
				'object'  => $plugin,
				'user_id' => get_current_user_id(),
				'ip'      => ADC_Security_Ip::get_client_ip(),
			)
		);
	}

	public function on_theme_switched( $new_name ) {
		self::log(
			'theme_switched',
			self::SEVERITY_NOTICE,
			array(
				'object'  => $new_name,
				'user_id' => get_current_user_id(),
				'ip'      => ADC_Security_Ip::get_client_ip(),
			)
		);
	}

	public function on_settings_changed( $old_value, $new_value ) {
		self::log(
			'settings_changed',
			self::SEVERITY_INFO,
			array(
				'user_id' => get_current_user_id(),
				'ip'      => ADC_Security_Ip::get_client_ip(),
			)
		);
	}

	/**
	 * Handle initial creation of the firewall settings option.
	 *
	 * @param string $option    Option name.
	 * @param mixed  $new_value Newly added option value.
	 */
	public function on_firewall_option_added( $option, $new_value ) {
		$this->on_firewall_settings_changed( array(), $new_value );
	}

	/**
	 * Log changes to firewall enabled/mode/rule settings without logging
	 * internal bookkeeping updates (monitor_since, safe_mode, allowlist_patterns).
	 *
	 * @param mixed $old_value Previous adc_security_firewall option value.
	 * @param mixed $new_value Updated adc_security_firewall option value.
	 */
	public function on_firewall_settings_changed( $old_value, $new_value ) {
		$old = is_array( $old_value ) ? $old_value : array();
		$new = is_array( $new_value ) ? $new_value : array();

		$old_enabled = ! empty( $old['enabled'] ) ? 1 : 0;
		$new_enabled = ! empty( $new['enabled'] ) ? 1 : 0;

		$old_mode = isset( $old['mode'] ) && 'enforce' === $old['mode'] ? 'enforce' : 'monitor';
		$new_mode = isset( $new['mode'] ) && 'enforce' === $new['mode'] ? 'enforce' : 'monitor';

		$old_rules = isset( $old['rules'] ) && is_array( $old['rules'] ) ? $old['rules'] : array();
		$new_rules = isset( $new['rules'] ) && is_array( $new['rules'] ) ? $new['rules'] : array();

		$changed_rules = array();
		$all_rule_ids  = array_unique( array_merge( array_keys( $old_rules ), array_keys( $new_rules ) ) );
		$turned_off    = false;

		foreach ( $all_rule_ids as $rule_id ) {
			if ( ! is_string( $rule_id ) || '' === $rule_id ) {
				continue;
			}
			$clean_id = sanitize_key( $rule_id );
			if ( '' === $clean_id ) {
				continue;
			}
			$before = isset( $old_rules[ $rule_id ] ) && is_string( $old_rules[ $rule_id ] ) ? sanitize_key( $old_rules[ $rule_id ] ) : 'off';
			$after  = isset( $new_rules[ $rule_id ] ) && is_string( $new_rules[ $rule_id ] ) ? sanitize_key( $new_rules[ $rule_id ] ) : 'off';
			if ( $before !== $after ) {
				$changed_rules[ $clean_id ] = array(
					'from' => $before,
					'to'   => $after,
				);
				if ( 'off' === $after || ( 'on' === $before && 'monitor' === $after ) ) {
					$turned_off = true;
				}
			}
		}

		$enabled_changed = $old_enabled !== $new_enabled;
		$mode_changed    = $old_mode !== $new_mode;

		if ( ! $enabled_changed && ! $mode_changed && empty( $changed_rules ) ) {
			return;
		}

		if ( ( 1 === $old_enabled && 0 === $new_enabled ) || ( 'enforce' === $old_mode && 'monitor' === $new_mode ) ) {
			$turned_off = true;
		}

		$severity = $turned_off ? self::SEVERITY_WARNING : self::SEVERITY_NOTICE;
		$user_id  = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		$username = '';
		if ( $user_id > 0 && function_exists( 'wp_get_current_user' ) ) {
			$user = wp_get_current_user();
			if ( $user && isset( $user->user_login ) && is_string( $user->user_login ) ) {
				$username = $user->user_login;
			}
		}

		$summary = sprintf( 'enabled=%s, mode=%s', $new_enabled ? 'on' : 'off', $new_mode );
		if ( ! empty( $changed_rules ) ) {
			$summary .= ', rules: ' . implode( ', ', array_keys( $changed_rules ) );
		}

		self::log(
			'firewall_settings_changed',
			$severity,
			array(
				'user_id'  => $user_id,
				'username' => $username,
				'ip'       => class_exists( 'ADC_Security_Ip' ) ? ADC_Security_Ip::get_client_ip() : '',
				'object'   => $summary,
				'context'  => array(
					'enabled'       => (bool) $new_enabled,
					'mode'          => $new_mode,
					'changed_rules' => $changed_rules,
				),
			)
		);
	}

	public function on_core_updated( $wp_version ) {
		self::log(
			'core_updated',
			self::SEVERITY_NOTICE,
			array(
				'object'  => $wp_version,
				'user_id' => get_current_user_id(),
				'ip'      => ADC_Security_Ip::get_client_ip(),
			)
		);
	}

	// -------------------------------------------------------------------------
	// Writing / pruning
	// -------------------------------------------------------------------------

	/**
	 * Insert one event row.
	 *
	 * @param string $type    Event type slug, e.g. 'login_failed'.
	 * @param int    $severity One of the SEVERITY_* constants.
	 * @param array  $args    Optional: user_id, username, ip, object, context (array, JSON-encoded).
	 */
	public static function log( $type, $severity, array $args = array() ) {
		global $wpdb;

		$context = isset( $args['context'] ) && is_array( $args['context'] ) ? wp_json_encode( $args['context'] ) : null;

		$wpdb->insert(
			ADC_Security_Install::events_table(),
			array(
				'event_time' => current_time( 'mysql' ),
				'event_type' => sanitize_key( $type ),
				'severity'   => (int) $severity,
				'user_id'    => isset( $args['user_id'] ) ? (int) $args['user_id'] : 0,
				'username'   => isset( $args['username'] ) ? mb_substr( sanitize_text_field( (string) $args['username'] ), 0, 60 ) : '',
				'ip'         => isset( $args['ip'] ) ? mb_substr( sanitize_text_field( (string) $args['ip'] ), 0, 45 ) : '',
				'object'     => isset( $args['object'] ) ? mb_substr( sanitize_text_field( (string) $args['object'] ), 0, 191 ) : '',
				'context'    => $context,
			),
			array( '%s', '%s', '%d', '%d', '%s', '%s', '%s', '%s' )
		);
	}

	/**
	 * Delete events older than the retention window and enforce the row cap.
	 * Also clears expired entries from the adc_locked_ips display list.
	 */
	public function prune() {
		if ( class_exists( 'ADC_Security_Cron_Health' ) ) {
			ADC_Security_Cron_Health::record( self::CRON_HOOK );
		}

		global $wpdb;

		$table          = ADC_Security_Install::events_table();
		$retention_days = (int) apply_filters( 'adc_security_events_retention_days', self::DEFAULT_RETENTION_DAYS );
		$cutoff         = self::local_time( time() - ( max( 1, $retention_days ) * DAY_IN_SECONDS ) );

		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE event_time < %s", $cutoff ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedTableName

		$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedTableName
		if ( $total > self::MAX_ROWS ) {
			$overflow = $total - self::MAX_ROWS;
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} ORDER BY id ASC LIMIT %d", $overflow ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedTableName
		}

		$locked_ips = get_option( 'adc_locked_ips', array() );
		$filtered   = array_filter(
			$locked_ips,
			static function ( $expiry ) {
				return $expiry > time();
			}
		);
		if ( count( $filtered ) !== count( $locked_ips ) ) {
			update_option( 'adc_locked_ips', $filtered );
		}
	}

}
