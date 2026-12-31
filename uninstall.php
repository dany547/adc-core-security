<?php
/**
 * Fired when the plugin is uninstalled.
 *
 * @package ADCSecurity
 */

// Abort if called directly.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

$adc_security_uninstall_site = static function () use ( $wpdb ) {
	// Remove plugin options.
	$options = array(
		'adc_security_options',
		'adc_security_version',
		'adc_security_error_log',
		'adc_locked_ips',
		'adc_security_htaccess_backup',
		'adc_security_htaccess_state',
		'adc_security_keys_backup',
		'adc_security_db_version',
		'adc_security_firewall',
		'adc_security_firewall_db',
		'adc_security_integrity_state',
		'adc_security_integrity_result',
		'adc_security_vuln_result',
		'adc_security_vuln_alerted',
		'adc_security_proxy_state',
		'adc_security_cron_last_run',
		'adc_security_csp_reports',
		'adc_security_csp_scan',
	);
	foreach ( $options as $option ) {
		delete_option( $option );
	}

	// Remove per-user atomic 2FA lock options (adc_2fa_lock_*).
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
			$wpdb->esc_like( 'adc_2fa_lock_' ) . '%'
		)
	); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedTableName

	// Remove named transients.
	$transients = array(
		'adc_security_flush_rewrite_rules',
		'adc_security_login_stats',
		'adc_security_woo_stats',
		'adc_update_latest_release',
	);
	foreach ( $transients as $transient ) {
		delete_transient( $transient );
	}

	// Remove dynamic transients (brute force, math/shapes captcha, 2FA,
	// rate limiting, WooCommerce counters, checksum/vuln caches, firewall
	// state/stats, and updater cache).
	$transient_prefixes = array(
		'adc_bf_',
		'adc_math_captcha_',
		'adc_shapes_',
		'adc_2fa_',
		'adc_rl_',
		'adc_woo_',
		'adc_cksum_',
		'adc_vuln_',
		'adc_fw_',
		'adc_security_firewall_stats_',
		'adc_update_',
	);
	foreach ( $transient_prefixes as $prefix ) {
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
				$wpdb->esc_like( '_transient_' . $prefix ) . '%',
				$wpdb->esc_like( '_transient_timeout_' . $prefix ) . '%'
			)
		); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedTableName
	}

	// Clear scheduled cron hooks.
	$cron_hooks = array(
		'adc_security_prune_events',
		'adc_security_integrity_scan',
		'adc_security_integrity_tick',
		'adc_security_integrity_after_update',
		'adc_security_vuln_scan',
		'adc_security_vuln_scan_now',
	);
	foreach ( $cron_hooks as $hook ) {
		wp_clear_scheduled_hook( $hook );
	}

	// Drop the audit-log events table.
	$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}adc_security_events" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedTableName, WordPress.DB.PreparedSQL.NotPrepared
};

if ( is_multisite() ) {
	$site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $site_ids as $site_id ) {
		switch_to_blog( (int) $site_id );
		try {
			$adc_security_uninstall_site();
		} finally {
			restore_current_blog();
		}
	}
} else {
	$adc_security_uninstall_site();
}

// Remove per-user 2FA data, last-login timestamps, and dismissed notice flags
// from the shared usermeta table.
// Order IP meta (_adc_security_order_ip) is intentionally kept: it belongs to
// the order record and is useful for post-incident fraud review.
$user_meta_keys = array(
	'adc_security_totp_secret',
	'adc_security_totp_pending_secret',
	'adc_security_totp_enabled',
	'adc_security_totp_recovery_codes',
	'adc_security_2fa_required_since',
	'adc_2fa_last_step',
	'_adc_last_login',
	'adc_security_dismiss_admin_username_notice',
	'adc_security_dismiss_php_notice',
);
foreach ( $user_meta_keys as $meta_key ) {
	if ( function_exists( 'delete_metadata' ) ) {
		delete_metadata( 'user', 0, $meta_key, '', true );
	} else {
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE meta_key = %s", $meta_key ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedTableName
	}
}
