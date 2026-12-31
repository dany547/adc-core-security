<?php
/**
 * Plugin Name: ADC Core Security
 * Plugin URI:  https://adcelerum.ro
 * Description: Simple WordPress security plugin to prevent brute force, restrict access, and harden security.
 * Version:     1.18.0
 * Author:      Dan Mutu - adcelerum.ro
 * Author URI:  https://adcelerum.ro
 * License:     GPL-2.0+
 * Text Domain: adc-security
 * Requires at least: 5.8
 * Requires PHP: 7.4
 */

// Exit if accessed directly.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Another copy of this plugin (for example an old folder such as
// adc-core-security-1.3.7 left next to adc-security) is already loaded: stop here
// instead of redeclaring constants and functions, which would be a fatal error.
if ( defined( 'ADC_SECURITY_VERSION' ) ) {
	add_action(
		'admin_notices',
		static function () {
			if ( ! current_user_can( 'activate_plugins' ) ) {
				return;
			}
			$loaded = defined( 'ADC_SECURITY_DIR' ) ? untrailingslashit( str_replace( WP_CONTENT_DIR, 'wp-content', ADC_SECURITY_DIR ) ) : '';
			printf(
				'<div class="notice notice-error"><p><strong>%1$s</strong> %2$s <code>%3$s</code> %4$s <code>%5$s</code></p></div>',
				esc_html__( 'ADC Core Security is installed twice.', 'adc-security' ),
				esc_html__( 'This copy was skipped:', 'adc-security' ),
				esc_html( 'wp-content/' . ( false !== strpos( __DIR__, 'mu-plugins' ) ? 'mu-plugins/' : 'plugins/' ) . basename( __DIR__ ) ),
				esc_html__( 'The copy that is running is:', 'adc-security' ),
				esc_html( $loaded )
			);
		}
	);
	return;
}

// Define Plugin Constants.
define( 'ADC_SECURITY_VERSION', '1.18.0' );
define( 'ADC_SECURITY_DIR', plugin_dir_path( __FILE__ ) );
define( 'ADC_SECURITY_URL', plugin_dir_url( __FILE__ ) );
define( 'ADC_SECURITY_FILE', __FILE__ );

// GitHub Releases API URL for automatic updates.
define( 'ADC_SECURITY_GITHUB_REPO', 'dany547/adc-core-security' );
define( 'ADC_SECURITY_UPDATE_URL', 'https://api.github.com/repos/' . ADC_SECURITY_GITHUB_REPO . '/releases/latest' );

/**
 * Main Core Class
 */
require_once ADC_SECURITY_DIR . 'includes/class-adc-security-core.php';

/**
 * Main instance of ADC Security.
 *
 * Returns the main instance of ADC Security to prevent the need to use globals.
 *
 * @since  1.0.0
 * @return ADC_Security_Core
 */
if ( ! function_exists( 'adc_security' ) ) {
	function adc_security() {
		return ADC_Security_Core::instance();
	}
}

// Global for backwards compatibility.
$GLOBALS['adc_security'] = adc_security();

if ( ! function_exists( 'adc_security_deactivate' ) ) {
	/**
	 * Clear every scheduled cron hook owned by the plugin on deactivation.
	 *
	 * Guarded so it works even if individual module classes are not loaded.
	 *
	 * @param bool $network_wide Whether the plugin is being network-deactivated.
	 */
	function adc_security_deactivate( $network_wide = false ) {
		$clear_site = static function () {
			if ( class_exists( 'ADC_Security_Integrity' ) && method_exists( 'ADC_Security_Integrity', 'clear_schedules' ) ) {
				ADC_Security_Integrity::clear_schedules();
			}
			if ( class_exists( 'ADC_Security_Vulnerabilities' ) && method_exists( 'ADC_Security_Vulnerabilities', 'clear_schedules' ) ) {
				ADC_Security_Vulnerabilities::clear_schedules();
			}

			if ( ! function_exists( 'wp_clear_scheduled_hook' ) ) {
				return;
			}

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
		};

		if ( $network_wide && function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'get_sites' ) ) {
			$site_ids = get_sites(
				array(
					'fields' => 'ids',
					'number' => 0,
				)
			);
			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				try {
					$clear_site();
				} finally {
					restore_current_blog();
				}
			}
		} else {
			$clear_site();
		}
	}
}

if ( function_exists( 'register_deactivation_hook' ) ) {
	register_deactivation_hook( __FILE__, 'adc_security_deactivate' );
}
