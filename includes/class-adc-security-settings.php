<?php
/**
 * ADC Security Settings Class
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Settings {

	/**
	 * Option Name
	 */
	const OPTION_NAME = 'adc_security_options';

	/**
	 * Slugs the custom login URL may never use because WordPress or a common
	 * front-end route needs them.
	 */
	const RESERVED_LOGIN_SLUGS = array(
		'wp-admin',
		'wp-login',
		'wp-login-php',
		'wp-json',
		'wp-content',
		'wp-includes',
		'wp-signup',
		'wp-activate',
		'admin',
		'login',
		'dashboard',
		'feed',
		'index-php',
	);

	/**
	 * Fixed-rule .htaccess manager.
	 *
	 * @var ADC_Security_Htaccess
	 */
	private $htaccess;

	/**
	 * Security key (salt) manager.
	 *
	 * @var ADC_Security_Keys
	 */
	private $keys;

	/**
	 * CSP admin surface (mode field, site scanner, blocked-sources list and handlers).
	 *
	 * @var ADC_Security_Csp_Admin
	 */
	private $csp_admin;

	/**
	 * Constructor.
	 */
	public function __construct( $htaccess = null, $keys = null ) {
		$this->htaccess = $htaccess instanceof ADC_Security_Htaccess ? $htaccess : new ADC_Security_Htaccess();
		$this->keys     = $keys instanceof ADC_Security_Keys ? $keys : new ADC_Security_Keys();
		$this->csp_admin = new ADC_Security_Csp_Admin();
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_menu', array( $this, 'add_admin_menu' ) );
        add_action( 'admin_init', array( $this, 'handle_debug_export' ) );
        add_action( 'admin_init', array( $this, 'handle_clear_logs' ) );
		add_action( 'admin_post_adc_security_apply_htaccess', array( $this, 'handle_apply_htaccess' ) );
		add_action( 'admin_post_adc_security_revert_htaccess', array( $this, 'handle_revert_htaccess' ) );
		add_action( 'admin_post_adc_security_regenerate_keys', array( $this, 'handle_regenerate_keys' ) );
		add_action( 'admin_post_adc_security_restore_keys', array( $this, 'handle_restore_keys' ) );
		add_action( 'admin_post_adc_security_unblock_ip', array( $this, 'handle_unblock_ip' ) );
		add_action( 'admin_post_adc_security_export_events', array( $this, 'handle_export_events' ) );
		add_action( 'admin_post_adc_security_scan_now', array( $this, 'handle_scan_now' ) );
        // Removed global admin_head hook to prevent interference and fix warnings
	}

	/**
	 * Register settings.
	 */
	public function register_settings() {
		register_setting( self::OPTION_NAME, self::OPTION_NAME, array( $this, 'sanitize_settings' ) );

		add_settings_section(
			'adc_security_login_section',
			'Login & Authentication',
			null,
			'adc_security_login'
		);

		add_settings_field(
			'custom_login_slug',
			'Custom Login URL Slug',
			array( $this, 'render_text_field' ),
			'adc_security_login',
			'adc_security_login_section',
			array(
				'label_for' => 'custom_login_slug',
				'prefix'    => trailingslashit( home_url() ),
				'description' => 'Enter a custom slug for your login page (e.g., "my-secret-login"). This hides the default <code>wp-login.php</code> and redirects unauthorized access to the home page.',
			)
		);

		add_settings_field(
			'brute_force_protection',
			'Brute Force Protection',
			array( $this, 'render_checkbox_field' ),
			'adc_security_login',
			'adc_security_login_section',
			array(
				'label_for' => 'brute_force_protection',
				'description' => 'Enable protection against brute force attacks. This tracks failed login attempts by IP and blocks them after the threshold is reached.',
			)
		);

        add_settings_field(
			'bf_max_attempts',
			'Max Login Attempts',
			array( $this, 'render_number_field' ),
			'adc_security_login',
			'adc_security_login_section',
			array(
				'label_for' => 'bf_max_attempts',
				'description' => 'The number of failed login attempts allowed before an IP is locked out (default: 5).',
                'min' => 1,
			)
		);

        add_settings_field(
			'bf_lockout_duration',
			'Lockout Duration (Minutes)',
			array( $this, 'render_number_field' ),
			'adc_security_login',
			'adc_security_login_section',
			array(
				'label_for' => 'bf_lockout_duration',
				'description' => 'How many minutes the IP address will be blocked for after exceeding max attempts (default: 60).',
                'min' => 1,
			)
		);

        add_settings_field(
			'login_notification',
			'Failed Login Notification',
			array( $this, 'render_checkbox_field' ),
			'adc_security_login',
			'adc_security_login_section',
			array(
				'label_for' => 'login_notification',
				'description' => 'Receive an email notification when an IP is locked out due to too many failed login attempts.',
			)
		);

        add_settings_field(
            'login_success_notification',
            'Admin Login Notification',
            array( $this, 'render_checkbox_field' ),
            'adc_security_login',
            'adc_security_login_section',
            array(
                'label_for' => 'login_success_notification',
                'description' => 'Receive an email notification when an administrator logs in successfully. The alert includes the user, time, IP, and user agent.',
            )
        );

        add_settings_field(
            'ip_allowlist',
            'IP Allowlist',
            array( $this, 'render_textarea_field' ),
            'adc_security_login',
            'adc_security_login_section',
            array(
                'label_for' => 'ip_allowlist',
                'description' => 'One IP, IPv6, or CIDR rule per line. Allowlisted addresses bypass the denylist and brute-force lockout. Only use for trusted administrative addresses.',
            )
        );

        add_settings_field(
            'ip_denylist',
            'IP Denylist',
            array( $this, 'render_textarea_field' ),
            'adc_security_login',
            'adc_security_login_section',
            array(
                'label_for' => 'ip_denylist',
                'description' => 'One IP, IPv6, or CIDR rule per line. Denied addresses receive a 403 response on all HTTP requests (frontend, wp-admin, REST, XML-RPC).',
            )
        );

        add_settings_field(
            'rate_limiting_enabled',
            'Rate Limiting',
            array( $this, 'render_checkbox_field' ),
            'adc_security_login',
            'adc_security_login_section',
            array(
                'label_for'   => 'rate_limiting_enabled',
                'description' => 'Throttle wp-login.php, XML-RPC, author-enumeration, and unauthenticated REST requests per IP with a 429 response. Complements brute-force lockout, which tracks failed passwords rather than raw request volume.',
            )
        );

        add_settings_field(
            'trusted_proxy_header',
            'Trusted Proxy Header',
            array( $this, 'render_select_field' ),
            'adc_security_login',
            'adc_security_login_section',
            array(
                'label_for'   => 'trusted_proxy_header',
                'description' => 'Only set this if the site sits behind a reverse proxy or CDN (e.g. Cloudflare). Every IP-based feature (lockouts, allow/deny lists, rate limiting) will read the visitor IP from this header instead of the connecting IP, but only for connections coming from a trusted proxy IP below.',
                'options'     => array(
                    ''                 => 'None (use the connecting IP)',
                    'CF-Connecting-IP' => 'CF-Connecting-IP (Cloudflare)',
                    'X-Real-IP'        => 'X-Real-IP',
                    'X-Forwarded-For'  => 'X-Forwarded-For',
                ),
            )
        );

        add_settings_field(
            'trusted_proxies',
            'Trusted Proxy IPs',
            array( $this, 'render_textarea_field' ),
            'adc_security_login',
            'adc_security_login_section',
            array(
                'label_for'   => 'trusted_proxies',
                'description' => 'One IP or CIDR range per line. The trusted proxy header above is only honored when the connecting IP (REMOTE_ADDR) matches one of these. Leave empty to disable header-based IP resolution entirely.',
            )
        );

        add_settings_field(
            'admin_session_expiration_enabled',
            'Limit Admin Session Duration',
            array( $this, 'render_checkbox_field' ),
            'adc_security_login',
            'adc_security_login_section',
            array(
                'label_for' => 'admin_session_expiration_enabled',
                'description' => 'Override the default cookie lifetime for administrators. When enabled, admin sessions expire after the configured number of days regardless of "Remember Me".',
            )
        );

        add_settings_field(
            'admin_session_expiration_days',
            'Admin Session Expiration (Days)',
            array( $this, 'render_number_field' ),
            'adc_security_login',
            'adc_security_login_section',
            array(
                'label_for' => 'admin_session_expiration_days',
                'default' => 7,
                'description' => 'Number of days before an admin session expires (1&ndash;30).',
                'min' => 1,
                'max' => 30,
            )
        );

        // --- Captcha Section ---
        add_settings_section(
            'adc_security_captcha_section',
            'Captcha Settings',
            null,
            'adc_security_captcha'
        );

        add_settings_field(
            'captcha_type',
            'Captcha Type',
            array( $this, 'render_select_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for' => 'captcha_type',
                'description' => 'Select the type of CAPTCHA to protect the login form.',
                'options' => array(
                    'none'      => 'None',
                    'math'      => 'Simple Math Captcha',
                    'turnstile' => 'Cloudflare Turnstile',
                    'shapes'    => ADC_Security_Shapes_Renderer::is_supported()
                        ? __( 'Shape puzzle (self-hosted)', 'adc-security' )
                        : __( 'Shape puzzle (needs the PHP GD extension)', 'adc-security' ),
                ),
            )
        );

        add_settings_field(
            'turnstile_site_key',
            'Turnstile Site Key',
            array( $this, 'render_text_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for' => 'turnstile_site_key',
                'description' => 'Required for Cloudflare Turnstile. To get your keys, you need to create a free Cloudflare account and generate them in the <a href="https://www.cloudflare.com/en-au/application-services/products/turnstile/" target="_blank" rel="noopener noreferrer">Turnstile section</a>.',
            )
        );

        add_settings_field(
            'turnstile_secret_key',
            'Turnstile Secret Key',
            array( $this, 'render_password_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for' => 'turnstile_secret_key',
                'description' => 'Required if using Cloudflare Turnstile. Leave blank to keep the saved key.',
            )
        );

        add_settings_field(
            'shapes_ttl',
            __( 'Puzzle lifetime (seconds)', 'adc-security' ),
            array( $this, 'render_number_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for'   => 'shapes_ttl',
                'min'         => 20,
                'max'         => 120,
                'default'     => 40,
                'description' => __( 'How long one shape puzzle stays valid. A new one loads by itself when it runs out.', 'adc-security' ),
            )
        );

        add_settings_field(
            'shapes_idle_cycles',
            __( 'Auto-refresh limit', 'adc-security' ),
            array( $this, 'render_number_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for'   => 'shapes_idle_cycles',
                'min'         => 1,
                'max'         => 10,
                'default'     => 3,
                'description' => __( 'After this many unused refreshes the puzzle pauses until the visitor touches it.', 'adc-security' ),
            )
        );

        add_settings_field(
            'shapes_rate_per_min',
            __( 'Puzzles per minute per IP', 'adc-security' ),
            array( $this, 'render_number_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for'   => 'shapes_rate_per_min',
                'min'         => 3,
                'max'         => 60,
                'default'     => 10,
                'description' => __( 'Limit on new puzzles requested from one IP address. Allowlisted IPs are exempt.', 'adc-security' ),
            )
        );

        add_settings_field(
            'shapes_fallback_enabled',
            __( 'Text question fallback', 'adc-security' ),
            array( $this, 'render_checkbox_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for'   => 'shapes_fallback_enabled',
                'description' => __( 'Shows an "I can\'t solve this visually" button and a no-JavaScript option with a simple sum. Weaker than the puzzle, so it has its own stricter limit.', 'adc-security' ),
            )
        );

        add_settings_field(
            'shapes_fallback_rate',
            __( 'Fallback attempts per 10 minutes per IP', 'adc-security' ),
            array( $this, 'render_number_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for' => 'shapes_fallback_rate',
                'min'       => 1,
                'max'       => 20,
                'default'   => 5,
            )
        );

        add_settings_field(
            'login_honeypot',
            'Honeypot Protection',
            array( $this, 'render_checkbox_field' ),
            'adc_security_captcha',
            'adc_security_captcha_section',
            array(
                'label_for' => 'login_honeypot',
                'description' => 'Add a hidden field to the login form. If a bot fills it out, the login is blocked.',
            )
        );

		add_settings_section(
			'adc_security_hardening_section',
			'WordPress',
			null,
			'adc_security_hardening',
			array(
				'before_section' => '<div id="adc-sec-wordpress" class="adc-section">',
				'after_section'  => '</div>',
			)
		);

		add_settings_field(
			'hide_wp_version',
			'Hide WordPress Version',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_hardening_section',
			array(
				'label_for' => 'hide_wp_version',
				'description' => 'Removes the WordPress version number from the site\'s source code and RSS feeds, making it harder for attackers to identify vulnerabilities.',
			)
		);

        add_settings_field(
			'disable_xmlrpc',
			'Disable XML-RPC',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_hardening_section',
			array(
				'label_for' => 'disable_xmlrpc',
				'description' => 'Completely disables XML-RPC, including pingbacks. Proceed with caution if you use the WordPress mobile app or external services like Jetpack.',
			)
		);

        add_settings_field(
			'disable_file_editor',
			'Disable File Editor',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_hardening_section',
			array(
				'label_for' => 'disable_file_editor',
				'description' => 'Disables the theme and plugin file editor in the WordPress dashboard (Appearance > Theme File Editor), preventing code execution if an admin account is compromised.',
			)
		);

		add_settings_field(
			'htaccess_rules',
			'Safe .htaccess Rules',
			array( $this, 'render_htaccess_rules_field' ),
			'adc_security_hardening',
			'adc_security_hardening_section',
			array(
				'help'        => 'htaccess_rules',
				'description' => 'Select fixed server rules to apply explicitly. The plugin never accepts custom .htaccess text and never changes these rules automatically.',
			)
		);

        add_settings_field(
			'disable_rest_api',
			'Disable REST API (Public)',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_hardening_section',
			array(
				'label_for' => 'disable_rest_api',
				'description' => 'Restricts REST API access to logged-in users only. WooCommerce cart and checkout blocks (Store API) and CSP violation reports keep working for visitors; contact forms and other plugins may still need the <code>adc_security_public_rest_routes</code> filter.',
			)
		);

		add_settings_section(
			'adc_security_vulnerability_feed_section',
			'Known Vulnerability Feed',
			array( $this, 'render_vulnerability_feed_section_intro' ),
			'adc_security_hardening',
			array(
				'before_section' => '<div id="adc-sec-vulnerabilities" class="adc-section">',
				'after_section'  => '</div>',
			)
		);

		add_settings_field(
			'vulnerability_feed_enabled',
			'Cross-reference CVEs',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_vulnerability_feed_section',
			array(
				'label_for'   => 'vulnerability_feed_enabled',
				'description' => 'Match the installed WordPress version and all installed plugins and themes against the free, public WPVulnerability database, and email the site admin once for each new problem found. Only the WordPress version and plugin and theme directory names (slugs) are sent, never users, URLs or content. A result is a cross-reference, not a clean bill of health, so keep installing updates.',
			)
		);

		add_settings_section(
			'adc_security_headers_section',
			'Security Headers',
			null,
			'adc_security_hardening',
			array(
				'before_section' => '<div id="adc-sec-headers" class="adc-section">',
				'after_section'  => '</div>',
			)
		);

		add_settings_field(
			'security_headers',
			'Enable Security Headers',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_headers_section',
			array(
				'label_for' => 'security_headers',
				'description' => 'Adds the recommended HTTP security headers. Details are in Advanced.',
			)
		);

		add_settings_field(
			'csp_mode',
			'Content-Security-Policy',
			array( $this, 'render_csp_field' ),
			'adc_security_hardening',
			'adc_security_headers_section',
			array(
				'class'       => 'adc-field-csp',
				'description' => 'Changes apply when you save. The header is only sent when Enable Security Headers is on.',
			)
		);

		add_settings_field(
			'adc_advanced_header_options',
			'',
			array( $this, 'render_advanced_header_options' ),
			'adc_security_hardening',
			'adc_security_headers_section',
			array(
				'class' => 'adc-field-advanced-headers',
			)
		);

        add_settings_field(
            'prevent_user_enumeration',
            'Prevent User Enumeration',
            array( $this, 'render_checkbox_field' ),
            'adc_security_hardening',
            'adc_security_hardening_section',
            array(
                'label_for' => 'prevent_user_enumeration',
                'description' => 'Blocks public <code>?author=</code> and <code>?author_name=</code> queries and the REST <code>wp/v2/users</code> endpoints. Also hides usernames in the sitemap, embeds and login error messages. Public <code>/author/name</code> pages stay available. Unauthenticated visitors are redirected or receive a 403.',
            )
        );

		add_settings_field(
			'disable_pingbacks',
			'Turn Off Pingbacks',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_hardening_section',
			array(
				'label_for'   => 'disable_pingbacks',
				'description' => 'Removes the X-Pingback header, disables the pingback.ping XML-RPC method, and closes pingbacks for new posts. Existing posts are unaffected.',
			)
		);

		add_settings_field(
			'disable_script_concat',
			'Disable Admin Script Concatenation',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_hardening_section',
			array(
				'label_for'   => 'disable_script_concat',
				'description' => 'Disables the WordPress admin script/style concatenation feature (<code>CONCATENATE_SCRIPTS</code>), which can otherwise be used to probe loaded admin scripts.',
			)
		);

		add_settings_field(
			'alert_admin_username',
			'Alert on Default Admin Username',
			array( $this, 'render_checkbox_field' ),
			'adc_security_hardening',
			'adc_security_hardening_section',
			array(
				'label_for'   => 'alert_admin_username',
				'description' => 'Shows a dashboard notice to administrators when an account still uses the default "admin" username. The plugin never renames or deletes accounts automatically.',
			)
		);

        // --- Auto Updates Section ---
        add_settings_section(
            'adc_security_updates_section',
            'Automatic Updates',
            null,
            'adc_security_hardening',
            array(
                'before_section' => '<div id="adc-sec-updates" class="adc-section">',
                'after_section'  => '</div>',
            )
        );

        add_settings_field(
            'auto_update_plugins',
            'Plugin Updates (Site-Wide)',
            array( $this, 'render_select_field' ),
            'adc_security_hardening',
            'adc_security_updates_section',
            array(
                'label_for' => 'auto_update_plugins',
                'help'      => 'auto_updates',
                'description' => 'Controls automatic updates for ALL plugins on this site, not just ADC Security.',
                'options' => array(
                    'default' => 'Default (Manual)',
                    'enable'  => 'Enable All',
                    'disable' => 'Disable All',
                ),
            )
        );

        add_settings_field(
            'auto_update_themes',
            'Theme Updates (Site-Wide)',
            array( $this, 'render_select_field' ),
            'adc_security_hardening',
            'adc_security_updates_section',
            array(
                'label_for' => 'auto_update_themes',
                'description' => 'Controls automatic updates for ALL themes on this site.',
                'options' => array(
                    'default' => 'Default (Manual)',
                    'enable'  => 'Enable All',
                    'disable' => 'Disable All',
                ),
            )
        );

        add_settings_field(
            'auto_update_core',
            'WordPress Core Updates',
            array( $this, 'render_select_field' ),
            'adc_security_hardening',
            'adc_security_updates_section',
            array(
                'label_for' => 'auto_update_core',
                'description' => 'Control automatic updates for WordPress core.',
                'options' => array(
                    'minor'   => 'Default (Minor & Security Only)',
                    'major'   => 'Enable All (Major & Minor)',
                    'disable' => 'Disable All',
                ),
            )
        );

        add_settings_section(
            'adc_security_2fa_section',
            'Two-Factor Authentication Policy',
            null,
            'adc_security_2fa'
        );

        add_settings_field(
            '2fa_required_roles',
            'Require 2FA For',
            array( $this, 'render_role_checkboxes_field' ),
            'adc_security_2fa',
            'adc_security_2fa_section',
            array(
                'label_for'   => '2fa_required_roles',
                'description' => 'Users with these roles must have two-factor authentication enabled to keep using wp-admin once the grace period below ends.',
            )
        );

        add_settings_field(
            '2fa_grace_days',
            'Enrollment Grace Period (Days)',
            array( $this, 'render_number_field' ),
            'adc_security_2fa',
            'adc_security_2fa_section',
            array(
                'label_for'   => '2fa_grace_days',
                'description' => 'Days a required user is allowed to keep using wp-admin before enrolling. 0 enforces immediately.',
                'min'         => 0,
            )
        );

        add_settings_field(
            '2fa_disable_application_passwords',
            'Application Passwords',
            array( $this, 'render_checkbox_field' ),
            'adc_security_2fa',
            'adc_security_2fa_section',
            array(
                'label_for'   => '2fa_disable_application_passwords',
                'description' => 'Disable Application Passwords for roles required to use 2FA (otherwise they could bypass 2FA via an application password).',
            )
        );

        add_settings_section(
            'adc_security_password_policy_section',
            'Password Policy',
            null,
            'adc_security_2fa'
        );

        add_settings_field(
            'password_min_length',
            'Minimum Password Length',
            array( $this, 'render_number_field' ),
            'adc_security_2fa',
            'adc_security_password_policy_section',
            array(
                'label_for'   => 'password_min_length',
                'description' => 'New and reset passwords must be at least this many characters. 0 disables the check.',
                'min'         => 0,
            )
        );

        add_settings_field(
            'password_block_common',
            'Block Common Passwords',
            array( $this, 'render_checkbox_field' ),
            'adc_security_2fa',
            'adc_security_password_policy_section',
            array(
                'label_for'   => 'password_block_common',
                'description' => 'Reject new and reset passwords found on a list of the most commonly leaked passwords.',
            )
        );

        add_settings_field(
            'password_check_hibp',
            'Check Against Known Breaches (HIBP)',
            array( $this, 'render_checkbox_field' ),
            'adc_security_2fa',
            'adc_security_password_policy_section',
            array(
                'label_for'   => 'password_check_hibp',
                'description' => 'Reject new and reset passwords found in the Have I Been Pwned breach database. Privacy: only the first 5 characters of the password\'s SHA-1 hash are ever sent to the API (k-anonymity) — the actual password never leaves the server. Opt-in because it makes an external HTTPS request on every password change.',
            )
        );

		// --- WooCommerce abuse prevention (only relevant when WooCommerce is active) ---
		if ( class_exists( 'WooCommerce' ) ) {
			$woo_options = get_option( self::OPTION_NAME, array() );

			add_settings_section(
				'adc_security_woo_checkout_section',
				'Checkout Protection',
				null,
				'adc_security_woocommerce'
			);

			add_settings_field(
				'woo_checkout_protection',
				'Checkout Abuse Protection',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_checkout_protection',
					'description' => 'Master switch for the checkout rules below. Protects both the classic (shortcode) checkout and the Checkout block (Store API). Every rule is evaluated server-side; nothing is trusted from the browser.',
				)
			);

			add_settings_field(
				'woo_monitor_mode',
				'Monitor Mode (Log Only)',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_monitor_mode',
					'description' => 'Record every rule violation in the Activity log <strong>without blocking</strong> the checkout or the registration. On by default so an update never starts rejecting orders before you have reviewed the log. Uncheck this to enforce the rules.',
				)
			);

			add_settings_field(
				'woo_checkout_honeypot',
				'Checkout Honeypot',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_checkout_honeypot',
					'description' => 'Add an invisible field to the classic checkout form. Bots that blindly fill every field are rejected. The Checkout block renders on the client, so it has no field to protect.',
				)
			);

			add_settings_field(
				'woo_checkout_min_seconds',
				'Minimum Checkout Time (Seconds)',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_checkout_min_seconds',
					'description' => 'Reject orders submitted faster than this many seconds after the session first touched the cart or the checkout page (measured once per session, so reloads and extra tabs never reset it). 0 disables the check. Catches scripts that add to cart and check out within the same second.',
					'min'         => 0,
					'max'         => 120,
				)
			);

			add_settings_field(
				'woo_checkout_referrer_check',
				'Origin / Referer Check',
				array( $this, 'render_select_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_checkout_referrer_check',
					'description' => 'Verifies that checkout requests come from this site. "Block foreign" rejects requests that send an Origin/Referer for another domain; "Require same-site" also rejects requests with no Origin/Referer at all (stricter, but browsers that strip the header will be blocked). Leave off for headless or multi-domain front-ends. Test with Monitor Mode first.',
					'options'     => array(
						'off'      => 'Off',
						'mismatch' => 'Block foreign Origin/Referer',
						'required' => 'Require same-site Origin/Referer',
					),
				)
			);

			add_settings_field(
				'woo_checkout_rate_limit',
				'Checkout Attempts Per IP',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_checkout_rate_limit',
					'description' => 'Maximum checkout submissions per IP address within 10 minutes. 0 disables the throttle. Allowlisted IPs and values without a detectable IP are always exempt.',
					'min'         => 0,
					'max'         => 500,
				)
			);

			add_settings_field(
				'woo_cart_write_limit',
				'Cart Updates Per IP',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_cart_write_limit',
					'description' => 'Maximum cart write requests (add to cart, cart updates, coupons) per IP address within 10 minutes, covering both the classic cart and the Store API. 0 disables the throttle. A volume guard that raises the cost before an abuser ever reaches checkout.',
					'min'         => 0,
					'max'         => 1000,
				)
			);

			add_settings_field(
				'woo_order_window_minutes',
				'Order Limit Window (Minutes)',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_order_window_minutes',
					'help'        => 'woo_order_limits',
					'description' => 'Time window used by the two order limits below.',
					'min'         => 1,
					'max'         => 1440,
				)
			);

			add_settings_field(
				'woo_order_ip_limit',
				'Max Orders Per IP',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_order_ip_limit',
					'description' => 'Maximum orders a single IP address may create within the window above. 0 disables the limit. Useful against card-testing and fake-order floods from one source.',
					'min'         => 0,
					'max'         => 200,
				)
			);

			add_settings_field(
				'woo_order_email_limit',
				'Max Orders Per Email',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_order_email_limit',
					'description' => 'Maximum orders a single billing email address may create within the window above. 0 disables the limit. Catches bots that rotate their IP address.',
					'min'         => 0,
					'max'         => 500,
				)
			);

			add_settings_field(
				'woo_order_phone_limit',
				'Max Orders Per Phone',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_order_phone_limit',
					'description' => 'Maximum orders a single billing phone number may create within the window above. 0 disables the limit. Catches bots that rotate IPs and emails but keep reusing one phone number. Wholesale/B2B stores should raise this.',
					'min'         => 0,
					'max'         => 200,
				)
			);

			add_settings_field(
				'woo_order_address_limit',
				'Max Orders Per Address',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_order_address_limit',
					'description' => 'Maximum orders a single billing address (street + postcode) may create within the window above. 0 disables the limit. Raise it for offices, families or wholesale customers who legitimately ship to the same address.',
					'min'         => 0,
					'max'         => 200,
				)
			);

			add_settings_field(
				'woo_failed_order_limit',
				'Max Failed Orders Per IP / Email',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_failed_order_limit',
					'description' => 'Maximum failed orders from one IP address or billing email within the window above before further checkout attempts are rejected. 0 disables the rule. Targets card testing, where an attacker retries until a payment succeeds. Only failures reported shortly after the order was placed are counted, not back-office status changes or webhooks on old orders.',
					'min'         => 0,
					'max'         => 100,
				)
			);

			$turnstile_ready = isset( $woo_options['captcha_type'] ) && 'turnstile' === $woo_options['captcha_type']
				&& ! empty( $woo_options['turnstile_site_key'] ) && ! empty( $woo_options['turnstile_secret_key'] );

			add_settings_field(
				'woo_checkout_turnstile',
				'Turnstile On Checkout',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_checkout_section',
				array(
					'label_for'   => 'woo_checkout_turnstile',
					'description' => 'Require a Cloudflare Turnstile challenge before the classic checkout accepts an order (strongest bot protection). '
						. 'It reuses the keys from the Captcha tab, therefore <strong>Captcha Type must be Cloudflare Turnstile</strong>. '
						. 'Not supported by the Checkout block.'
						. ( $turnstile_ready ? '' : ' <strong>Turnstile keys are missing, so this setting currently has no effect.</strong>' ),
				)
			);

			add_settings_section(
				'adc_security_woo_registration_section',
				'Account Creation Protection',
				null,
				'adc_security_woocommerce'
			);

			add_settings_field(
				'woo_registration_protection',
				'Registration Abuse Protection',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_registration_section',
				array(
					'label_for'   => 'woo_registration_protection',
					'description' => 'Master switch for every account-creation rule below. Covers the WooCommerce My Account form, the "create an account" option at checkout, and (optionally) the WordPress registration form.',
				)
			);

			add_settings_field(
				'woo_registration_honeypot',
				'Registration Honeypot',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_registration_section',
				array(
					'label_for'   => 'woo_registration_honeypot',
					'description' => 'Add an invisible field to the registration forms. Bots that fill every field are rejected.',
				)
			);

			add_settings_field(
				'woo_registration_rate_limit',
				'Registrations Per IP (Hourly)',
				array( $this, 'render_number_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_registration_section',
				array(
					'label_for'   => 'woo_registration_rate_limit',
					'description' => 'Maximum registration attempts per IP address per hour, including submissions that fail WooCommerce validation. 0 disables the throttle. Ten attempts leave room for shoppers fixing form errors while still capping account farms.',
					'min'         => 0,
					'max'         => 100,
				)
			);

			add_settings_field(
				'woo_registration_disable_checkout_accounts',
				'Disable Account Creation At Checkout',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_registration_section',
				array(
					'label_for'   => 'woo_registration_disable_checkout_accounts',
					'description' => 'Remove the "create an account" option from checkout, so accounts can only be created from the My Account page. Do not enable this when guest checkout is disabled: the Checkout block refuses to place an order in that configuration, and the classic checkout keeps creating the account that the store settings require.',
				)
			);

			add_settings_field(
				'woo_registration_disable_myaccount_form',
				'Disable My Account Registration Form',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_registration_section',
				array(
					'label_for'   => 'woo_registration_disable_myaccount_form',
					'description' => 'Hide the registration form on the My Account page and reject direct POSTs to it, so new accounts must be created by the store. Existing customers can still log in and place orders.',
				)
			);

			add_settings_field(
				'woo_registration_protect_wp_form',
				'Also Protect The WordPress Registration Form',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_registration_section',
				array(
					'label_for'   => 'woo_registration_protect_wp_form',
					'description' => 'Apply the honeypot, the rate limit and the email filters to the WordPress registration form (<code>wp-login.php?action=register</code>) as well. Only relevant when "Anyone can register" is enabled in Settings &gt; General.',
				)
			);

			add_settings_section(
				'adc_security_woo_email_section',
				'Email Filtering',
				null,
				'adc_security_woocommerce'
			);

			add_settings_field(
				'woo_block_disposable_emails',
				'Block Disposable Email Domains',
				array( $this, 'render_checkbox_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_email_section',
				array(
					'label_for'   => 'woo_block_disposable_emails',
					'description' => 'Reject checkout and registration submissions that use a known disposable/throwaway mailbox provider (mailinator.com, yopmail.com and similar).',
				)
			);

			add_settings_field(
				'woo_blocked_email_domains',
				'Additional Blocked Domains',
				array( $this, 'render_textarea_field' ),
				'adc_security_woocommerce',
				'adc_security_woo_email_section',
				array(
					'label_for'   => 'woo_blocked_email_domains',
					'description' => 'One domain per line. Subdomains are blocked too. The built-in disposable provider list always applies; the <code>adc_security_blocked_email_domains</code> filter can extend the list from code.',
				)
			);
		}
	}

	/**
	 * Render role checkboxes for the "Require 2FA For" field.
	 *
	 * @param array $args Field arguments.
	 */
	public function render_role_checkboxes_field( $args ) {
		$options  = get_option( self::OPTION_NAME );
		$selected = isset( $options[ $args['label_for'] ] ) && is_array( $options[ $args['label_for'] ] ) ? $options[ $args['label_for'] ] : array();

		?>
		<fieldset id="2fa_required_roles"><legend class="screen-reader-text">Require 2FA For</legend>
		<?php foreach ( wp_roles()->get_names() as $role_slug => $role_label ) : ?>
			<label class="adc-block-label">
				<input type="checkbox"
					name="<?php echo esc_attr( self::OPTION_NAME . '[' . $args['label_for'] . '][]' ); ?>"
					value="<?php echo esc_attr( $role_slug ); ?>"
					<?php checked( in_array( $role_slug, $selected, true ) ); ?>>
				<?php echo esc_html( translate_user_role( $role_label ) ); ?>
			</label>
		<?php endforeach; ?>
		</fieldset>
		<?php
		if ( class_exists( 'ADC_Security_2fa' ) && ! ADC_Security_2fa::instance()->is_enabled( get_current_user_id() ) ) {
			echo '<p class="adc-inline-warning"><span class="dashicons dashicons-warning" aria-hidden="true"></span> ' . esc_html__( 'Two-factor authentication is not on for your own account yet. Turn it on above first, so a required role cannot lock you into the setup screen.', 'adc-security' ) . '</p>';
		}
		$this->render_field_description( $args );
	}


	/**
	 * Add admin menu.
	 */
	public function add_admin_menu() {
		$hook = add_menu_page(
			'ADC Core Security',
			'ADC Core Security',
			'manage_options',
			'adc-security',
			array( $this, 'render_settings_page' ),
			ADC_SECURITY_URL . 'assets/svg/icon.svg',
			80
		);

        // Common fix for "strip_tags" warning: add a hidden submenu with same slug to force title resolution
        add_submenu_page(
            'adc-security',
            'ADC Core Security',
            'ADC Core Security',
            'manage_options',
            'adc-security',
            array( $this, 'render_settings_page' )
        );
        
        add_action( 'admin_enqueue_scripts', array( $this, 'maybe_enqueue_admin_scripts' ) );
        add_action( 'admin_head', array( $this, 'add_menu_icon_styles' ) );
	}

    /**
     * Enqueue admin assets only on the plugin's own screen.
     *
     * @param string $hook_suffix Current admin page hook suffix.
     */
    public function maybe_enqueue_admin_scripts( $hook_suffix ) {
        if ( 'toplevel_page_adc-security' !== $hook_suffix ) {
            return;
        }

        $this->enqueue_admin_scripts();
    }

    /**
     * Add custom styles for the menu icon.
     */
    public function add_menu_icon_styles() {
        ?>
        <style>
            #toplevel_page_adc-security .wp-menu-image {
                float: left;
                width: 36px;
                height: 34px;
                margin: 0;
                text-align: center;
                display: flex;
                align-items: center;
                justify-content: center;
            }
            #toplevel_page_adc-security .wp-menu-image img {
                width: 20px; /* Keeper icon size reasonable but container as requested */
                height: auto;
                padding: 0;
            }
        </style>
        <?php
    }

    /**
     * Enqueue Admin Scripts
     */
    public function enqueue_admin_scripts() {
        wp_enqueue_style( 'adc-admin-css', ADC_SECURITY_URL . 'assets/css/adc-admin.css', array(), ADC_SECURITY_VERSION );
        wp_enqueue_script( 'adc-admin-settings', ADC_SECURITY_URL . 'assets/js/adc-admin-settings.js', array( 'jquery' ), ADC_SECURITY_VERSION, true );
        wp_enqueue_script( 'adc-admin-help', ADC_SECURITY_URL . 'assets/js/adc-admin-help.js', array(), ADC_SECURITY_VERSION, true );
        wp_localize_script( 'adc-admin-settings', 'adcSecurityCsp', array(
            'directives' => ADC_Security_Csp_Policy::get_directives(),
            'defaults'   => ADC_Security_Csp_Policy::get_default_sources(),
        ) );
    }

    /**
     * Handle the debug info export.
     */
    public function handle_debug_export() {
        if ( ! isset( $_POST['adc_security_action'] ) || 'export_debug' !== $_POST['adc_security_action'] ) {
            return;
        }

        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        check_admin_referer( 'adc_security_export_debug', 'adc_security_export_nonce' );

        $options = get_option( self::OPTION_NAME, array() );
        $blocked_ips = get_option( 'adc_locked_ips', array() );

        $report = "=== ADC CORE SECURITY DEBUG REPORT ===\r\n";
        $report .= "Generated: " . date( 'Y-m-d H:i:s' ) . "\r\n\r\n";

        $report .= "--- System Info ---\r\n";
        $report .= "WP Version: " . get_bloginfo( 'version' ) . "\r\n";
        $report .= "PHP Version: " . phpversion() . "\r\n";
        $report .= "Server: " . ( isset( $_SERVER['SERVER_SOFTWARE'] ) ? $_SERVER['SERVER_SOFTWARE'] : 'Unknown' ) . "\r\n";
        $report .= "Active Theme: " . wp_get_theme()->get( 'Name' ) . "\r\n";
        $report .= "SSL: " . ( is_ssl() ? 'Yes' : 'No' ) . "\r\n\r\n";

        $report .= "--- Plugin Settings ---\r\n";
        foreach ( $options as $key => $value ) {
            if ( strpos( $key, 'key' ) !== false ) {
                $value = '****HIDDEN****'; // Don't export actual keys
            }
            $report .= $key . ": " . ( is_array( $value ) ? json_encode( $value ) : $value ) . "\r\n";
        }

        $report .= "\r\n--- Blocked IPs ---\r\n";
        if ( empty( $blocked_ips ) ) {
            $report .= "None\r\n";
        } else {
            foreach ( $blocked_ips as $ip => $expiry ) {
                $report .= "IP: $ip - Expires: " . date( 'Y-m-d H:i:s', $expiry ) . "\r\n";
            }
        }

        $report .= "\r\n--- Error & Activity Logs ---\r\n";
        $logs = ADC_Security_Logger::get_logs();
        if ( empty( $logs ) ) {
            $report .= "None recorded.\r\n";
        } else {
            foreach ( $logs as $log ) {
                $report .= sprintf( "[%s] [%s] %s | URL: %s\r\n", $log['timestamp'], $log['level'], $log['message'], $log['url'] );
            }
        }

        header( 'Content-Type: text/plain' );
        header( 'Content-Disposition: attachment; filename="adc-security-debug-report.txt"' );
        echo $report;
        exit;
    }

    /**
     * Handle the clear logs action.
     */
    public function handle_clear_logs() {
        if ( ! isset( $_POST['adc_security_action'] ) || 'clear_logs' !== $_POST['adc_security_action'] ) {
            return;
        }

        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        check_admin_referer( 'adc_security_clear_logs', 'adc_security_clear_nonce' );

        ADC_Security_Logger::clear_logs();

        add_action( 'admin_notices', function() {
            echo '<div class="updated"><p>ADC Security: Logs cleared successfully.</p></div>';
        } );
    }

	/**
	 * Apply the selected fixed .htaccess rules.
	 */
	public function handle_apply_htaccess() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to modify server rules.', 'adc-security' ), 403 );
		}

		check_admin_referer( 'adc_security_apply_htaccess', 'adc_security_htaccess_nonce' );

		$options = get_option( self::OPTION_NAME, array() );
		$rules   = isset( $options['htaccess_rules'] ) && is_array( $options['htaccess_rules'] ) ? $options['htaccess_rules'] : array();
		$result  = $this->htaccess->apply( $rules );

		if ( is_wp_error( $result ) ) {
			$this->redirect_htaccess_action( 'error', $result->get_error_code() );
		}

		$this->redirect_htaccess_action( 'applied' );
	}

	/**
	 * Revert only the managed ADC Security .htaccess block.
	 */
	public function handle_revert_htaccess() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to revert server rules.', 'adc-security' ), 403 );
		}

		check_admin_referer( 'adc_security_revert_htaccess', 'adc_security_htaccess_nonce' );

		$result = $this->htaccess->revert();
		if ( is_wp_error( $result ) ) {
			$this->redirect_htaccess_action( 'error', $result->get_error_code() );
		}

		$this->redirect_htaccess_action( 'reverted' );
	}

	/**
	 * Redirect back to the Hardening tab after a server-rule action.
	 *
	 * @param string $result Result key.
	 * @param string $error Error code when result is error.
	 */
	private function redirect_htaccess_action( $result, $error = '' ) {
		$args = array(
			'page'             => 'adc-security',
			'tab'              => 'hardening',
			'htaccess_result'  => sanitize_key( $result ),
		);

		if ( 'error' === $result && $error ) {
			$args['htaccess_error'] = sanitize_key( $error );
		}

		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Regenerate wp-config.php security keys from the WordPress.org API.
	 */
	public function handle_regenerate_keys() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to modify security keys.', 'adc-security' ), 403 );
		}

		check_admin_referer( 'adc_security_regenerate_keys', 'adc_security_keys_nonce' );

		$result = $this->keys->regenerate();

		if ( is_wp_error( $result ) ) {
			$this->redirect_keys_action( 'error', $result->get_error_code() );
		}

		$this->redirect_keys_action( 'regenerated' );
	}

	/**
	 * Restore wp-config.php security keys from the last backup.
	 */
	public function handle_restore_keys() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to modify security keys.', 'adc-security' ), 403 );
		}

		check_admin_referer( 'adc_security_restore_keys', 'adc_security_keys_nonce' );

		$result = $this->keys->restore();

		if ( is_wp_error( $result ) ) {
			$this->redirect_keys_action( 'error', $result->get_error_code() );
		}

		$this->redirect_keys_action( 'restored' );
	}

	/**
	 * Redirect back to the Hardening tab after a security-key action.
	 *
	 * @param string $result Result key.
	 * @param string $error Error code when result is error.
	 */
	private function redirect_keys_action( $result, $error = '' ) {
		$args = array(
			'page'         => 'adc-security',
			'tab'          => 'hardening',
			'keys_result'  => sanitize_key( $result ),
		);

		if ( 'error' === $result && $error ) {
			$args['keys_error'] = sanitize_key( $error );
		}

		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Unblock a locked-out IP address.
	 */
	public function handle_unblock_ip() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to modify blocked IP addresses.', 'adc-security' ), 403 );
		}

		check_admin_referer( 'adc_security_unblock_ip', 'adc_unblock_nonce' );

		if ( ! empty( $_POST['adc_unblock_ip'] ) ) {
			$ip = sanitize_text_field( wp_unslash( $_POST['adc_unblock_ip'] ) );
			adc_security()->login->unblock_ip( $ip );
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'         => 'adc-security',
					'tab'          => 'login',
					'adc_notice'   => 'unblocked',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Export the last 5000 audit-log events as a CSV download.
	 */
	public function handle_export_events() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to export the activity log.', 'adc-security' ), 403 );
		}

		check_admin_referer( 'adc_security_export_events', 'adc_security_events_export_nonce' );

		global $wpdb;
		$table = ADC_Security_Install::events_table();
		$rows  = $wpdb->get_results( "SELECT event_time, event_type, severity, user_id, username, ip, object, context FROM {$table} ORDER BY id DESC LIMIT 5000", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedTableName, WordPress.DB.PreparedSQL.NotPrepared

		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="adc-security-activity-' . gmdate( 'Y-m-d' ) . '.csv"' );

		$output = fopen( 'php://output', 'w' );
		fputcsv( $output, array( 'Time', 'Type', 'Severity', 'User ID', 'Username', 'IP', 'Object', 'Context' ), ',', '"', '\\' );
		foreach ( (array) $rows as $row ) {
			$cells = array_map( array( __CLASS__, 'csv_cell' ), (array) $row );
			fputcsv( $output, $cells, ',', '"', '\\' );
		}
		fclose( $output );
		exit;
	}

	/**
	 * Handle a manual "Scan now" request from the Dashboard System & Integrity card.
	 */
	public function handle_scan_now() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to run security scans.', 'adc-security' ), 403 );
		}

		check_admin_referer( 'adc_security_scan_now', 'adc_security_scan_nonce' );

		if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) ) {
			wp_die( esc_html__( 'Method not allowed.', 'adc-security' ), 405 );
		}

		$scan   = isset( $_POST['scan'] ) && is_string( $_POST['scan'] ) ? sanitize_key( wp_unslash( $_POST['scan'] ) ) : '';
		$notice = '';

		if ( 'integrity' === $scan && class_exists( 'ADC_Security_Integrity' ) && method_exists( 'ADC_Security_Integrity', 'request_scan' ) ) {
			ADC_Security_Integrity::request_scan();
			$notice = 'integrity';
		} elseif ( 'components' === $scan && class_exists( 'ADC_Security_Vulnerabilities' ) && method_exists( 'ADC_Security_Vulnerabilities', 'request_scan' ) ) {
			ADC_Security_Vulnerabilities::request_scan();
			$notice = 'components';
		}

		$args = array(
			'page' => 'adc-security',
			'tab'  => 'overview',
		);
		if ( '' !== $notice ) {
			$args['adc_scan_notice'] = $notice;
		}

		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) . '#adc-sec-system' );
		exit;
	}

	/**
	 * Neutralise spreadsheet formula prefixes in one CSV cell.
	 *
	 * @param mixed $value Cell value.
	 * @return string
	 */
	public static function csv_cell( $value ) {
		$value = (string) $value;
		if ( '' !== $value && 1 === preg_match( '/^\s*(?:[=+\-@]|[\t\r])/', $value ) ) {
			return "'" . $value;
		}
		return $value;
	}

	/**
	 * Render settings page.
	 */
	public function render_settings_page() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }

        $active_tab = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : 'overview';
		?>
		<div class="wrap">
            <div class="adc-settings-header">
                <img src="<?php echo esc_url( ADC_SECURITY_URL . 'assets/svg/icon-menu.svg' ); ?>" class="adc-logo" alt="ADcelerum Core Security" width="60" height="60">
                <div class="adc-header-title">
                    <h1>ADcelerum Core Security</h1>
                    <p>Simple, Free, & Effective WordPress Security</p>
                </div>
            </div>

            <hr class="wp-header-end">

            <nav class="nav-tab-wrapper adc-tabs" aria-label="ADC Core Security sections">
                <a href="?page=adc-security&tab=overview" class="nav-tab <?php echo 'overview' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'overview' === $active_tab ? ' aria-current="page"' : ''; ?>>Dashboard</a>
                <a href="?page=adc-security&tab=login" class="nav-tab <?php echo 'login' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'login' === $active_tab ? ' aria-current="page"' : ''; ?>>Login Security</a>
                <a href="?page=adc-security&tab=2fa" class="nav-tab <?php echo '2fa' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo '2fa' === $active_tab ? ' aria-current="page"' : ''; ?>>Two-Factor Auth</a>
                <a href="?page=adc-security&tab=captcha" class="nav-tab <?php echo 'captcha' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'captcha' === $active_tab ? ' aria-current="page"' : ''; ?>>Captcha</a>
                <?php if ( class_exists( 'WooCommerce' ) ) : ?>
                    <a href="?page=adc-security&tab=woocommerce" class="nav-tab <?php echo 'woocommerce' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'woocommerce' === $active_tab ? ' aria-current="page"' : ''; ?>>WooCommerce</a>
                <?php endif; ?>
                <a href="?page=adc-security&tab=hardening" class="nav-tab <?php echo 'hardening' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'hardening' === $active_tab ? ' aria-current="page"' : ''; ?>>Hardening</a>
                <a href="?page=adc-security&tab=firewall" class="nav-tab <?php echo 'firewall' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'firewall' === $active_tab ? ' aria-current="page"' : ''; ?>>Firewall</a>
                <a href="?page=adc-security&tab=activity" class="nav-tab <?php echo 'activity' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'activity' === $active_tab ? ' aria-current="page"' : ''; ?>>Activity</a>
                <a href="?page=adc-security&tab=support" class="nav-tab <?php echo 'support' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'support' === $active_tab ? ' aria-current="page"' : ''; ?>>System & Support</a>
                <a href="?page=adc-security&tab=changelog" class="nav-tab <?php echo 'changelog' === $active_tab ? 'nav-tab-active' : ''; ?>"<?php echo 'changelog' === $active_tab ? ' aria-current="page"' : ''; ?>>Changelog</a>
            </nav>

            <?php
            /*
             * Print the standard WordPress settings notices. The settings form posts to
             * options.php, which registers "Settings saved." (or a validation error) as a
             * settings error, drops it in the `settings_errors` transient and redirects
             * back here with ?settings-updated=true. Without settings_errors() the screen
             * simply reloads and the save looks like it did nothing.
             */
            settings_errors();
            ?>

            <?php if ( 'overview' === $active_tab ) : ?>
                <?php if ( class_exists( 'ADC_Security_Dashboard' ) ) : ?>
                    <?php ( new ADC_Security_Dashboard( $this->htaccess, $this->keys ) )->render(); ?>
                <?php endif; ?>

            <?php elseif ( 'activity' === $active_tab ) : ?>
                <?php $this->render_activity_tab(); ?>
            <?php elseif ( 'support' === $active_tab ) : ?>
                <div class="adc-support-content adc-panel">
                    <h2>System Status & Support</h2>
                    <p>Use the information below for troubleshooting or when contacting support.</p>

                    <table class="widefat striped adc-status-table">
                        <tr><td><strong>WordPress Version</strong></td><td><?php echo esc_html( get_bloginfo( 'version' ) ); ?></td></tr>
                        <tr><td><strong>PHP Version</strong></td><td><?php echo esc_html( phpversion() ); ?></td></tr>
                        <tr><td><strong>Plugin Version</strong></td><td><?php echo esc_html( ADC_SECURITY_VERSION ); ?></td></tr>
                        <tr><td><strong>Active Theme</strong></td><td><?php echo esc_html( wp_get_theme()->get( 'Name' ) ); ?></td></tr>
                        <tr><td><strong>Web Server</strong></td><td><?php echo isset( $_SERVER['SERVER_SOFTWARE'] ) ? esc_html( $_SERVER['SERVER_SOFTWARE'] ) : 'Unknown'; ?></td></tr>
                        <tr><td><strong>HTTPS</strong></td><td><?php echo is_ssl() ? 'Yes' : 'No'; ?></td></tr>
                    </table>

                    <div class="adc-debug-export">
                        <div>
                            <h3 class="adc-no-top-margin">Export Debug Report</h3>
                            <p>Generate a text file containing your current site settings, blocked IPs, and error logs.</p>
                            <form method="post" action="">
                                <?php wp_nonce_field( 'adc_security_export_debug', 'adc_security_export_nonce' ); ?>
                                <input type="hidden" name="adc_security_action" value="export_debug">
                                <button type="submit" class="button button-secondary">Download .txt Report</button>
                            </form>
                        </div>
                        <div class="adc-debug-export-divider">
                            <h3 class="adc-no-top-margin">Maintenance</h3>
                            <p>Permanently delete the stored error log. Activity (audit) log entries are not deleted by this action.</p>
                            <form method="post" action="">
                                <?php wp_nonce_field( 'adc_security_clear_logs', 'adc_security_clear_nonce' ); ?>
                                <input type="hidden" name="adc_security_action" value="clear_logs">
                                <button type="submit" class="button button-link-delete" onclick="return confirm('This permanently deletes the stored error log. Activity (audit) log entries are not deleted. Continue?');">Clear error log</button>
                            </form>
                        </div>
                    </div>
                </div>
                <div class="adc-overview-content">
                    <h3>About ADcelerum Core Security</h3>
                    <p>Originally, this plugin was developed exclusively to provide my clients' websites with essential security features that are missing from WordPress by default. I have now decided to make it public, as I believe these tools can help other users secure their websites more effectively.</p>
                    <p><strong>This version of the plugin will remain free forever.</strong></p>
                    <h3>Why choose ADcelerum Core Security?</h3>
                    <ul>
                        <li><strong>Lightweight & Fast:</strong> Optimized code with minimal overhead for reliable performance.</li>
                        <li><strong>Secure & Robust:</strong> Built with security best practices to provide professional-grade protection.</li>
                        <li><strong>Custom Login URL:</strong> Hide your admin area from automated bot attacks and scanners.</li>
                        <li><strong>Brute Force Shield:</strong> Automatically detect and block malicious login attempts.</li>
                        <li><strong>IP Allowlist / Denylist:</strong> Control access by IP address with IPv4, IPv6, and CIDR support.</li>
                        <li><strong>Admin Login Alerts:</strong> Get notified when an administrator signs in.</li>
                        <li><strong>Advanced Hardening:</strong> Security Headers (HSTS, CSP), REST API controls, user enumeration prevention, and more.</li>
                        <li><strong>Privacy-Friendly Captcha:</strong> Math Captcha, Cloudflare Turnstile, and honeypot.</li>
                        <li><strong>Session Expiration:</strong> Enforce configurable admin cookie lifetime for tighter access control.</li>
                    </ul>
                    <hr class="adc-section-divider">
                    <div class="adc-contact-cta">
                        <h3 class="adc-no-top-margin">Do you want a custom plugin made?</h3>
                        <p>We can help you build custom solutions tailored to your specific needs.</p>
                        <a href="https://adcelerum.ro/servicii-marketing/contact-agentia-de-publicitate/" target="_blank" rel="noopener noreferrer" class="button button-primary button-large">Contact Us</a>
                    </div>
                </div>
            <?php elseif ( 'changelog' === $active_tab ) : ?>
                <div class="adc-changelog-content adc-panel">
                    <?php
                    $changelog_file = ADC_SECURITY_DIR . 'CHANGELOG.md';
                    if ( file_exists( $changelog_file ) ) {
                        $content = file_get_contents( $changelog_file );
                        echo $this->render_changelog( $content );
                    } else {
                        echo '<p>Changelog file not found.</p>'; 
                    }
                    ?>
                </div>
            <?php elseif ( 'firewall' === $active_tab ) : ?>
                <?php if ( class_exists( 'ADC_Security_Firewall_Admin' ) ) : ?>
                    <?php ADC_Security_Firewall_Admin::render_tab(); ?>
                <?php endif; ?>
            <?php else : ?>
				<?php
				// Action panels have their own forms and are not saved by the button below,
				// so they sit above the settings form and Save stays the last thing on the page.
				if ( 'hardening' === $active_tab ) {
					$this->render_hardening_jump_nav();
					// The scanner panel also holds the blocked-sources list; both appear only when CSP is on.
					$this->csp_admin->render_csp_scanner_panel();
					?>
					<details class="adc-tools" id="adc-sec-tools">
						<summary><strong><?php esc_html_e( 'Server tools: .htaccess and security keys', 'adc-security' ); ?></strong></summary>
						<?php
						$this->render_htaccess_actions();
						$this->render_keys_actions();
						?>
					</details>
					<?php
				} elseif ( 'login' === $active_tab ) {
					$this->render_locked_ips_table();
				} elseif ( '2fa' === $active_tab && class_exists( 'ADC_Security_2fa' ) ) {
					?>
					<div class="adc-admin-panel adc-2fa-panel">
						<h2 class="adc-no-top-margin"><?php esc_html_e( 'Your account', 'adc-security' ); ?> <?php ADC_Security_Help::render_button( '2fa_setup' ); ?></h2>
						<?php ADC_Security_2fa::instance()->render_enrollment_panel( get_current_user_id() ); ?>
					</div>
					<?php
				}
				?>
                <form action="options.php" method="post">
                    <?php
                    settings_fields( self::OPTION_NAME );
                    
                    if ( 'login' === $active_tab ) {
                        do_settings_sections( 'adc_security_login' );
                    } elseif ( 'captcha' === $active_tab ) {
                        do_settings_sections( 'adc_security_captcha' );
                    } elseif ( 'hardening' === $active_tab ) {
                        do_settings_sections( 'adc_security_hardening' );
                    } elseif ( '2fa' === $active_tab ) {
                        do_settings_sections( 'adc_security_2fa' );
                    } elseif ( 'woocommerce' === $active_tab && class_exists( 'WooCommerce' ) ) {
                        do_settings_sections( 'adc_security_woocommerce' );
                    }
                    
                     submit_button();
                     ?>
                 </form>
            <?php endif; ?>
		</div>
		<?php
	}

	/**
	 * In-page links to the Hardening tab's sections.
	 */
	private function render_hardening_jump_nav() {
		$links = array(
			'adc-sec-wordpress'       => __( 'WordPress', 'adc-security' ),
			'adc-sec-vulnerabilities' => __( 'Vulnerability feed', 'adc-security' ),
			'adc-sec-headers'         => __( 'Headers & CSP', 'adc-security' ),
			'adc-sec-updates'         => __( 'Automatic updates', 'adc-security' ),
			'adc-sec-tools'           => __( 'Server tools', 'adc-security' ),
		);
		?>
		<nav class="adc-jump" aria-label="<?php esc_attr_e( 'On this page', 'adc-security' ); ?>">
			<span class="adc-jump-label"><?php esc_html_e( 'On this page:', 'adc-security' ); ?></span>
			<?php foreach ( $links as $anchor => $label ) : ?>
				<a href="#<?php echo esc_attr( $anchor ); ?>"><?php echo esc_html( $label ); ?></a>
			<?php endforeach; ?>
		</nav>
		<?php
	}

	/**
	 * Safely render the supported Markdown subset used by the changelog.
	 *
	 * @param string $content Changelog contents.
	 * @return string
	 */
	private function render_changelog( $content ) {
		$lines = explode( "\n", esc_html( $content ) );
		$html  = '';
		$paragraph = array();
		$in_list = false;
		$flush_paragraph = function () use ( &$paragraph, &$html ) {
			if ( $paragraph ) {
				$html .= '<p>' . implode( ' ', $paragraph ) . '</p>';
				$paragraph = array();
			}
		};
		$close_list = function () use ( &$in_list, &$html ) {
			if ( $in_list ) {
				$html .= '</ul>';
				$in_list = false;
			}
		};
		foreach ( $lines as $line ) {
			$trimmed = trim( $line );
			if ( '' === $trimmed ) {
				$flush_paragraph();
				$close_list();
				continue;
			}
			if ( preg_match( '/^(#{1,3})\\s+(.+)$/', $trimmed, $match ) ) {
				$flush_paragraph();
				$close_list();
				$level = strlen( $match[1] ) + 1;
				$html .= '<h' . $level . '>' . $this->render_changelog_inline( $match[2] ) . '</h' . $level . '>';
			} elseif ( preg_match( '/^[-*]\\s+(.+)$/', $trimmed, $match ) ) {
				$flush_paragraph();
				if ( ! $in_list ) {
					$html .= '<ul>';
					$in_list = true;
				}
				$html .= '<li>' . $this->render_changelog_inline( $match[1] ) . '</li>';
			} else {
				$close_list();
				$paragraph[] = $this->render_changelog_inline( $trimmed );
			}
		}
		$flush_paragraph();
		$close_list();
		return wp_kses_post( $html );
	}

	/**
	 * Render inline changelog formatting after escaping the source text.
	 *
	 * @param string $text Escaped source line.
	 * @return string
	 */
	private function render_changelog_inline( $text ) {
		$text = preg_replace( '/\\*\\*(.+?)\\*\\*/', '<strong>$1</strong>', $text );
		$text = preg_replace( '/`([^`]+)`/', '<code>$1</code>', $text );
		return preg_replace_callback( '/\\[([^\\]]+)\\]\\((https?:[^\\s)]+)\\)/', function ( $match ) {
			$url = esc_url( html_entity_decode( $match[2], ENT_QUOTES, 'UTF-8' ), array( 'http', 'https' ) );
			return $url ? '<a href="' . esc_url( $url, array( 'http', 'https' ) ) . '">' . $match[1] . '</a>' : $match[1];
		}, $text );
	}

	/**
	 * Sanitize settings.
	 * 
	 * @param array $input Input data.
	 * @return array Sanitized data.
	 */
	public function sanitize_settings( $input ) {
		$input       = is_array( $input ) ? $input : array();
		$old_options = get_option( self::OPTION_NAME, array() );
		$old_options = is_array( $old_options ) ? $old_options : array();

		$new_input = $old_options;

		if ( isset( $input['custom_login_slug'] ) ) {
			$slug = sanitize_title( wp_unslash( is_string( $input['custom_login_slug'] ) ? $input['custom_login_slug'] : '' ) );
			$current = isset( $old_options['custom_login_slug'] ) ? (string) $old_options['custom_login_slug'] : '';
			// A slug already in use stays valid, so unrelated saves never report it.
			if ( '' === $slug || $slug === $current || ! $this->is_login_slug_unavailable( $slug ) ) {
				$new_input['custom_login_slug'] = $slug;
			} else {
				add_settings_error(
					self::OPTION_NAME,
					'adc_security_login_slug_invalid',
					esc_html( sprintf( 'The login slug "%s" is reserved or already used by a page. The previous value was kept.', $slug ) ),
					'error'
				);
				if ( array_key_exists( 'custom_login_slug', $old_options ) ) {
					$new_input['custom_login_slug'] = $old_options['custom_login_slug'];
				} else {
					unset( $new_input['custom_login_slug'] );
				}
			}
		}
		if ( isset( $input['bf_max_attempts'] ) ) {
			$new_input['bf_max_attempts'] = max( 1, absint( $input['bf_max_attempts'] ) );
		}
		if ( isset( $input['bf_lockout_duration'] ) ) {
			$new_input['bf_lockout_duration'] = max( 1, absint( $input['bf_lockout_duration'] ) );
		}
		if ( isset( $input['captcha_type'] ) ) {
			$captcha_type              = sanitize_key( $input['captcha_type'] );
			$new_input['captcha_type'] = in_array( $captcha_type, array( 'none', 'math', 'turnstile', 'shapes' ), true ) ? $captcha_type : 'none';
		}
		$shapes_numbers = array(
			'shapes_ttl'           => array( 20, 120 ),
			'shapes_idle_cycles'   => array( 1, 10 ),
			'shapes_rate_per_min'  => array( 3, 60 ),
			'shapes_fallback_rate' => array( 1, 20 ),
		);
		foreach ( $shapes_numbers as $key => $range ) {
			if ( ! isset( $input[ $key ] ) ) {
				continue;
			}
			if ( '' === trim( (string) $input[ $key ] ) ) {
				unset( $new_input[ $key ] ); // Falls back to the default.
				continue;
			}
			$new_input[ $key ] = max( $range[0], min( $range[1], absint( $input[ $key ] ) ) );
		}
		if ( isset( $input['turnstile_site_key'] ) ) {
			$new_input['turnstile_site_key'] = sanitize_text_field( wp_unslash( is_string( $input['turnstile_site_key'] ) ? $input['turnstile_site_key'] : '' ) );
		}
		if ( isset( $input['turnstile_secret_key'] ) ) {
			$posted_secret = sanitize_text_field( wp_unslash( is_string( $input['turnstile_secret_key'] ) ? $input['turnstile_secret_key'] : '' ) );
			// The field is never rendered with the stored value; blank means unchanged.
			if ( '' !== $posted_secret ) {
				$new_input['turnstile_secret_key'] = $posted_secret;
			}
		}

		// Auto Updates
		if ( isset( $input['auto_update_plugins'] ) ) {
			$new_input['auto_update_plugins'] = in_array( $input['auto_update_plugins'], array( 'default', 'enable', 'disable' ), true ) ? $input['auto_update_plugins'] : 'default';
		}
		if ( isset( $input['auto_update_themes'] ) ) {
			$new_input['auto_update_themes'] = in_array( $input['auto_update_themes'], array( 'default', 'enable', 'disable' ), true ) ? $input['auto_update_themes'] : 'default';
		}
		if ( isset( $input['auto_update_core'] ) ) {
			$new_input['auto_update_core'] = in_array( $input['auto_update_core'], array( 'minor', 'major', 'disable' ), true ) ? $input['auto_update_core'] : 'minor';
		}

		// Checkboxes (hidden field sends 0 when unchecked)
		$checkbox_keys = array(
			'brute_force_protection',
			'login_notification',
			'hide_wp_version',
			'disable_xmlrpc',
			'disable_file_editor',
			'disable_rest_api',
			'security_headers',
			'login_honeypot',
			'shapes_fallback_enabled',
			'login_success_notification',
			'prevent_user_enumeration',
			'admin_session_expiration_enabled',
			'csp_dynamic_scripts_compatibility',
			'disable_pingbacks',
			'disable_script_concat',
			'alert_admin_username',
			'2fa_disable_application_passwords',
			'password_block_common',
			'password_check_hibp',
			'rate_limiting_enabled',
			'vulnerability_feed_enabled',
			'woo_checkout_protection',
			'woo_monitor_mode',
			'woo_checkout_honeypot',
			'woo_checkout_turnstile',
			'woo_registration_protection',
			'woo_registration_honeypot',
			'woo_registration_disable_checkout_accounts',
			'woo_registration_disable_myaccount_form',
			'woo_registration_protect_wp_form',
			'woo_block_disposable_emails',
			'csp_report_only',
			'hsts_include_subdomains',
			'hsts_preload',
		);
		foreach ( $checkbox_keys as $key ) {
			if ( isset( $input[ $key ] ) ) {
				$new_input[ $key ] = $input[ $key ] ? 1 : 0;
			}
		}

		// .htaccess rules are an internal allowlist; no raw directives are accepted.
		if ( isset( $input['htaccess_rules'] ) && is_array( $input['htaccess_rules'] ) ) {
			$selected_rules = array_values( array_unique( array_filter( array_map( 'sanitize_key', array_filter( $input['htaccess_rules'], 'is_string' ) ) ) ) );
			$new_input['htaccess_rules'] = array_values( array_intersect( ADC_Security_Htaccess::get_rule_keys(), $selected_rules ) );
		}

		if ( isset( $input['security_header_toggles'] ) && is_array( $input['security_header_toggles'] ) ) {
			$selected_headers = array_values( array_unique( array_filter( array_map( 'sanitize_key', array_filter( $input['security_header_toggles'], 'is_string' ) ) ) ) );
			$new_input['security_header_toggles'] = array_values( array_intersect( array_keys( ADC_Security_Hardening::get_security_header_definitions() ), $selected_headers ) );
		}

		// Content-Security-Policy: mode, standard generator inputs, and custom text.
		if ( isset( $input['csp_mode'] ) ) {
			$new_input['csp_mode'] = in_array( $input['csp_mode'], array( 'off', 'standard', 'custom' ), true ) ? $input['csp_mode'] : 'off';
		}
		if ( isset( $input['csp_extra_sources'] ) && is_array( $input['csp_extra_sources'] ) ) {
			$directives = ADC_Security_Csp_Policy::get_directives();
			$extra      = array();
			foreach ( $input['csp_extra_sources'] as $directive => $posted ) {
				if ( ! is_string( $directive ) || ! in_array( $directive, $directives, true ) ) {
					continue;
				}
				if ( is_string( $posted ) ) {
					$extra[ $directive ] = ADC_Security_Csp_Admin::sanitize_csp_source_list( wp_unslash( $posted ) );
				} elseif ( is_array( $posted ) ) {
					$clean = array();
					foreach ( $posted as $source ) {
						if ( ! is_string( $source ) ) {
							continue;
						}
						$valid = ADC_Security_Csp_Policy::sanitize_source( wp_unslash( $source ) );
						if ( '' !== $valid && ! in_array( $valid, $clean, true ) ) {
							$clean[] = $valid;
						}
						if ( count( $clean ) >= 50 ) {
							break;
						}
					}
					$extra[ $directive ] = $clean;
				} else {
					$extra[ $directive ] = array();
				}
			}
			$new_input['csp_extra_sources'] = $extra;
		}
		if ( isset( $input['csp_removed_defaults'] ) && is_array( $input['csp_removed_defaults'] ) ) {
			// Only default sources can be removed; anything else posted is ignored.
			$defaults = ADC_Security_Csp_Policy::get_default_sources();
			$removed  = array();
			foreach ( $input['csp_removed_defaults'] as $directive => $posted ) {
				if ( ! is_string( $directive ) || ! isset( $defaults[ $directive ] ) || ! is_array( $posted ) ) {
					continue;
				}
				$posted = array_filter( $posted, 'is_string' );
				$removed[ $directive ] = array_values( array_intersect( $defaults[ $directive ], $posted ) );
			}
			$new_input['csp_removed_defaults'] = $removed;
		}
		if ( isset( $input['security_headers_csp'] ) ) {
			$policy = ADC_Security_Csp_Policy::sanitize_policy( wp_unslash( $input['security_headers_csp'] ) );
			$new_input['security_headers_csp'] = $policy['value'];
			foreach ( $policy['errors'] as $error ) {
				add_settings_error( self::OPTION_NAME, 'adc_security_csp_invalid', 'Content-Security-Policy: ' . esc_html( $error ), 'error' );
			}
		}

		// Referrer-Policy, Permissions-Policy and HSTS.
		if ( isset( $input['referrer_policy_value'] ) ) {
			$tokens = array_keys( ADC_Security_Hardening::get_referrer_policy_options() );
			$new_input['referrer_policy_value'] = in_array( $input['referrer_policy_value'], $tokens, true ) ? $input['referrer_policy_value'] : ADC_Security_Hardening::REFERRER_POLICY_DEFAULT;
		}
		if ( isset( $input['permissions_policy_mode'] ) ) {
			$new_input['permissions_policy_mode'] = 'custom' === $input['permissions_policy_mode'] ? 'custom' : 'standard';
		}
		if ( isset( $input['permissions_policy_custom'] ) ) {
			$permissions = ADC_Security_Hardening::sanitize_permissions_policy( wp_unslash( $input['permissions_policy_custom'] ) );
			$new_input['permissions_policy_custom'] = $permissions['value'];
			foreach ( $permissions['errors'] as $error ) {
				add_settings_error( self::OPTION_NAME, 'adc_security_pp_invalid', 'Permissions-Policy: ' . esc_html( $error ), 'error' );
			}
		}
		if ( isset( $input['hsts_max_age'] ) ) {
			$new_input['hsts_max_age'] = max( 300, absint( $input['hsts_max_age'] ) );
		}

		// Admin session expiration days: 1..30, default 7
		if ( isset( $input['admin_session_expiration_days'] ) ) {
			$days = absint( $input['admin_session_expiration_days'] );
			if ( $days < 1 || $days > 30 ) {
				$days = 7;
			}
			$new_input['admin_session_expiration_days'] = $days;
		}

		// 2FA policy: required roles + grace period.
		if ( isset( $input['2fa_required_roles'] ) && is_array( $input['2fa_required_roles'] ) ) {
			$valid_roles = array_keys( wp_roles()->get_names() );
			$new_input['2fa_required_roles'] = array_values( array_intersect( $valid_roles, array_map( 'sanitize_key', $input['2fa_required_roles'] ) ) );
		} elseif ( isset( $input['2fa_grace_days'] ) ) {
			// Field group submitted (2fa tab) but all role checkboxes were unchecked.
			$new_input['2fa_required_roles'] = array();
		}
		if ( isset( $input['2fa_grace_days'] ) ) {
			$new_input['2fa_grace_days'] = min( 90, absint( $input['2fa_grace_days'] ) );
		}
		if ( isset( $input['password_min_length'] ) ) {
			$new_input['password_min_length'] = min( 128, absint( $input['password_min_length'] ) );
		}

		// WooCommerce abuse prevention: numeric thresholds (0 disables most rules).
		$woo_numbers = array(
			'woo_checkout_min_seconds'    => 120,
			'woo_checkout_rate_limit'     => 500,
			'woo_cart_write_limit'        => 1000,
			'woo_order_window_minutes'    => 1440,
			'woo_order_ip_limit'          => 200,
			'woo_order_email_limit'       => 500,
			'woo_order_phone_limit'       => 200,
			'woo_order_address_limit'     => 200,
			'woo_failed_order_limit'      => 100,
			'woo_registration_rate_limit' => 100,
		);
		foreach ( $woo_numbers as $key => $max ) {
			if ( isset( $input[ $key ] ) ) {
				$new_input[ $key ] = min( $max, absint( $input[ $key ] ) );
			}
		}

		// Checkout Origin/Referer enforcement mode.
		if ( isset( $input['woo_checkout_referrer_check'] ) ) {
			$allowed_modes = array( 'off', 'mismatch', 'required' );
			$new_input['woo_checkout_referrer_check'] = in_array( $input['woo_checkout_referrer_check'], $allowed_modes, true ) ? $input['woo_checkout_referrer_check'] : 'off';
		}

		// The order window must stay usable; anything below 1 minute falls back to 1.
		if ( isset( $new_input['woo_order_window_minutes'] ) && $new_input['woo_order_window_minutes'] < 1 ) {
			$new_input['woo_order_window_minutes'] = 1;
		}

		// Normalise the extra blocked email domains (built-in disposable list always applies).
		if ( isset( $input['woo_blocked_email_domains'] ) && is_string( $input['woo_blocked_email_domains'] ) ) {
			$new_input['woo_blocked_email_domains'] = implode( "\n", ADC_Security_Woo_Rules::parse_domain_list( wp_unslash( $input['woo_blocked_email_domains'] ) ) );
		}

		// IP Allowlist / Denylist: validate, normalise, deduplicate
		foreach ( array( 'ip_allowlist', 'ip_denylist' ) as $list_key ) {
			if ( isset( $input[ $list_key ] ) ) {
				$raw = $input[ $list_key ];
				$new_input[ $list_key ] = $this->sanitize_ip_list( $raw );
			}
		}

		if ( isset( $input['trusted_proxy_header'] ) ) {
			$allowed_headers = array( '', 'CF-Connecting-IP', 'X-Real-IP', 'X-Forwarded-For' );
			$new_input['trusted_proxy_header'] = in_array( $input['trusted_proxy_header'], $allowed_headers, true ) ? $input['trusted_proxy_header'] : '';
		}
		if ( isset( $input['trusted_proxies'] ) ) {
			$new_input['trusted_proxies'] = $this->sanitize_ip_list( $input['trusted_proxies'] );
		}

		// Flush rewriting rules when the custom login slug is set for the first time or changes.
		$old_slug = isset( $old_options['custom_login_slug'] ) ? (string) $old_options['custom_login_slug'] : '';
		$new_slug = isset( $new_input['custom_login_slug'] ) ? (string) $new_input['custom_login_slug'] : '';
		if ( $old_slug !== $new_slug ) {
			set_transient( 'adc_security_flush_rewrite_rules', true, 60 );
		}

		return $new_input;
	}

	/**
	 * Whether a custom login slug is reserved or already used by a page.
	 *
	 * @param string $slug Sanitised slug.
	 * @return bool
	 */
	private function is_login_slug_unavailable( $slug ) {
		if ( in_array( $slug, self::RESERVED_LOGIN_SLUGS, true ) ) {
			return true;
		}
		return function_exists( 'get_page_by_path' ) && (bool) get_page_by_path( $slug );
	}

	/**
	 * Parse, validate, deduplicate and return a newline-separated IP list string.
	 *
	 * @param mixed $raw Raw textarea value.
	 * @return string
	 */
	private function sanitize_ip_list( $raw ) {
		return ADC_Security_Ip::normalize_list( is_string( $raw ) ? $raw : '' );
	}

	/**
	 * Render the fixed .htaccess rule selection.
	 *
	 * @param array $args Field arguments.
	 */
	public function render_htaccess_rules_field( $args ) {
		$options  = get_option( self::OPTION_NAME, array() );
		$selected = isset( $options['htaccess_rules'] ) && is_array( $options['htaccess_rules'] ) ? $options['htaccess_rules'] : array();
		$selected = array_map( 'sanitize_key', array_filter( $selected, 'is_string' ) );
		?>
		<span id="adc-htaccess-rules"></span>
		<input type="hidden" name="<?php echo esc_attr( self::OPTION_NAME . '[htaccess_rules][]' ); ?>" value="">
		<?php foreach ( ADC_Security_Htaccess::get_rule_definitions() as $key => $definition ) : ?>
			<label class="adc-checkbox-row">
				<input type="checkbox" name="<?php echo esc_attr( self::OPTION_NAME . '[htaccess_rules][]' ); ?>" value="<?php echo esc_attr( $key ); ?>" <?php checked( in_array( $key, $selected, true ) ); ?>>
				<strong><?php echo esc_html( $definition['label'] ); ?></strong>
				<br><span class="description adc-checkbox-description"><?php echo esc_html( $definition['description'] ); ?></span>
			</label>
		<?php endforeach; ?>
		<?php $this->render_field_description( $args, $args['description'] . ' Rules are saved first; they are not active until you explicitly apply them in Server tools above.' ); ?>
		<?php
	}

	/**
	 * Section intro for the known-vulnerability feed.
	 */
	public function render_vulnerability_feed_section_intro() {
		echo '<p>The daily component scan always asks WordPress.org whether each installed plugin is still available and maintained. The optional cross-reference below adds known CVEs for the installed WordPress version and all installed plugins and themes, using the free and open WPVulnerability API (no API key, no account), and emails you once for each new problem.</p>';
	}

	/**
	 * Render the Content-Security-Policy mode selector (delegates to ADC_Security_Csp_Admin).
	 *
	 * @param array $args Field arguments.
	 */
	public function render_csp_field( $args ) {
		$this->csp_admin->render_csp_field( $args );
	}

	/**
	 * Decide whether the advanced header options should start expanded.
	 *
	 * They open when any value differs from the defaults, so a changed setting is never hidden.
	 *
	 * @param array $options Saved options.
	 * @return bool
	 */
	private function advanced_header_options_differ( $options ) {
		$default_headers = array_values( array_diff( array_keys( ADC_Security_Hardening::get_security_header_definitions() ), array( 'csp' ) ) );
		$selected        = isset( $options['security_header_toggles'] ) && is_array( $options['security_header_toggles'] ) ? array_values( $options['security_header_toggles'] ) : $default_headers;
		sort( $selected );
		sort( $default_headers );
		if ( $selected !== $default_headers ) {
			return true;
		}

		if ( isset( $options['referrer_policy_value'] ) && ADC_Security_Hardening::REFERRER_POLICY_DEFAULT !== $options['referrer_policy_value'] ) {
			return true;
		}

		if ( isset( $options['permissions_policy_mode'] ) && 'custom' === $options['permissions_policy_mode'] ) {
			return true;
		}

		$max_age    = isset( $options['hsts_max_age'] ) ? absint( $options['hsts_max_age'] ) : 31536000;
		$subdomains = ! isset( $options['hsts_include_subdomains'] ) || ! empty( $options['hsts_include_subdomains'] );
		return 31536000 !== $max_age || ! $subdomains || ! empty( $options['hsts_preload'] );
	}

	/**
	 * Render the advanced header options: fine-tuning, Referrer-Policy, Permissions-Policy and HSTS.
	 *
	 * Each control keeps its own option key and sanitisation; they only share one collapsible block.
	 *
	 * @param array $args Field arguments (unused).
	 */
	public function render_advanced_header_options( $args ) {
		$options = get_option( self::OPTION_NAME, array() );
		$options = is_array( $options ) ? $options : array();
		?>
		<details class="adc-advanced"<?php echo $this->advanced_header_options_differ( $options ) ? ' open' : ''; ?>>
			<summary>Advanced header options</summary>

			<div class="adc-advanced-part">
				<p class="adc-block-label"><strong>Fine-tune Security Headers</strong></p>
				<?php $this->render_security_header_toggles_field( array( 'description' => 'Choose which fixed headers are emitted when Enable Security Headers is active. Content-Security-Policy is configured separately above.' ) ); ?>
			</div>

			<div class="adc-advanced-part adc-field-referrer_policy">
				<p class="adc-block-label"><strong><label for="referrer_policy_value">Referrer-Policy value</label></strong></p>
				<?php $this->render_referrer_policy_field( array( 'help' => 'referrer_policy', 'description' => 'How much of the page address is sent to other sites when visitors follow a link.' ) ); ?>
			</div>

			<div class="adc-advanced-part adc-field-permissions_policy">
				<p class="adc-block-label"><strong>Permissions-Policy</strong></p>
				<?php $this->render_permissions_policy_field( array( 'help' => 'permissions_policy', 'description' => 'Controls which browser features (camera, microphone, location, payment, USB) this site and embedded content may use.' ) ); ?>
			</div>

			<div class="adc-advanced-part adc-field-hsts">
				<p class="adc-block-label"><strong>Strict-Transport-Security</strong></p>
				<?php $this->render_hsts_field( array( 'help' => 'hsts', 'description' => 'Tells browsers to use HTTPS for this site. Sent only when the request is already HTTPS.' ) ); ?>
			</div>
		</details>
		<?php
	}

	/**
	 * Render the Referrer-Policy dropdown.
	 *
	 * @param array $args Field arguments.
	 */
	public function render_referrer_policy_field( $args ) {
		$options = get_option( self::OPTION_NAME, array() );
		$value   = isset( $options['referrer_policy_value'] ) && is_string( $options['referrer_policy_value'] ) ? $options['referrer_policy_value'] : '';
		$choices = ADC_Security_Hardening::get_referrer_policy_options();
		if ( ! array_key_exists( $value, $choices ) ) {
			$value = ADC_Security_Hardening::REFERRER_POLICY_DEFAULT;
		}
		?>
		<select id="referrer_policy_value" name="<?php echo esc_attr( self::OPTION_NAME . '[referrer_policy_value]' ); ?>">
			<?php foreach ( $choices as $token => $label ) : ?>
				<?php
				// unsafe-url is no longer offered; it stays listed only while it is the saved value.
				if ( 'unsafe-url' === $token && $value !== $token ) {
					continue;
				}
				$text = 'unsafe-url' === $token ? $label . ' (current setting)' : $label;
				?>
				<option value="<?php echo esc_attr( $token ); ?>" <?php selected( $value, $token ); ?>><?php echo esc_html( $text ); ?></option>
			<?php endforeach; ?>
		</select>
		<?php $this->render_field_description( $args ); ?>
		<?php
	}

	/**
	 * Render the Permissions-Policy mode selector and custom value.
	 *
	 * @param array $args Field arguments.
	 */
	public function render_permissions_policy_field( $args ) {
		$options = get_option( self::OPTION_NAME, array() );
		$mode    = isset( $options['permissions_policy_mode'] ) && 'custom' === $options['permissions_policy_mode'] ? 'custom' : 'standard';
		$custom  = isset( $options['permissions_policy_custom'] ) && is_string( $options['permissions_policy_custom'] ) ? $options['permissions_policy_custom'] : '';
		$name    = self::OPTION_NAME . '[permissions_policy_mode]';
		?>
		<fieldset class="adc-csp">
			<legend class="screen-reader-text"><span>Permissions-Policy mode</span></legend>
			<label class="adc-radio-row">
				<input type="radio" name="<?php echo esc_attr( $name ); ?>" value="standard" <?php checked( $mode, 'standard' ); ?>>
				<strong>Standard</strong>
				<span class="description adc-checkbox-description"><code><?php echo esc_html( ADC_Security_Hardening::PERMISSIONS_POLICY_DEFAULT ); ?></code></span>
			</label>
			<label class="adc-radio-row">
				<input type="radio" name="<?php echo esc_attr( $name ); ?>" value="custom" <?php checked( $mode, 'custom' ); ?>>
				<strong>Custom</strong>
				<span class="description adc-checkbox-description">Use the entries below.</span>
			</label>
			<div class="adc-csp-panel" data-adc-when="permissions_policy_mode" data-adc-values="custom">
				<textarea name="<?php echo esc_attr( self::OPTION_NAME . '[permissions_policy_custom]' ); ?>" rows="3" class="large-text code" placeholder="<?php echo esc_attr( ADC_Security_Hardening::PERMISSIONS_POLICY_DEFAULT ); ?>"><?php echo esc_textarea( $custom ); ?></textarea>
				<p class="description">One entry per line or separated by commas. <code>feature=()</code> blocks the feature, <code>feature=(self)</code> allows this site, <code>feature=*</code> allows everywhere. Example: <code>fullscreen=(self), geolocation=(self "https://maps.example.com")</code>. Invalid entries are dropped with a message on save.</p>
			</div>
		</fieldset>
		<?php $this->render_field_description( $args ); ?>
		<?php
	}

	/**
	 * Render the HSTS max-age and subdomain/preload options.
	 *
	 * @param array $args Field arguments.
	 */
	public function render_hsts_field( $args ) {
		$options    = get_option( self::OPTION_NAME, array() );
		$max_age    = isset( $options['hsts_max_age'] ) ? absint( $options['hsts_max_age'] ) : 31536000;
		$subdomains = ! isset( $options['hsts_include_subdomains'] ) || ! empty( $options['hsts_include_subdomains'] );
		$preload    = ! empty( $options['hsts_preload'] );
		?>
		<p>
			<label for="adc-hsts-max-age"><strong>Max age (seconds)</strong></label><br>
			<input type="number" id="adc-hsts-max-age" name="<?php echo esc_attr( self::OPTION_NAME . '[hsts_max_age]' ); ?>" value="<?php echo esc_attr( $max_age ); ?>" min="300" step="1" class="regular-text">
			<span class="description">31536000 is one year. The minimum is 300.</span>
		</p>
		<input type="hidden" name="<?php echo esc_attr( self::OPTION_NAME . '[hsts_include_subdomains]' ); ?>" value="0">
		<label class="adc-checkbox-row">
			<input type="checkbox" name="<?php echo esc_attr( self::OPTION_NAME . '[hsts_include_subdomains]' ); ?>" value="1" <?php checked( $subdomains ); ?>>
			<strong>Include subdomains</strong>
		</label>
		<input type="hidden" name="<?php echo esc_attr( self::OPTION_NAME . '[hsts_preload]' ); ?>" value="0">
		<label class="adc-checkbox-row">
			<input type="checkbox" name="<?php echo esc_attr( self::OPTION_NAME . '[hsts_preload]' ); ?>" value="1" <?php checked( $preload ); ?>>
			<strong>Preload</strong>
			<br><span class="description adc-checkbox-description adc-warning-text">Only enable this if every subdomain will serve HTTPS permanently. Preload is hard to undo: removing a domain from browser preload lists takes months and needs a removal request at hstspreload.org. Preload is sent only together with Include subdomains.</span>
		</label>
		<?php $this->render_field_description( $args ); ?>
		<?php
	}

	/**
	 * Render the fixed security header allowlist.
	 *
	 * @param array $args Field arguments.
	 */
	public function render_security_header_toggles_field( $args ) {
		$options  = get_option( self::OPTION_NAME, array() );
		$selected = isset( $options['security_header_toggles'] ) && is_array( $options['security_header_toggles'] ) ? $options['security_header_toggles'] : array_values( array_diff( array_keys( ADC_Security_Hardening::get_security_header_definitions() ), array( 'csp' ) ) );
		$selected = array_map( 'sanitize_key', array_filter( $selected, 'is_string' ) );
		?>
		<input type="hidden" name="<?php echo esc_attr( self::OPTION_NAME . '[security_header_toggles][]' ); ?>" value="">
		<?php foreach ( ADC_Security_Hardening::get_security_header_definitions() as $key => $definition ) : ?>
			<?php if ( 'csp' === $key ) { continue; } ?>
			<label class="adc-checkbox-row">
				<input type="checkbox" name="<?php echo esc_attr( self::OPTION_NAME . '[security_header_toggles][]' ); ?>" value="<?php echo esc_attr( $key ); ?>" <?php checked( in_array( $key, $selected, true ) ); ?>>
				<strong><?php echo esc_html( $definition['label'] ); ?></strong>
				<br><span class="description adc-checkbox-description"><?php echo esc_html( $definition['description'] ); ?></span>
			</label>
		<?php endforeach; ?>
		<?php $this->render_field_description( $args ); ?>
		<?php
	}

	/**
	 * Render explicit apply/revert controls outside the Settings API form.
	 */
	private function render_htaccess_actions() {
		$status = $this->htaccess->get_status();
		$result = isset( $_GET['htaccess_result'] ) ? sanitize_key( wp_unslash( $_GET['htaccess_result'] ) ) : '';
		$error  = isset( $_GET['htaccess_error'] ) ? sanitize_key( wp_unslash( $_GET['htaccess_error'] ) ) : '';
		?>
		<div class="adc-htaccess-controls adc-admin-panel">
			<h2>Apply Server Rules</h2>
			<?php if ( 'applied' === $result ) : ?>
				<div class="notice notice-success inline"><p>ADC Security fixed .htaccess rules were applied.</p></div>
			<?php elseif ( 'reverted' === $result ) : ?>
				<div class="notice notice-success inline"><p>ADC Security fixed .htaccess rules were reverted.</p></div>
			<?php elseif ( 'error' === $result ) : ?>
				<div class="notice notice-error inline"><p><?php echo esc_html( $this->get_htaccess_error_message( $error ) ); ?></p></div>
			<?php endif; ?>

			<p>Server: <strong><?php echo esc_html( $status['server'] ); ?></strong></p>
			<?php if ( isset( $status['error'] ) ) : ?>
				<div class="notice notice-warning inline"><p><?php echo esc_html( $status['error'] ); ?></p></div>
			<?php elseif ( ! $status['supported'] ) : ?>
				<div class="notice notice-warning inline"><p>Automatic changes are disabled on this server family. Use the fixed rules as a reference for the server administrator.</p></div>
				<?php if ( method_exists( 'ADC_Security_Htaccess', 'nginx_snippet' ) ) : ?>
					<?php $snippet = ADC_Security_Htaccess::nginx_snippet(); ?>
					<?php if ( is_string( $snippet ) && '' !== $snippet ) : ?>
						<p class="adc-block-label"><strong><?php esc_html_e( 'Equivalent server configuration', 'adc-security' ); ?></strong></p>
						<pre class="adc-csp-preview"><code><?php echo esc_html( $snippet ); ?></code></pre>
					<?php endif; ?>
				<?php endif; ?>
				<?php if ( $status['managed'] ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="adc_security_revert_htaccess">
						<?php wp_nonce_field( 'adc_security_revert_htaccess', 'adc_security_htaccess_nonce' ); ?>
						<button type="submit" class="button button-secondary">Revert ADC Rules</button>
					</form>
				<?php endif; ?>
			<?php else : ?>
				<p>Status: <strong><?php echo $status['managed'] ? 'ADC Security rules are present.' : 'No ADC Security rule block is active.'; ?></strong></p>
				<?php if ( ! empty( $status['drift'] ) ) : ?>
					<div class="notice notice-warning inline"><p>The managed .htaccess file changed outside ADC Security. Apply or revert will preserve external changes.</p></div>
				<?php endif; ?>
				<p class="description">Save the selected rules in Safe .htaccess Rules below, then apply them here. Revert removes only the ADC Security marker block and preserves other server rules.</p>
				<div>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="adc-inline-form">
						<input type="hidden" name="action" value="adc_security_apply_htaccess">
						<?php wp_nonce_field( 'adc_security_apply_htaccess', 'adc_security_htaccess_nonce' ); ?>
						<button type="submit" class="button button-primary">Apply Selected Rules</button>
					</form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="adc-inline-form adc-inline-form-tight">
						<input type="hidden" name="action" value="adc_security_revert_htaccess">
						<?php wp_nonce_field( 'adc_security_revert_htaccess', 'adc_security_htaccess_nonce' ); ?>
						<button type="submit" class="button button-secondary" onclick="return confirm('Revert only the ADC Security .htaccess block?');">Revert ADC Rules</button>
					</form>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Map internal errors to safe admin-facing messages.
	 *
	 * @param string $error Error code.
	 * @return string
	 */
	private function get_htaccess_error_message( $error ) {
		$messages = array(
			'adc_htaccess_unsupported_server' => 'Automatic .htaccess changes are unavailable on this server.',
			'adc_htaccess_no_rules'           => 'Select at least one fixed rule before applying changes.',
			'adc_htaccess_invalid_rules'      => 'The rule selection was invalid.',
			'adc_htaccess_unknown_rule'       => 'An unknown rule was rejected.',
			'adc_htaccess_invalid_markers'    => 'The existing ADC Security marker block is malformed. No changes were made.',
			'adc_htaccess_symlink'             => 'The .htaccess file is a symlink and was not modified.',
			'adc_htaccess_not_writable'       => 'The WordPress home directory is not writable.',
			'adc_htaccess_too_large'          => 'The .htaccess file is larger than the safe processing limit.',
			'adc_htaccess_unreadable'         => 'The .htaccess file could not be read.',
			'adc_htaccess_write_failed'       => 'The temporary .htaccess file could not be written completely.',
			'adc_htaccess_rename_failed'      => 'The updated .htaccess file could not be installed.',
		);

		return isset( $messages[ $error ] ) ? $messages[ $error ] : 'The server rule operation was not completed.';
	}

	/**
	 * Render explicit security-key regenerate/restore controls.
	 */
	private function render_keys_actions() {
		$status = $this->keys->get_status();
		$result = isset( $_GET['keys_result'] ) ? sanitize_key( wp_unslash( $_GET['keys_result'] ) ) : '';
		$error  = isset( $_GET['keys_error'] ) ? sanitize_key( wp_unslash( $_GET['keys_error'] ) ) : '';
		?>
		<div class="adc-keys-controls adc-admin-panel" id="adc-security-keys">
			<h2>Security Keys <?php ADC_Security_Help::render_button( 'security_keys' ); ?></h2>
			<?php if ( 'regenerated' === $result ) : ?>
				<div class="notice notice-success inline"><p>ADC Security: new authentication keys were generated on this server and applied. Two-factor authentication keeps working; all logged-in sessions, including yours, were invalidated.</p></div>
			<?php elseif ( 'restored' === $result ) : ?>
				<div class="notice notice-success inline"><p>ADC Security: the previous authentication keys were restored.</p></div>
			<?php elseif ( 'error' === $result ) : ?>
				<div class="notice notice-error inline"><p><?php echo esc_html( $this->get_keys_error_message( $error ) ); ?></p></div>
			<?php endif; ?>

			<?php if ( isset( $status['error'] ) ) : ?>
				<div class="notice notice-warning inline"><p><?php echo esc_html( $status['error'] ); ?></p></div>
			<?php elseif ( ! $status['writable'] ) : ?>
				<div class="notice notice-warning inline"><p>wp-config.php is not writable by the web server, so keys cannot be regenerated automatically.</p></div>
			<?php else : ?>
				<p class="description">Generates new AUTH_KEY/SALT values on this server and replaces the existing definitions in wp-config.php. A backup of the old key lines is kept so Restore can put them back. Two-factor authentication keeps working, and everyone, including you, is logged out immediately.</p>
				<div>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="adc-inline-form">
						<input type="hidden" name="action" value="adc_security_regenerate_keys">
						<?php wp_nonce_field( 'adc_security_regenerate_keys', 'adc_security_keys_nonce' ); ?>
						<button type="submit" class="button button-primary" onclick="return confirm('Regenerate security keys now? Everyone, including you, will be logged out. Two-factor authentication keeps working.');">Regenerate Security Keys</button>
					</form>
					<?php if ( $status['has_backup'] ) : ?>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="adc-inline-form adc-inline-form-tight">
							<input type="hidden" name="action" value="adc_security_restore_keys">
							<?php wp_nonce_field( 'adc_security_restore_keys', 'adc_security_keys_nonce' ); ?>
							<button type="submit" class="button button-secondary" onclick="return confirm('Restore the previous security keys?');">Restore Previous Keys</button>
						</form>
						<p class="description">Last backup: <?php echo esc_html( $status['backed_up_at'] ); ?> UTC</p>
					<?php endif; ?>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Map internal security-key errors to safe admin-facing messages.
	 *
	 * @param string $error Error code.
	 * @return string
	 */
	private function get_keys_error_message( $error ) {
		$messages = array(
			'adc_keys_missing_config'        => 'wp-config.php could not be located.',
			'adc_keys_symlink'                => 'wp-config.php is a symlink and was not modified.',
			'adc_keys_invalid_path'          => 'wp-config.php could not be resolved.',
			'adc_keys_not_writable'          => 'wp-config.php is not writable.',
			'adc_keys_generation_failed'     => 'WordPress did not generate distinct, safe security keys. No changes were made.',
			'adc_keys_definition_not_found'  => 'One or more key definitions could not be found in wp-config.php. No changes were made.',
			'adc_keys_no_change'             => 'No key definitions were changed.',
			'adc_keys_too_large'             => 'wp-config.php is larger than the safe processing limit.',
			'adc_keys_unreadable'            => 'wp-config.php could not be read.',
			'adc_keys_dir_not_writable'      => 'The wp-config.php directory is not writable.',
			'adc_keys_temp_failed'           => 'A temporary wp-config.php file could not be created.',
			'adc_keys_write_failed'          => 'The temporary wp-config.php file could not be written completely.',
			'adc_keys_permissions_failed'    => 'The wp-config.php file permissions could not be preserved.',
			'adc_keys_rename_failed'         => 'The updated wp-config.php file could not be installed.',
			'adc_keys_no_backup'             => 'No matching security key backup is available.',
		);

		return isset( $messages[ $error ] ) ? $messages[ $error ] : 'The security key operation was not completed.';
	}

	/**
	 * Echo a field's description followed by its "Explain" button.
	 *
	 * The help topic is $args['help'] when given, otherwise the option key in
	 * $args['label_for']; fields without a topic get the description only.
	 *
	 * @param array       $args        Field arguments.
	 * @param string|null $description Description override (already safe HTML), or null for $args['description'].
	 */
	private function render_field_description( $args, $description = null ) {
		if ( null === $description ) {
			$description = isset( $args['description'] ) ? $args['description'] : '';
		}

		$topic  = isset( $args['help'] ) ? $args['help'] : ( isset( $args['label_for'] ) ? $args['label_for'] : '' );
		$button = '' !== $topic && class_exists( 'ADC_Security_Help' ) ? ADC_Security_Help::button( $topic ) : '';
		if ( '' === $description && '' === $button ) {
			return;
		}

		$id = isset( $args['label_for'] ) ? ' id="' . esc_attr( $args['label_for'] . '-description' ) . '"' : '';
		echo '<p class="description"' . $id . '>' . wp_kses_post( $description ) . ' ' . $button . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $id is escaped, $button is built by ADC_Security_Help::button().
	}

	/**
	 * Render text field.
	 * 
	 * @param array $args Field arguments.
	 */
	public function render_text_field( $args ) {
		$options = get_option( self::OPTION_NAME );
		$value   = isset( $options[ $args['label_for'] ] ) ? $options[ $args['label_for'] ] : '';
		?>
		<?php if ( ! empty( $args['prefix'] ) ) : ?>
			<span class="adc-input-prefixed"><span class="adc-input-prefix" aria-hidden="true"><?php echo esc_html( $args['prefix'] ); ?></span>
		<?php endif; ?>
		<input type="text" id="<?php echo esc_attr( $args['label_for'] ); ?>" name="<?php echo esc_attr( self::OPTION_NAME . '[' . $args['label_for'] . ']' ); ?>" value="<?php echo esc_attr( $value ); ?>"<?php echo ! empty( $args['description'] ) ? ' aria-describedby="' . esc_attr( $args['label_for'] . '-description' ) . '"' : ''; ?>>
		<?php if ( ! empty( $args['prefix'] ) ) : ?>
			</span>
		<?php endif; ?>
		<?php $this->render_field_description( $args ); ?>
		<?php
	}

	/**
	 * Render a password field without ever printing the stored secret.
	 *
	 * @param array $args Field arguments.
	 */
	public function render_password_field( $args ) {
		$options   = get_option( self::OPTION_NAME );
		$has_value = isset( $options[ $args['label_for'] ] ) && '' !== (string) $options[ $args['label_for'] ];
		?>
		<input type="password" id="<?php echo esc_attr( $args['label_for'] ); ?>" name="<?php echo esc_attr( self::OPTION_NAME . '[' . $args['label_for'] . ']' ); ?>" autocomplete="new-password"<?php echo $has_value ? ' placeholder="' . esc_attr__( 'Saved - leave blank to keep', 'adc-security' ) . '"' : ''; ?><?php echo ! empty( $args['description'] ) ? ' aria-describedby="' . esc_attr( $args['label_for'] . '-description' ) . '"' : ''; ?>>
		<?php $this->render_field_description( $args ); ?>
		<?php
	}

	/**
	 * Render checkbox field.
	 * 
	 * @param array $args Field arguments.
	 */
	public function render_checkbox_field( $args ) {
		$options = get_option( self::OPTION_NAME );
		$checked = isset( $options[ $args['label_for'] ] ) ? checked( $options[ $args['label_for'] ], 1, false ) : '';
		?>
        <input type="hidden" name="<?php echo esc_attr( self::OPTION_NAME . '[' . $args['label_for'] . ']' ); ?>" value="0">
		<input type="checkbox" id="<?php echo esc_attr( $args['label_for'] ); ?>" name="<?php echo esc_attr( self::OPTION_NAME . '[' . $args['label_for'] . ']' ); ?>" value="1" <?php echo $checked; ?><?php echo ! empty( $args['description'] ) ? ' aria-describedby="' . esc_attr( $args['label_for'] . '-description' ) . '"' : ''; ?>>
		<?php $this->render_field_description( $args ); ?>
		<?php
	}

    /**
     * Render number field.
     * 
     * @param array $args Field arguments.
     */
    public function render_number_field( $args ) {
        $options = get_option( self::OPTION_NAME );
        $value   = isset( $options[ $args['label_for'] ] ) ? $options[ $args['label_for'] ] : '';
        $min         = isset( $args['min'] ) ? 'min="' . (int) $args['min'] . '"' : '';
        $max         = isset( $args['max'] ) ? 'max="' . (int) $args['max'] . '"' : '';
        $placeholder = isset( $args['default'] ) && '' === $value ? 'placeholder="' . esc_attr( $args['default'] ) . '"' : '';
        $description = isset( $args['description'] ) ? $args['description'] : '';
        if ( isset( $args['default'] ) ) {
            $description .= ' Default: ' . esc_html( $args['default'] ) . '.';
        }
        ?>
        <input type="number" id="<?php echo esc_attr( $args['label_for'] ); ?>" name="<?php echo esc_attr( self::OPTION_NAME . '[' . $args['label_for'] . ']' ); ?>" value="<?php echo esc_attr( $value ); ?>" <?php echo $min; ?> <?php echo $max; ?> <?php echo $placeholder; ?><?php echo '' !== $description ? ' aria-describedby="' . esc_attr( $args['label_for'] . '-description' ) . '"' : ''; ?>>
        <?php $this->render_field_description( $args, $description ); ?>
        <?php
    }

    /**
     * Render textarea field.
     *
     * @param array $args Field arguments.
     */
    public function render_textarea_field( $args ) {
        $options = get_option( self::OPTION_NAME );
        $value   = isset( $options[ $args['label_for'] ] ) ? $options[ $args['label_for'] ] : '';
        ?>
        <textarea id="<?php echo esc_attr( $args['label_for'] ); ?>" name="<?php echo esc_attr( self::OPTION_NAME . '[' . $args['label_for'] . ']' ); ?>" rows="6" cols="50" class="large-text code"<?php echo ! empty( $args['description'] ) ? ' aria-describedby="' . esc_attr( $args['label_for'] . '-description' ) . '"' : ''; ?>><?php echo esc_textarea( $value ); ?></textarea>
        <?php $this->render_field_description( $args ); ?>
        <?php
    }

    /**
     * Render select field.
     * 
     * @param array $args Field arguments.
     */
    public function render_select_field( $args ) {
        $options = get_option( self::OPTION_NAME );
        $value   = isset( $options[ $args['label_for'] ] ) ? $options[ $args['label_for'] ] : '';
        ?>
        <select id="<?php echo esc_attr( $args['label_for'] ); ?>" name="<?php echo esc_attr( self::OPTION_NAME . '[' . $args['label_for'] . ']' ); ?>"<?php echo ! empty( $args['description'] ) ? ' aria-describedby="' . esc_attr( $args['label_for'] . '-description' ) . '"' : ''; ?>>
            <?php foreach ( $args['options'] as $key => $label ) : ?>
                <option value="<?php echo esc_attr( $key ); ?>" <?php selected( $value, $key ); ?>><?php echo esc_html( $label ); ?></option>
            <?php endforeach; ?>
        </select>
        <?php $this->render_field_description( $args ); ?>
        <?php
    }

	/**
	 * Render the Activity tab: filterable events list + CSV export.
	 */
	public function render_activity_tab() {
		if ( ! class_exists( 'ADC_Security_Events_Table' ) ) {
			echo '<p>' . esc_html__( 'The activity log is unavailable.', 'adc-security' ) . '</p>';
			return;
		}

		$table = new ADC_Security_Events_Table();
		$table->prepare_items();
		?>
		<div class="adc-activity-content adc-admin-panel">
			<h2><?php esc_html_e( 'Activity Log', 'adc-security' ); ?></h2>
			<p class="description"><?php esc_html_e( 'Logins, lockouts, user and settings changes, and other security-relevant events.', 'adc-security' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="adc-mb-10">
				<input type="hidden" name="action" value="adc_security_export_events">
				<?php wp_nonce_field( 'adc_security_export_events', 'adc_security_events_export_nonce' ); ?>
				<button type="submit" class="button button-secondary"><?php esc_html_e( 'Export CSV', 'adc-security' ); ?></button>
			</form>
			<form method="get">
				<input type="hidden" name="page" value="adc-security">
				<input type="hidden" name="tab" value="activity">
				<?php $table->display(); ?>
			</form>
		</div>
		<?php
	}

    /**
     * Render Locked IPs Table
     */
	/**
	 * Render the blocked-IP table. Rendered outside the options.php form
	 * (see the login tab branch above) so its own nonced admin-post forms
	 * never get nested inside, and never share, the settings form's nonce.
	 */
	public function render_locked_ips_table() {
		if ( isset( $_GET['adc_notice'] ) && 'unblocked' === $_GET['adc_notice'] ) {
			echo '<div class="notice notice-success inline"><p>' . esc_html__( 'IP address unblocked.', 'adc-security' ) . '</p></div>';
		}

		$locked_ips = get_option( 'adc_locked_ips', array() );

		// Filter expired entries for display only; do not persist during a render.
		$locked_ips = array_filter(
			$locked_ips,
			static function ( $expiry ) {
				return $expiry > time();
			}
		);

		?>
		<div class="adc-locked-ips-controls adc-admin-panel">
			<h2><?php esc_html_e( 'Blocked IP Addresses', 'adc-security' ); ?></h2>
			<?php if ( empty( $locked_ips ) ) : ?>
				<p><?php esc_html_e( 'No blocked IP addresses.', 'adc-security' ); ?></p>
			<?php else : ?>
				<table class="widefat fixed striped">
					<thead>
						<tr>
							<th><?php esc_html_e( 'IP Address', 'adc-security' ); ?></th>
							<th><?php esc_html_e( 'Expires In', 'adc-security' ); ?></th>
							<th><?php esc_html_e( 'Action', 'adc-security' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $locked_ips as $ip => $expiry ) : ?>
							<tr>
								<td><?php echo esc_html( $ip ); ?></td>
								<td><?php echo esc_html( human_time_diff( time(), $expiry ) ); ?></td>
								<td>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="adc-inline">
										<input type="hidden" name="action" value="adc_security_unblock_ip">
										<input type="hidden" name="adc_unblock_ip" value="<?php echo esc_attr( $ip ); ?>">
										<?php wp_nonce_field( 'adc_security_unblock_ip', 'adc_unblock_nonce' ); ?>
										<button type="submit" class="button button-small button-secondary"><?php esc_html_e( 'Unblock', 'adc-security' ); ?></button>
									</form>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
		</div>
		<?php
	}
}
