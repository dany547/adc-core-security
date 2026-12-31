<?php
/**
 * ADC Security Hardening Class
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Hardening {

	/**
	 * Fixed security headers exposed to the admin allowlist.
	 *
	 * @return array<string,array<string,string>>
	 */
	public static function get_security_header_definitions() {
		return array(
			'content_type_options' => array(
				'label'       => 'X-Content-Type-Options',
				'description' => 'Blocks MIME-type sniffing.',
			),
			'frame_options' => array(
				'label'       => 'X-Frame-Options',
				'description' => 'Prevents the site from being framed by other origins.',
			),
			'xss_protection' => array(
				'label'       => 'X-XSS-Protection (legacy)',
				'description' => 'Enables the legacy browser XSS filter where supported.',
			),
			'referrer_policy' => array(
				'label'       => 'Referrer-Policy',
				'description' => 'Limits referrer information sent to other origins.',
			),
			'csp' => array(
				'label'       => 'Content-Security-Policy',
				'description' => 'Controls script, frame, image, font, and connection origins.',
			),
			'permissions_policy' => array(
				'label'       => 'Permissions-Policy',
				'description' => 'Disables sensitive browser features by default.',
			),
			'hsts' => array(
				'label'       => 'Strict-Transport-Security',
				'description' => 'Forces HTTPS in supporting browsers when the request is already HTTPS.',
			),
		);
	}

	/**
	 * Permissions-Policy emitted in standard mode (and when a custom value is empty or invalid).
	 */
	const PERMISSIONS_POLICY_DEFAULT = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';

	/**
	 * Referrer-Policy emitted when the stored value is missing or not allowlisted.
	 */
	const REFERRER_POLICY_DEFAULT = 'strict-origin-when-cross-origin';

	/**
	 * Valid Referrer-Policy tokens, keyed by token.
	 *
	 * @return array<string,string>
	 */
	public static function get_referrer_policy_options() {
		return array(
			'no-referrer'                     => 'no-referrer - never send a referrer',
			'no-referrer-when-downgrade'      => 'no-referrer-when-downgrade - send a referrer except HTTPS to HTTP',
			'origin'                          => 'origin - scheme, host and port only',
			'origin-when-cross-origin'        => 'origin-when-cross-origin - full URL on the same site, origin elsewhere',
			'same-origin'                     => 'same-origin - send a referrer only to the same site',
			'strict-origin'                   => 'strict-origin - origin only, nothing on HTTPS to HTTP',
			'strict-origin-when-cross-origin' => 'strict-origin-when-cross-origin - recommended',
			'unsafe-url'                      => 'unsafe-url - always send the full URL',
		);
	}

	/**
	 * Resolve the effective CSP mode (off|standard|custom).
	 *
	 * Options saved before 1.12.0 have no csp_mode key; the migration in the core
	 * class normally sets it, this fallback keeps an unmigrated read consistent.
	 *
	 * @param array $options Plugin options.
	 * @return string
	 */
	public static function get_csp_mode( $options ) {
		$options = is_array( $options ) ? $options : array();

		if ( isset( $options['csp_mode'] ) && in_array( $options['csp_mode'], array( 'off', 'standard', 'custom' ), true ) ) {
			return $options['csp_mode'];
		}

		$toggles = isset( $options['security_header_toggles'] ) && is_array( $options['security_header_toggles'] ) ? $options['security_header_toggles'] : array();
		if ( ! in_array( 'csp', $toggles, true ) ) {
			return 'off';
		}

		$custom = isset( $options['security_headers_csp'] ) && is_string( $options['security_headers_csp'] ) ? trim( $options['security_headers_csp'] ) : '';
		return '' !== $custom ? 'custom' : 'standard';
	}

	/**
	 * Validate a custom Permissions-Policy value.
	 *
	 * Accepts comma, semicolon or newline separated entries shaped like
	 * feature=(), feature=(self), feature=(self "https://example.com") or feature=*.
	 *
	 * @param mixed $raw Raw input.
	 * @return array{value: string, errors: string[]}
	 */
	public static function sanitize_permissions_policy( $raw ) {
		$raw    = is_string( $raw ) ? str_replace( array( "\r\n", "\r", "\n" ), ',', $raw ) : '';
		$valid  = array();
		$errors = array();
		$seen   = array();
		$item   = '(?:\*|self|src|"https?://[a-z0-9.\-]+(?::[0-9]{1,5})?")';
		$pattern = '#^([a-z][a-z0-9-]*)=(\*|\(\s*(?:' . $item . '(?:\s+' . $item . ')*)?\s*\))$#';

		foreach ( preg_split( '/[,;]/', $raw ) as $entry ) {
			$entry = trim( strtolower( $entry ) );
			if ( '' === $entry ) {
				continue;
			}

			if ( ! preg_match( $pattern, $entry, $matches ) ) {
				$errors[] = 'Permissions-Policy entry "' . $entry . '" was ignored. Use feature=(), feature=(self) or feature=*.';
				continue;
			}

			if ( isset( $seen[ $matches[1] ] ) ) {
				continue;
			}
			$seen[ $matches[1] ] = true;
			$valid[]             = $matches[1] . '=' . $matches[2];
		}

		return array(
			'value'  => implode( ', ', $valid ),
			'errors' => $errors,
		);
	}

	/**
	 * Options
	 *
	 * @var array
	 */
	private $options;

	/**
	 * CSP policy module.
	 *
	 * @var ADC_Security_Csp_Policy
	 */
	private $csp;

	/**
	 * Security header names already handled in this request.
	 *
	 * @var array<string,bool>
	 */
	private $sent_security_headers = array();

	/**
	 * Constructor.
	 */
	public function __construct( $csp = null ) {
		$this->options = get_option( 'adc_security_options' );
		$this->csp     = $csp instanceof ADC_Security_Csp_Policy ? $csp : new ADC_Security_Csp_Policy();

		if ( ! empty( $this->options['hide_wp_version'] ) ) {
			$this->init_hide_version();
		}

		if ( ! empty( $this->options['disable_xmlrpc'] ) ) {
			$this->init_disable_xmlrpc();
		}

		if ( ! empty( $this->options['disable_file_editor'] ) ) {
			$this->init_disable_file_editor();
		}

		if ( ! empty( $this->options['disable_rest_api'] ) ) {
			$this->init_disable_rest_api();
		}

		if ( ! empty( $this->options['security_headers'] ) ) {
			$this->init_security_headers();
		}

		if ( ! empty( $this->options['prevent_user_enumeration'] ) ) {
			$this->init_user_enumeration_prevention();
		}

		if ( ! empty( $this->options['admin_session_expiration_enabled'] ) ) {
			$this->init_admin_session_expiration();
		}

		if ( ! empty( $this->options['disable_pingbacks'] ) ) {
			$this->init_disable_pingbacks();
		}

		if ( ! empty( $this->options['disable_script_concat'] ) ) {
			$this->init_disable_script_concatenation();
		}

		if ( ! empty( $this->options['alert_admin_username'] ) ) {
			$this->init_admin_username_alert();
		}

		$this->init_php_version_alert();

		$this->init_auto_updates();
	}

	// -------------------------------------------------------------------------
	// Auto Updates
	// -------------------------------------------------------------------------

	/**
	 * Auto Updates Logic
	 */
	private function init_auto_updates() {
		if ( isset( $this->options['auto_update_plugins'] ) ) {
			switch ( $this->options['auto_update_plugins'] ) {
				case 'enable':
					add_filter( 'auto_update_plugin', '__return_true' );
					break;
				case 'disable':
					add_filter( 'auto_update_plugin', '__return_false' );
					break;
			}
		}

		if ( isset( $this->options['auto_update_themes'] ) ) {
			switch ( $this->options['auto_update_themes'] ) {
				case 'enable':
					add_filter( 'auto_update_theme', '__return_true' );
					break;
				case 'disable':
					add_filter( 'auto_update_theme', '__return_false' );
					break;
			}
		}

		if ( isset( $this->options['auto_update_core'] ) ) {
			switch ( $this->options['auto_update_core'] ) {
				case 'major':
					add_filter( 'allow_major_auto_core_updates', '__return_true' );
					add_filter( 'allow_minor_auto_core_updates', '__return_true' );
					break;
				case 'disable':
					add_filter( 'auto_update_core', '__return_false' );
					break;
			}
		}
	}

	// -------------------------------------------------------------------------
	// Hide WP Version
	// -------------------------------------------------------------------------

	/**
	 * Hide WP Version
	 */
	private function init_hide_version() {
		remove_action( 'wp_head', 'wp_generator' );
		add_filter( 'the_generator', '__return_empty_string' );
	}

	// -------------------------------------------------------------------------
	// Disable XML-RPC
	// -------------------------------------------------------------------------

	/**
	 * Disable XML-RPC
	 */
	private function init_disable_xmlrpc() {
		add_filter( 'xmlrpc_enabled', '__return_false' );
		add_filter( 'xmlrpc_methods', array( $this, 'disable_xmlrpc_methods' ), PHP_INT_MAX );
		add_action( 'init', array( $this, 'block_xmlrpc_requests' ), 0 );
		add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
		remove_action( 'wp_head', 'rsd_link' );
		remove_action( 'wp_head', 'wlwmanifest_link' );
	}

	/**
	 * Return an empty XML-RPC method list so no registered method can run.
	 *
	 * @param array $methods Registered XML-RPC methods.
	 * @return array
	 */
	public function disable_xmlrpc_methods( $methods ) {
		return array();
	}

	/**
	 * Refuse XML-RPC requests before the IXR server is instantiated.
	 */
	public function block_xmlrpc_requests() {
		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return;
		}

		// The XML-RPC wp_die() handler sends no status by itself this early.
		status_header( 403 );
		nocache_headers();
		wp_die( esc_html__( 'XML-RPC is disabled.', 'adc-security' ), '', array( 'response' => 403 ) );
	}

	// -------------------------------------------------------------------------
	// Disable File Editor
	// -------------------------------------------------------------------------

	/**
	 * Disable File Editor
	 */
	private function init_disable_file_editor() {
		if ( ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true );
		}
	}

	// -------------------------------------------------------------------------
	// Disable REST API (Public)
	// -------------------------------------------------------------------------

	/**
	 * Disable REST API for non-authenticated users
	 */
	private function init_disable_rest_api() {
		add_filter( 'rest_authentication_errors', array( $this, 'restrict_public_rest_api' ) );
	}

	/**
	 * Block unauthenticated REST requests except explicitly allowed public routes.
	 *
	 * Reads only the route WordPress resolved into $GLOBALS['wp']->query_vars['rest_route'],
	 * never $_SERVER['REQUEST_URI'] or $_POST.
	 *
	 * @param WP_Error|null|true $result Existing authentication result.
	 * @return WP_Error|null|true
	 */
	public function restrict_public_rest_api( $result ) {
		if ( ! empty( $result ) ) {
			return $result;
		}
		if ( is_user_logged_in() ) {
			return $result;
		}
		if ( $this->is_public_rest_route() ) {
			return $result;
		}
		return new WP_Error( 'rest_not_logged_in', 'You are not currently logged in.', array( 'status' => 401 ) );
	}

	/**
	 * Whether the resolved REST route stays reachable for guests when public REST is disabled.
	 *
	 * @return bool
	 */
	private function is_public_rest_route() {
		if ( ! isset( $GLOBALS['wp'] ) || ! is_object( $GLOBALS['wp'] ) || ! isset( $GLOBALS['wp']->query_vars ) || ! is_array( $GLOBALS['wp']->query_vars ) ) {
			return false;
		}

		$route = isset( $GLOBALS['wp']->query_vars['rest_route'] ) ? $GLOBALS['wp']->query_vars['rest_route'] : '';
		if ( ! is_string( $route ) || '' === $route || '/' !== $route[0] || 0 === strpos( $route, '//' ) || false !== strpos( $route, '..' ) ) {
			return false;
		}

		$normalized = rtrim( $route, '/' );
		if ( '' === $normalized ) {
			return false;
		}

		if ( class_exists( 'ADC_Security_Csp_Reports' ) ) {
			$csp_route = '/' . trim( ADC_Security_Csp_Reports::REST_NAMESPACE, '/' ) . '/' . ltrim( ADC_Security_Csp_Reports::REST_ROUTE, '/' );
			if ( $normalized === rtrim( $csp_route, '/' ) ) {
				return true;
			}
		}

		$prefixes = class_exists( 'WooCommerce' ) ? array( '/wc/store' ) : array();

		/**
		 * Filter REST route prefixes that remain reachable without logging in
		 * when "Disable REST API (Public)" is enabled.
		 *
		 * Entries must be strings starting with '/' (for example '/contact-form-7/v1').
		 * A route matches only the exact prefix or a path beneath it separated by '/'.
		 *
		 * @param string[] $prefixes Allowed route prefixes.
		 */
		$prefixes = apply_filters( 'adc_security_public_rest_routes', $prefixes );
		if ( ! is_array( $prefixes ) ) {
			return false;
		}

		foreach ( $prefixes as $prefix ) {
			if ( ! is_string( $prefix ) ) {
				continue;
			}
			$prefix = rtrim( $prefix, '/' );
			if ( '' === $prefix || '/' !== $prefix[0] || 0 === strpos( $prefix, '//' ) || false !== strpos( $prefix, '..' ) ) {
				continue;
			}
			if ( $normalized === $prefix || 0 === strpos( $normalized, $prefix . '/' ) ) {
				return true;
			}
		}

		return false;
	}

	// -------------------------------------------------------------------------
	// Security Headers
	// -------------------------------------------------------------------------

	/**
	 * Add Security Headers
	 */
	private function init_security_headers() {
		add_action( 'send_headers', function() {
			$this->send_security_headers( true );
		} );
		add_action( 'login_init', function() {
			$this->send_security_headers( false );
		}, 20 );
		add_action( 'admin_init', function() {
			if ( wp_doing_ajax() && headers_sent() ) {
				return;
			}
			$this->send_security_headers( false );
		}, 20 );
		add_filter( 'rest_pre_serve_request', function( $served ) {
			$this->send_security_headers( false );
			return $served;
		} );
	}

	/**
	 * Build the enabled security headers for a request context.
	 *
	 * @param bool $include_csp Whether to include the front-end CSP header.
	 * @return array<string,string>
	 */
	private function build_security_headers( $include_csp ) {
		$headers = array();

		if ( $this->is_security_header_enabled( 'content_type_options' ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}
		if ( $this->is_security_header_enabled( 'frame_options' ) ) {
			$headers['X-Frame-Options'] = 'SAMEORIGIN';
		}
		if ( $this->is_security_header_enabled( 'xss_protection' ) ) {
			$headers['X-XSS-Protection'] = '1; mode=block';
		}
		if ( $this->is_security_header_enabled( 'referrer_policy' ) ) {
			$headers['Referrer-Policy'] = $this->get_referrer_policy_value();
		}

		// CSP is controlled by csp_mode (off|standard|custom), not by a checkbox.
		// Only the front end receives it; a CSP on wp-admin would break sites.
		if ( $include_csp && ! is_admin() ) {
			$request_uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
			$csp_header  = self::get_csp_header( $this->options, is_admin(), $request_uri, $this->csp );
			if ( null !== $csp_header ) {
				$headers[ $csp_header['name'] ] = $csp_header['value'];
			}
		}

		if ( $this->is_security_header_enabled( 'permissions_policy' ) ) {
			$headers['Permissions-Policy'] = $this->get_permissions_policy_value();
		}

		// HSTS: only send when HTTPS is active to avoid issues on HTTP-only sites.
		if ( $this->is_security_header_enabled( 'hsts' ) && is_ssl() ) {
			$headers['Strict-Transport-Security'] = $this->get_hsts_value();
		}

		return $headers;
	}

	/**
	 * Emit the configured security headers once per request.
	 *
	 * @param bool $include_csp Whether to include the front-end CSP header.
	 */
	private function send_security_headers( $include_csp ) {
		if ( headers_sent() ) {
			return;
		}

		foreach ( $this->build_security_headers( $include_csp ) as $name => $value ) {
			$key = strtolower( $name );
			if ( isset( $this->sent_security_headers[ $key ] ) ) {
				continue;
			}

			$already_set = false;
			foreach ( headers_list() as $existing ) {
				if ( 0 === stripos( $existing, $name . ':' ) ) {
					$already_set = true;
					break;
				}
			}

			$this->sent_security_headers[ $key ] = true;
			if ( $already_set ) {
				continue;
			}

			header( $name . ': ' . $value );
		}
	}

	/**
	 * Build the Content-Security-Policy header for a request.
	 *
	 * The header emitter and the admin "Header sent right now" preview both call this,
	 * so the preview always shows the header that is actually sent. Returns null when
	 * no CSP header is sent (mode off).
	 *
	 * @param mixed                   $options     Plugin options.
	 * @param bool                    $is_admin    Whether the request is an admin request.
	 * @param string                  $request_uri Request path, used for the dynamic-script decision.
	 * @param ADC_Security_Csp_Policy $csp         Optional policy builder.
	 * @return array{name: string, value: string}|null
	 */
	public static function get_csp_header( $options, $is_admin, $request_uri, $csp = null ) {
		$options = is_array( $options ) ? $options : array();
		$mode    = self::get_csp_mode( $options );
		if ( 'off' === $mode ) {
			return null;
		}

		$csp         = $csp instanceof ADC_Security_Csp_Policy ? $csp : new ADC_Security_Csp_Policy();
		$report_only = ! empty( $options['csp_report_only'] );
		$report_uri  = $report_only && class_exists( 'ADC_Security_Csp_Reports' ) ? ADC_Security_Csp_Reports::report_uri() : '';
		$policy      = '';

		if ( 'custom' === $mode ) {
			$custom = ADC_Security_Csp_Policy::sanitize_policy( isset( $options['security_headers_csp'] ) ? $options['security_headers_csp'] : '' );
			$policy = $custom['value'];
			if ( '' !== $policy && '' !== $report_uri && false === stripos( $policy, 'report-uri' ) ) {
				$policy = rtrim( $policy, '; ' ) . '; report-uri ' . $report_uri . ';';
			}
		}

		// Standard mode, or a custom mode with no usable text: generated policy.
		if ( '' === $policy ) {
			$allow_dynamic_scripts = $csp->allows_dynamic_scripts(
				! empty( $options['csp_dynamic_scripts_compatibility'] ),
				$is_admin,
				$request_uri
			);

			$policy = $csp->build_generated(
				self::read_option_list( $options, 'csp_presets' ),
				self::read_option_list( $options, 'csp_extra_sources' ),
				self::read_option_list( $options, 'csp_removed_defaults' ),
				$allow_dynamic_scripts,
				$report_uri
			);
		}

		return array(
			'name'  => $report_only ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy',
			'value' => trim( preg_replace( '/[\r\n]+/', ' ', $policy ) ),
		);
	}

	/**
	 * Read an array-valued option, tolerating missing or malformed data.
	 *
	 * @param array  $options Plugin options.
	 * @param string $key     Option key.
	 * @return array
	 */
	private static function read_option_list( $options, $key ) {
		return isset( $options[ $key ] ) && is_array( $options[ $key ] ) ? $options[ $key ] : array();
	}

	/**
	 * Referrer-Policy token from the allowlist.
	 *
	 * @return string
	 */
	private function get_referrer_policy_value() {
		$value = isset( $this->options['referrer_policy_value'] ) && is_string( $this->options['referrer_policy_value'] ) ? $this->options['referrer_policy_value'] : '';
		return array_key_exists( $value, self::get_referrer_policy_options() ) ? $value : self::REFERRER_POLICY_DEFAULT;
	}

	/**
	 * Permissions-Policy value: the standard policy, or a validated custom one.
	 *
	 * @return string
	 */
	private function get_permissions_policy_value() {
		$mode = isset( $this->options['permissions_policy_mode'] ) ? $this->options['permissions_policy_mode'] : 'standard';
		if ( 'custom' === $mode ) {
			$custom = self::sanitize_permissions_policy( isset( $this->options['permissions_policy_custom'] ) ? $this->options['permissions_policy_custom'] : '' );
			if ( '' !== $custom['value'] ) {
				return $custom['value'];
			}
		}
		return self::PERMISSIONS_POLICY_DEFAULT;
	}

	/**
	 * Strict-Transport-Security value. Minimum max-age is 300 seconds.
	 *
	 * Preload is only added together with includeSubDomains, as the preload list requires.
	 *
	 * @return string
	 */
	private function get_hsts_value() {
		$max_age = isset( $this->options['hsts_max_age'] ) ? absint( $this->options['hsts_max_age'] ) : 31536000;
		if ( $max_age < 300 ) {
			$max_age = 300;
		}

		$value = 'max-age=' . $max_age;
		$include_subdomains = ! isset( $this->options['hsts_include_subdomains'] ) || ! empty( $this->options['hsts_include_subdomains'] );
		if ( $include_subdomains ) {
			$value .= '; includeSubDomains';
			if ( ! empty( $this->options['hsts_preload'] ) ) {
				$value .= '; preload';
			}
		}

		return $value;
	}

	/**
	 * Check the fixed header allowlist, preserving the old all-enabled behavior
	 * for installs that predate the fine-tuning option.
	 *
	 * @param string $header_key Fixed header key.
	 * @return bool
	 */
	private function is_security_header_enabled( $header_key ) {
		$default_headers = array_values( array_diff( array_keys( self::get_security_header_definitions() ), array( 'csp' ) ) );
		$selected = isset( $this->options['security_header_toggles'] ) && is_array( $this->options['security_header_toggles'] ) ? $this->options['security_header_toggles'] : $default_headers;

		return in_array( $header_key, $selected, true );
	}


	// -------------------------------------------------------------------------
	// User Enumeration Prevention
	// -------------------------------------------------------------------------

	/**
	 * Register hooks to prevent user enumeration.
	 */
	private function init_user_enumeration_prevention() {
		add_action( 'parse_request', array( $this, 'block_author_enumeration' ), 1 );
		add_filter( 'rest_request_before_callbacks', array( $this, 'block_rest_user_enumeration' ), 5, 3 );
		add_filter( 'wp_sitemaps_add_provider', array( $this, 'remove_users_sitemap_provider' ), 10, 2 );
		add_filter( 'oembed_response_data', array( $this, 'strip_oembed_author_data' ), 10, 1 );
		add_filter( 'wp_login_errors', array( $this, 'generic_login_error' ), 10, 1 );
	}

	/**
	 * Remove the users provider from the core sitemap.
	 *
	 * @param WP_Sitemaps_Provider|false $provider Provider instance being registered.
	 * @param string                     $name     Provider name.
	 * @return WP_Sitemaps_Provider|false
	 */
	public function remove_users_sitemap_provider( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Remove author name and URL from oEmbed data sent to public requests.
	 *
	 * @param mixed $data oEmbed response data.
	 * @return mixed
	 */
	public function strip_oembed_author_data( $data ) {
		if ( is_user_logged_in() || ! is_array( $data ) ) {
			return $data;
		}

		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	/**
	 * Replace invalid-username and wrong-password messages with one generic message.
	 *
	 * Only applies when every error code is one of the credential codes, so 2FA,
	 * lockout, CAPTCHA and other plugin or WordPress messages are left untouched.
	 * login_errors receives only rendered HTML, so the wp_login_errors filter is
	 * used because it still carries the error codes.
	 *
	 * @param mixed $errors WP_Error for the login screen.
	 * @return mixed
	 */
	public function generic_login_error( $errors ) {
		if ( ! is_wp_error( $errors ) ) {
			return $errors;
		}

		$credential_codes = array( 'invalid_username', 'invalid_email', 'incorrect_password' );
		$codes            = $errors->get_error_codes();

		if ( empty( $codes ) || array_diff( $codes, $credential_codes ) ) {
			return $errors;
		}

		$generic = new WP_Error();
		$generic->add( 'incorrect_password', 'The username or password is incorrect.' );
		return $generic;
	}

	/**
	 * Redirect public author queries to the homepage.
	 *
	 * Runs on parse_request, not init: "author" and "author_name" are also the
	 * commenter name fields of wp-comments-post.php and the REST comments route,
	 * which must keep working for logged-out visitors.
	 *
	 * @param WP|null $wp Current WordPress environment instance.
	 */
	public function block_author_enumeration( $wp = null ) {
		if ( is_user_logged_in() || ( is_object( $wp ) && ! empty( $wp->query_vars['rest_route'] ) ) ) {
			return;
		}

		if ( is_admin() ) {
			return;
		}

		if ( $this->has_author_query() ) {
			wp_safe_redirect( home_url( '/' ), 302 );
			exit;
		}
	}

	/**
	 * Whether the request carries a non-empty author or author_name query value.
	 *
	 * @return bool
	 */
	private function has_author_query() {
		foreach ( array( $_GET, $_POST ) as $source ) {
			foreach ( array( 'author', 'author_name' ) as $key ) {
				if ( ! isset( $source[ $key ] ) ) {
					continue;
				}

				$value = $source[ $key ];
				if ( is_array( $value ) ) {
					if ( ! empty( $value ) ) {
						return true;
					}
					continue;
				}

				if ( is_scalar( $value ) && '' !== trim( (string) $value ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Block REST API access to user endpoints for unauthenticated visitors.
	 *
	 * Uses rest_request_before_callbacks instead of matching REQUEST_URI so the
	 * block cannot be evaded via alternate request forms for the same route
	 * (e.g. the ?rest_route= query var on sites without pretty permalinks,
	 * differing path casing, or a trailing slash) -- $request->get_route()
	 * reflects the route WordPress actually resolved and dispatched to.
	 *
	 * @param mixed            $response Existing response/error.
	 * @param array            $handler  Matched route handler.
	 * @param WP_REST_Request  $request  Current REST request.
	 * @return mixed
	 */
	public function block_rest_user_enumeration( $response, $handler, $request ) {
		if ( ! empty( $response ) ) {
			return $response;
		}

		if ( is_user_logged_in() ) {
			return $response;
		}

		$route = $request instanceof WP_REST_Request ? $request->get_route() : '';

		if ( ! preg_match( '#^/wp/v2/users(/\d+)?$#i', untrailingslashit( $route ) ) ) {
			return $response;
		}

		return new WP_Error( 'rest_user_enumeration_blocked', 'User enumeration is not permitted.', array( 'status' => 403 ) );
	}

	// -------------------------------------------------------------------------
	// Admin Session Expiration
	// -------------------------------------------------------------------------

	/**
	 * Register the auth_cookie_expiration filter.
	 */
	private function init_admin_session_expiration() {
		add_filter( 'auth_cookie_expiration', array( $this, 'filter_admin_cookie_expiration' ), 10, 3 );
	}

	/**
	 * Override the authentication cookie lifetime for administrators.
	 *
	 * @param int      $length    Original cookie lifetime in seconds.
	 * @param int      $user_id   User ID.
	 * @param bool     $remember  Whether "Remember Me" was checked.
	 * @return int
	 */
	public function filter_admin_cookie_expiration( $length, $user_id, $remember ) {
		$user = get_userdata( $user_id );

		if ( ! $user || is_wp_error( $user ) ) {
			return $length;
		}

		if ( is_multisite() ) {
			if ( ! is_super_admin( $user_id ) ) {
				return $length;
			}
		} else {
			if ( ! user_can( $user, 'manage_options' ) ) {
				return $length;
			}
		}

		$days = isset( $this->options['admin_session_expiration_days'] ) ? (int) $this->options['admin_session_expiration_days'] : 7;

		if ( $days < 1 || $days > 30 ) {
			$days = 7;
		}

		return $days * DAY_IN_SECONDS;
	}

	// -------------------------------------------------------------------------
	// Disable Pingbacks
	// -------------------------------------------------------------------------

	/**
	 * Register hooks to disable pingbacks independently of XML-RPC.
	 */
	private function init_disable_pingbacks() {
		add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
		add_filter( 'xmlrpc_methods', array( $this, 'remove_pingback_xmlrpc_methods' ) );
		add_filter( 'option_default_ping_status', array( $this, 'force_default_ping_status_closed' ) );
		add_filter( 'option_default_pingback_flag', '__return_zero' );
	}

	/**
	 * Remove the X-Pingback header advertised to clients.
	 *
	 * @param array $headers Response headers.
	 * @return array
	 */
	public function remove_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/**
	 * Remove pingback methods from the XML-RPC method list.
	 *
	 * @param array $methods Registered XML-RPC methods.
	 * @return array
	 */
	public function remove_pingback_xmlrpc_methods( $methods ) {
		unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		return $methods;
	}

	/**
	 * Force the default_ping_status option to the string WordPress core expects.
	 *
	 * @return string
	 */
	public function force_default_ping_status_closed() {
		return 'closed';
	}

	// -------------------------------------------------------------------------
	// Disable Admin Script Concatenation
	// -------------------------------------------------------------------------

	/**
	 * Disable script concatenation in wp-admin.
	 */
	private function init_disable_script_concatenation() {
		if ( ! defined( 'CONCATENATE_SCRIPTS' ) ) {
			define( 'CONCATENATE_SCRIPTS', false );
		}
	}

	// -------------------------------------------------------------------------
	// Default Administrator Username Alert
	// -------------------------------------------------------------------------

	/**
	 * Register the admin notice for a default "admin" username.
	 */
	private function init_admin_username_alert() {
		add_action( 'admin_notices', array( $this, 'render_admin_username_notice' ) );
		add_action( 'admin_post_adc_security_dismiss_admin_username_notice', array( $this, 'handle_dismiss_admin_username_notice' ) );
	}

	/**
	 * Warn administrators when an account still uses the default "admin" username.
	 */
	public function render_admin_username_notice() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$user_id = get_current_user_id();
		if ( $user_id && get_user_meta( $user_id, 'adc_security_dismiss_admin_username_notice', true ) ) {
			return;
		}

		$admin_user = get_user_by( 'login', 'admin' );
		if ( ! $admin_user || ! user_can( $admin_user, 'manage_options' ) ) {
			return;
		}

		$dismiss_url = wp_nonce_url(
			admin_url( 'admin-post.php?action=adc_security_dismiss_admin_username_notice' ),
			'adc_security_dismiss_admin_username_notice'
		);

		echo '<div class="notice notice-warning"><p>' .
			esc_html__( 'ADC Security: an administrator account still uses the default username "admin". This is a common target for brute-force attacks — create a new administrator account with a different username and remove this one.', 'adc-security' ) .
			' <a href="' . esc_url( $dismiss_url ) . '">' . esc_html__( 'Dismiss', 'adc-security' ) . '</a>' .
			'</p></div>';
	}

	/**
	 * Persist the admin-username notice dismissal for the current user.
	 */
	public function handle_dismiss_admin_username_notice() {
		check_admin_referer( 'adc_security_dismiss_admin_username_notice' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to perform this action.', 'adc-security' ) );
		}

		update_user_meta( get_current_user_id(), 'adc_security_dismiss_admin_username_notice', 1 );

		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}

	// -------------------------------------------------------------------------
	// Unpatched PHP Alert (CVE-2026-109618 / CVE-2026-109619)
	// -------------------------------------------------------------------------

	const PHP_NOTICE_META = 'adc_security_dismiss_php_notice';
	const PHP_NOTICE_DAYS = 7;

	/**
	 * Register the admin notice for a PHP version without the core flaw fixes.
	 */
	private function init_php_version_alert() {
		add_action( 'admin_notices', array( $this, 'render_php_version_notice' ) );
		add_action( 'admin_post_adc_security_dismiss_php_notice', array( $this, 'handle_dismiss_php_notice' ) );
	}

	/**
	 * Warn administrators that PHP needs an upgrade. Dismissed for a week.
	 */
	public function render_php_version_notice() {
		if ( ! current_user_can( 'manage_options' ) || ! ADC_Security_Php_Status::needs_upgrade( PHP_VERSION ) ) {
			return;
		}

		$user_id   = get_current_user_id();
		$dismissed = $user_id ? (int) get_user_meta( $user_id, self::PHP_NOTICE_META, true ) : 0;
		if ( $dismissed && time() - $dismissed < self::PHP_NOTICE_DAYS * DAY_IN_SECONDS ) {
			return;
		}

		$php = ADC_Security_Php_Status::assess( PHP_VERSION );

		if ( ADC_Security_Php_Status::STATE_EOL === $php['state'] ) {
			$message = sprintf(
				/* translators: %s: PHP version */
				__( 'ADC Security: this site runs PHP %s, a branch that no longer gets security fixes. A plugin cannot fix this: ask your host to upgrade to PHP 8.3 or newer.', 'adc-security' ),
				PHP_VERSION
			);
		} else {
			$message = sprintf(
				/* translators: 1: PHP version, 2: CVE ids, 3: PHP version to ask for */
				__( 'ADC Security: this site runs PHP %1$s, which is affected by %2$s (remote code execution without logging in). A plugin cannot fix this: ask your host to upgrade to PHP %3$s or newer. If your host backports fixes, ask them to confirm this version is patched.', 'adc-security' ),
				PHP_VERSION,
				ADC_Security_Php_Status::CVES,
				$php['fixed']
			);
		}

		$dismiss_url = wp_nonce_url(
			admin_url( 'admin-post.php?action=adc_security_dismiss_php_notice' ),
			'adc_security_dismiss_php_notice'
		);

		echo '<div class="notice notice-error"><p>' .
			esc_html( $message ) .
			' <a href="' . esc_url( $dismiss_url ) . '">' . esc_html__( 'Remind me in a week', 'adc-security' ) . '</a>' .
			'</p></div>';
	}

	/**
	 * Hide the PHP notice for the current user for a week.
	 */
	public function handle_dismiss_php_notice() {
		check_admin_referer( 'adc_security_dismiss_php_notice' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to perform this action.', 'adc-security' ) );
		}

		update_user_meta( get_current_user_id(), self::PHP_NOTICE_META, time() );

		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}
}
