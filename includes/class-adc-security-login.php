<?php
/**
 * ADC Security Login Class
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Login {

	/**
	 * Options
	 *
	 * @var array
	 */
	private $options;

	/**
	 * Whether the current request matched the configured custom login path.
	 *
	 * @var bool
	 */
	private $is_custom_login_request = false;

	/**
	 * Constructor.
	 */
	public function __construct() {
		$options       = get_option( 'adc_security_options', array() );
		$this->options = is_array( $options ) ? $options : array();

		if ( ! empty( $this->options['custom_login_slug'] ) ) {
			$this->init_custom_login();
		}

		if ( ! empty( $this->options['brute_force_protection'] ) ) {
			$this->init_brute_force_protection();
		}

		$this->init_login_success_notification();
		$this->init_ip_access_control();
	}

	// -------------------------------------------------------------------------
	// IP Access Control (allowlist / denylist)
	// -------------------------------------------------------------------------

	/**
	 * Register the IP access control check early in init.
	 */
	private function init_ip_access_control() {
		add_action( 'init', array( $this, 'evaluate_ip_access' ), 1 );
	}

	/**
	 * Evaluate allowlist / denylist for the current request.
	 */
	public function evaluate_ip_access() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}

		if ( wp_doing_cron() ) {
			return;
		}

		$ip = ADC_Security_Ip::get_client_ip();
		if ( '' === $ip ) {
			return;
		}

		// Allowlist takes priority.
		if ( ADC_Security_Ip::is_allowlisted( $ip ) ) {
			return;
		}

		if ( ADC_Security_Ip::is_denylisted( $ip ) ) {
			/**
			 * Fires when a request is blocked by the IP denylist.
			 *
			 * @param string $ip Client IP address.
			 */
			do_action( 'adc_security_ip_denied', $ip );

			status_header( 403 );
			nocache_headers();
			echo '403 Forbidden';
			exit;
		}
	}

	/**
	 * Check whether an IP is in the allowlist.
	 *
	 * @param string $ip Client IP.
	 * @return bool
	 */
	public function is_ip_allowlisted( $ip ) {
		return ADC_Security_Ip::is_allowlisted( $ip );
	}

	// -------------------------------------------------------------------------
	// Login success notification
	// -------------------------------------------------------------------------

	/**
	 * Register wp_login hook for admin success notifications.
	 */
	private function init_login_success_notification() {
		add_action( 'wp_login', array( $this, 'handle_login_success' ), 10, 2 );
	}

	/**
	 * Send an email when an administrator logs in successfully.
	 *
	 * @param string     $user_login Username.
	 * @param WP_User    $user       User object.
	 */
	public function handle_login_success( $user_login, $user ) {
		if ( empty( $this->options['login_success_notification'] ) ) {
			return;
		}

		if ( ! is_a( $user, 'WP_User' ) ) {
			return;
		}

		if ( ! is_multisite() ) {
			if ( ! user_can( $user, 'manage_options' ) ) {
				return;
			}
		} else {
			if ( ! is_super_admin( $user->ID ) ) {
				return;
			}
		}

		$ip      = ADC_Security_Ip::get_client_ip();
		$agent   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 200 ) : 'Unknown';
		$now     = current_time( 'mysql' );
		$display = ! empty( $user->display_name ) ? $user->display_name : $user_login;

		$subject = 'ADC Security: Administrator login detected';

		$message  = "Administrator login detected.\n\n";
		$message .= "User: {$display}\n";
		$message .= "Time: {$now}\n";
		$message .= "IP: {$ip}\n";
		$message .= "User Agent: {$agent}\n";

		$result = wp_mail( get_option( 'admin_email' ), $subject, $message );

		if ( ! $result ) {
			$logger = ( function_exists( 'adc_security' ) && isset( adc_security()->logger ) )
				? adc_security()->logger
				: ( class_exists( 'ADC_Security_Logger' ) ? new ADC_Security_Logger() : null );
			if ( $logger ) {
				$logger->log( 'Failed to send admin login notification email for user: ' . $user_login, 'ERROR' );
			}
		}
	}

	// -------------------------------------------------------------------------
	// Custom Login URL
	// -------------------------------------------------------------------------

	/**
	 * Init Custom Login URL
	 */
	private function init_custom_login() {
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );

		add_action( 'template_redirect', array( $this, 'handle_custom_login' ), 1 );

		add_filter( 'site_url', array( $this, 'filter_site_url' ), 10, 4 );
		add_filter( 'network_site_url', array( $this, 'filter_site_url' ), 10, 3 );
		add_filter( 'wp_redirect', array( $this, 'filter_wp_redirect' ), 10, 2 );

		add_action( 'init', array( $this, 'block_wp_login' ) );
		add_action( 'init', array( $this, 'block_wp_admin' ) );
		add_action( 'init', array( $this, 'maybe_flush_rewrite_rules' ), 999 );
		add_action( 'parse_request', array( $this, 'check_custom_login_request' ) );
	}

	/**
	 * Determine whether the current request targets a WordPress login endpoint
	 * (wp-login.php by $pagenow or decoded path, or the configured custom login slug).
	 *
	 * @return bool
	 */
	public static function is_login_request(): bool {
		$pagenow = isset( $GLOBALS['pagenow'] ) ? strtolower( (string) $GLOBALS['pagenow'] ) : '';
		if ( 'wp-login.php' === $pagenow ) {
			return true;
		}

		$raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$decoded = rawurldecode( explode( '?', $raw_uri, 2 )[0] );
		if ( 1 === preg_match( '#(?:^|/)wp-login\.php$#i', $decoded ) ) {
			return true;
		}

		$options = get_option( 'adc_security_options', array() );

		return self::matches_custom_login_path( $options );
	}

	/**
	 * Whether the decoded request path (home path stripped, query removed, slashes trimmed)
	 * equals the configured custom login slug.
	 *
	 * @param mixed $options Plugin options array.
	 * @return bool
	 */
	private static function matches_custom_login_path( $options ) {
		$slug = ( is_array( $options ) && ! empty( $options['custom_login_slug'] ) )
			? trim( (string) $options['custom_login_slug'], '/' )
			: '';
		if ( '' === $slug ) {
			return false;
		}

		$raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$path    = rawurldecode( explode( '?', $raw_uri, 2 )[0] );
		$path    = trim( $path, '/' );

		$home_path = parse_url( home_url(), PHP_URL_PATH );
		$home_path = is_string( $home_path ) ? trim( rawurldecode( $home_path ), '/' ) : '';

		if ( '' !== $home_path ) {
			if ( $path === $home_path ) {
				$path = '';
			} elseif ( 0 === strpos( $path, $home_path . '/' ) ) {
				$path = trim( substr( $path, strlen( $home_path ) + 1 ), '/' );
			} else {
				return false;
			}
		}

		return $path === $slug;
	}

	/**
	 * Detect custom login slug by request path only (no public query var or rewrite rule).
	 *
	 * @param WP $wp Current WordPress environment instance.
	 */
	public function check_custom_login_request( $wp ) {
		$this->is_custom_login_request = self::matches_custom_login_path( $this->options );
	}

	/**
	 * Maybe Flush Rewrite Rules
	 */
	public function maybe_flush_rewrite_rules() {
		if ( get_transient( 'adc_security_flush_rewrite_rules' ) ) {
			delete_transient( 'adc_security_flush_rewrite_rules' );
			flush_rewrite_rules();
		}
	}

	/**
	 * Handle the custom login request processing
	 */
	public function handle_custom_login() {
		if ( ! $this->is_custom_login_request ) {
			return;
		}

		$file = ABSPATH . 'wp-login.php';
		if ( file_exists( $file ) ) {
			global $error, $interim_login, $action, $user_login, $user_identity, $errors, $redirect_to, $user, $pagenow, $wp_error, $http_post, $customize_login, $requested_redirect_to, $reauth, $rememberme;

			$pagenow = 'wp-login.php';

			if ( ! isset( $user_login ) ) {
				$user_login = '';
			}
			if ( ! isset( $error ) ) {
				$error = '';
			}

			if ( isset( $GLOBALS['wp_query'] ) && is_object( $GLOBALS['wp_query'] ) ) {
				$GLOBALS['wp_query']->is_404 = false;
			}

			status_header( 200 );

			include $file;
			exit;
		}
	}

	public function filter_site_url( $url, $path, $scheme, $blog_id = null ) {
		return $this->replace_login_url( $url, $scheme );
	}

	public function filter_wp_redirect( $location, $status ) {
		return $this->replace_login_url( $location );
	}

	private function replace_login_url( $url, $scheme = null ) {
		if ( empty( $this->options['custom_login_slug'] ) || ! is_string( $url ) ) {
			return $url;
		}

		$parsed_url = parse_url( $url );
		$url_path   = ( is_array( $parsed_url ) && isset( $parsed_url['path'] ) ) ? $parsed_url['path'] : '';

		if ( 1 === preg_match( '#(?:^|/)wp-login\.php$#i', $url_path ) ) {
			$slug  = $this->options['custom_login_slug'];
			$query = isset( $parsed_url['query'] ) ? '?' . $parsed_url['query'] : '';

			return home_url( '/' . $slug . '/' . $query, $scheme );
		}

		return $url;
	}

	public function block_wp_login() {
		// The custom login flow never requests wp-login.php directly -- it is
		// served via the custom slug URL (see handle_custom_login()), and all
		// WordPress-generated links to wp-login.php are already rewritten to
		// that slug by filter_site_url()/filter_wp_redirect(). A direct request
		// for wp-login.php is therefore never legitimate once a custom slug is
		// configured, so no request parameter may bypass this block.
		if ( ( defined( 'DOING_AJAX' ) && DOING_AJAX ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			return;
		}

		$pagenow     = isset( $GLOBALS['pagenow'] ) ? strtolower( (string) $GLOBALS['pagenow'] ) : '';
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$raw_path    = isset( $_SERVER['REQUEST_URI'] ) ? explode( '?', (string) wp_unslash( $_SERVER['REQUEST_URI'] ), 2 )[0] : '';
		$decoded     = rawurldecode( $raw_path );

		$is_wp_login = ( 'wp-login.php' === $pagenow )
			|| ( false !== strpos( $request_uri, 'wp-login.php' ) )
			|| ( 1 === preg_match( '#(?:^|/)wp-login\.php$#i', $decoded ) );

		// On single site, wp-signup.php redirects to wp_registration_url(), leaking the custom slug.
		$is_single_site_signup = ! is_multisite() && (
			'wp-signup.php' === $pagenow
			|| 1 === preg_match( '#(?:^|/)wp-signup\.php$#i', $decoded )
		);

		if ( $is_wp_login || $is_single_site_signup ) {
			wp_safe_redirect( home_url() );
			exit;
		}
	}

	public function block_wp_admin() {
		if ( ! is_admin() || is_user_logged_in() || ( defined( 'DOING_AJAX' ) && DOING_AJAX ) ) {
			return;
		}

		$script = '';
		if ( ! empty( $GLOBALS['pagenow'] ) ) {
			$script = strtolower( (string) $GLOBALS['pagenow'] );
		} elseif ( ! empty( $_SERVER['SCRIPT_NAME'] ) ) {
			$script = strtolower( basename( (string) $_SERVER['SCRIPT_NAME'] ) );
		} elseif ( ! empty( $_SERVER['REQUEST_URI'] ) ) {
			$path   = explode( '?', (string) wp_unslash( $_SERVER['REQUEST_URI'] ), 2 )[0];
			$script = strtolower( basename( rawurldecode( $path ) ) );
		}

		if ( 'admin-post.php' === $script ) {
			return;
		}

		wp_safe_redirect( home_url() );
		exit;
	}

	// -------------------------------------------------------------------------
	// Brute Force
	// -------------------------------------------------------------------------

	/**
	 * Init Brute Force Protection
	 */
	private function init_brute_force_protection() {
		add_action( 'wp_login_failed', array( $this, 'handle_failed_login' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( $this, 'handle_failed_application_password' ) );
		add_filter( 'authenticate', array( $this, 'check_login_attempts' ), 30, 3 );
		add_filter( 'wp_is_application_passwords_available', array( $this, 'filter_application_passwords_available' ) );
	}

	/**
	 * Resolve the lockout bucket identifier for an IP (IPv4 as-is, IPv6 /64 prefix).
	 *
	 * @param string $ip Client IP address.
	 * @return string
	 */
	private static function ip_bucket_id( $ip ) {
		if ( class_exists( 'ADC_Security_Ip' ) && method_exists( 'ADC_Security_Ip', 'bucket_id' ) ) {
			$bucket = ADC_Security_Ip::bucket_id( $ip );
			if ( '' !== $bucket ) {
				return $bucket;
			}
		}

		return $ip;
	}

	/**
	 * Check whether the given IP (or its IPv6 /64 bucket) is currently locked out.
	 *
	 * @param string $ip Client IP address.
	 * @return bool
	 */
	private function is_ip_locked_out( $ip ) {
		// Read fresh: parallel failures may have reached the limit since this request first looked.
		$attempts     = (int) ADC_Security_Rate_Limit::get_fresh_transient( 'adc_bf_' . md5( self::ip_bucket_id( $ip ) ) );
		$max_attempts = ! empty( $this->options['bf_max_attempts'] ) ? (int) $this->options['bf_max_attempts'] : 5;

		return $attempts >= $max_attempts;
	}

	/**
	 * Record a failed authentication attempt for the current IP.
	 *
	 * @param string $username Attempted username.
	 */
	private function record_failed_attempt( $username ) {
		$ip = ADC_Security_Ip::get_client_ip();
		if ( '' === $ip ) {
			return;
		}

		if ( $this->is_ip_allowlisted( $ip ) ) {
			return;
		}

		$bucket_id        = self::ip_bucket_id( $ip );
		$transient_name   = 'adc_bf_' . md5( $bucket_id );
		$attempts         = (int) get_transient( $transient_name );
		$max_attempts     = ! empty( $this->options['bf_max_attempts'] ) ? (int) $this->options['bf_max_attempts'] : 5;
		$lockout_duration = ! empty( $this->options['bf_lockout_duration'] ) ? (int) $this->options['bf_lockout_duration'] : 60;

		if ( $attempts >= $max_attempts ) {
			return;
		}

		$expiration = $lockout_duration * MINUTE_IN_SECONDS;
		// One lock per address: failures from other addresses never wait for this one.
		$locked_out = ADC_Security_Rate_Limit::with_lock( $transient_name, static function () use ( $transient_name, $max_attempts, $expiration ) {
			$attempts = (int) ADC_Security_Rate_Limit::get_fresh_transient( $transient_name );
			if ( $attempts >= $max_attempts ) {
				return false;
			}

			++$attempts;
			set_transient( $transient_name, $attempts, $expiration );

			return $attempts === $max_attempts;
		} );

		if ( $locked_out ) {
			ADC_Security_Rate_Limit::with_lock( 'adc_locked_ips', static function () use ( $bucket_id, $expiration ) {
				$locked_ips               = self::read_locked_ips();
				$locked_ips[ $bucket_id ] = time() + $expiration;
				update_option( 'adc_locked_ips', $locked_ips, false );
			} );

			/**
			 * Fires when an IP address is locked out after too many failed logins.
			 *
			 * @param string $ip         Client IP address.
			 * @param string $username   Username that was attempted.
			 * @param int    $expiration Lockout duration in seconds.
			 */
			do_action( 'adc_security_lockout', $ip, $username, $expiration );

			if ( ! empty( $this->options['login_notification'] ) ) {
				$admin_email = get_option( 'admin_email' );
				$subject     = 'ADC Security: Failed Login Alert';
				$message     = sprintf(
					'Too many failed login attempts detected from IP: %s' . "\r\n" .
					'Username tried: %s' . "\r\n" .
					'Time: %s',
					$ip,
					$username,
					current_time( 'mysql' )
				);
				wp_mail( $admin_email, $subject, $message );
			}
		}
	}

	public function handle_failed_login( $username, $error = null ) {
		if ( is_wp_error( $error ) && 'too_many_attempts' === $error->get_error_code() ) {
			return;
		}

		$this->record_failed_attempt( $username );
	}

	/**
	 * Count failed REST / API application password authentications, skipping
	 * calls already inside the authenticate filter (e.g. XML-RPC) to avoid
	 * counting the same attempt twice.
	 *
	 * @param WP_Error|null $error Authentication failure error.
	 */
	public function handle_failed_application_password( $error = null ) {
		if ( function_exists( 'doing_filter' ) && doing_filter( 'authenticate' ) ) {
			return;
		}

		if ( is_wp_error( $error ) && 'application_passwords_disabled' === $error->get_error_code() ) {
			return;
		}

		$username = isset( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) : '';
		$this->record_failed_attempt( $username );
	}

	public function check_login_attempts( $user, $username, $password ) {
		$ip = ADC_Security_Ip::get_client_ip();
		if ( '' === $ip ) {
			return $user;
		}

		if ( $this->is_ip_allowlisted( $ip ) ) {
			return $user;
		}

		if ( $this->is_ip_locked_out( $ip ) ) {
			$lockout_duration = ! empty( $this->options['bf_lockout_duration'] ) ? (int) $this->options['bf_lockout_duration'] : 60;
			return new WP_Error( 'too_many_attempts', sprintf( 'Too many failed login attempts. Please try again in %d minutes.', $lockout_duration ) );
		}

		return $user;
	}

	/**
	 * Disable application password authentication for the current request while
	 * the client IP is locked out.
	 *
	 * @param bool $available Whether application passwords are available.
	 * @return bool
	 */
	public function filter_application_passwords_available( $available ) {
		if ( ! $available ) {
			return false;
		}

		$ip = ADC_Security_Ip::get_client_ip();
		if ( '' === $ip || $this->is_ip_allowlisted( $ip ) ) {
			return $available;
		}

		if ( $this->is_ip_locked_out( $ip ) ) {
			return false;
		}

		return $available;
	}

	/**
	 * Unblock an IP address (clears both legacy per-IP and bucket-keyed forms).
	 *
	 * @param string $ip IP Address or bucket ID.
	 */
	public function unblock_ip( $ip ) {
		$bucket_id = self::ip_bucket_id( $ip );

		ADC_Security_Rate_Limit::with_lock( 'adc_locked_ips', static function () use ( $ip, $bucket_id ) {
			delete_transient( 'adc_bf_' . md5( $ip ) );
			if ( $bucket_id !== $ip ) {
				delete_transient( 'adc_bf_' . md5( $bucket_id ) );
			}

			$locked_ips = self::read_locked_ips();
			if ( isset( $locked_ips[ $ip ] ) || isset( $locked_ips[ $bucket_id ] ) ) {
				unset( $locked_ips[ $ip ], $locked_ips[ $bucket_id ] );
				update_option( 'adc_locked_ips', $locked_ips, false );
			}
		} );
	}

	/**
	 * Refresh the non-autoloaded lockout list while holding its lock.
	 *
	 * @return array
	 */
	private static function read_locked_ips() {
		wp_cache_delete( 'adc_locked_ips', 'options' );
		$missing = wp_cache_get( 'notoptions', 'options', true );
		if ( isset( $missing['adc_locked_ips'] ) ) {
			wp_cache_delete( 'notoptions', 'options' );
		}

		$locked_ips = get_option( 'adc_locked_ips', array() );
		return is_array( $locked_ips ) ? $locked_ips : array();
	}
}
