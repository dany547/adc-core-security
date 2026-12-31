<?php
/**
 * ADC Security Rate Limit Class
 *
 * Lightweight per-IP token bucket over transients, applied to the request
 * surfaces most commonly hammered by bots: wp-login.php POSTs, xmlrpc.php,
 * ?author= enumeration, and unauthenticated REST reads/writes to sensitive
 * routes. Complements (does not replace) the brute-force lockout in
 * ADC_Security_Login, which tracks failed *credentials* rather than raw
 * request volume. IP allowlist checks go through ADC_Security_Ip.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Rate_Limit {

	/**
	 * Per-scope bucket definitions: capacity (max burst) and refill rate
	 * (seconds per token regenerated).
	 *
	 * @var array
	 */
	private static $buckets = array(
		'login'       => array(
			'capacity'    => 20,
			'refill_secs' => 6,
		),
		'xmlrpc'      => array(
			'capacity'    => 20,
			'refill_secs' => 6,
		),
		'author_scan' => array(
			'capacity'    => 30,
			'refill_secs' => 4,
		),
		'rest_read'   => array(
			'capacity'    => 60,
			'refill_secs' => 2,
		),
		'rest_write'  => array(
			'capacity'    => 20,
			'refill_secs' => 6,
		),
	);

	/**
	 * Registers the request guards on WordPress hooks.
	 */
	public function __construct() {
		add_action( 'init', array( $this, 'guard_login_and_xmlrpc' ), 0 );
		add_action( 'parse_request', array( $this, 'guard_author_scan' ) );
		add_filter( 'rest_pre_dispatch', array( $this, 'guard_rest' ), 5, 3 );
	}

	/**
	 * @return bool Whether rate limiting is enabled in settings (default on).
	 */
	private function is_enabled() {
		$options = get_option( ADC_Security_Settings::OPTION_NAME, array() );
		return ! isset( $options['rate_limiting_enabled'] ) || ! empty( $options['rate_limiting_enabled'] );
	}

	/**
	 * Guard login POST requests (wp-login.php, custom login slug, WooCommerce login)
	 * and xmlrpc.php requests.
	 */
	public function guard_login_and_xmlrpc() {
		if ( ! $this->is_enabled() ) {
			return;
		}

		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) : 'GET';

		$is_wp_login  = class_exists( 'ADC_Security_Login' )
			&& method_exists( 'ADC_Security_Login', 'is_login_request' )
			&& ADC_Security_Login::is_login_request();
		$is_woo_login = isset( $_POST['username'], $_POST['password'], $_POST['login'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing

		if ( 'POST' === $method && ( $is_wp_login || $is_woo_login ) ) {
			$this->enforce( 'login' );
			return;
		}

		if ( $this->is_xmlrpc_request() ) {
			$this->enforce( 'xmlrpc' );
		}
	}

	/**
	 * Whether the current request targets xmlrpc.php (constant or script basename).
	 *
	 * @return bool
	 */
	private function is_xmlrpc_request() {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return true;
		}

		if ( ! empty( $GLOBALS['pagenow'] ) && 'xmlrpc.php' === strtolower( (string) $GLOBALS['pagenow'] ) ) {
			return true;
		}

		if ( ! empty( $_SERVER['SCRIPT_NAME'] ) && 'xmlrpc.php' === strtolower( basename( (string) $_SERVER['SCRIPT_NAME'] ) ) ) {
			return true;
		}

		if ( ! empty( $_SERVER['REQUEST_URI'] ) ) {
			$raw_path = explode( '?', (string) wp_unslash( $_SERVER['REQUEST_URI'] ), 2 )[0];
			$decoded  = rawurldecode( $raw_path );
			if ( 1 === preg_match( '#(?:^|/)xmlrpc\.php$#i', $decoded ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Guard ?author=N enumeration requests on the frontend (GET, POST, or query var).
	 *
	 * @param WP|null $wp Current WordPress environment instance.
	 */
	public function guard_author_scan( $wp = null ) {
		// REST has its own buckets, and "author" is a normal field on its comment route.
		if ( ! $this->is_enabled() || is_admin() || ( is_object( $wp ) && ! empty( $wp->query_vars['rest_route'] ) ) ) {
			return;
		}

		$has_get       = isset( $_GET['author'] ) && '' !== $_GET['author']; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$has_post      = isset( $_POST['author'] ) && '' !== $_POST['author']; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$has_query_var = is_object( $wp ) && isset( $wp->query_vars['author'] ) && '' !== $wp->query_vars['author'];

		if ( $has_get || $has_post || $has_query_var ) {
			$this->enforce( 'author_scan' );
		}
	}

	/**
	 * Guard unauthenticated REST requests: reads to sensitive routes and any write.
	 *
	 * @param mixed           $result  Short-circuit result, passed through unchanged.
	 * @param WP_REST_Server  $server  REST server instance.
	 * @param WP_REST_Request $request Current REST request.
	 * @return mixed
	 */
	public function guard_rest( $result, $server, $request ) {
		if ( ! $this->is_enabled() || is_user_logged_in() ) {
			return $result;
		}

		$method = strtoupper( (string) $request->get_method() );
		$route  = (string) $request->get_route();

		// CSP violation reports come from browsers and have their own per-IP bucket.
		if ( '/adc-security/v1/csp-report' === strtolower( $route ) ) {
			return $result;
		}

		$sensitive_read = in_array( $method, array( 'GET', 'HEAD' ), true )
			&& ( 0 === stripos( $route, '/wp/v2/users' ) );
		$write          = in_array( $method, array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true );

		$scope = '';
		if ( $sensitive_read ) {
			$scope = 'rest_read';
		} elseif ( $write ) {
			$scope = 'rest_write';
		}

		if ( '' === $scope ) {
			return $result;
		}

		$retry_after = $this->check_limit( $scope );
		if ( 0 === $retry_after ) {
			return $result;
		}

		if ( is_object( $server ) && method_exists( $server, 'send_header' ) ) {
			$server->send_header( 'Retry-After', (string) $retry_after );
		} elseif ( ! headers_sent() ) {
			header( 'Retry-After: ' . $retry_after );
		}

		return new WP_Error(
			'adc_security_rate_limited',
			__( 'Too many requests. Please slow down and try again shortly.', 'adc-security' ),
			array( 'status' => 429 )
		);
	}

	/**
	 * Try to consume a token for the current IP. Returns 0 when allowed, or
	 * the Retry-After duration in seconds when rate limited.
	 *
	 * @param string $scope One of the keys in self::$buckets.
	 * @return int 0 when allowed, positive seconds when rate limited.
	 */
	private function check_limit( $scope ) {
		$ip = ADC_Security_Ip::get_client_ip();
		if ( '' === $ip || ADC_Security_Ip::is_allowlisted( $ip ) ) {
			return 0;
		}

		if ( $this->consume( $scope, $ip ) ) {
			return 0;
		}

		if ( class_exists( 'ADC_Security_Events' ) ) {
			ADC_Security_Events::log(
				'rate_limited',
				ADC_Security_Events::SEVERITY_WARNING,
				array(
					'ip'     => $ip,
					'object' => $scope,
				)
			);
		}

		return (int) self::$buckets[ $scope ]['refill_secs'];
	}

	/**
	 * Consume a token from the given bucket for the current IP, or fail the
	 * request with 429 if none are available. Allowlisted IPs always pass.
	 *
	 * @param string $scope One of the keys in self::$buckets.
	 */
	private function enforce( $scope ) {
		$retry_after = $this->check_limit( $scope );
		if ( 0 === $retry_after ) {
			return;
		}

		status_header( 429 );
		nocache_headers();
		if ( ! headers_sent() ) {
			header( 'Retry-After: ' . $retry_after );
		}
		wp_die( esc_html__( 'Too many requests. Please slow down and try again shortly.', 'adc-security' ), 429, array( 'response' => 429 ) );
	}

	/**
	 * Try to consume one token from $scope's bucket for $ip.
	 *
	 * @param string $scope Bucket scope key.
	 * @param string $ip    Client IP.
	 * @return bool True if a token was available and consumed.
	 */
	private function consume( $scope, $ip ) {
		$config = self::$buckets[ $scope ];

		return self::consume_token( $scope, $ip, $config['capacity'], $config['refill_secs'] );
	}

	/**
	 * Consume one token from a named bucket for an IP, for callers outside the
	 * fixed scopes above (for example the firewall's search limit). Same
	 * transient storage and arithmetic as the built-in buckets.
	 *
	 * @param string $name        Bucket name, unique per feature.
	 * @param string $ip          Client IP (must be non-empty).
	 * @param int    $capacity    Maximum burst, in tokens.
	 * @param int    $refill_secs Seconds per regenerated token.
	 * @return bool True if a token was available and consumed.
	 */
	public static function consume_token( $name, $ip, $capacity, $refill_secs ) {
		$capacity    = max( 1, (int) $capacity );
		$refill_secs = max( 1, (int) $refill_secs );
		$bucket_id   = ( class_exists( 'ADC_Security_Ip' ) && method_exists( 'ADC_Security_Ip', 'bucket_id' ) )
			? ADC_Security_Ip::bucket_id( $ip )
			: $ip;
		if ( '' === $bucket_id ) {
			$bucket_id = $ip;
		}
		$key  = 'adc_rl_' . $name . '_' . md5( $bucket_id );
		$step = self::step( get_transient( $key ), microtime( true ), $capacity, $refill_secs );
		if ( ! $step['allowed'] ) {
			return false;
		}

		return self::with_lock( $key, static function () use ( $key, $capacity, $refill_secs ) {
			$step = self::step( self::get_fresh_transient( $key ), microtime( true ), $capacity, $refill_secs );
			if ( $step['allowed'] ) {
				set_transient( $key, $step['bucket'], $capacity * $refill_secs );
			}

			return $step['allowed'];
		} );
	}

	/**
	 * Serialize a counter update when the database supports advisory locks.
	 *
	 * @param string   $key      Unique key for the counter being updated.
	 * @param callable $callback Counter read/modify/write only; must not exit.
	 * @return mixed The callback's result.
	 */
	public static function with_lock( $key, callable $callback ) {
		global $wpdb;
		static $running = false;

		if ( $running ) {
			return $callback();
		}

		$running = true;
		$locked  = false;
		$db      = $wpdb;

		try {
			if ( $db && defined( 'DB_NAME' ) ) {
				$name       = 'adc_' . md5( DB_NAME . $db->prefix . $key );
				$suppressed = $db->suppress_errors();
				try {
					$locked = '1' === (string) $db->get_var( $db->prepare( 'SELECT GET_LOCK(%s, 1)', $name ) );
				} catch ( Throwable $error ) {
					// A DB drop-in may throw instead of returning null. Fall back unlocked.
				} finally {
					$db->suppress_errors( $suppressed );
				}
			}

			return $callback();
		} finally {
			if ( $locked ) {
				$suppressed = $db->suppress_errors();
				try {
					$db->get_var( $db->prepare( 'SELECT RELEASE_LOCK(%s)', $name ) );
				} catch ( Throwable $error ) {
					// Do not hide a callback error or change its result if the DB is gone.
				} finally {
					$db->suppress_errors( $suppressed );
				}
			}
			$running = false;
		}
	}

	/**
	 * Read a counter after acquiring its lock, bypassing pre-lock cache entries.
	 *
	 * @param string $key Transient key.
	 * @return mixed Transient value or false if unavailable.
	 */
	public static function get_fresh_transient( $key ) {
		if ( wp_using_ext_object_cache() ) {
			return wp_cache_get( $key, 'transient', true );
		}

		$value_key   = '_transient_' . $key;
		$timeout_key = '_transient_timeout_' . $key;
		wp_cache_delete( $value_key, 'options' );
		wp_cache_delete( $timeout_key, 'options' );

		$missing = wp_cache_get( 'notoptions', 'options' );
		if ( isset( $missing[ $value_key ] ) || isset( $missing[ $timeout_key ] ) ) {
			unset( $missing[ $value_key ], $missing[ $timeout_key ] );
			wp_cache_set( 'notoptions', $missing, 'options' );
		}

		return get_transient( $key );
	}

	/**
	 * Pure bucket step: refill the stored bucket for the time elapsed, then
	 * take one token if one is available. Unit tested in tests/test-rate-limit.php.
	 *
	 * @param mixed $bucket      Stored bucket array (tokens, updated), or anything else for a new bucket.
	 * @param float $now         Current time in seconds.
	 * @param int   $capacity    Maximum tokens.
	 * @param int   $refill_secs Seconds per token.
	 * @return array{bucket:array,allowed:bool} Updated bucket and whether a token was taken.
	 */
	public static function step( $bucket, $now, $capacity, $refill_secs ) {
		if ( ! is_array( $bucket ) || ! isset( $bucket['tokens'], $bucket['updated'] ) ) {
			$bucket = array(
				'tokens'  => $capacity,
				'updated' => $now,
			);
		}

		$elapsed = max( 0, $now - $bucket['updated'] );
		$tokens  = self::refill( $bucket['tokens'], $elapsed, $capacity, $refill_secs );

		$allowed = $tokens >= 1;
		if ( $allowed ) {
			$tokens -= 1;
		}

		return array(
			'bucket'  => array(
				'tokens'  => $tokens,
				'updated' => $now,
			),
			'allowed' => $allowed,
		);
	}

	/**
	 * Pure token-bucket refill calculation, exposed publicly so it can be
	 * unit tested without a WordPress environment (tests/test-rate-limit.php).
	 *
	 * @param float $tokens      Current token count.
	 * @param float $elapsed     Seconds elapsed since the bucket was last updated.
	 * @param int   $capacity    Maximum tokens the bucket can hold.
	 * @param int   $refill_secs Seconds required to regenerate one token.
	 * @return float New token count, capped at $capacity.
	 */
	public static function refill( $tokens, $elapsed, $capacity, $refill_secs ) {
		$regenerated = max( 0, $elapsed ) / max( 1, $refill_secs );
		return min( $capacity, $tokens + $regenerated );
	}
}
