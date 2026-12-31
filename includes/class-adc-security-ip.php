<?php
/**
 * ADC Security IP Helper Class
 *
 * Single source of truth for "what is the client's IP". Every IP-based
 * feature (brute-force lockout, denylist, rate limiting, audit log, captcha)
 * should read the address through here instead of $_SERVER['REMOTE_ADDR']
 * directly, so that sites behind a trusted reverse proxy / CDN (Cloudflare,
 * a load balancer, etc.) see the real visitor IP everywhere at once instead
 * of the proxy's IP.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Ip {

	/**
	 * Resolve the client IP for the current request.
	 *
	 * By default this is REMOTE_ADDR. If the plugin is configured with a
	 * trusted proxy header and REMOTE_ADDR matches the configured trusted
	 * proxy IP/CIDR list, the closest untrusted IP in that header is used instead.
	 *
	 * @return string A validated IPv4/IPv6 address, or '' if none could be determined.
	 */
	public static function get_client_ip() {
		$remote = self::sanitize_ip( isset( $_SERVER['REMOTE_ADDR'] ) ? wp_unslash( $_SERVER['REMOTE_ADDR'] ) : '' );
		if ( '' === $remote ) {
			return '';
		}

		$options = get_option( 'adc_security_options', array() );
		$header  = isset( $options['trusted_proxy_header'] ) ? trim( (string) $options['trusted_proxy_header'] ) : '';
		$proxies = isset( $options['trusted_proxies'] ) ? self::parse_list( (string) $options['trusted_proxies'] ) : array();

		if ( '' === $header || empty( $proxies ) || ! self::ip_matches_any( $remote, $proxies ) ) {
			return $remote;
		}

		$server_key = 'HTTP_' . str_replace( '-', '_', strtoupper( $header ) );
		if ( empty( $_SERVER[ $server_key ] ) ) {
			return $remote;
		}

		$header_value = (string) wp_unslash( $_SERVER[ $server_key ] );
		$candidate    = self::resolve_forwarded_ip( $header_value, $proxies );

		return '' !== $candidate ? $candidate : $remote;
	}

	/**
	 * Whether the visitor IP can be trusted for IP-based limits and lockouts.
	 *
	 * Behind a CDN or reverse proxy without the trusted proxy setting, every
	 * visitor appears to come from the proxy, so IP-based rules would treat
	 * them all as one person.
	 *
	 * @return bool
	 */
	public static function is_client_ip_reliable() {
		$options = get_option( 'adc_security_options', array() );
		$header  = is_array( $options ) && isset( $options['trusted_proxy_header'] ) ? trim( (string) $options['trusted_proxy_header'] ) : '';
		$proxies = is_array( $options ) && isset( $options['trusted_proxies'] ) ? self::parse_list( (string) $options['trusted_proxies'] ) : array();

		return self::evaluate_client_ip_reliability( $_SERVER, $header, $proxies ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- raw values are validated inside.
	}

	/**
	 * Pure decision behind is_client_ip_reliable(), so it can be tested offline.
	 *
	 * Trade-off: when no trusted proxy header is configured, any client-supplied
	 * forwarding header causes this to return false so sites behind an
	 * unconfigured CDN/proxy downgrade IP-based rules to monitor instead of
	 * blocking all visitors as one IP. Callers must treat this result as
	 * request-scoped and never persist it to the database.
	 *
	 * @param array    $server  Server variables (REMOTE_ADDR and HTTP_* headers).
	 * @param string   $header  Configured trusted proxy header, or '' when not set.
	 * @param string[] $proxies Trusted proxy IPs/CIDRs.
	 * @return bool False when a forwarding header is present but cannot be trusted,
	 *              or when a configured proxy header is missing/unusable.
	 */
	public static function evaluate_client_ip_reliability( array $server, $header, array $proxies ) {
		$forwarding_keys = array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP' );
		$header          = trim( (string) $header );
		$configured_key  = '' !== $header ? 'HTTP_' . str_replace( '-', '_', strtoupper( $header ) ) : '';

		if ( '' !== $configured_key ) {
			$remote             = isset( $server['REMOTE_ADDR'] ) ? self::sanitize_ip( $server['REMOTE_ADDR'] ) : '';
			$has_configured     = ! empty( $server[ $configured_key ] ) && is_string( $server[ $configured_key ] );
			$from_trusted_proxy = '' !== $remote && self::ip_matches_any( $remote, $proxies );

			$has_any_forwarding = $has_configured;
			if ( ! $has_any_forwarding ) {
				foreach ( $forwarding_keys as $key ) {
					if ( ! empty( $server[ $key ] ) ) {
						$has_any_forwarding = true;
						break;
					}
				}
			}

			if ( ! $has_any_forwarding && ! $from_trusted_proxy ) {
				return true;
			}

			if ( ! $has_configured || ! $from_trusted_proxy ) {
				return false;
			}

			return '' !== self::resolve_forwarded_ip( $server[ $configured_key ], $proxies );
		}

		foreach ( $forwarding_keys as $key ) {
			if ( ! empty( $server[ $key ] ) ) {
				// A forwarding header arrived but no proxy is trusted to set it.
				return false;
			}
		}

		return true;
	}

	/**
	 * Pick the client IP out of a forwarded-for style header.
	 *
	 * The left side of X-Forwarded-For is client-controlled, so the list is read
	 * from the right and every hop that is itself a trusted proxy is skipped; the
	 * first untrusted address is the closest one a trusted proxy actually saw.
	 *
	 * @param string   $header_value Raw header value (comma separated).
	 * @param string[] $proxies      Trusted proxy IPs/CIDRs.
	 * @return string Validated IP, or '' if none usable.
	 */
	public static function resolve_forwarded_ip( $header_value, array $proxies ) {
		$hops = array_reverse( array_map( 'trim', explode( ',', (string) $header_value ) ) );

		foreach ( $hops as $hop ) {
			$ip = self::sanitize_ip( $hop );
			if ( '' === $ip ) {
				// A malformed hop means we cannot trust anything further left.
				return '';
			}
			if ( ! self::ip_matches_any( $ip, $proxies ) ) {
				return $ip;
			}
		}

		return '';
	}

	/**
	 * Pack an IP address into raw binary bytes, unwrapping IPv4-mapped IPv6
	 * addresses (::ffff:1.2.3.4) to their 4-byte IPv4 form.
	 *
	 * @param mixed $ip Raw IP address.
	 * @return string|false 4-byte or 16-byte packed address, or false when invalid.
	 */
	private static function pack_ip( $ip ) {
		if ( ! is_string( $ip ) ) {
			return false;
		}

		$ip = trim( $ip );
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}

		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $packed ) {
			return false;
		}

		if ( 16 === strlen( $packed ) && "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" === substr( $packed, 0, 12 ) ) {
			return substr( $packed, 12, 4 );
		}

		return $packed;
	}

	/**
	 * @param string $ip Raw value.
	 * @return string Canonical validated IP (IPv4-mapped IPv6 unwrapped to IPv4), or ''.
	 */
	private static function sanitize_ip( $ip ) {
		$packed = self::pack_ip( (string) $ip );
		if ( false === $packed ) {
			return '';
		}

		$canonical = @inet_ntop( $packed ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		return false !== $canonical ? $canonical : '';
	}

	/**
	 * Stable per-client bucket identifier for rate-limit and probe transients.
	 *
	 * IPv4 addresses (including IPv4-mapped IPv6) are returned in canonical IPv4
	 * form; IPv6 addresses are masked to their canonical /64 network text so
	 * rotating host addresses inside one /64 shares a single bucket.
	 *
	 * @param mixed $ip Raw client IP.
	 * @return string Canonical IPv4, canonical IPv6 /64 network text, or '' when invalid.
	 */
	public static function bucket_id( $ip ): string {
		$packed = self::pack_ip( $ip );
		if ( false === $packed ) {
			return '';
		}

		if ( 4 === strlen( $packed ) ) {
			$canonical = @inet_ntop( $packed ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			return false !== $canonical ? $canonical : '';
		}

		if ( 16 === strlen( $packed ) ) {
			$network   = substr( $packed, 0, 8 ) . "\x00\x00\x00\x00\x00\x00\x00\x00";
			$canonical = @inet_ntop( $network ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			return false !== $canonical ? $canonical . '/64' : '';
		}

		return '';
	}

	/**
	 * Split a newline/comma separated list of IPs and CIDR ranges.
	 *
	 * @param string $raw Raw textarea/option value.
	 * @return string[]
	 */
	private static function parse_list( $raw ) {
		$parts = preg_split( '/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY );
		return $parts ? $parts : array();
	}

	/**
	 * Validate and canonise a single IP or CIDR rule. Pure: no WordPress needed.
	 *
	 * @param string $rule Raw rule string.
	 * @return string|false Normalised rule, or false when it is not a valid IP/CIDR.
	 */
	public static function normalize_rule( $rule ) {
		if ( ! is_string( $rule ) ) {
			return false;
		}

		$rule = trim( $rule );
		if ( '' === $rule ) {
			return false;
		}

		if ( false !== strpos( $rule, '/' ) ) {
			list( $addr, $cidr ) = explode( '/', $rule, 2 );

			if ( ! filter_var( $addr, FILTER_VALIDATE_IP ) ) {
				return false;
			}

			$packed = @inet_pton( $addr ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $packed || ! ctype_digit( $cidr ) ) {
				// ctype_digit() rejects '', 'abc' and '8/9'; (int) would otherwise turn them into /0 (match everything).
				return false;
			}

			$prefix = (int) $cidr;
			if ( $prefix > strlen( $packed ) * 8 ) {
				return false;
			}

			$canonical = @inet_ntop( $packed ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $canonical ) {
				return false;
			}

			return $canonical . '/' . $prefix;
		}

		$packed = self::pack_ip( $rule );
		if ( false === $packed ) {
			return false;
		}

		$canonical = @inet_ntop( $packed ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		return false !== $canonical ? $canonical : false;
	}

	/**
	 * Parse a textarea-style list into normalised, unique rules (order kept).
	 * Accepts LF, CRLF or CR line endings; invalid lines are dropped.
	 *
	 * @param string $raw Raw option value.
	 * @return string[]
	 */
	public static function parse_rules( $raw ) {
		if ( ! is_string( $raw ) ) {
			return array();
		}

		$rules = array();
		$seen  = array();
		foreach ( preg_split( '/\R/', $raw ) as $line ) {
			$norm = self::normalize_rule( $line );
			if ( false === $norm || isset( $seen[ $norm ] ) ) {
				continue;
			}
			$seen[ $norm ] = true;
			$rules[]       = $norm;
		}

		return $rules;
	}

	/**
	 * Normalise a textarea-style list into newline-separated rules.
	 *
	 * @param string $raw Raw option value.
	 * @return string
	 */
	public static function normalize_list( $raw ) {
		return implode( "\n", self::parse_rules( $raw ) );
	}

	/**
	 * Whether $ip matches any rule in $rules. Mixed address families never match.
	 *
	 * @param string   $ip    Client IP.
	 * @param string[] $rules IPs/CIDRs (normally from parse_rules()).
	 * @return bool
	 */
	public static function matches_any( $ip, array $rules ) {
		return self::ip_matches_any( $ip, $rules );
	}

	/**
	 * Whether $ip is covered by the ip_allowlist option.
	 *
	 * @param string $ip Client IP.
	 * @return bool
	 */
	public static function is_allowlisted( $ip ) {
		return self::option_list_matches( $ip, 'ip_allowlist' );
	}

	/**
	 * Whether $ip is covered by the ip_denylist option.
	 *
	 * @param string $ip Client IP.
	 * @return bool
	 */
	public static function is_denylisted( $ip ) {
		return self::option_list_matches( $ip, 'ip_denylist' );
	}

	/**
	 * @param string $ip  Client IP.
	 * @param string $key Option key inside adc_security_options holding a textarea list.
	 * @return bool
	 */
	private static function option_list_matches( $ip, $key ) {
		if ( ! is_string( $ip ) || '' === $ip ) {
			return false;
		}

		$options = get_option( 'adc_security_options', array() );
		$raw     = is_array( $options ) && isset( $options[ $key ] ) ? $options[ $key ] : '';

		return self::matches_any( $ip, self::parse_rules( $raw ) );
	}

	/**
	 * @param string   $ip   IP to test.
	 * @param string[] $list IPs/CIDRs to test against.
	 * @return bool
	 */
	public static function ip_matches_any( $ip, array $list ) {
		if ( ! is_string( $ip ) || '' === $ip ) {
			return false;
		}

		foreach ( $list as $entry ) {
			if ( self::ip_matches( $ip, trim( $entry ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether $ip matches a single IP address or CIDR range. Public so the
	 * matcher can be exercised directly in tests/test-ip-helper.php without
	 * a WordPress environment.
	 *
	 * @param string $ip    IP to test.
	 * @param string $entry Single IP or CIDR range.
	 * @return bool
	 */
	public static function ip_matches( $ip, $entry ) {
		if ( ! is_string( $entry ) || '' === $entry ) {
			return false;
		}

		$ip_bin = self::pack_ip( $ip );
		if ( false === $ip_bin ) {
			return false;
		}

		if ( false === strpos( $entry, '/' ) ) {
			$entry_bin = self::pack_ip( $entry );
			return false !== $entry_bin && strlen( $entry_bin ) === strlen( $ip_bin ) && hash_equals( $entry_bin, $ip_bin );
		}

		list( $subnet, $mask_bits ) = explode( '/', $entry, 2 );
		if ( ! filter_var( $subnet, FILTER_VALIDATE_IP ) || ! ctype_digit( $mask_bits ) ) {
			return false;
		}

		$subnet_bin = @inet_pton( $subnet ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $subnet_bin || strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			return false;
		}

		$mask_bits = (int) $mask_bits;
		if ( $mask_bits > strlen( $ip_bin ) * 8 ) {
			return false;
		}

		$byte_count    = intdiv( $mask_bits, 8 );
		$bit_remainder = $mask_bits % 8;

		if ( $byte_count > 0 && substr( $ip_bin, 0, $byte_count ) !== substr( $subnet_bin, 0, $byte_count ) ) {
			return false;
		}

		if ( 0 === $bit_remainder ) {
			return true;
		}

		$mask_byte = chr( 0xff << ( 8 - $bit_remainder ) & 0xff );
		return ( $ip_bin[ $byte_count ] & $mask_byte ) === ( $subnet_bin[ $byte_count ] & $mask_byte );
	}
}
