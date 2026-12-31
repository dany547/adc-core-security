<?php
/**
 * ADC Security PHP Status
 *
 * Pure check of the running PHP version against the releases that fix the
 * core PHP flaws CVE-2026-109618 and CVE-2026-109619 (unauthenticated remote
 * code execution and memory disclosure, PHP 5.4 through 8.5.11).
 *
 * The flaws sit in PHP's own request handling, before WordPress loads, so a
 * plugin cannot patch them. This class only tells the administrator whether
 * the host still needs to upgrade. Hosts that backport fixes keep the old
 * version number, which is why the result is advice and never a verdict.
 *
 * No WordPress calls: unit tested with plain php (tests/test-php-status.php).
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Php_Status {

	const STATE_PATCHED    = 'patched';
	const STATE_OUTDATED   = 'outdated';
	const STATE_VULNERABLE = 'vulnerable';
	const STATE_EOL        = 'eol';
	const STATE_UNKNOWN    = 'unknown';

	const CVES = 'CVE-2026-109618, CVE-2026-109619';

	/**
	 * Date of the latest_releases() security release table.
	 */
	const LATEST_RELEASES_DATE = '2026-12-17';

	/**
	 * Date from which PHP 8.2 is end of life (inclusive).
	 */
	const BRANCH_82_EOL_DATE = '2027-01-01';

	/**
	 * First fixed release on each supported branch for CVE-2026-109618/109619.
	 *
	 * @return array<string,string>
	 */
	public static function fixed_releases() {
		return array(
			'8.2' => '8.2.35',
			'8.3' => '8.3.36',
			'8.4' => '8.4.27',
			'8.5' => '8.5.12',
		);
	}

	/**
	 * Latest security releases as of 17 December 2026.
	 *
	 * @return array<string,string>
	 */
	public static function latest_releases() {
		return array(
			'8.2' => '8.2.37',
			'8.3' => '8.3.38',
			'8.4' => '8.4.29',
			'8.5' => '8.5.14',
			'8.6' => '8.6.1',
		);
	}

	/**
	 * Classify a PHP version string.
	 *
	 * @param string      $version Value of PHP_VERSION, e.g. "8.3.30-1ubuntu1".
	 * @param string|null $today   Optional YYYY-MM-DD UTC date for EOL checks.
	 * @return array{state:string,version:string,fixed:string,latest:string,advice:string}
	 */
	public static function assess( $version, $today = null ) {
		$version = (string) $version;
		$result  = array(
			'state'   => self::STATE_UNKNOWN,
			'version' => $version,
			'fixed'   => '',
			'latest'  => '',
			'advice'  => '',
		);

		if ( ! preg_match( '/^(\d+)\.(\d+)\.(\d+)/', $version, $m ) ) {
			return $result;
		}

		$core   = $m[1] . '.' . $m[2] . '.' . $m[3];
		$branch = $m[1] . '.' . $m[2];
		$today  = ( null === $today || '' === $today ) ? gmdate( 'Y-m-d' ) : (string) $today;
		$fixed  = self::fixed_releases();
		$latest = self::latest_releases();

		if ( isset( $fixed[ $branch ] ) ) {
			$result['fixed'] = $fixed[ $branch ];
		}
		if ( isset( $latest[ $branch ] ) ) {
			$result['latest'] = $latest[ $branch ];
		}

		if ( version_compare( $branch, '8.2', '<' ) || ( '8.2' === $branch && $today >= self::BRANCH_82_EOL_DATE ) ) {
			$result['state'] = self::STATE_EOL;
			return $result;
		}

		if ( ! isset( $fixed[ $branch ] ) && ! isset( $latest[ $branch ] ) ) {
			// Unknown newer branch: leave as unknown rather than guessing patched.
			$result['state'] = self::STATE_UNKNOWN;
			return $result;
		}

		if ( isset( $fixed[ $branch ] ) && version_compare( $core, $fixed[ $branch ], '<' ) ) {
			$result['state'] = self::STATE_VULNERABLE;
			return $result;
		}

		if ( isset( $latest[ $branch ] ) && version_compare( $core, $latest[ $branch ], '<' ) ) {
			$result['state']  = self::STATE_OUTDATED;
			$result['advice'] = sprintf( 'A newer security release exists (%s).', $latest[ $branch ] );
			return $result;
		}

		$result['state'] = self::STATE_PATCHED;
		return $result;
	}

	/**
	 * Whether the version still needs an upgrade (vulnerable or end of life).
	 *
	 * @param string      $version PHP version string.
	 * @param string|null $today   Optional YYYY-MM-DD UTC date for EOL checks.
	 * @return bool
	 */
	public static function needs_upgrade( $version, $today = null ) {
		$state = self::assess( $version, $today )['state'];
		return self::STATE_VULNERABLE === $state || self::STATE_EOL === $state;
	}

	/**
	 * PHP functions that run operating system commands. If a flaw lets an
	 * attacker run PHP code, these turn it into control of the whole server.
	 *
	 * @return string[]
	 */
	public static function command_functions() {
		return array( 'exec', 'passthru', 'shell_exec', 'system', 'proc_open', 'popen' );
	}

	/**
	 * Command functions that the server has not disabled.
	 *
	 * @param string $disable_functions Value of the disable_functions ini setting.
	 * @return string[]
	 */
	public static function enabled_command_functions( $disable_functions ) {
		$disabled = array_filter( array_map( 'trim', explode( ',', strtolower( (string) $disable_functions ) ) ) );
		return array_values( array_diff( self::command_functions(), $disabled ) );
	}

	/**
	 * Whether a boolean ini value (as ini_get returns it) is on.
	 *
	 * @param mixed $value Raw ini value.
	 * @return bool
	 */
	public static function ini_is_on( $value ) {
		return in_array( strtolower( trim( (string) $value ) ), array( '1', 'on', 'true', 'yes' ), true );
	}
}
