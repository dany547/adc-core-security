<?php
/**
 * ADC Security Dashboard Class
 *
 * Renders the four dashboard cards on the plugin's Dashboard tab. Reads
 * existing plugin state (nothing new is stored here) and computes the
 * security score via ADC_Security_Score.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Dashboard {

	/**
	 * @var ADC_Security_Htaccess
	 */
	private $htaccess;

	/**
	 * @var ADC_Security_Keys
	 */
	private $keys;

	/**
	 * @param ADC_Security_Htaccess $htaccess Fixed-rule .htaccess manager.
	 * @param ADC_Security_Keys     $keys     Security key manager.
	 */
	public function __construct( ADC_Security_Htaccess $htaccess, ADC_Security_Keys $keys ) {
		$this->htaccess = $htaccess;
		$this->keys     = $keys;
	}

	/**
	 * Render all four dashboard cards.
	 */
	public function render() {
		$options         = get_option( ADC_Security_Settings::OPTION_NAME, array() );
		$htaccess_status = $this->htaccess->get_status();
		$keys_status     = $this->keys->get_status();

		$admin_user = get_user_by( 'login', 'admin' );
		$has_default_admin = $admin_user && user_can( $admin_user, 'manage_options' );
		$admins_without_2fa = $this->count_admins_without_2fa();

		$score_extra = array(
			'default_admin_user' => $has_default_admin,
			'admins_without_2fa' => $admins_without_2fa,
		);

		if ( class_exists( 'ADC_Security_Php_Status' ) && ADC_Security_Php_Status::STATE_UNKNOWN !== ADC_Security_Php_Status::assess( PHP_VERSION )['state'] ) {
			$score_extra['php_needs_upgrade'] = ADC_Security_Php_Status::needs_upgrade( PHP_VERSION );
		}

		if ( class_exists( 'WooCommerce' ) ) {
			$score_extra['woocommerce_active'] = true;
		}

		if ( class_exists( 'ADC_Security_Integrity' ) ) {
			$integrity_result = ADC_Security_Integrity::get_last_result();
			if ( is_array( $integrity_result ) && ! empty( $integrity_result['completed_at'] ) ) {
				$score_extra['integrity_issues'] = $this->integrity_issue_count( $integrity_result );
			}
		}
		if ( class_exists( 'ADC_Security_Vulnerabilities' ) ) {
			$vuln_result = ADC_Security_Vulnerabilities::get_last_result();
			if ( is_array( $vuln_result ) && ! empty( $vuln_result['scanned_at'] ) ) {
				$score_extra['vulnerability_issues'] = isset( $vuln_result['findings'] ) && is_array( $vuln_result['findings'] ) ? count( $vuln_result['findings'] ) : 0;
			}
		}

		$score = ADC_Security_Score::calculate( $options, $htaccess_status, $keys_status, $score_extra );

		$this->render_overview( $score );

		echo '<div class="adc-dashboard-grid">';
		$this->render_login_card();
		$this->render_users_card( $has_default_admin, $admins_without_2fa );
		$this->render_system_card( $htaccess_status, $keys_status );
		if ( class_exists( 'WooCommerce' ) ) {
			$this->render_woo_card();
		}
		echo '</div>';
	}

	/**
	 * Per-check presentation: the action phrased as a step, the field to
	 * scroll to on the target tab, and the help topic behind "Explain".
	 *
	 * @return array<string,array> Check id => array( action label, field id, help topic ).
	 */
	private function check_steps() {
		return array(
			'custom_login_slug'        => array( __( 'Move the login page to a private address', 'adc-security' ), 'custom_login_slug', 'custom_login_slug' ),
			'brute_force_protection'   => array( __( 'Turn on brute-force protection', 'adc-security' ), 'brute_force_protection', 'brute_force_protection' ),
			'disable_xmlrpc'           => array( __( 'Disable XML-RPC', 'adc-security' ), 'disable_xmlrpc', 'disable_xmlrpc' ),
			'disable_file_editor'      => array( __( 'Disable the built-in file editor', 'adc-security' ), 'disable_file_editor', 'disable_file_editor' ),
			'prevent_user_enumeration' => array( __( 'Hide usernames from the public', 'adc-security' ), 'prevent_user_enumeration', 'prevent_user_enumeration' ),
			'security_headers'         => array( __( 'Turn on security headers', 'adc-security' ), 'security_headers', 'security_headers' ),
			'hsts'                     => array( __( 'Force HTTPS in browsers (HSTS)', 'adc-security' ), 'security_headers', 'hsts' ),
			'captcha'                  => array( __( 'Add a captcha to the login form', 'adc-security' ), 'captcha_type', 'captcha_type' ),
			'htaccess_rules'           => array( __( 'Apply the server rules', 'adc-security' ), 'adc-htaccess-rules', 'htaccess_rules' ),
			'keys_rotated'             => array( __( 'Rotate the security keys once', 'adc-security' ), 'adc-security-keys', 'security_keys' ),
			'https'                    => array( __( 'Serve the site over HTTPS', 'adc-security' ), '', 'https' ),
			'no_default_admin'         => array( __( 'Replace the "admin" username', 'adc-security' ), '', 'alert_admin_username' ),
			'disable_pingbacks'        => array( __( 'Turn off pingbacks', 'adc-security' ), 'disable_pingbacks', 'disable_pingbacks' ),
			'admin_session_expiration' => array( __( 'Limit how long admins stay logged in', 'adc-security' ), 'admin_session_expiration_enabled', 'admin_session_expiration_enabled' ),
			'admins_2fa'               => array( __( 'Turn on 2FA for every administrator', 'adc-security' ), '', '2fa_setup' ),
			'integrity_clean'          => array( __( 'Review the file integrity findings', 'adc-security' ), 'adc-sec-system', 'file_integrity' ),
			'no_abandoned_plugins'     => array( __( 'Update or replace flagged plugins', 'adc-security' ), 'adc-sec-system', 'component_health' ),
			'php_patched'              => array( __( 'Ask your host to update PHP', 'adc-security' ), '', 'php_status' ),
			'woo_checkout_protection'  => array( __( 'Turn on checkout abuse protection', 'adc-security' ), 'woo_checkout_protection', 'woo_monitor_mode' ),
		);
	}

	/**
	 * One-line verdict for the score, written for the site owner.
	 *
	 * @param int $score 0-100.
	 * @return string
	 */
	private function score_headline( $score ) {
		switch ( ADC_Security_Score::grade_for_score( (int) $score ) ) {
			case 'A':
				return __( 'Your site is well protected.', 'adc-security' );
			case 'B':
				return __( 'Good protection, with a few gaps left.', 'adc-security' );
			case 'C':
				return __( 'Basic protection. The steps below close the biggest gaps.', 'adc-security' );
			case 'D':
				return __( 'Weak protection. Work through the steps below, highest impact first.', 'adc-security' );
			default:
				return __( 'Most protections are still off. Start with the first step; each one takes about a minute.', 'adc-security' );
		}
	}

	/**
	 * Security overview: score, verdict and the open checks as ordered steps,
	 * highest impact first.
	 *
	 * @param array $score Result of ADC_Security_Score::calculate().
	 */
	private function render_overview( array $score ) {
		$steps  = $this->check_steps();
		$open   = array();
		$passed = array();
		foreach ( $score['checks'] as $check ) {
			if ( $check['passed'] ) {
				$passed[] = $check;
			} else {
				$open[] = $check;
			}
		}
		usort(
			$open,
			static function ( $a, $b ) {
				return $b['weight'] - $a['weight'];
			}
		);

		$total        = count( $score['checks'] );
		$total_weight = 0;
		foreach ( $score['checks'] as $check ) {
			$total_weight += (int) $check['weight'];
		}
		$grade   = strtolower( $score['grade'] );
		$visible = 5;
		?>
		<section class="adc-overview" aria-labelledby="adc-overview-title">
			<div class="adc-overview-status">
				<h2 id="adc-overview-title" class="adc-overview-headline"><?php echo esc_html( $this->score_headline( (int) $score['score'] ) ); ?></h2>
				<p class="adc-score-value">
					<span class="adc-score-number adc-grade-<?php echo esc_attr( $grade ); ?>"><?php echo (int) $score['score']; ?></span>
					<span class="adc-score-max">/100</span>
					<span class="adc-grade-pill adc-grade-pill-<?php echo esc_attr( $grade ); ?>">
						<?php
						/* translators: %s: letter grade */
						printf( esc_html__( 'Grade %s', 'adc-security' ), esc_html( $score['grade'] ) );
						?>
					</span>
				</p>
				<svg class="adc-score-bar adc-grade-<?php echo esc_attr( $grade ); ?>" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true" focusable="false"><rect class="adc-score-bar-track" width="100" height="6" rx="1" /><rect class="adc-score-bar-fill" width="<?php echo (int) max( 1, $score['score'] ); ?>" height="6" rx="1" /></svg>
				<p class="adc-overview-count">
					<?php
					/* translators: 1: passed checks, 2: total checks */
					printf( esc_html__( '%1$d of %2$d protections in place', 'adc-security' ), count( $passed ), (int) $total );
					?>
				</p>
			</div>

			<div class="adc-overview-steps">
				<?php if ( empty( $open ) ) : ?>
					<p class="adc-steps-done">
						<span class="dashicons dashicons-yes-alt" aria-hidden="true"></span>
						<?php esc_html_e( 'Every check passes. Keep WordPress, plugins and themes updated to stay here.', 'adc-security' ); ?>
					</p>
				<?php else : ?>
					<h3 class="adc-steps-title"><?php esc_html_e( 'Next steps', 'adc-security' ); ?></h3>
					<ol class="adc-steps">
						<?php foreach ( array_slice( $open, 0, $visible ) as $check ) : ?>
							<?php $this->render_step( $check, $steps, $total_weight ); ?>
						<?php endforeach; ?>
					</ol>
					<?php if ( count( $open ) > $visible ) : ?>
						<details class="adc-steps-more">
							<summary>
								<?php
								$more = count( $open ) - $visible;
								/* translators: %d: number of further steps */
								printf( esc_html( _n( 'Show %d more step', 'Show %d more steps', $more, 'adc-security' ) ), (int) $more );
								?>
							</summary>
							<ol class="adc-steps" start="<?php echo (int) $visible + 1; ?>">
								<?php foreach ( array_slice( $open, $visible ) as $check ) : ?>
									<?php $this->render_step( $check, $steps, $total_weight ); ?>
								<?php endforeach; ?>
							</ol>
						</details>
					<?php endif; ?>
				<?php endif; ?>

				<?php if ( ! empty( $passed ) ) : ?>
					<details class="adc-steps-passed">
						<summary>
							<?php
							/* translators: %d: number of checks that pass */
							printf( esc_html( _n( '%d protection already in place', '%d protections already in place', count( $passed ), 'adc-security' ) ), count( $passed ) );
							?>
						</summary>
						<ul>
							<?php foreach ( $passed as $check ) : ?>
								<li>
									<span class="dashicons dashicons-yes" aria-hidden="true"></span>
									<?php echo esc_html( $check['label'] ); ?>
								</li>
							<?php endforeach; ?>
						</ul>
					</details>
				<?php endif; ?>
			</div>
		</section>
		<?php
	}

	/**
	 * One open check as a step: action, impact, Explain and Fix.
	 *
	 * @param array $check        Check from ADC_Security_Score::calculate().
	 * @param array $steps        Result of check_steps().
	 * @param int   $total_weight Sum of all check weights.
	 */
	private function render_step( array $check, array $steps, $total_weight = 0 ) {
		$step   = isset( $steps[ $check['id'] ] ) ? $steps[ $check['id'] ] : array( $check['label'], '', '' );
		$weight = (int) $check['weight'];
		$points = $total_weight > 0 ? (int) round( 100 * $weight / $total_weight ) : 0;
		if ( $weight >= 10 ) {
			$impact = __( 'High impact', 'adc-security' );
			$level  = 'high';
		} elseif ( $weight >= 6 ) {
			$impact = __( 'Medium impact', 'adc-security' );
			$level  = 'medium';
		} else {
			$impact = __( 'Low impact', 'adc-security' );
			$level  = 'low';
		}

		$url = '';
		if ( ! empty( $check['tab'] ) ) {
			$url = add_query_arg( array( 'page' => 'adc-security', 'tab' => $check['tab'] ), admin_url( 'admin.php' ) );
			if ( '' !== $step[1] ) {
				$url .= '#' . $step[1];
			}
		}
		?>
		<li class="adc-step adc-step-<?php echo esc_attr( $level ); ?>">
			<span class="adc-step-text">
				<span class="adc-step-label"><?php echo esc_html( $step[0] ); ?></span>
				<span class="adc-step-meta">
					<?php
					/* translators: 1: impact level, 2: share of 100 points */
					printf( esc_html__( '%1$s, +%2$d points', 'adc-security' ), esc_html( $impact ), (int) $points );
					?>
				</span>
			</span>
			<span class="adc-step-actions">
				<?php ADC_Security_Help::render_button( $step[2] ); ?>
				<?php if ( '' !== $url ) : ?>
					<a class="button adc-step-fix" href="<?php echo esc_url( $url ); ?>">
						<?php esc_html_e( 'Fix', 'adc-security' ); ?><span class="screen-reader-text">: <?php echo esc_html( $step[0] ); ?></span>
					</a>
				<?php endif; ?>
			</span>
		</li>
		<?php
	}

	/**
	 * Card 2: login & lockout activity.
	 */
	private function render_login_card() {
		$locked_ips = get_option( 'adc_locked_ips', array() );
		$locked_ips = array_filter(
			$locked_ips,
			static function ( $expiry ) {
				return $expiry > time();
			}
		);

		$stats = class_exists( 'ADC_Security_Stats' ) ? ADC_Security_Stats::get_login_stats() : array();
		?>
		<div class="postbox adc-dashboard-card">
			<h2 class="hndle"><span><?php esc_html_e( 'Login & Lockout', 'adc-security' ); ?></span></h2>
			<div class="inside">
				<p>
					<strong><?php echo (int) count( $locked_ips ); ?></strong>
					<?php esc_html_e( 'IP address(es) currently blocked.', 'adc-security' ); ?>
				</p>
				<?php if ( ! empty( $stats ) ) : ?>
					<p class="description">
						<?php
						printf(
							/* translators: 1: failed logins in 24h, 2: in 7 days, 3: in 30 days */
							esc_html__( 'Failed logins: %1$d (24h) / %2$d (7d) / %3$d (30d)', 'adc-security' ),
							(int) $stats['attempts_24h'],
							(int) $stats['attempts_7d'],
							(int) $stats['attempts_30d']
						);
						?>
					</p>
					<?php if ( ! empty( $stats['sparkline'] ) && max( $stats['sparkline'] ) > 0 ) : ?>
						<?php echo $this->render_sparkline( $stats['sparkline'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built internally from esc_attr()'d numbers. ?>
					<?php elseif ( 0 === (int) $stats['attempts_30d'] ) : ?>
						<p class="adc-quiet-state"><?php esc_html_e( 'No failed logins in the last 30 days.', 'adc-security' ); ?></p>
					<?php endif; ?>
					<?php if ( ! empty( $stats['top_ips'] ) ) : ?>
						<h3 class="adc-card-subhead"><?php esc_html_e( 'Top attacking IPs (30d)', 'adc-security' ); ?></h3>
						<ul class="adc-dashboard-list">
							<?php foreach ( $stats['top_ips'] as $row ) : ?>
								<li><code><?php echo esc_html( $row['value'] ); ?></code> &mdash; <?php echo (int) $row['total']; ?></li>
							<?php endforeach; ?>
						</ul>
					<?php endif; ?>
				<?php endif; ?>
				<p class="description">
					<a href="<?php echo esc_url( add_query_arg( array( 'page' => 'adc-security', 'tab' => 'login' ), admin_url( 'admin.php' ) ) ); ?>"><?php esc_html_e( 'Manage Login Security settings', 'adc-security' ); ?></a>
				</p>
			</div>
		</div>
		<?php
	}

	/**
	 * Build an inline, CSP-safe SVG sparkline from a day => count series.
	 *
	 * @param array $series Associative array of 'Y-m-d' => int count, oldest first.
	 * @return string SVG markup.
	 */
	private function render_sparkline( array $series ) {
		$values = array_values( $series );
		$max    = max( 1, max( $values ) );
		$width  = 260;
		$height = 40;
		$step   = count( $values ) > 1 ? $width / ( count( $values ) - 1 ) : $width;

		$points = array();
		foreach ( $values as $i => $value ) {
			$x        = round( $i * $step, 1 );
			$y        = round( $height - ( $value / $max * $height ), 1 );
			$points[] = $x . ',' . $y;
		}

		return sprintf(
			'<svg class="adc-sparkline" viewBox="0 0 %1$d %2$d" width="%1$d" height="%2$d" role="img" aria-label="%3$s"><polyline fill="none" stroke="currentColor" stroke-width="1.5" points="%4$s" /></svg>',
			(int) $width,
			(int) $height,
			esc_attr__( 'Failed logins over the last 30 days', 'adc-security' ),
			esc_attr( implode( ' ', $points ) )
		);
	}

	/**
	 * WooCommerce abuse-prevention activity (only rendered when WooCommerce is active).
	 */
	private function render_woo_card() {
		$stats = class_exists( 'ADC_Security_Stats' ) ? ADC_Security_Stats::get_woo_stats() : array();
		$options = get_option( ADC_Security_Settings::OPTION_NAME, array() );
		$monitor = ! empty( $options['woo_monitor_mode'] );
		?>
		<div class="postbox adc-dashboard-card">
			<h2 class="hndle"><span><?php esc_html_e( 'WooCommerce', 'adc-security' ); ?></span></h2>
			<div class="inside">
				<?php if ( $monitor ) : ?>
					<p class="description"><?php esc_html_e( 'Monitor Mode is on: violations are logged, orders are not blocked.', 'adc-security' ); ?></p>
				<?php endif; ?>
				<?php if ( ! empty( $stats ) ) : ?>
					<p>
						<strong><?php echo (int) $stats['flagged_7d']; ?></strong>
						<?php esc_html_e( 'flagged in 7 days', 'adc-security' ); ?>
						/
						<strong><?php echo (int) $stats['flagged_30d']; ?></strong>
						<?php esc_html_e( 'in 30 days.', 'adc-security' ); ?>
					</p>
					<p>
						<strong><?php echo (int) $stats['blocked_7d']; ?></strong>
						<?php esc_html_e( 'blocked in 7 days', 'adc-security' ); ?>
						/
						<strong><?php echo (int) $stats['blocked_30d']; ?></strong>
						<?php esc_html_e( 'in 30 days.', 'adc-security' ); ?>
					</p>
				<?php endif; ?>
				<p class="description">
					<a href="<?php echo esc_url( add_query_arg( array( 'page' => 'adc-security', 'tab' => 'woocommerce' ), admin_url( 'admin.php' ) ) ); ?>"><?php esc_html_e( 'Manage WooCommerce settings', 'adc-security' ); ?></a>
					|
					<a href="<?php echo esc_url( add_query_arg( array( 'page' => 'adc-security', 'tab' => 'activity' ), admin_url( 'admin.php' ) ) ); ?>"><?php esc_html_e( 'Activity log', 'adc-security' ); ?></a>
				</p>
			</div>
		</div>
		<?php
	}

	/**
	 * Count findings in an integrity scan result.
	 *
	 * @param array $result Integrity result.
	 * @return int
	 */
	private function integrity_issue_count( $result ) {
		if ( is_array( $result ) && class_exists( 'ADC_Security_Integrity' ) && method_exists( 'ADC_Security_Integrity', 'count_findings' ) ) {
			return (int) ADC_Security_Integrity::count_findings( $result );
		}
		$count  = 0;
		$result = is_array( $result ) ? $result : array();
		foreach ( array( 'core_findings', 'plugin_theme_findings', 'upload_findings' ) as $key ) {
			if ( isset( $result[ $key ] ) && is_array( $result[ $key ] ) ) {
				$count += count( $result[ $key ] );
			}
		}
		return $count;
	}

	/**
	 * Count administrators who do not have 2FA enabled.
	 *
	 * @return int
	 */
	private function count_admins_without_2fa() {
		if ( ! class_exists( 'ADC_Security_2fa' ) ) {
			return 0;
		}

		$without = 0;
		foreach ( get_users( array( 'role' => 'administrator', 'fields' => array( 'ID' ) ) ) as $user ) {
			if ( ! ADC_Security_2fa::instance()->is_enabled( $user->ID ) ) {
				++$without;
			}
		}
		return $without;
	}

	/**
	 * Card 3: users & sessions.
	 *
	 * @param bool $has_default_admin  Whether an "admin" username with manage_options exists.
	 * @param int  $admins_without_2fa Number of administrators without 2FA enabled.
	 */
	private function render_users_card( $has_default_admin, $admins_without_2fa = 0 ) {
		$admin_count     = 0;
		$active_sessions = 0;

		foreach ( get_users( array( 'role' => 'administrator', 'fields' => array( 'ID' ) ) ) as $user ) {
			++$admin_count;

			$tokens = get_user_meta( $user->ID, 'session_tokens', true );
			if ( is_array( $tokens ) ) {
				$active_sessions += count( $tokens );
			}
		}
		?>
		<div class="postbox adc-dashboard-card">
			<h2 class="hndle"><span><?php esc_html_e( 'Users & Sessions', 'adc-security' ); ?></span></h2>
			<div class="inside">
				<p><strong><?php echo (int) $admin_count; ?></strong> <?php esc_html_e( 'administrator account(s).', 'adc-security' ); ?></p>
				<p><strong><?php echo (int) $active_sessions; ?></strong> <?php esc_html_e( 'active admin session(s) right now.', 'adc-security' ); ?></p>
				<?php if ( $admins_without_2fa > 0 ) : ?>
					<p class="adc-dashboard-warning">
						<span class="dashicons dashicons-warning"></span>
						<?php
						printf(
							/* translators: %d: number of administrators without 2FA */
							esc_html( _n( '%d administrator without 2FA enabled.', '%d administrators without 2FA enabled.', $admins_without_2fa, 'adc-security' ) ),
							(int) $admins_without_2fa
						);
						?>
					</p>
				<?php endif; ?>
				<?php if ( $has_default_admin ) : ?>
					<p class="adc-dashboard-warning">
						<span class="dashicons dashicons-warning"></span>
						<?php esc_html_e( 'A default "admin" username exists with administrator rights.', 'adc-security' ); ?>
					</p>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}

	/**
	 * Card 4: system & integrity.
	 *
	 * @param array $htaccess_status Result of ADC_Security_Htaccess::get_status().
	 * @param array $keys_status     Result of ADC_Security_Keys::get_status().
	 */
	private function render_system_card( array $htaccess_status, array $keys_status ) {
		$logs        = array_slice( ADC_Security_Logger::get_logs(), 0, 20 );
		$php         = ADC_Security_Php_Status::assess( PHP_VERSION );
		$scan_notice = isset( $_GET['adc_scan_notice'] ) && is_string( $_GET['adc_scan_notice'] ) ? sanitize_key( wp_unslash( $_GET['adc_scan_notice'] ) ) : '';
		?>
		<div class="postbox adc-dashboard-card" id="adc-sec-system">
			<h2 class="hndle"><span><?php esc_html_e( 'System & Integrity', 'adc-security' ); ?></span></h2>
			<div class="inside">
				<?php if ( 'integrity' === $scan_notice ) : ?>
					<div class="notice notice-success inline"><p><?php esc_html_e( 'File integrity scan requested. It runs in the background and can take about half an hour; you can leave this page.', 'adc-security' ); ?></p></div>
				<?php elseif ( 'components' === $scan_notice ) : ?>
					<div class="notice notice-success inline"><p><?php esc_html_e( 'Component health scan requested. It runs in the background; reload this page in a moment to see updated results.', 'adc-security' ); ?></p></div>
				<?php endif; ?>
				<ul class="adc-dashboard-list">
					<li><?php esc_html_e( 'WordPress', 'adc-security' ); ?>: <strong><?php echo esc_html( get_bloginfo( 'version' ) ); ?></strong></li>
					<li><?php esc_html_e( 'PHP', 'adc-security' ); ?>: <strong><?php echo esc_html( phpversion() ); ?></strong>
						<?php if ( ADC_Security_Php_Status::needs_upgrade( PHP_VERSION ) ) : ?>
							<span class="adc-dashboard-warning adc-dashboard-note">
								<?php
								echo esc_html(
									ADC_Security_Php_Status::STATE_EOL === $php['state']
										? __( 'End of life: this PHP branch no longer gets security fixes. Ask your host for PHP 8.3 or newer.', 'adc-security' )
										: sprintf( /* translators: 1: CVE ids, 2: fixed PHP version */ __( 'Affected by %1$s (remote code execution). Ask your host for PHP %2$s or newer. Hosts that backport fixes keep the old number, so confirm with them.', 'adc-security' ), ADC_Security_Php_Status::CVES, $php['fixed'] )
								);
								?>
							</span>
							<?php ADC_Security_Help::render_button( 'php_status' ); ?>
						<?php elseif ( ADC_Security_Php_Status::STATE_OUTDATED === $php['state'] ) : ?>
							<span class="description adc-dashboard-note">
								<?php
								/* translators: %s: PHP version */
								echo esc_html( sprintf( __( 'A newer security release exists: %s. Hosts that backport fixes keep the old number, so confirm with them.', 'adc-security' ), $php['latest'] ) );
								?>
							</span>
						<?php endif; ?>
					</li>
					<?php
					$command_functions = ADC_Security_Php_Status::enabled_command_functions( (string) ini_get( 'disable_functions' ) );
					$url_include       = ADC_Security_Php_Status::ini_is_on( ini_get( 'allow_url_include' ) );
					?>
					<?php if ( $command_functions ) : ?>
						<li>
							<?php esc_html_e( 'PHP command functions enabled', 'adc-security' ); ?>:
							<strong><?php echo esc_html( implode( ', ', $command_functions ) ); ?></strong>
							<span class="adc-dashboard-warning"><?php esc_html_e( 'If an attacker runs PHP code, these give control of the server. Ask your host to add them to disable_functions unless a plugin needs them.', 'adc-security' ); ?></span>
						</li>
					<?php endif; ?>
					<?php if ( $url_include ) : ?>
						<li>
							<?php esc_html_e( 'allow_url_include', 'adc-security' ); ?>: <strong><?php esc_html_e( 'On', 'adc-security' ); ?></strong>
							<span class="adc-dashboard-warning"><?php esc_html_e( 'Lets include() load remote code. Ask your host to turn it off.', 'adc-security' ); ?></span>
						</li>
					<?php endif; ?>
					<li><?php esc_html_e( 'HTTPS', 'adc-security' ); ?>: <strong><?php echo is_ssl() ? esc_html__( 'Yes', 'adc-security' ) : esc_html__( 'No', 'adc-security' ); ?></strong></li>
					<li>
						<?php esc_html_e( 'Server rules', 'adc-security' ); ?>:
						<strong><?php echo ! empty( $htaccess_status['managed'] ) ? esc_html__( 'Applied', 'adc-security' ) : esc_html__( 'Not applied', 'adc-security' ); ?></strong>
						<?php if ( ! empty( $htaccess_status['drift'] ) ) : ?>
							<span class="adc-dashboard-warning"><?php esc_html_e( '(changed outside ADC Security)', 'adc-security' ); ?></span>
						<?php endif; ?>
					</li>
					<li>
						<?php esc_html_e( 'Security keys backup', 'adc-security' ); ?>:
						<strong><?php echo ! empty( $keys_status['has_backup'] ) ? esc_html( $keys_status['backed_up_at'] ) : esc_html__( 'None', 'adc-security' ); ?></strong>
					</li>
					<?php if ( class_exists( 'ADC_Security_Integrity' ) ) : ?>
						<?php $integrity = ADC_Security_Integrity::get_last_result(); ?>
						<?php $integrity = is_array( $integrity ) ? $integrity : array(); ?>
						<?php $issue_count = $this->integrity_issue_count( $integrity ); ?>
						<?php
						if ( method_exists( 'ADC_Security_Integrity', 'get_progress' ) ) {
							$scan_state = ADC_Security_Integrity::get_progress();
						} elseif ( method_exists( 'ADC_Security_Integrity', 'get_scan_state' ) ) {
							$scan_state = ADC_Security_Integrity::get_scan_state();
						} else {
							$scan_state = array();
						}
						$scan_running       = is_array( $scan_state ) && isset( $scan_state['status'] ) && 'running' === $scan_state['status'];
						$scan_started_at    = $scan_running && ! empty( $scan_state['started_at'] ) ? (int) $scan_state['started_at'] : 0;
						$running_wp_version = (string) get_bloginfo( 'version' );
						$scanned_wp_version = isset( $integrity['core_version'] ) && is_string( $integrity['core_version'] ) ? $integrity['core_version'] : '';
						?>
						<?php $integrity_findings = array(); ?>
						<?php foreach ( array( 'core_findings', 'plugin_theme_findings', 'upload_findings' ) as $findings_key ) : ?>
							<?php if ( isset( $integrity[ $findings_key ] ) && is_array( $integrity[ $findings_key ] ) ) : ?>
								<?php $integrity_findings = array_merge( $integrity_findings, $integrity[ $findings_key ] ); ?>
							<?php endif; ?>
						<?php endforeach; ?>
						<li>
							<?php esc_html_e( 'File integrity scan', 'adc-security' ); ?>:
							<?php if ( $scan_running ) : ?>
								<strong><?php esc_html_e( 'Scan running', 'adc-security' ); ?></strong>
							<?php elseif ( empty( $integrity['completed_at'] ) ) : ?>
								<strong><?php esc_html_e( 'Not run yet', 'adc-security' ); ?></strong>
							<?php endif; ?>
							<?php if ( ! empty( $integrity['completed_at'] ) ) : ?>
								<strong class="<?php echo $issue_count > 0 ? 'adc-dashboard-warning' : ''; ?>">
									<?php
									echo 0 === $issue_count
										? esc_html__( 'Clean', 'adc-security' )
										/* translators: %d: number of integrity issues found */
										: esc_html( sprintf( _n( '%d issue found', '%d issues found', $issue_count, 'adc-security' ), $issue_count ) );
									?>
								</strong>
								<span class="description">(<?php echo esc_html( human_time_diff( $integrity['completed_at'] ) ); ?> <?php esc_html_e( 'ago', 'adc-security' ); ?>)</span>
							<?php endif; ?>
							<?php if ( ! $scan_running && method_exists( 'ADC_Security_Integrity', 'request_scan' ) ) : ?>
								<?php $this->render_scan_now_form( 'integrity', __( 'file integrity scan', 'adc-security' ) ); ?>
							<?php endif; ?>
							<?php ADC_Security_Help::render_button( 'file_integrity' ); ?>
							<?php if ( $scan_running ) : ?>
								<span class="description adc-dashboard-note">
									<?php
									if ( $scan_started_at > 0 ) {
										/* translators: %s: human-readable elapsed time since the scan started */
										printf(
											esc_html__( 'Scan in progress, started %s ago. It runs in the background and can take about half an hour; you can leave this page.', 'adc-security' ),
											esc_html( human_time_diff( $scan_started_at ) )
										);
									} else {
										esc_html_e( 'Scan in progress. It runs in the background and can take about half an hour; you can leave this page.', 'adc-security' );
									}
									$scan_stages = array(
										'core'       => __( 'Now checking: WordPress files.', 'adc-security' ),
										'core_added' => __( 'Now checking: files added to WordPress folders.', 'adc-security' ),
										'plugins'    => __( 'Now checking: plugins.', 'adc-security' ),
										'uploads'    => __( 'Now checking: uploads.', 'adc-security' ),
									);
									if ( isset( $scan_state['stage'], $scan_stages[ $scan_state['stage'] ] ) ) {
										echo ' ' . esc_html( $scan_stages[ $scan_state['stage'] ] );
									}
									?>
								</span>
							<?php endif; ?>
							<?php if ( ! empty( $integrity['completed_at'] ) && '' !== $scanned_wp_version && $scanned_wp_version !== $running_wp_version ) : ?>
								<span class="adc-dashboard-warning adc-dashboard-note">
									<?php
									/* translators: %s: WordPress version of the previous scan */
									printf( esc_html__( 'This result is from WordPress %s; a new scan is due.', 'adc-security' ), esc_html( $scanned_wp_version ) );
									?>
								</span>
							<?php endif; ?>
							<?php if ( ! empty( $integrity['completed_at'] ) && isset( $integrity['core_checked'] ) && false === $integrity['core_checked'] ) : ?>
								<span class="adc-dashboard-warning adc-dashboard-note"><?php esc_html_e( 'The last scan could not check core files.', 'adc-security' ); ?></span>
							<?php endif; ?>
							<?php if ( ! empty( $integrity['incomplete'] ) ) : ?>
								<span class="adc-dashboard-warning adc-dashboard-note"><?php esc_html_e( 'The last scan stopped repeatedly on some files and skipped them, so this result is not complete.', 'adc-security' ); ?></span>
							<?php endif; ?>
							<?php if ( ! isset( $integrity['themes_checked'] ) || false === $integrity['themes_checked'] ) : ?>
								<span class="description adc-dashboard-note"><?php esc_html_e( 'Themes are not checked.', 'adc-security' ); ?></span>
							<?php endif; ?>
							<?php if ( ! empty( $integrity_findings ) ) : ?>
								<details class="adc-integrity-findings">
									<summary>
										<?php
										/* translators: %d: number of integrity findings */
										printf( esc_html( _n( 'Show %d finding', 'Show %d findings', $issue_count, 'adc-security' ) ), (int) $issue_count );
										?>
									</summary>
									<ul class="adc-dashboard-sublist">
										<?php foreach ( array_slice( $integrity_findings, 0, 20 ) as $finding ) : ?>
											<li>
												<code><?php echo esc_html( isset( $finding['path'] ) ? $finding['path'] : '' ); ?></code>
												&mdash; <?php echo esc_html( isset( $finding['reason'] ) ? $finding['reason'] : ( isset( $finding['pattern'] ) ? $finding['pattern'] : '' ) ); ?>
											</li>
										<?php endforeach; ?>
										<?php if ( $issue_count > 20 ) : ?>
											<li>
												<?php
												/* translators: %d: number of additional findings not shown */
												printf( esc_html__( 'and %d more.', 'adc-security' ), (int) $issue_count - 20 );
												?>
											</li>
										<?php endif; ?>
									</ul>
								</details>
							<?php endif; ?>
						</li>
					<?php endif; ?>
					<?php if ( class_exists( 'ADC_Security_Vulnerabilities' ) ) : ?>
						<?php $vulns = ADC_Security_Vulnerabilities::get_last_result(); ?>
						<?php $vulns = is_array( $vulns ) ? $vulns : array(); ?>
						<?php $vuln_findings = isset( $vulns['findings'] ) && is_array( $vulns['findings'] ) ? $vulns['findings'] : array(); ?>
						<li>
							<?php esc_html_e( 'Component health scan', 'adc-security' ); ?>:
							<?php if ( empty( $vulns['scanned_at'] ) ) : ?>
								<strong><?php esc_html_e( 'Not run yet', 'adc-security' ); ?></strong>
							<?php else : ?>
								<strong class="<?php echo ! empty( $vuln_findings ) ? 'adc-dashboard-warning' : ''; ?>">
									<?php
									echo empty( $vuln_findings )
										? esc_html__( 'No issues found', 'adc-security' )
										/* translators: %d: number of flagged components */
										: esc_html( sprintf( _n( '%d component flagged', '%d components flagged', count( $vuln_findings ), 'adc-security' ), count( $vuln_findings ) ) );
									?>
								</strong>
								<span class="description">(<?php echo esc_html( human_time_diff( $vulns['scanned_at'] ) ); ?> <?php esc_html_e( 'ago', 'adc-security' ); ?>)</span>
							<?php endif; ?>
							<?php if ( method_exists( 'ADC_Security_Vulnerabilities', 'request_scan' ) ) : ?>
								<?php $this->render_scan_now_form( 'components', __( 'component health scan', 'adc-security' ) ); ?>
							<?php endif; ?>
							<?php ADC_Security_Help::render_button( 'component_health' ); ?>
							<?php if ( ! empty( $vulns['scanned_at'] ) && ! empty( $vuln_findings ) ) : ?>
								<ul class="adc-dashboard-sublist">
									<?php foreach ( array_slice( $vuln_findings, 0, 10 ) as $finding ) : ?>
										<?php
										$issue  = isset( $finding['issue'] ) ? (string) $finding['issue'] : '';
										$detail = isset( $finding['detail'] ) ? (string) $finding['detail'] : '';
										if ( '' === $detail && 'closed' === $issue ) {
											$detail = __( 'Closed on WordPress.org; no updates or security fixes are available.', 'adc-security' );
										}
										$meta_tags = array();
										if ( isset( $finding['type'] ) && 'theme' === $finding['type'] ) {
											$meta_tags[] = __( 'theme', 'adc-security' );
										}
										if ( isset( $finding['active'] ) && ! $finding['active'] ) {
											$meta_tags[] = __( 'inactive', 'adc-security' );
										}
										?>
										<li>
											<strong><?php echo esc_html( isset( $finding['component'] ) ? $finding['component'] : ( isset( $finding['plugin'] ) ? $finding['plugin'] : '' ) ); ?></strong>
											<?php if ( ! empty( $meta_tags ) ) : ?>
												<span class="description">(<?php echo esc_html( implode( ', ', $meta_tags ) ); ?>)</span>
											<?php endif; ?>
											<?php echo esc_html( $detail ); ?>
										</li>
									<?php endforeach; ?>
									<?php if ( count( $vuln_findings ) > 10 ) : ?>
										<li>
											<?php
											/* translators: %d: number of additional findings not shown */
											printf( esc_html__( 'and %d more.', 'adc-security' ), count( $vuln_findings ) - 10 );
											?>
										</li>
									<?php endif; ?>
								</ul>
							<?php endif; ?>
						</li>
					<?php endif; ?>
				</ul>
				<?php $this->render_cron_health_notice(); ?>
				<h3 class="adc-card-subhead"><?php esc_html_e( 'Recent errors and warnings', 'adc-security' ); ?></h3>
				<?php if ( empty( $logs ) ) : ?>
					<p class="adc-quiet-state"><?php esc_html_e( 'Nothing to report.', 'adc-security' ); ?></p>
				<?php else : ?>
					<ul class="adc-dashboard-list adc-log-list">
						<?php foreach ( $this->group_logs( $logs ) as $log ) : ?>
							<li>
								<span class="adc-log-level adc-log-level-<?php echo esc_attr( strtolower( $log['level'] ) ); ?>"><?php echo esc_html( ucfirst( strtolower( $log['level'] ) ) ); ?></span>
								<span class="adc-log-message">
									<?php echo esc_html( $log['message'] ); ?>
									<?php if ( $log['count'] > 1 ) : ?>
										<span class="adc-log-count">
											<?php
											/* translators: %d: how many times the same message was logged */
											printf( esc_html__( '%d times', 'adc-security' ), (int) $log['count'] );
											?>
										</span>
									<?php endif; ?>
									<?php if ( false !== stripos( $log['message'], 'email' ) ) : ?>
										<span class="adc-log-hint"><?php esc_html_e( 'Your site cannot send email. An SMTP plugin usually fixes this.', 'adc-security' ); ?></span>
									<?php endif; ?>
								</span>
								<time class="adc-log-time"><?php echo esc_html( $log['timestamp'] ); ?></time>
							</li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>
			</div>
		</div>
		<?php
	}

	/**
	 * Render an inline "Scan now" admin-post form for a background scan.
	 *
	 * @param string $scan  Scan identifier ('integrity' or 'components').
	 * @param string $label Accessible label describing the scan.
	 */
	private function render_scan_now_form( $scan, $label ) {
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="adc-inline adc-scan-form">
			<input type="hidden" name="action" value="adc_security_scan_now">
			<input type="hidden" name="scan" value="<?php echo esc_attr( $scan ); ?>">
			<?php wp_nonce_field( 'adc_security_scan_now', 'adc_security_scan_nonce' ); ?>
			<button type="submit" class="button button-small button-secondary">
				<?php esc_html_e( 'Scan now', 'adc-security' ); ?><span class="screen-reader-text">: <?php echo esc_html( $label ); ?></span>
			</button>
		</form>
		<?php
	}

	/**
	 * Collapse repeated log messages into one row (newest timestamp kept),
	 * so five identical errors read as one problem.
	 *
	 * @param array $logs Log rows, newest first.
	 * @return array Up to 5 rows, each with an added 'count'.
	 */
	private function group_logs( array $logs ) {
		$grouped = array();
		foreach ( $logs as $log ) {
			$key = $log['level'] . '|' . $log['message'];
			if ( isset( $grouped[ $key ] ) ) {
				++$grouped[ $key ]['count'];
				continue;
			}
			$log['count']    = 1;
			$grouped[ $key ] = $log;
		}
		return array_slice( array_values( $grouped ), 0, 5 );
	}

	/**
	 * Warn when a background scan/cron appears stuck (WP-Cron never fires,
	 * or fires far less often than expected — common on low-traffic or
	 * misconfigured sites).
	 */
	private function render_cron_health_notice() {
		if ( ! class_exists( 'ADC_Security_Cron_Health' ) || ! ADC_Security_Cron_Health::any_overdue() ) {
			return;
		}

		$labels = array(
			'adc_security_prune_events'   => __( 'audit-log cleanup', 'adc-security' ),
			'adc_security_integrity_scan' => __( 'file integrity scan', 'adc-security' ),
			'adc_security_vuln_scan'      => __( 'plugin health scan', 'adc-security' ),
		);

		$overdue_labels = array();
		foreach ( ADC_Security_Cron_Health::get_status() as $hook => $hook_status ) {
			if ( $hook_status['overdue'] ) {
				$overdue_labels[] = isset( $labels[ $hook ] ) ? $labels[ $hook ] : $hook;
			}
		}

		if ( empty( $overdue_labels ) ) {
			return;
		}
		?>
		<p class="adc-dashboard-warning">
			<span class="dashicons dashicons-warning"></span>
			<?php
			printf(
				/* translators: %s: comma-separated list of scan names */
				esc_html__( 'WP-Cron looks stuck: %s haven\'t run on schedule. If this site has real traffic, check whether wp-cron.php is being blocked or DISABLE_WP_CRON is set without a real system cron replacing it.', 'adc-security' ),
				esc_html( implode( ', ', $overdue_labels ) )
			);
			?>
		</p>
		<?php
	}
}
