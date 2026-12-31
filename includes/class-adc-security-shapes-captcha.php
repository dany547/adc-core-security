<?php
/**
 * ADC Security Shapes Captcha Class
 *
 * WordPress glue for the self-hosted shape puzzle: hooks, widget markup,
 * assets, the admin-ajax challenge endpoint, transients, rate limits,
 * the text-question fallback and submission checks.
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Shapes_Captcha {

	const TRANSIENT_PREFIX   = 'adc_shapes_';
	const AJAX_ACTION        = 'adc_shapes_challenge';
	const NONCE_ACTION       = 'adc_shapes_challenge';
	const GRACE_SECONDS      = 5;
	const MAX_ANSWER_BYTES   = 24576;
	const FALLBACK_QUERY_ARG = 'adc_shapes';

	const DEFAULTS = array(
		'shapes_ttl'              => 40,
		'shapes_idle_cycles'      => 3,
		'shapes_rate_per_min'     => 10,
		'shapes_fallback_enabled' => 0,
		'shapes_fallback_rate'    => 5,
	);

	const RANGES = array(
		'shapes_ttl'           => array( 20, 120 ),
		'shapes_idle_cycles'   => array( 1, 10 ),
		'shapes_rate_per_min'  => array( 3, 60 ),
		'shapes_fallback_rate' => array( 1, 20 ),
	);

	// Failed answers per IP: 5 in a burst, then one more per 120 s. An empty bucket blocks new puzzles.
	const FAIL_BUCKET   = array( 5, 120 );
	const BLOCK_SECONDS = 120;

	/**
	 * Plugin options.
	 *
	 * @var array
	 */
	private $options;

	/**
	 * Math captcha helper (text-question fallback).
	 *
	 * @var ADC_Security_Captcha
	 */
	private $captcha;

	/**
	 * Constructor.
	 *
	 * @param array                $options Plugin options.
	 * @param ADC_Security_Captcha $captcha Captcha helper for the math fallback.
	 */
	public function __construct( array $options, ADC_Security_Captcha $captcha ) {
		$this->options = $options;
		$this->captcha = $captcha;
	}

	/**
	 * Register hooks.
	 */
	public function register() {
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'login_form', array( $this, 'render_login' ) );
		add_action( 'woocommerce_login_form', array( $this, 'render_login' ) );
		add_action( 'lostpassword_form', array( $this, 'render_lostpassword' ) );
		add_action( 'woocommerce_lostpassword_form', array( $this, 'render_lostpassword' ) );
		add_filter( 'authenticate', array( $this, 'validate_login' ), 20, 3 );
		add_action( 'lostpassword_post', array( $this, 'validate_lostpassword' ), 10, 1 );
		add_action( 'wp_ajax_' . self::AJAX_ACTION, array( $this, 'handle_ajax' ) );
		add_action( 'wp_ajax_nopriv_' . self::AJAX_ACTION, array( $this, 'handle_ajax' ) );
	}

	/**
	 * Read one setting, with default and clamp applied.
	 *
	 * @param array  $options Plugin options.
	 * @param string $key     Setting key.
	 * @return int
	 */
	public static function setting( array $options, $key ) {
		$default = isset( self::DEFAULTS[ $key ] ) ? self::DEFAULTS[ $key ] : 0;
		$value   = isset( $options[ $key ] ) ? (int) $options[ $key ] : (int) $default;

		if ( 'shapes_fallback_enabled' === $key ) {
			return $value ? 1 : 0;
		}
		if ( isset( self::RANGES[ $key ] ) ) {
			return max( self::RANGES[ $key ][0], min( self::RANGES[ $key ][1], $value ) );
		}
		return $value;
	}

	// -------------------------------------------------------------------------
	// Rendering and assets
	// -------------------------------------------------------------------------

	/**
	 * Login form widget.
	 */
	public function render_login() {
		$this->render_widget( 'login' );
	}

	/**
	 * Lost-password form widget.
	 */
	public function render_lostpassword() {
		$this->render_widget( 'lostpassword' );
	}

	/**
	 * Render the widget, or the math fallback when requested without JavaScript.
	 *
	 * @param string $ctx Form context: login|lostpassword.
	 */
	private function render_widget( $ctx ) {
		if ( $this->fallback_requested() ) {
			$this->captcha->render_math_captcha();
			return;
		}

		$this->enqueue_assets();

		$suffix = esc_attr( $ctx );

		echo '<div class="adc-shapes" data-adc-shapes data-ctx="' . $suffix . '">' . "\n";
		echo '  <p class="adc-shapes__label" id="adc-shapes-label-' . $suffix . '">' . esc_html__( 'Security check: rebuild the shape', 'adc-security' ) . '</p>' . "\n";
		echo '  <div class="adc-shapes__stage">' . "\n";
		echo '    <canvas class="adc-shapes__canvas" aria-labelledby="adc-shapes-label-' . $suffix . '" aria-describedby="adc-shapes-help-' . $suffix . '"></canvas>' . "\n";
		echo '    <div class="adc-shapes__overlay" hidden></div>' . "\n";
		echo '  </div>' . "\n";
		echo '  <div class="adc-shapes__timer" aria-hidden="true"><span class="adc-shapes__timer-fill"></span></div>' . "\n";
		echo '  <div class="adc-shapes__keys" role="group" aria-label="' . esc_attr__( 'Pieces', 'adc-security' ) . '"></div>' . "\n";
		echo '  <p class="adc-shapes__status" role="status" aria-live="polite"></p>' . "\n";
		echo '  <p class="adc-shapes__help" id="adc-shapes-help-' . $suffix . '">' . esc_html__( 'Drag each solid line onto the dotted outline, where it fits. With a keyboard: Tab picks a line, arrow keys move it between spots, Enter places it, Escape puts it back.', 'adc-security' ) . '</p>' . "\n";
		echo '  <p class="adc-shapes__actions">' . "\n";
		echo '    <button type="button" class="button-link adc-shapes__new">' . esc_html__( 'New puzzle', 'adc-security' ) . '</button>' . "\n";
		if ( $this->fallback_enabled() ) {
			echo '    <button type="button" class="button-link adc-shapes__fallback">' . esc_html__( "I can't solve this visually", 'adc-security' ) . '</button>' . "\n";
		}
		echo '  </p>' . "\n";
		echo '  <input type="hidden" name="adc_shapes_token" value="" />' . "\n";
		echo '  <input type="hidden" name="adc_shapes_answer" value="" />' . "\n";
		echo '  <noscript>';
		if ( $this->fallback_enabled() ) {
			echo '<p><a href="' . esc_url( add_query_arg( self::FALLBACK_QUERY_ARG, 'fallback' ) ) . '">' . esc_html__( 'Use a text question instead', 'adc-security' ) . '</a></p>';
		} else {
			echo '<p>' . esc_html__( 'JavaScript is required for the security check on this form.', 'adc-security' ) . '</p>';
		}
		echo '</noscript>' . "\n";
		echo '</div>' . "\n";
	}

	/**
	 * Register (if needed) and enqueue the widget assets. Idempotent.
	 */
	public function enqueue_assets() {
		if ( ! wp_script_is( 'adc-shapes-captcha', 'registered' ) ) {
			wp_register_style( 'adc-shapes-captcha', ADC_SECURITY_URL . 'assets/css/adc-shapes-captcha.css', array(), ADC_SECURITY_VERSION );
			wp_register_script( 'adc-shapes-captcha', ADC_SECURITY_URL . 'assets/js/adc-shapes-captcha.js', array(), ADC_SECURITY_VERSION, array( 'in_footer' => true, 'strategy' => 'defer' ) );
			wp_localize_script( 'adc-shapes-captcha', 'adcShapesConfig', $this->client_config() );
		}
		wp_enqueue_style( 'adc-shapes-captcha' );
		wp_enqueue_script( 'adc-shapes-captcha' );
	}

	/**
	 * Client configuration passed to the script.
	 *
	 * @return array
	 */
	private function client_config() {
		return array(
			'ajaxUrl'     => admin_url( 'admin-ajax.php' ),
			'action'      => self::AJAX_ACTION,
			'nonce'       => wp_create_nonce( self::NONCE_ACTION ),
			'ttl'         => self::setting( $this->options, 'shapes_ttl' ),
			'idleCycles'  => self::setting( $this->options, 'shapes_idle_cycles' ),
			'fallback'    => $this->fallback_enabled(),
			'limits'      => array(
				'teleport'      => 90,
				'snap'          => 44,
				'tapMove'       => 6,
				'hitCss'        => 22,
				'maxPoints'     => 30,
				'maxGestures'   => 4,
				'refreshLeadMs' => 0,
			),
			'i18n'        => array(
				'loading'       => __( 'Loading puzzle…', 'adc-security' ),
				'ready'         => __( 'Puzzle ready. Rebuild the shape.', 'adc-security' ),
				'piece'         => __( 'Line %1$d of %2$d', 'adc-security' ),
				'inTray'        => __( 'in the tray', 'adc-security' ),
				'placed'        => __( 'placed', 'adc-security' ),
				'onSpot'        => __( 'Over a spot. Press Enter to place it.', 'adc-security' ),
				'noSpot'        => __( 'No free spot in that direction.', 'adc-security' ),
				'lost'          => __( 'The line slipped. Drag it again.', 'adc-security' ),
				'returned'      => __( 'Line returned to the tray. Drag it from there.', 'adc-security' ),
				'tooMany'       => __( 'Line moved too many times; it went back to the tray.', 'adc-security' ),
				'complete'      => __( 'All lines placed. You can send the form.', 'adc-security' ),
				'incomplete'    => __( 'Place all lines before sending the form.', 'adc-security' ),
				'expired'       => __( 'The puzzle expired. A new one is ready.', 'adc-security' ),
				'paused'        => __( 'Puzzle paused. Tap or press a key to load a new one.', 'adc-security' ),
				'fallbackLabel' => __( 'Security question: %s = ?', 'adc-security' ),
				'error'         => __( 'The puzzle could not be loaded.', 'adc-security' ),
			),
		);
	}

	// -------------------------------------------------------------------------
	// Challenge endpoint
	// -------------------------------------------------------------------------

	/**
	 * admin-ajax handler for new challenges.
	 */
	public function handle_ajax() {
		nocache_headers();

		$nonce_ok = (bool) check_ajax_referer( self::NONCE_ACTION, 'nonce', false );
		$request  = wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified just above.
		$result   = $this->build_challenge_response( is_array( $request ) ? $request : array(), $nonce_ok );

		if ( $result['ok'] ) {
			wp_send_json_success( $result['body'], 200 );
			return;
		}
		if ( 429 === $result['status'] && isset( $result['body']['retry_after'] ) && ! headers_sent() ) {
			header( 'Retry-After: ' . (int) $result['body']['retry_after'] );
		}
		wp_send_json_error( $result['body'], $result['status'] );
	}

	/**
	 * Build the endpoint response without sending it, so it can be tested.
	 *
	 * @param array $request  Unslashed request data.
	 * @param bool  $nonce_ok Whether the nonce check passed.
	 * @return array{ok:bool, status:int, body:array}
	 */
	public function build_challenge_response( array $request, $nonce_ok ) {
		// 1. Feature availability.
		$type = isset( $this->options['captcha_type'] ) ? (string) $this->options['captcha_type'] : '';
		if ( 'shapes' !== $type || ! ADC_Security_Shapes_Renderer::is_supported() ) {
			return $this->response_error( 503, 'unavailable' );
		}

		// 2. Nonce.
		if ( ! $nonce_ok ) {
			return $this->response_error( 403, 'bad_nonce' );
		}

		// 3. Context.
		$ctx = isset( $request['ctx'] ) && is_string( $request['ctx'] ) ? sanitize_key( $request['ctx'] ) : '';
		if ( ! in_array( $ctx, array( 'login', 'lostpassword' ), true ) ) {
			return $this->response_error( 400, 'bad_request' );
		}

		$mode = isset( $request['mode'] ) && is_string( $request['mode'] ) ? sanitize_key( $request['mode'] ) : 'shapes';
		if ( '' === $mode ) {
			$mode = 'shapes';
		}
		if ( ! in_array( $mode, array( 'shapes', 'fallback' ), true ) ) {
			return $this->response_error( 400, 'bad_request' );
		}

		// 4. Release the previous challenge on refresh.
		if ( isset( $request['prev'] ) && is_string( $request['prev'] ) && preg_match( '/^[A-Za-z0-9]{32}$/', $request['prev'] ) ) {
			delete_transient( self::TRANSIENT_PREFIX . $request['prev'] );
		}

		// 5. Rate limits.
		$ip = ADC_Security_Ip::get_client_ip();
		if ( '' !== $ip && ! ADC_Security_Ip::is_allowlisted( $ip ) ) {
			if ( 'fallback' === $mode ) {
				if ( ! $this->fallback_enabled() ) {
					return $this->response_error( 403, 'fallback_disabled' );
				}
				$rate    = self::setting( $this->options, 'shapes_fallback_rate' );
				$refill  = max( 1, (int) round( 600 / $rate ) );
				$allowed = ADC_Security_Rate_Limit::consume_token( 'shapes_fb', $ip, $rate, $refill );
				$object  = 'shapes_fallback';
			} else {
				if ( get_transient( $this->block_key( $ip ) ) ) {
					self::log_event( 'rate_limited', 'shapes_challenge', $ip, self::severity_warning() );
					return array(
						'ok'     => false,
						'status' => 429,
						'body'   => array(
							'code'        => 'rate_limited',
							'message'     => __( 'Too many puzzles were requested from your network. Please wait a moment.', 'adc-security' ),
							'retry_after' => self::BLOCK_SECONDS,
						),
					);
				}
				$rate    = self::setting( $this->options, 'shapes_rate_per_min' );
				$refill  = max( 1, (int) round( 60 / $rate ) );
				$allowed = ADC_Security_Rate_Limit::consume_token( 'shapes_gen', $ip, $rate, $refill );
				$object  = 'shapes_challenge';
			}

			if ( ! $allowed ) {
				self::log_event( 'rate_limited', $object, $ip, self::severity_warning() );
				return array(
					'ok'     => false,
					'status' => 429,
					'body'   => array(
						'code'        => 'rate_limited',
						'message'     => __( 'Too many puzzles were requested from your network. Please wait a moment.', 'adc-security' ),
						'retry_after' => $refill,
					),
				);
			}
		} elseif ( 'fallback' === $mode && ! $this->fallback_enabled() ) {
			return $this->response_error( 403, 'fallback_disabled' );
		}

		// 6. Text-question fallback.
		if ( 'fallback' === $mode ) {
			$math = $this->captcha->create_math_challenge();
			return array(
				'ok'     => true,
				'status' => 200,
				'body'   => array(
					'mode'     => 'fallback',
					'token'    => $math['token'],
					'question' => $math['question'],
					'ttl'      => 300,
				),
			);
		}

		// 7. Shape puzzle.
		$challenge = ADC_Security_Shapes_Generator::generate();
		$rendered  = ADC_Security_Shapes_Renderer::render( $challenge );
		if ( null === $rendered ) {
			return $this->response_error( 503, 'unavailable' );
		}

		$ttl     = self::setting( $this->options, 'shapes_ttl' );
		$token   = wp_generate_password( 32, false, false );
		$created = microtime( true );

		$stored              = $challenge;
		$stored['created']   = $created;
		$stored['expires']   = $created + $ttl + self::GRACE_SECONDS;
		$stored['ctx']       = $ctx;
		$stored['ip']        = md5( $ip );
		$stored['mode']      = 'shapes';

		set_transient( self::TRANSIENT_PREFIX . $token, $stored, $ttl + self::GRACE_SECONDS );

		$pieces = array();
		foreach ( $challenge['pieces'] as $index => $piece ) {
			$pieces[] = array(
				'rect' => $rendered['rects'][ $index ],
				'cell' => array(
					(int) round( $piece['cell'][0] / 360 * 10000 ),
					(int) round( $piece['cell'][1] / 600 * 10000 ),
				),
			);
		}

		$anchors = array();
		foreach ( $challenge['anchors'] as $anchor ) {
			$anchors[] = array(
				(int) round( $anchor['x'] / 360 * 10000 ),
				(int) round( $anchor['y'] / 600 * 10000 ),
			);
		}

		return array(
			'ok'     => true,
			'status' => 200,
			'body'   => array(
				'mode'    => 'shapes',
				'token'   => $token,
				'ttl'     => $ttl,
				'png'     => base64_encode( $rendered['png'] ),
				'scale'   => (int) $rendered['scale'],
				'canvas'  => array(
					'w'       => 360,
					'h'       => 600,
					'board_h' => 240,
				),
				'board'   => $rendered['board'],
				'pieces'  => $pieces,
				'anchors' => $anchors,
			),
		);
	}

	// -------------------------------------------------------------------------
	// Submission checks
	// -------------------------------------------------------------------------

	/**
	 * Login form validation (authenticate filter).
	 *
	 * @param mixed  $user     User or error from earlier filters.
	 * @param string $username Username.
	 * @param string $password Password.
	 * @return mixed
	 */
	public function validate_login( $user, $username, $password ) {
		$result = $this->check_submission( 'login' );
		if ( null === $result ) {
			return $user;
		}
		return true === $result ? $user : $result;
	}

	/**
	 * Lost-password form validation.
	 *
	 * @param WP_Error $errors Errors object.
	 */
	public function validate_lostpassword( $errors ) {
		if ( ! $errors instanceof WP_Error ) {
			return;
		}

		$result = $this->check_submission( 'lostpassword' );
		if ( null === $result ) {
			$result = $this->error( 'missing' );
		}
		if ( is_wp_error( $result ) ) {
			$errors->add( $result->get_error_code(), $result->get_error_message() );
		}
	}

	/**
	 * Check whatever captcha fields were submitted.
	 *
	 * @param string $ctx Form context: login|lostpassword.
	 * @return true|WP_Error|null Null when the form has no captcha to check.
	 */
	public function check_submission( $ctx ) {
		if ( 'login' === $ctx && ! ADC_Security_Captcha::is_login_form_submission( $_POST ) ) {
			return null;
		}

		$post = wp_unslash( $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the captcha token is the check.

		if ( isset( $post['adc_shapes_token'] ) ) {
			return $this->check_shapes_submission( $ctx, $post );
		}

		if ( isset( $post['adc_math_token'] ) && $this->fallback_enabled() ) {
			return $this->check_fallback_submission( $post );
		}

		return $this->error( 'missing' );
	}

	/**
	 * Verify a shape puzzle answer. The transient is single use.
	 *
	 * @param string $ctx  Form context.
	 * @param array  $post Unslashed POST data.
	 * @return true|WP_Error
	 */
	private function check_shapes_submission( $ctx, array $post ) {
		$token = $post['adc_shapes_token'];
		if ( ! is_string( $token ) || ! preg_match( '/\A[A-Za-z0-9]{32}\z/', $token ) ) {
			return $this->shapes_failure();
		}

		$key    = self::TRANSIENT_PREFIX . $token;
		$stored = get_transient( $key );

		if ( false === $stored || ! delete_transient( $key ) || ! is_array( $stored ) || ! isset( $stored['expires'] ) ) {
			return $this->error( 'expired' );
		}
		if ( microtime( true ) > (float) $stored['expires'] ) {
			return $this->error( 'expired' );
		}
		if ( ! isset( $stored['ctx'] ) || $stored['ctx'] !== $ctx ) {
			return $this->shapes_failure();
		}

		$raw = $post['adc_shapes_answer'] ?? '';
		if ( ! is_string( $raw ) || strlen( $raw ) > self::MAX_ANSWER_BYTES ) {
			return $this->shapes_failure();
		}

		$answer = json_decode( $raw, true, 8 );
		if ( ! is_array( $answer ) ) {
			return $this->shapes_failure();
		}

		$result = ADC_Security_Shapes_Validator::validate( $stored, $answer, microtime( true ), $this->thresholds() );
		if ( $result['ok'] ) {
			return true;
		}

		self::log_event( 'captcha_failed', 'shapes:' . $result['code'], $this->client_ip(), self::severity_warning(), array( 'reason' => $result['reason'] ) );
		return $this->shapes_failure();
	}

	/**
	 * Count a failed shape answer against the IP and return the generic error.
	 * Only the caller decides which failures count; expired puzzles never do.
	 *
	 * @return WP_Error
	 */
	private function shapes_failure() {
		$ip = $this->client_ip();
		if ( '' !== $ip && ! ADC_Security_Ip::is_allowlisted( $ip ) ) {
			if ( ! ADC_Security_Rate_Limit::consume_token( 'shapes_fail', $ip, self::FAIL_BUCKET[0], self::FAIL_BUCKET[1] ) ) {
				set_transient( $this->block_key( $ip ), 1, self::BLOCK_SECONDS );
			}
		}
		return $this->error( 'wrong' );
	}

	/**
	 * Verify the text-question fallback (math captcha).
	 *
	 * Issuing charges the shapes_fb bucket; answers use a separate bucket so a
	 * visitor gets the full configured number of tries while direct POSTs
	 * without requesting a question are still rate-limited.
	 *
	 * @param array $post Unslashed POST data.
	 * @return true|WP_Error
	 */
	private function check_fallback_submission( array $post ) {
		$ip = $this->client_ip();
		if ( '' !== $ip && ! ADC_Security_Ip::is_allowlisted( $ip ) ) {
			$rate   = self::setting( $this->options, 'shapes_fallback_rate' );
			$refill = max( 1, (int) round( 600 / $rate ) );
			if ( ! ADC_Security_Rate_Limit::consume_token( 'shapes_fb_ans', $ip, $rate, $refill ) ) {
				self::log_event( 'rate_limited', 'shapes_fallback', $ip, self::severity_warning() );
				return $this->error( 'rate_limited' );
			}
		}

		$token  = $post['adc_math_token'];
		$answer = $post['adc_math_captcha'] ?? '';

		if ( $this->captcha->check_math_answer( $token, $answer ) ) {
			return true;
		}
		return $this->error( 'wrong_math' );
	}

	/**
	 * Build a WP_Error for a message key.
	 *
	 * @param string $key expired|wrong|missing|wrong_math|rate_limited.
	 * @return WP_Error
	 */
	private function error( $key ) {
		$prefix = '<strong>' . esc_html__( 'Error', 'adc-security' ) . '</strong>: ';

		$messages = array(
			'expired'      => esc_html__( 'The puzzle expired before the form was sent. A new one has been loaded; please solve it and send the form again.', 'adc-security' ),
			'wrong'        => esc_html__( 'The shape was not rebuilt correctly. Please try the new puzzle.', 'adc-security' ),
			'missing'      => esc_html__( 'Please complete the shape puzzle.', 'adc-security' ),
			'wrong_math'   => esc_html__( 'Incorrect answer to the security question.', 'adc-security' ),
			'rate_limited' => esc_html__( 'Too many attempts from your network. Please wait a few minutes and try again.', 'adc-security' ),
		);

		$message = isset( $messages[ $key ] ) ? $messages[ $key ] : $messages['wrong'];
		$code    = 'expired' === $key ? 'captcha_expired' : 'captcha_error';

		return new WP_Error( $code, $prefix . $message );
	}

	// -------------------------------------------------------------------------
	// Helpers
	// -------------------------------------------------------------------------

	/**
	 * Whether the text-question fallback is enabled.
	 *
	 * @return bool
	 */
	private function fallback_enabled() {
		return (bool) self::setting( $this->options, 'shapes_fallback_enabled' );
	}

	/**
	 * Whether the visitor asked for the no-JavaScript text question.
	 *
	 * @return bool
	 */
	private function fallback_requested() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display switch.
		$value = isset( $_GET[ self::FALLBACK_QUERY_ARG ] ) ? sanitize_key( wp_unslash( $_GET[ self::FALLBACK_QUERY_ARG ] ) ) : '';
		return 'fallback' === $value && $this->fallback_enabled();
	}

	/**
	 * Thresholds after the filter. Falls back to the defaults on a bad filter result.
	 *
	 * @return array
	 */
	private function thresholds() {
		$filtered = apply_filters( 'adc_security_shapes_thresholds', ADC_Security_Shapes_Validator::DEFAULT_THRESHOLDS );
		return is_array( $filtered ) ? $filtered : ADC_Security_Shapes_Validator::DEFAULT_THRESHOLDS;
	}

	/**
	 * Client IP for limits and the log.
	 *
	 * @return string
	 */
	private function client_ip() {
		return ADC_Security_Ip::get_client_ip();
	}

	/**
	 * Use the same IP bucket as the shared rate limiter for failure blocks.
	 *
	 * @param string $ip Client IP.
	 * @return string
	 */
	private function block_key( $ip ) {
		$bucket = method_exists( 'ADC_Security_Ip', 'bucket_id' ) ? ADC_Security_Ip::bucket_id( $ip ) : $ip;
		return self::TRANSIENT_PREFIX . 'block_' . md5( '' === $bucket ? $ip : $bucket );
	}

	/**
	 * Error response array for build_challenge_response().
	 *
	 * @param int    $status HTTP status.
	 * @param string $code   Stable error code.
	 * @return array
	 */
	private function response_error( $status, $code ) {
		$messages = array(
			'bad_request'       => __( 'Something went wrong while loading the puzzle. Please reload the page.', 'adc-security' ),
			'bad_nonce'         => __( 'This page has expired. Please reload it to get a new puzzle.', 'adc-security' ),
			'fallback_disabled' => __( 'The text question is not available on this site.', 'adc-security' ),
			'unavailable'       => __( 'The puzzle cannot be shown right now. Please reload the page.', 'adc-security' ),
		);

		return array(
			'ok'     => false,
			'status' => $status,
			'body'   => array(
				'code'    => $code,
				'message' => isset( $messages[ $code ] ) ? $messages[ $code ] : $messages['unavailable'],
			),
		);
	}

	/**
	 * Severity constant for warnings, when the events class is present.
	 *
	 * @return int
	 */
	private static function severity_warning() {
		return class_exists( 'ADC_Security_Events' ) ? ADC_Security_Events::SEVERITY_WARNING : 2;
	}

	/**
	 * Write to the events log when the events class is loaded.
	 *
	 * @param string $type     Event type.
	 * @param string $object   Object label.
	 * @param string $ip       Client IP.
	 * @param int    $severity Severity constant.
	 * @param array  $context  Optional context.
	 */
	private static function log_event( $type, $object, $ip, $severity, array $context = array() ) {
		if ( ! class_exists( 'ADC_Security_Events' ) ) {
			return;
		}
		ADC_Security_Events::log(
			$type,
			$severity,
			array(
				'ip'      => $ip,
				'object'  => $object,
				'context' => $context,
			)
		);
	}
}
