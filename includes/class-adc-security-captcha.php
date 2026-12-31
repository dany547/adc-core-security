<?php
/**
 * ADC Security Captcha Class
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Captcha {

	/**
	 * Options
	 * 
	 * @var array
	 */
	private $options;

	/**
	 * Shape puzzle captcha (captcha_type = shapes), when active.
	 *
	 * @var ADC_Security_Shapes_Captcha|null
	 */
	private $shapes = null;

	/**
	 * Constructor.
	 */
	public function __construct() {
		$this->options = get_option( 'adc_security_options' );
        
        $captcha_type = isset( $this->options['captcha_type'] ) ? $this->options['captcha_type'] : 'none';

        if ( 'math' === $captcha_type ) {
            $this->init_math_captcha();
        } elseif ( 'turnstile' === $captcha_type ) {
            if ( $this->has_turnstile_keys() ) {
                $this->init_turnstile();
            } else {
                add_action( 'admin_notices', array( $this, 'render_turnstile_missing_notice' ) );
            }
        } elseif ( 'shapes' === $captcha_type ) {
            if ( class_exists( 'ADC_Security_Shapes_Captcha' ) && ADC_Security_Shapes_Renderer::is_supported() ) {
                $this->shapes = new ADC_Security_Shapes_Captcha( is_array( $this->options ) ? $this->options : array(), $this );
                $this->shapes->register();
            } else {
                $this->init_math_captcha();
                add_action( 'admin_notices', array( $this, 'render_gd_missing_notice' ) );
            }
        }

        // Honeypot (Always init if enabled, independent of Captcha type)
        if ( ! empty( $this->options['login_honeypot'] ) ) {
            $this->init_honeypot();
        }
	}

	/**
	 * Match the wp-login form or a nonce-verified WooCommerce login form.
	 * The WooCommerce form is shared by My Account and classic checkout.
	 *
	 * @param array $post Posted form fields.
	 * @return bool
	 */
	public static function is_login_form_submission( array $post ) {
		if ( isset( $post['log'] ) && 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) ) {
			return true;
		}

		if ( ! isset( $post['login'], $post['username'], $post['password'] ) || ! is_string( $post['username'] ) || ! is_string( $post['password'] ) ) {
			return false;
		}

		// Match WC_Form_Handler, including older templates and nonces in the request URL.
		$nonce = $post['woocommerce-login-nonce'] ?? $_REQUEST['woocommerce-login-nonce'] ?? $post['_wpnonce'] ?? $_REQUEST['_wpnonce'] ?? ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Verified below.
		return is_string( $nonce ) && wp_verify_nonce( $nonce, 'woocommerce-login' );
	}

    // --- Honeypot ---

    private function init_honeypot() {
        add_action( 'login_form', array( $this, 'render_honeypot' ) );
        add_action( 'woocommerce_login_form', array( $this, 'render_honeypot' ) );
        add_action( 'lostpassword_form', array( $this, 'render_honeypot' ) );
        add_action( 'woocommerce_lostpassword_form', array( $this, 'render_honeypot' ) );
        add_filter( 'authenticate', array( $this, 'validate_honeypot' ), 20, 3 );
        add_action( 'lostpassword_post', array( $this, 'validate_honeypot_lostpassword' ), 10, 1 );
    }

    public function render_honeypot() {
        // Hidden field that should be left empty
        // Use a generic name that sounds plausible to bots but is not a WP default
        echo '<p style="display:none !important;" aria-hidden="true">
            <label for="adc_hp_check">If you are human, leave this field blank.</label>
            <input type="text" name="adc_hp_check" id="adc_hp_check" value="" tabindex="-1" autocomplete="off" />
        </p>';
    }

    public function validate_honeypot( $user, $username, $password ) {
        if ( ! self::is_login_form_submission( $_POST ) ) {
            return $user;
        }

        return $this->honeypot_error() ?? $user;
    }

	/**
	 * Validate the same honeypot field for login and password recovery.
	 *
	 * @return WP_Error|null
	 */
	private function honeypot_error() {
		if ( isset( $_POST['adc_hp_check'] ) && '' !== $_POST['adc_hp_check'] ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
			return new WP_Error( 'honeypot_fail', '<strong>Error</strong>: Bot detected.' );
		}
		return null;
	}

    // --- Math Captcha ---

    private function init_math_captcha() {
        add_action( 'login_form', array( $this, 'render_math_captcha' ) );
        add_action( 'woocommerce_login_form', array( $this, 'render_math_captcha' ) );
        add_action( 'lostpassword_form', array( $this, 'render_math_captcha' ) );
        add_action( 'woocommerce_lostpassword_form', array( $this, 'render_math_captcha' ) );
        add_filter( 'authenticate', array( $this, 'validate_math_captcha' ), 20, 3 );
        add_action( 'lostpassword_post', array( $this, 'validate_math_lostpassword' ), 10, 1 );
    }

    /**
     * Create a math challenge: the answer is stored server-side under a random token.
     *
     * @return array{question:string, token:string}
     */
    public function create_math_challenge() {
        $num1  = wp_rand( 1, 9 );
        $num2  = wp_rand( 1, 9 );
        $token = wp_generate_password( 32, false );
        set_transient( 'adc_math_captcha_' . $token, $num1 + $num2, 5 * MINUTE_IN_SECONDS );

        return array(
            'question' => $num1 . ' + ' . $num2,
            'token'    => $token . '.' . $this->sign_math_token( $token ),
        );
    }

	private function sign_math_token( $token ) {
		return hash_hmac( 'sha256', 'adc_math_captcha:' . $token, wp_salt( 'auth' ) );
	}

    /**
     * One-time check of a math answer. A valid token is consumed even if the answer is wrong.
     *
     * @param string $token  Raw token from the form (already unslashed).
     * @param mixed  $answer Submitted answer.
     * @return bool
     */
    public function check_math_answer( $token, $answer ) {
		if ( ! is_string( $token ) || ! preg_match( '/\A([A-Za-z0-9]{32})\.([a-f0-9]{64})\z/', $token, $parts ) || ! hash_equals( $this->sign_math_token( $parts[1] ), $parts[2] ) ) {
			return false;
		}

		$transient_key = 'adc_math_captcha_' . $parts[1];
		$expected      = get_transient( $transient_key );
		if ( false === $expected || ! delete_transient( $transient_key ) ) {
			return false;
		}

		return ( is_string( $answer ) || is_int( $answer ) ) && preg_match( '/\A[0-9]{1,2}\z/', (string) $answer ) && (int) $answer === (int) $expected;
    }

    public function render_math_captcha() {
        $challenge = $this->create_math_challenge();

        echo '<p class="adc-math-captcha">
            <label for="adc_math_captcha">Security Question: ' . esc_html( $challenge['question'] ) . ' = ?</label>
            <input type="number" name="adc_math_captcha" id="adc_math_captcha" class="input" value="" size="20" required />
            <input type="hidden" name="adc_math_token" value="' . esc_attr( $challenge['token'] ) . '" />
        </p>';
    }

    /**
     * Admin notice when shapes is selected but the GD extension is missing.
     */
    public function render_gd_missing_notice() {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        echo '<div class="notice notice-warning"><p>' . esc_html__( 'ADC Security: the shape puzzle needs the PHP GD extension, which is not available on this server. The login form uses the math captcha until GD is installed.', 'adc-security' ) . '</p></div>';
    }

    public function validate_math_captcha( $user, $username, $password ) {
        if ( ! self::is_login_form_submission( $_POST ) ) {
            return $user;
        }

        if ( ! isset( $_POST['adc_math_captcha'], $_POST['adc_math_token'] ) ) {
            return new WP_Error( 'captcha_error', '<strong>Error</strong>: Please solve the CAPTCHA.' );
        }

        if ( ! $this->check_math_answer( wp_unslash( $_POST['adc_math_token'] ), $_POST['adc_math_captcha'] ) ) {
            return new WP_Error( 'captcha_error', '<strong>Error</strong>: Incorrect CAPTCHA answer.' );
        }

        return $user;
    }

    // --- Turnstile ---

    private function init_turnstile() {
        add_action( 'login_enqueue_scripts', array( $this, 'enqueue_turnstile_script' ) );
        add_action( 'login_form', array( $this, 'render_turnstile' ) );
        add_action( 'woocommerce_login_form', array( $this, 'render_turnstile' ) );
        add_action( 'lostpassword_form', array( $this, 'render_turnstile' ) );
        add_action( 'woocommerce_lostpassword_form', array( $this, 'render_turnstile' ) );
        add_filter( 'authenticate', array( $this, 'validate_turnstile' ), 20, 3 );
        add_action( 'lostpassword_post', array( $this, 'validate_turnstile_lostpassword' ), 10, 1 );
    }

    public function enqueue_turnstile_script() {
        wp_enqueue_script( 'adc-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), null, true );
    }

    public function render_turnstile() {
        if ( ! $this->has_turnstile_keys() ) {
            return;
        }
        $this->enqueue_turnstile_script();
        echo '<div class="cf-turnstile" data-sitekey="' . esc_attr( trim( $this->options['turnstile_site_key'] ) ) . '" data-theme="light"></div>';
    }

    public function validate_turnstile( $user, $username, $password ) {
        if ( ! self::is_login_form_submission( $_POST ) ) {
            return $user;
        }

        if ( ! isset( $_POST['cf-turnstile-response'] ) ) {
            return new WP_Error( 'turnstile_error', '<strong>Error</strong>: Please verify you are human (Turnstile).' );
        }

        $result = $this->verify_turnstile_response( wp_unslash( $_POST['cf-turnstile-response'] ) );

        if ( is_wp_error( $result ) ) {
            return $result;
        }

        return $user;
    }

	private function has_turnstile_keys() {
		$site_key = $this->options['turnstile_site_key'] ?? '';
		$secret   = $this->options['turnstile_secret_key'] ?? '';
		return is_string( $site_key ) && '' !== trim( $site_key ) && is_string( $secret ) && '' !== trim( $secret );
	}

	/**
	 * Explain why Turnstile is skipped until both keys are configured.
	 */
	public function render_turnstile_missing_notice() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		echo '<div class="notice notice-warning"><p>' . esc_html__( 'ADC Security: Turnstile is disabled until you enter both the site key and the secret key.', 'adc-security' ) . '</p></div>';
	}

    /**
     * Honeypot check on lost-password POST (wp-login and Woo My Account).
     *
     * @param WP_Error $errors Errors collector from retrieve_password().
     */
    public function validate_honeypot_lostpassword( $errors ) {
        if ( ! $errors instanceof WP_Error ) {
            return;
        }

        $result = $this->honeypot_error();
        if ( is_wp_error( $result ) ) {
            $errors->add( $result->get_error_code(), $result->get_error_message() );
        }
    }

    /**
     * Math captcha check on lost-password POST.
     *
     * @param WP_Error $errors Errors collector from retrieve_password().
     */
    public function validate_math_lostpassword( $errors ) {
        if ( ! $errors instanceof WP_Error ) {
            return;
        }

        if ( isset( $_POST['adc_math_captcha'] ) && isset( $_POST['adc_math_token'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $token  = wp_unslash( $_POST['adc_math_token'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $answer = $_POST['adc_math_captcha']; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

            if ( ! $this->check_math_answer( $token, $answer ) ) {
                $errors->add( 'captcha_error', '<strong>Error</strong>: Incorrect CAPTCHA answer.' );
            }

            return;
        }

        $errors->add( 'captcha_error', '<strong>Error</strong>: Please solve the CAPTCHA.' );
    }

    /**
     * Turnstile check on lost-password POST.
     *
     * @param WP_Error $errors Errors collector from retrieve_password().
     */
    public function validate_turnstile_lostpassword( $errors ) {
        if ( ! $errors instanceof WP_Error ) {
            return;
        }

        $token  = isset( $_POST['cf-turnstile-response'] ) ? wp_unslash( $_POST['cf-turnstile-response'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $result = $this->verify_turnstile_response( $token );

        if ( is_wp_error( $result ) ) {
            $errors->add( $result->get_error_code(), $result->get_error_message() );
        }
    }

    /**
     * Verify a Turnstile token against the Cloudflare siteverify endpoint.
     *
     * Shared by the login form and the optional classic-checkout challenge so
     * both surfaces use identical fail-closed behavior.
     *
     * @param string $response Token from the cf-turnstile-response field.
     * @return true|WP_Error True when verified, WP_Error otherwise.
     */
    public function verify_turnstile_response( $response ) {
        if ( ! $this->has_turnstile_keys() ) {
            return new WP_Error( 'turnstile_misconfigured', '<strong>Error</strong>: CAPTCHA is misconfigured. Please contact the site administrator.' );
        }

        if ( ! is_string( $response ) || '' === trim( $response ) ) {
            return new WP_Error( 'turnstile_fail', '<strong>Error</strong>: CAPTCHA verification failed.' );
        }

        $verify_url = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
        $data = array(
            'secret'   => trim( $this->options['turnstile_secret_key'] ),
            'response' => $response,
            'remoteip' => ADC_Security_Ip::get_client_ip(),
        );

        $verify = wp_remote_post( $verify_url, array(
            'body' => $data,
        ) );

        if ( is_wp_error( $verify ) ) {
            return new WP_Error( 'turnstile_api_error', '<strong>Error</strong>: Unable to verify CAPTCHA.' );
        }

        $body = wp_remote_retrieve_body( $verify );
        $result = json_decode( $body );

        if ( empty( $result->success ) ) {
            return new WP_Error( 'turnstile_fail', '<strong>Error</strong>: CAPTCHA verification failed.' );
        }

        return true;
    }
}
