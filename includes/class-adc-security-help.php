<?php
/**
 * ADC Security Help Class
 *
 * Plain-language explanations behind the "Explain" buttons on the plugin's
 * admin screens. Each topic answers the same four questions so a site owner
 * can decide without knowing the jargon: what it does, when to turn it on,
 * what can break (and how to undo it), plus an optional developer note.
 *
 * Buttons are rendered server-side. Every topic used on the page is printed
 * once into a <template> in the admin footer, and assets/js/adc-admin-help.js
 * copies it into a single native <dialog>. Without JavaScript the buttons
 * stay hidden (see .adc-help-ready in adc-admin.css).
 *
 * @package ADCSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ADC_Security_Help {

	/**
	 * Topic ids requested on the current screen, printed in the footer.
	 *
	 * @var array<string,bool>
	 */
	private static $used = array();

	/**
	 * Whether the footer hook has been registered.
	 *
	 * @var bool
	 */
	private static $hooked = false;

	/**
	 * Whether a help topic exists.
	 *
	 * @param string $topic Topic id.
	 * @return bool
	 */
	public static function has( $topic ) {
		$topics = self::topics();
		return isset( $topics[ $topic ] );
	}

	/**
	 * Build the "Explain" button for a topic.
	 *
	 * @param string $topic Topic id (usually the option key).
	 * @return string Button markup, or '' when no topic exists.
	 */
	public static function button( $topic ) {
		$topics = self::topics();
		if ( ! isset( $topics[ $topic ] ) ) {
			return '';
		}

		self::$used[ $topic ] = true;
		if ( ! self::$hooked ) {
			add_action( 'admin_footer', array( __CLASS__, 'render_templates' ) );
			self::$hooked = true;
		}

		return sprintf(
			'<button type="button" class="adc-help-trigger" data-adc-help="%1$s" aria-haspopup="dialog" aria-label="%2$s"><span class="dashicons dashicons-info-outline" aria-hidden="true"></span><span class="adc-help-trigger-text">%3$s</span></button>',
			esc_attr( $topic ),
			/* translators: %s: setting name */
			esc_attr( sprintf( __( 'Explain: %s', 'adc-security' ), $topics[ $topic ]['title'] ) ),
			esc_html__( 'Explain', 'adc-security' )
		);
	}

	/**
	 * Echo the "Explain" button for a topic.
	 *
	 * @param string $topic Topic id.
	 */
	public static function render_button( $topic ) {
		echo self::button( $topic ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in button().
	}

	/**
	 * Print the dialog shell and one <template> per topic used on this screen.
	 */
	public static function render_templates() {
		if ( empty( self::$used ) ) {
			return;
		}

		$topics   = self::topics();
		$sections = array(
			'what' => __( 'What it does', 'adc-security' ),
			'when' => __( 'Turn it on when', 'adc-security' ),
			'risk' => __( 'What can break, and how to undo it', 'adc-security' ),
		);
		?>
		<dialog id="adc-help-dialog" class="adc-help-dialog" aria-labelledby="adc-help-title">
			<div class="adc-help-dialog-inner">
				<header class="adc-help-head">
					<h2 id="adc-help-title" class="adc-help-title"></h2>
					<button type="button" class="adc-help-close" data-adc-help-close aria-label="<?php esc_attr_e( 'Close', 'adc-security' ); ?>">
						<span class="dashicons dashicons-no-alt" aria-hidden="true"></span>
					</button>
				</header>
				<div class="adc-help-body"></div>
				<footer class="adc-help-foot">
					<button type="button" class="button button-primary" data-adc-help-close><?php esc_html_e( 'Got it', 'adc-security' ); ?></button>
				</footer>
			</div>
		</dialog>
		<?php
		foreach ( array_keys( self::$used ) as $id ) {
			$topic = $topics[ $id ];
			?>
			<template id="adc-help-topic-<?php echo esc_attr( $id ); ?>" data-title="<?php echo esc_attr( $topic['title'] ); ?>">
				<?php if ( ! empty( $topic['verdict'] ) ) : ?>
					<p class="adc-help-verdict adc-help-verdict-<?php echo esc_attr( $topic['verdict'][0] ); ?>">
						<?php echo esc_html( $topic['verdict'][1] ); ?>
					</p>
				<?php endif; ?>
				<?php foreach ( $sections as $key => $heading ) : ?>
					<?php if ( ! empty( $topic[ $key ] ) ) : ?>
						<section class="adc-help-section">
							<h3><?php echo esc_html( $heading ); ?></h3>
							<?php echo wp_kses_post( wpautop( $topic[ $key ] ) ); ?>
						</section>
					<?php endif; ?>
				<?php endforeach; ?>
				<?php if ( ! empty( $topic['dev'] ) ) : ?>
					<details class="adc-help-dev">
						<summary><?php esc_html_e( 'For developers', 'adc-security' ); ?></summary>
						<?php echo wp_kses_post( wpautop( $topic['dev'] ) ); ?>
					</details>
				<?php endif; ?>
			</template>
			<?php
		}
	}

	/**
	 * Every help topic, keyed by option key (or a descriptive id for
	 * screens that have no single option).
	 *
	 * 'verdict' is [ tone, text ] where tone is one of: safe, care, expert.
	 *
	 * @return array<string,array>
	 */
	public static function topics() {
		static $topics = null;
		if ( null !== $topics ) {
			return $topics;
		}

		$topics = array(

			/* ---------- Login Security ---------- */

			'custom_login_slug'      => array(
				'title'   => __( 'Custom login URL', 'adc-security' ),
				'verdict' => array( 'care', __( 'Recommended for almost every site. Write the new address down before you save.', 'adc-security' ) ),
				'what'    => __( 'Moves your login page from the address every bot knows (yoursite.com/wp-login.php) to one only you know, such as yoursite.com/my-door. Anyone who opens the old address is sent to the home page.', 'adc-security' ),
				'when'    => __( 'Almost always. Bots try the standard login page thousands of times a day; moving it removes most of that noise before it ever reaches a password check.', 'adc-security' ),
				'risk'    => __( "Bookmarks and links to the old login page stop working, so share the new address with everyone who logs in. Some membership, single sign-on or caching plugins expect the default address; log in once in a private window after saving to confirm.\n\nLocked out because you forgot the address? Rename the plugin folder <code>wp-content/plugins/adc-security</code> with your host's file manager or FTP. That turns the plugin off and the normal login page works again.", 'adc-security' ),
				'dev'     => __( 'Hiding the login URL is noise reduction, not authentication. Keep brute-force protection and 2FA on as the real controls.', 'adc-security' ),
			),
			'brute_force_protection' => array(
				'title'   => __( 'Brute-force protection', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Safe to turn on for every site.', 'adc-security' ) ),
				'what'    => __( 'Counts wrong passwords per visitor address (IP). After too many failures in a row, that address is blocked from logging in for a while. Real users who mistype once or twice are not affected.', 'adc-security' ),
				'when'    => __( 'Always. Guessing passwords one after another is the most common attack on WordPress.', 'adc-security' ),
				'risk'    => __( "People who share one internet connection (an office, a school, some mobile networks) share one address. If one of them keeps failing, the others are blocked too.\n\nTo unblock someone, remove their address from the Blocked IPs list on this tab, or add your office address to the IP allowlist.", 'adc-security' ),
			),
			'bf_max_attempts'        => array(
				'title' => __( 'Max login attempts', 'adc-security' ),
				'what'  => __( 'How many wrong passwords one address may enter before it is blocked. 5 is a good balance: enough for honest typos, far too few for a guessing script.', 'adc-security' ),
				'risk'  => __( 'Very low values (1 or 2) lock out real users who mistype. Very high values give attackers more guesses.', 'adc-security' ),
			),
			'bf_lockout_duration'    => array(
				'title' => __( 'Lockout duration', 'adc-security' ),
				'what'  => __( 'How long, in minutes, a blocked address has to wait before it can try again. Longer lockouts make guessing slower; 60 minutes is a sensible default.', 'adc-security' ),
				'risk'  => __( 'A colleague on the same network as an attacker waits the same time. You can always unblock an address by hand on this tab.', 'adc-security' ),
			),
			'login_notification'     => array(
				'title' => __( 'Lockout email', 'adc-security' ),
				'what'  => __( 'Sends the site admin an email every time an address is blocked for too many failed logins.', 'adc-security' ),
				'when'  => __( 'Useful on small sites where a lockout is rare and worth knowing about. On busy sites it can mean many emails a day.', 'adc-security' ),
				'risk'  => __( 'Nothing breaks. If emails never arrive, your site cannot send mail; an SMTP plugin usually fixes that.', 'adc-security' ),
			),
			'login_success_notification' => array(
				'title' => __( 'Administrator login alert', 'adc-security' ),
				'what'  => __( 'Emails you whenever an administrator logs in, with the account, time, address and browser. If you get an alert you did not expect, someone else has the password.', 'adc-security' ),
				'when'  => __( 'Sites with one or a few administrators. On agency sites where admins log in all day it gets noisy.', 'adc-security' ),
				'risk'  => __( 'Nothing breaks. "Failed to send admin login notification email" in the Activity log means the site cannot send mail; install an SMTP plugin.', 'adc-security' ),
			),
			'ip_allowlist'           => array(
				'title'   => __( 'IP allowlist', 'adc-security' ),
				'verdict' => array( 'care', __( 'Only for fixed addresses you fully trust, such as your office.', 'adc-security' ) ),
				'what'    => __( "Every device on the internet reaches your site from an address (IP), for example 203.0.113.7. Addresses on this list skip the denylist, the login lockout, rate limits and the firewall.\n\nYou can also list a whole block of addresses with a slash, for example 203.0.113.0/24 (that means the 256 addresses from 203.0.113.0 to 203.0.113.255). This is called CIDR notation.", 'adc-security' ),
				'when'    => __( 'When you or your team always work from the same fixed address and want to be sure you are never locked out. Search "what is my IP" from that network to find it.', 'adc-security' ),
				'risk'    => __( 'Allowlisted addresses are trusted completely. If you list a home or mobile connection, the address can later be handed to a stranger. Remove a line and save to undo.', 'adc-security' ),
			),
			'ip_denylist'            => array(
				'title' => __( 'IP denylist', 'adc-security' ),
				'what'  => __( 'Addresses on this list see a "Forbidden" page on every request: the site, wp-admin, the API and XML-RPC. Use one address per line, or a block such as 198.51.100.0/24.', 'adc-security' ),
				'when'  => __( 'To shut out a specific source that keeps attacking even after lockouts, usually taken from the Activity log.', 'adc-security' ),
				'risk'  => __( 'Blocking a wide range can block real customers or your own internet provider. If you block yourself, ask your host to remove the line, or rename the plugin folder over FTP to turn the plugin off.', 'adc-security' ),
			),
			'rate_limiting_enabled'  => array(
				'title'   => __( 'Rate limiting', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Safe for most sites.', 'adc-security' ) ),
				'what'    => __( 'Slows down any single address that sends too many requests to sensitive places: the login page, XML-RPC, the user list and the public API. Over the limit, it gets a short "try again later" answer (HTTP 429) instead of your site doing the work.', 'adc-security' ),
				'when'    => __( 'Brute-force protection counts wrong passwords; rate limiting counts raw requests. Together they stop both slow guessing and fast floods.', 'adc-security' ),
				'risk'    => __( 'Uptime monitors, backup services or apps that poll the API very often can hit the limit. Add their address to the allowlist, or turn this off.', 'adc-security' ),
			),
			'trusted_proxy_header'   => array(
				'title'   => __( 'Trusted proxy header', 'adc-security' ),
				'verdict' => array( 'expert', __( 'Leave empty unless your site sits behind Cloudflare, a CDN or a load balancer.', 'adc-security' ) ),
				'what'    => __( "Some sites are served through a middleman, such as Cloudflare. Visitors connect to the middleman, and the middleman connects to your site. Your site then sees every visitor coming from the middleman's address.\n\nThe middleman passes the real visitor address along in a header. This setting tells the plugin which header to read, so lockouts, allow and deny lists, rate limits and the firewall see the real visitor.", 'adc-security' ),
				'when'    => __( "You use Cloudflare with the orange cloud on (choose CF-Connecting-IP), or your host tells you the site is behind a proxy or load balancer (usually X-Forwarded-For or X-Real-IP).\n\nNot sure? Open the Activity log: if every login comes from the same few addresses that are not yours, you are probably behind a proxy.", 'adc-security' ),
				'risk'    => __( "Set wrongly, every visitor looks like the same address, so one lockout locks out everyone. Set without the list of proxy addresses below, the header is ignored; that is on purpose, because otherwise an attacker could invent their own address.\n\nTo undo, choose None and save.", 'adc-security' ),
				'dev'     => __( 'The header is honoured only when REMOTE_ADDR (the address that actually opened the connection) is inside Trusted Proxy IPs. The right-most untrusted hop of X-Forwarded-For is used.', 'adc-security' ),
			),
			'trusted_proxies'        => array(
				'title' => __( 'Trusted proxy IPs', 'adc-security' ),
				'what'  => __( 'The addresses of your proxy or CDN. The header above is believed only when the request really comes from one of these, so nobody else can fake a visitor address.', 'adc-security' ),
				'when'  => __( 'Together with the trusted proxy header. Cloudflare publishes its ranges at cloudflare.com/ips; your host can give you the load balancer address.', 'adc-security' ),
				'risk'  => __( 'A missing range means visitors arriving through it look like the proxy itself. Cloudflare updates its list occasionally, so check it once a year.', 'adc-security' ),
			),
			'admin_session_expiration_enabled' => array(
				'title' => __( 'Limit admin session length', 'adc-security' ),
				'what'  => __( 'Logs administrators out after a set number of days, even if they ticked "Remember me". A stolen laptop or a forgotten public computer stays logged in for less time.', 'adc-security' ),
				'when'  => __( 'Sites with several administrators or shared devices. 7 days is a good start.', 'adc-security' ),
				'risk'  => __( 'Administrators have to log in again more often. Nothing else changes. Turn it off to return to the WordPress default.', 'adc-security' ),
			),

			/* ---------- Captcha ---------- */

			'captcha_type'           => array(
				'title' => __( 'Login captcha', 'adc-security' ),
				'what'  => __( "A small test on the login form that people pass easily and scripts do not.\n\nMath captcha asks a simple sum and works without any outside service. Cloudflare Turnstile usually checks the visitor invisibly, without a puzzle; it needs a free Cloudflare account and loads a script from Cloudflare.\n\nThe shape puzzle asks the visitor to drag a few lines onto a dotted outline. It runs on your own server, needs no outside service and needs the PHP GD extension.", 'adc-security' ),
				'when'  => __( 'When the Activity log shows many failed logins even with brute-force protection on, or you want an extra hurdle on the lost-password form.', 'adc-security' ),
				'risk'  => __( 'Full-page caching of the login page can make the math captcha fail; exclude the login page from cache. Turnstile sends visitor data to Cloudflare, which may need a mention in your privacy policy. The shape puzzle needs JavaScript; turn on the text question fallback for visitors who cannot use it. On the WooCommerce lost-password page it needs \'unsafe-inline\' in the Content Security Policy script-src. Choose None and save to remove it.', 'adc-security' ),
			),
			'shapes_ttl'             => array(
				'title' => __( 'Puzzle lifetime', 'adc-security' ),
				'what'  => __( 'How long one shape puzzle stays valid, in seconds. When it runs out, a new puzzle loads by itself.', 'adc-security' ),
				'when'  => __( 'Leave the default unless visitors on slow connections run out of time before they finish.', 'adc-security' ),
				'risk'  => __( 'A longer lifetime gives bots more time per puzzle; a very short one frustrates people.', 'adc-security' ),
			),
			'shapes_fallback_enabled' => array(
				'title' => __( 'Text question fallback', 'adc-security' ),
				'what'  => __( 'Adds an "I can\'t solve this visually" button to the puzzle and a no-JavaScript option that asks a simple sum instead.', 'adc-security' ),
				'when'  => __( 'When some visitors cannot use the puzzle, for example with a screen reader or without JavaScript.', 'adc-security' ),
				'risk'  => __( 'The sum is weaker than the puzzle, which is why it has its own, stricter limit per IP.', 'adc-security' ),
			),
			'turnstile_site_key'     => array(
				'title' => __( 'Turnstile keys', 'adc-security' ),
				'what'  => __( 'Turnstile needs two keys from your Cloudflare account: a site key (shown in the page) and a secret key (kept on the server).', 'adc-security' ),
				'when'  => __( 'Log in to Cloudflare, open Turnstile, choose Add widget, enter your domain and copy both keys here. A Cloudflare account is free and the site does not have to use Cloudflare otherwise.', 'adc-security' ),
				'risk'  => __( 'Wrong keys make the challenge fail and nobody can log in through the form. Test in a private window right after saving; switch the captcha type back to None if it fails.', 'adc-security' ),
			),
			'login_honeypot'         => array(
				'title'   => __( 'Honeypot field', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Invisible to people and safe to turn on.', 'adc-security' ) ),
				'what'    => __( 'Adds a field to the login form that people never see. Simple bots fill in every field they find; when this one is filled, the login is refused.', 'adc-security' ),
				'risk'    => __( 'Some password managers fill hidden fields by mistake. If a user cannot log in only when autofilling, turn this off.', 'adc-security' ),
			),

			/* ---------- Two-factor & passwords ---------- */

			'2fa_setup'              => array(
				'title' => __( 'Two-factor authentication', 'adc-security' ),
				'what'  => __( "After your password, WordPress asks for a 6-digit code from an app on your phone. The code changes every 30 seconds, so a stolen password alone is no longer enough.\n\nAny standard authenticator app works: Google Authenticator, Microsoft Authenticator, Aegis, 1Password, Bitwarden.", 'adc-security' ),
				'when'  => __( 'For every administrator. It is the single most effective protection against stolen passwords.', 'adc-security' ),
				'risk'  => __( "Lose your phone and you need a recovery code. They are shown once, right after you turn 2FA on: print them or store them in a password manager. Each works one time.\n\nNo phone and no codes? Another administrator can turn 2FA off on your profile, or rename the plugin folder over FTP.", 'adc-security' ),
			),
			'2fa_required_roles'     => array(
				'title'   => __( 'Require 2FA for roles', 'adc-security' ),
				'verdict' => array( 'care', __( 'Turn on 2FA for your own account before you require it.', 'adc-security' ) ),
				'what'    => __( 'Users with the selected roles must set up two-factor authentication. After the grace period they are sent to the setup screen on every wp-admin page until they do.', 'adc-security' ),
				'when'    => __( 'Administrators always; editors and shop managers when they can publish or see customer data.', 'adc-security' ),
				'risk'    => __( 'Users who cannot set it up (no smartphone) are stuck on the setup screen. Untick the role and save to release everyone at once.', 'adc-security' ),
			),
			'2fa_grace_days'         => array(
				'title' => __( 'Grace period', 'adc-security' ),
				'what'  => __( 'How many days required users can keep working before they have to set up 2FA. 0 means immediately, on their next page load.', 'adc-security' ),
				'when'  => __( 'Give a team a few days (7 is common) and tell them it is coming.', 'adc-security' ),
			),
			'2fa_disable_application_passwords' => array(
				'title' => __( 'Block application passwords', 'adc-security' ),
				'what'  => __( 'Application passwords are extra passwords that apps and services (the WordPress mobile app, Zapier, some backup tools) use to log in without 2FA. This blocks them for roles that must use 2FA, so 2FA cannot be bypassed.', 'adc-security' ),
				'risk'  => __( 'Integrations that log in as those users stop working. Check Users, Profile, Application Passwords to see which ones exist before turning this on.', 'adc-security' ),
			),
			'password_min_length'    => array(
				'title' => __( 'Minimum password length', 'adc-security' ),
				'what'  => __( 'New and changed passwords must have at least this many characters. Length matters more than symbols: 12 characters or more is a good minimum.', 'adc-security' ),
				'risk'  => __( 'Existing passwords keep working; the rule applies the next time a password is set.', 'adc-security' ),
			),
			'password_block_common'  => array(
				'title' => __( 'Block common passwords', 'adc-security' ),
				'what'  => __( 'Refuses passwords that appear on lists of the most used passwords, like "password123". These are the first ones attackers try.', 'adc-security' ),
				'risk'  => __( 'Nothing breaks; users are simply asked to choose a different password.', 'adc-security' ),
			),
			'password_check_hibp'    => array(
				'title' => __( 'Check against known breaches', 'adc-security' ),
				'what'  => __( "Checks a new password against Have I Been Pwned, a public list of billions of passwords leaked from other websites. A leaked password is refused even if it looks strong.\n\nThe password itself never leaves your site: only the first 5 characters of a scrambled version (a hash) are sent, and the match is done on your server.", 'adc-security' ),
				'risk'  => __( 'Each password change makes one request to an outside service. If that service is down, the check is skipped and the password is accepted.', 'adc-security' ),
				'dev'   => __( 'k-anonymity range query: SHA-1 prefix of 5 hex characters to api.pwnedpasswords.com/range/.', 'adc-security' ),
			),

			/* ---------- Hardening ---------- */

			'hide_wp_version'        => array(
				'title'   => __( 'Hide WordPress version', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Harmless, small benefit.', 'adc-security' ) ),
				'what'    => __( 'Removes the WordPress version number from your page source and feeds, so scanners cannot instantly tell which known problems apply.', 'adc-security' ),
				'risk'    => __( 'Nothing breaks. On its own it is not protection; keeping WordPress updated is what actually helps.', 'adc-security' ),
			),
			'disable_xmlrpc'         => array(
				'title'   => __( 'Disable XML-RPC', 'adc-security' ),
				'verdict' => array( 'care', __( 'Safe for most sites. Check the list below first.', 'adc-security' ) ),
				'what'    => __( 'XML-RPC is an old way for outside programs to talk to WordPress. Today it is mostly used by attackers, who can test hundreds of passwords in a single request. Turning it off also stops pingbacks, which use the same endpoint.', 'adc-security' ),
				'when'    => __( 'When you do not use the services below. Most sites built in the last few years do not.', 'adc-security' ),
				'risk'    => __( 'Stops working: the official WordPress mobile app on older setups, Jetpack, some desktop blogging tools and some "post by email" or remote publishing services. Pingbacks stop as well. Turn it off again and save if one of them stops connecting.', 'adc-security' ),
			),
			'disable_file_editor'    => array(
				'title'   => __( 'Disable file editor', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Recommended for every live site.', 'adc-security' ) ),
				'what'    => __( 'Removes the built-in code editor for themes and plugins from wp-admin. If someone ever gets into an admin account, they cannot paste malicious code into your site from the browser.', 'adc-security' ),
				'risk'    => __( 'Developers who edit code from wp-admin have to use FTP or their host\'s file manager instead. Nothing on the public site changes.', 'adc-security' ),
			),
			'htaccess_rules'         => array(
				'title'   => __( 'Server rules (.htaccess)', 'adc-security' ),
				'verdict' => array( 'care', __( 'Apache and LiteSpeed only. Saving does not apply them; press Apply.', 'adc-security' ) ),
				'what'    => __( "Adds fixed protective rules to the .htaccess file, which the web server reads before WordPress runs. They block access to sensitive files, stop uploaded files from running as code and turn off folder listings.\n\nThe plugin writes only its own tested rules, between its own markers, and keeps a backup.", 'adc-security' ),
				'when'    => __( 'When the Server status line shows Apache or LiteSpeed. Nginx servers ignore .htaccess; ask your host to add equivalent rules there.', 'adc-security' ),
				'risk'    => __( "\"Limit request size\" blocks uploads and imports larger than 128 MB. \"Disable PHP execution\" can break the rare plugin that runs its own scripts from those folders.\n\nIf the site shows a server error after applying, press Revert on this screen. If wp-admin is unreachable, open .htaccess with your host's file manager and delete the lines between the ADC Security markers.", 'adc-security' ),
			),
			'disable_rest_api'       => array(
				'title'   => __( 'Restrict REST API', 'adc-security' ),
				'verdict' => array( 'expert', __( 'Can break contact forms and plugins that rely on public REST routes. Test carefully.', 'adc-security' ) ),
				'what'    => __( 'The REST API is how the block editor, many plugins and apps read and write site data. This makes it answer only logged-in users, while still allowing WooCommerce cart and checkout blocks (Store API) and the plugin\'s CSP violation reports.', 'adc-security' ),
				'when'    => __( 'Sites where visitors do not need public plugin APIs. "Prevent user enumeration" already hides the user list, which is the main privacy concern.', 'adc-security' ),
				'risk'    => __( 'WooCommerce cart/checkout blocks and CSP reports keep working, but contact forms, search widgets, embeds and decoupled front-ends may stop working for visitors unless their route prefix is allowed. Turn it off and save to undo.', 'adc-security' ),
				'dev'     => __( 'Use the <code>adc_security_public_rest_routes</code> filter to allow additional route prefixes for visitors (for example <code>/contact-form-7/v1</code>).', 'adc-security' ),
			),
			'vulnerability_feed_enabled' => array(
				'title' => __( 'Known vulnerability feed', 'adc-security' ),
				'what'  => __( "Once a day, compares your WordPress version and all installed plugins and themes with a free public database of published security problems (each has a code like CVE-2026-12345). Matches show on the Dashboard with the version that fixes them, and an email is sent once for each new problem.\n\nOnly the WordPress version and plugin and theme directory names (slugs) are sent. No users, addresses or content.", 'adc-security' ),
				'risk'    => __( 'A match does not mean you were hacked; it means an update is due. No match does not prove a plugin or theme is safe, only that nothing is listed yet. Keep updating either way.', 'adc-security' ),
			),
			'security_headers'       => array(
				'title'   => __( 'Security headers', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Safe for most sites.', 'adc-security' ) ),
				'what'    => __( 'Short instructions your site sends to the visitor\'s browser with every page: do not let other sites put this page in a frame, do not guess file types, keep the address you came from private. Browsers follow them automatically.', 'adc-security' ),
				'risk'    => __( 'The frame protection stops other sites from embedding yours. If a page builder preview, a partner site or a booking widget shows your page inside a frame, adjust the frame option under Advanced.', 'adc-security' ),
			),
			'csp'                    => array(
				'title'   => __( 'Content-Security-Policy', 'adc-security' ),
				'verdict' => array( 'expert', __( 'Powerful but easy to get wrong. Always start in test mode.', 'adc-security' ) ),
				'what'    => __( "A list of the outside places your pages may load scripts, styles, fonts and frames from, such as Google Analytics or your chat widget. If a hacked plugin or a malicious ad tries to load code from anywhere else, the browser refuses.\n\nStandard builds the list for you from the services you tick. Custom lets you paste your own.", 'adc-security' ),
				'when'    => __( 'After the basics are in place. Turn it on in test mode (Report-Only) first: nothing is blocked, the browser only reports what would have been, and those reports appear under Blocked sources.', 'adc-security' ),
				'risk'    => __( "Anything missing from the list stops working for visitors: analytics, chat, video embeds, payment forms, fonts. Watch the Blocked sources list for a few days, press Allow for everything legitimate, then switch test mode off.\n\nTo undo instantly, turn test mode back on or set the policy to Off and save.", 'adc-security' ),
				'dev'     => __( 'Standard mode always appends frame-ancestors \'self\', base-uri \'self\', form-action \'self\' and object-src \'none\'. Violation reports are collected through report-uri.', 'adc-security' ),
			),
			'referrer_policy'        => array(
				'title' => __( 'Referrer policy', 'adc-security' ),
				'what'  => __( 'When a visitor clicks a link to another site, the browser tells that site which page they came from. This setting decides how much of your address is shared: everything, only your domain, or nothing.', 'adc-security' ),
				'risk'  => __( 'Sharing nothing can hide your site as a traffic source in partners\' analytics. "strict-origin-when-cross-origin" is the modern default and fits almost every site.', 'adc-security' ),
			),
			'permissions_policy'     => array(
				'title' => __( 'Permissions policy', 'adc-security' ),
				'what'  => __( 'Decides which browser features your pages and anything embedded in them may ask for: camera, microphone, location, payments, USB. Turning off what you do not use stops a hijacked embed from asking.', 'adc-security' ),
				'risk'  => __( 'A booking widget that needs location, a video call embed, or Apple Pay and Google Pay buttons need their feature allowed. Re-enable the feature if one of them stops working.', 'adc-security' ),
			),
			'hsts'                   => array(
				'title'   => __( 'Strict-Transport-Security (HSTS)', 'adc-security' ),
				'verdict' => array( 'care', __( 'Only when HTTPS works everywhere on this domain.', 'adc-security' ) ),
				'what'    => __( 'Tells browsers to always open your site over a secure connection (HTTPS), even if someone types http:// or follows an old link. The browser remembers this for the time you set.', 'adc-security' ),
				'when'    => __( 'Your certificate is valid and every page loads over HTTPS. Start with a short time (one day) and raise it to a year once you are sure.', 'adc-security' ),
				'risk'    => __( "While the browser remembers it, your site cannot be opened without a working certificate, not even to fix it. \"Include subdomains\" applies the same to every subdomain, including ones on other servers.\n\n\"Preload\" asks browsers to build the rule in permanently; removing it takes months. Only tick it if you are certain.\n\nIf the header appears twice, the server already sends it; turn it off here or there.", 'adc-security' ),
			),
			'prevent_user_enumeration' => array(
				'title'   => __( 'Prevent user enumeration', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Safe for most sites.', 'adc-security' ) ),
				'what'    => __( 'WordPress lets anyone discover usernames, for example by visiting yoursite.com/?author=1 or yoursite.com/?author_name=admin. Attackers collect them so they only have to guess the password. This blocks those author query parameters and the REST users endpoints.', 'adc-security' ),
				'risk'    => __( 'Public author pages (yoursite.com/author/name) stay available. Author sitemaps from some SEO plugins may be affected; turn it off if your site relies on them.', 'adc-security' ),
			),
			'disable_pingbacks'      => array(
				'title'   => __( 'Turn off pingbacks', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Safe for almost every site.', 'adc-security' ) ),
				'what'    => __( 'Pingbacks are automatic "someone linked to you" notices between blogs. They are rarely used today and are abused to make your site attack others or to send spam.', 'adc-security' ),
				'risk'    => __( 'You stop receiving those notices. Existing comments are not touched.', 'adc-security' ),
			),
			'disable_script_concat'  => array(
				'title'   => __( 'Disable admin script bundling', 'adc-security' ),
				'verdict' => array( 'expert', __( 'Low impact. Fine to leave as is.', 'adc-security' ) ),
				'what'    => __( 'WordPress bundles wp-admin scripts into one download. The bundling address can be used to probe which scripts a site has. This turns bundling off.', 'adc-security' ),
				'risk'    => __( 'wp-admin loads a few more files per page, which can feel slightly slower on slow connections. Nothing on the public site changes.', 'adc-security' ),
				'dev'     => __( 'Defines CONCATENATE_SCRIPTS as false.', 'adc-security' ),
			),
			'alert_admin_username'   => array(
				'title' => __( 'Warn about the "admin" username', 'adc-security' ),
				'what'  => __( 'Shows administrators a reminder while an account named "admin" exists. It is the first username every attacker tries.', 'adc-security' ),
				'when'  => __( 'Keep it on. To fix the warning, create a new administrator with a different name, log in with it, and delete the old account, giving its posts to the new one.', 'adc-security' ),
			),
			'auto_updates'           => array(
				'title' => __( 'Automatic updates', 'adc-security' ),
				'what'  => __( 'Lets WordPress install updates for plugins, themes and WordPress itself in the background. Most attacks use problems that already have a fix; automatic updates close that gap within hours.', 'adc-security' ),
				'when'  => __( 'Sites without someone who updates them every week. "Default" keeps whatever WordPress or your host already does.', 'adc-security' ),
				'risk'  => __( 'An update can occasionally break a feature or a layout. Keep daily backups so you can roll back, and check the site after major WordPress releases.', 'adc-security' ),
			),
			'security_keys'          => array(
				'title'   => __( 'Security keys', 'adc-security' ),
				'verdict' => array( 'care', __( 'Logs everyone out, including you.', 'adc-security' ) ),
				'what'    => __( 'Security keys (also called salts) are long secret values in wp-config.php that WordPress uses to sign login cookies. New keys are generated on this server and make every existing login cookie invalid. Two-factor authentication keeps working.', 'adc-security' ),
				'when'    => __( 'After a suspected break-in, after an administrator leaves, or if the keys were never changed from a default install.', 'adc-security' ),
				'risk'    => __( 'Everyone, including you, has to log in again. Two-factor authentication keeps working, so you do not need to set it up again. The plugin backs up the old keys first; Restore puts them back. wp-config.php must be writable for this to work.', 'adc-security' ),
			),

			/* ---------- Firewall ---------- */

			'firewall'               => array(
				'title'   => __( 'Firewall', 'adc-security' ),
				'verdict' => array( 'safe', __( 'Start in Log only, switch to Block after a week of clean logs.', 'adc-security' ) ),
				'what'    => __( "Checks every request before WordPress starts and stops the ones shaped like known attacks: path tricks, attacks on published WordPress problems, and similar.\n\nLog only records what would have been blocked without blocking anything. Block stops matching requests with a \"Forbidden\" page.", 'adc-security' ),
				'when'    => __( 'On every site. Leave it in Log only for a few days, check Recent matches for anything that looks like your own traffic, then switch to Block.', 'adc-security' ),
				'risk'    => __( "A rule can occasionally match a legitimate plugin request. Switch that rule to Log only, or the whole firewall back to Log only.\n\nLocked out completely? Add define( 'ADC_SECURITY_DISABLE_FIREWALL', true ); to wp-config.php through your host's file manager.", 'adc-security' ),
			),
			'virtual_patching'       => array(
				'title' => __( 'Known WordPress vulnerabilities', 'adc-security' ),
				'what'  => __( "When a security problem in WordPress itself is published, attackers start using it within days, often before sites are updated. Each rule here is a temporary shield for one such problem: it blocks the attack while you wait to update.\n\n\"Not needed\" means your WordPress version already contains the fix. That is the best possible status.", 'adc-security' ),
				'when'    => __( 'Keep the rules on while a WordPress update is pending, or if a host or plugin prevents updating right away.', 'adc-security' ),
				'risk'    => __( 'A shield is not the fix. Updating WordPress is. Severity (Critical, High, Medium) tells you how urgent the update is.', 'adc-security' ),
			),
			'firewall_ip_unreliable' => array(
				'title' => __( 'Why some rules are forced to Log only', 'adc-security' ),
				'what'  => __( 'Some rules depend on knowing who the visitor is. The plugin detected that the visitor address it sees is probably your proxy or CDN, not the real visitor. Blocking on that address could block everyone at once, so those rules only log.', 'adc-security' ),
				'when'  => __( 'Set the trusted proxy header and trusted proxy IPs on the Login Security tab. The rules unlock automatically once the real visitor address is known.', 'adc-security' ),
			),

			/* ---------- Dashboard ---------- */

			'php_status'             => array(
				'title' => __( 'PHP version and security fixes', 'adc-security' ),
				'what'  => __( 'PHP is the language your site runs on, installed and updated by your host. Some PHP versions contain published security problems that can let an attacker run code on the server.', 'adc-security' ),
				'when'  => __( "Ask your host to move the site to the PHP version shown, usually a single click in the hosting panel. You can send them this:\n\n\"Please update PHP for my site to the latest patch release of its branch, or confirm the security fixes for the CVEs listed are backported.\"", 'adc-security' ),
				'risk'  => __( 'Some hosts apply the fix without changing the version number (a backport). In that case the warning stays even though you are safe; ask your host to confirm.', 'adc-security' ),
			),
			'file_integrity'         => array(
				'title' => __( 'File integrity scan', 'adc-security' ),
				'what'  => __( 'Once a week, compares the files of WordPress and your WordPress.org plugins with the official copies, looks for unknown program files inside WordPress itself, and looks for program files hidden in the uploads folder, where only images and documents belong.', 'adc-security' ),
				'when'  => __( 'A finding means a file differs from the original or is in a place it should not be. If you did not change it on purpose, reinstall that plugin or WordPress from Dashboard, Updates, and ask a developer to look at unknown files in uploads.', 'adc-security' ),
			),
			'component_health'       => array(
				'title' => __( 'Component health scan', 'adc-security' ),
				'what'  => __( 'Once a day, checks all installed plugins for warning signs: removed from the WordPress.org directory (often for security reasons), or not updated in over two years. With the vulnerability feed on, it also checks WordPress and all installed plugins and themes for published security problems (sending only the WordPress version and their directory names/slugs) and emails you once for each new problem.', 'adc-security' ),
				'when'  => __( 'For a flagged plugin or theme, update it if an update exists. If it was removed or abandoned, look for a maintained replacement.', 'adc-security' ),
			),

			'https'                  => array(
				'title' => __( 'HTTPS', 'adc-security' ),
				'what'  => __( 'HTTPS encrypts everything between the visitor and your site, including passwords typed into the login form. Browsers mark sites without it as "Not secure".', 'adc-security' ),
				'when'  => __( 'Always. Most hosts include a free certificate (Let\'s Encrypt) that you switch on in the hosting panel. Then change both addresses in Settings, General to start with https://.', 'adc-security' ),
				'risk'  => __( 'Images or scripts still linked with http:// show a warning until they are updated; a search-and-replace plugin fixes old links in your content.', 'adc-security' ),
			),

			/* ---------- WooCommerce ---------- */

			'woo_monitor_mode'       => array(
				'title'   => __( 'Monitor mode', 'adc-security' ),
				'verdict' => array( 'safe', __( 'On by default, so nothing is blocked until you decide.', 'adc-security' ) ),
				'what'    => __( 'Every checkout and registration rule still runs, but instead of rejecting an order it only records the reason in the Activity log and marks the order for review.', 'adc-security' ),
				'when'    => __( 'Leave it on for a week or two. If the flagged orders in the log are all fake, untick it to start blocking.', 'adc-security' ),
			),
			'woo_checkout_min_seconds' => array(
				'title' => __( 'Minimum checkout time', 'adc-security' ),
				'what'  => __( 'Scripts add to cart and pay within a second; people take longer. Orders placed faster than this, counted from the first visit to the cart or checkout, are refused.', 'adc-security' ),
				'risk'  => __( 'Express buttons (Apple Pay, Google Pay) and returning customers can be quick. Keep it low, around 3 seconds.', 'adc-security' ),
			),
			'woo_checkout_referrer_check' => array(
				'title'   => __( 'Origin / Referer check', 'adc-security' ),
				'verdict' => array( 'expert', __( 'Test with monitor mode first.', 'adc-security' ) ),
				'what'    => __( 'Browsers say which site a form was sent from. Orders sent from another site, or by a script that never visited yours, are refused. "Require same-site" also refuses orders that say nothing at all.', 'adc-security' ),
				'risk'    => __( 'Headless shops, shops spread over several domains and some privacy browsers can be blocked, especially with "Require same-site". Set it to Off to undo.', 'adc-security' ),
			),
			'woo_order_limits'       => array(
				'title' => __( 'Order limits', 'adc-security' ),
				'what'  => __( "Card testers place many small orders to find out which stolen cards still work. These limits cap how many orders one address, email, phone number or billing address can place within the time window.\n\n0 turns a single limit off.", 'adc-security' ),
				'risk'  => __( 'Offices, families and wholesale customers legitimately share an address or phone. Raise the phone and address limits for B2B shops, and check monitor mode results before blocking.', 'adc-security' ),
			),
			'woo_block_disposable_emails' => array(
				'title' => __( 'Block disposable emails', 'adc-security' ),
				'what'  => __( 'Refuses throwaway mailboxes (mailinator.com, yopmail.com and similar) at checkout and registration. They are favoured by fraudsters because they leave no trace.', 'adc-security' ),
				'risk'  => __( 'A few privacy-minded customers use such addresses honestly; they will be asked for another email.', 'adc-security' ),
			),
			'woo_checkout_turnstile' => array(
				'title' => __( 'Turnstile on checkout', 'adc-security' ),
				'what'  => __( 'Adds the Cloudflare Turnstile check to the classic checkout. Usually invisible to customers, it stops automated orders.', 'adc-security' ),
				'risk'  => __( 'Needs the keys from the Captcha tab. The Checkout block is not covered. Every bot check adds a little friction, so use it when card testing is actually happening.', 'adc-security' ),
			),
		);

		/**
		 * Filter the help topics shown behind the "Explain" buttons.
		 *
		 * @param array $topics Topic id => array( title, verdict, what, when, risk, dev ).
		 */
		$topics = apply_filters( 'adc_security_help_topics', $topics );

		return $topics;
	}
}
