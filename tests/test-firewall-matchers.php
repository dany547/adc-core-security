<?php
/**
 * Lightweight firewall matcher tests that do not require a WordPress
 * installation. They cover the two pure matchers the request guards rely on:
 * encoded path-traversal detection (CVE-2026-87902) and author query-argument
 * detection (CVE-2026-60137).
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/' );

if ( ! function_exists( 'sanitize_key' ) ) {
	function sanitize_key( $key ) {
		return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
	}
}

require_once ABSPATH . 'includes/class-adc-security-firewall-matchers.php';

$fail = static function ( $message ) {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
};

$assert = static function ( $condition, $message ) use ( $fail ) {
	if ( ! $condition ) {
		$fail( $message );
	}
};

// -------------------------------------------------------------------------
// Path traversal (CVE-2026-87902)
// -------------------------------------------------------------------------

$traversal_payloads = array(
	// As PHP hands it to the plugin: the request body was already decoded once.
	'templates%252E%252E%252F%252E%252E%252Findex' => 'double-encoded traversal (as received by PHP)',
	// The raw body of the published proof of concept.
	'templates%25252E%25252E%25252Findex'          => 'triple-encoded traversal (raw body)',
	'..%2Fwp-config'                                 => 'plain traversal with encoded separator',
	'../../wp-config'                                => 'plain traversal',
	'foo..'                                          => 'trailing double dot',
	"foo\0bar"                                       => 'null byte',
);

foreach ( $traversal_payloads as $payload => $label ) {
	$assert( ADC_Security_Firewall_Matchers::contains_traversal( $payload ), 'Traversal not detected: ' . $label . '.' );
}

$legitimate_payloads = array(
	'about-us'            => 'plain slug',
	'parent/child'        => 'hierarchical page slug',
	'1.5-things'          => 'slug with a single dot',
	'caf%C3%A9'           => 'percent-encoded non-ASCII slug',
	'a%2eb'               => 'encoded single dot',
	'contact'             => 'simple slug',
	''                    => 'empty value',
);

foreach ( $legitimate_payloads as $payload => $label ) {
	$assert( ! ADC_Security_Firewall_Matchers::contains_traversal( $payload ), 'False positive on ' . $label . ' (' . $payload . ').' );
}

$assert( ! ADC_Security_Firewall_Matchers::contains_traversal( array( 'x' ) ), 'Non-string value must not match.' );
$assert( ! ADC_Security_Firewall_Matchers::contains_traversal( null ), 'Null value must not match.' );

// -------------------------------------------------------------------------
// Author query-argument injection (CVE-2026-60137)
// -------------------------------------------------------------------------

$assert( ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author__not_in', '1' ), 'author__not_in must match.' );
$assert( ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author__in', '1,2' ), 'author__in must match.' );
$assert( ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author__not_in', array( 1 ) ), 'Array value must match.' );
$assert( ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author__not_in', '0' ), 'The string "0" is a value and must match.' );

$assert( ! ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author__not_in', '' ), 'Empty value must not match.' );
$assert( ! ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author__not_in', array() ), 'Empty array must not match.' );
$assert( ! ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author', '1' ), 'Plain author argument must not match.' );
$assert( ! ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author_in', '1' ), 'author_in (single underscore) must not match.' );
$assert( ! ADC_Security_Firewall_Matchers::is_author_injection_arg( 'author__not_ins', '1' ), 'Suffixed key must not match.' );
$assert( ! ADC_Security_Firewall_Matchers::is_author_injection_arg( 'myauthor__in', '1' ), 'Prefixed key must not match.' );

$assert(
	ADC_Security_Firewall_Matchers::contains_author_injection_arg( array( 's' => 'x', 'nested' => array( 'author__not_in' => '2' ) ) ),
	'Nested author__not_in must match.'
);
$assert(
	! ADC_Security_Firewall_Matchers::contains_author_injection_arg( array( 'author' => '1', 's' => 'search' ) ),
	'Ordinary request arguments must not match.'
);
$assert(
	! ADC_Security_Firewall_Matchers::contains_author_injection_arg( array( 's' => 'search' ), 99 ),
	'Recursion beyond the depth guard must not match.'
);

// Bracket notation passed to WP_Query directly (author__not_in[0]=1).
$assert(
	ADC_Security_Firewall_Matchers::contains_author_injection_arg( array( 'author__not_in' => array( 0 => '1' ) ) ),
	'Bracket-notation author__not_in must match.'
);

// -------------------------------------------------------------------------
// Probe path stripping for subdirectory installs
// -------------------------------------------------------------------------

$assert(
	'/.env' === ADC_Security_Firewall_Matchers::normalize_probe_path( '/blog/.env', '/blog' ),
	'Subdirectory home path must be stripped before probe matching.'
);
$assert(
	ADC_Security_Firewall_Matchers::is_probe_path( '/blog/.env', '/blog/' ),
	'/blog/.env must match as a probe path when home path is /blog/.'
);
$assert(
	! ADC_Security_Firewall_Matchers::is_probe_path( '/blogger/.env', '/blog' ),
	'Partial directory prefix must not be stripped.'
);

// -------------------------------------------------------------------------
// Comment shortcode C-style escapes (GHSA-cr2m-2j4r-3v3x)
// -------------------------------------------------------------------------

$assert( '\x3c' === ADC_Security_Firewall_Matchers::find_shortcode_escape( '[caption id="\x3cimg"]hi[/caption]' ), 'Hex < escape must match.' );
$assert( '\X3E' === ADC_Security_Firewall_Matchers::find_shortcode_escape( '[caption id="\X3E"]' ), 'Uppercase hex > escape must match.' );
$assert( '\x0022' === ADC_Security_Firewall_Matchers::find_shortcode_escape( '[caption id="\x0022"]' ), 'Leading-zero hex quote escape must match.' );
$assert( '\074' === ADC_Security_Firewall_Matchers::find_shortcode_escape( '[caption id="\074"]' ), 'Octal < escape must match.' );
$assert( '\0047' === ADC_Security_Firewall_Matchers::find_shortcode_escape( '[caption id="\0047"]' ), 'Leading-zero octal single-quote escape must match.' );
$assert( null === ADC_Security_Firewall_Matchers::find_shortcode_escape( '[caption id="\\\\x3c"]' ), 'Escaped backslash before x3c must not match.' );
$assert( '\x3c' === ADC_Security_Firewall_Matchers::find_shortcode_escape( '[caption id="\\\\\\x3c"]' ), 'Escaped backslash followed by hex escape must match.' );
$assert( null === ADC_Security_Firewall_Matchers::find_shortcode_escape( '[caption id="\741"]' ), '3-digit octal \741 does not decode to < and must not match.' );

echo 'Firewall matcher tests passed.' . PHP_EOL;
