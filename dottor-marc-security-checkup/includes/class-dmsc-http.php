<?php
/**
 * Requests from the site to itself ("loopback").
 *
 * Exposed files are checked by downloading them, not by reading the
 * configuration: file permissions say nothing here, because the web server
 * user owns the files (a -rw------- file is still served to anyone).
 *
 * Many hosts block loopback requests: when the site cannot reach itself the
 * checks that depend on it are reported as "not verifiable", never as passed.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

/**
 * Requests of the site to itself.
 */
class DMSC_Http {

	/**
	 * Cached answer of the home page: status code, 0 when there was none.
	 *
	 * @var int|null
	 */
	private static $home = null;

	/**
	 * Request arguments for an anonymous visitor: no cookies, no redirects.
	 *
	 * @param array $extra Extra arguments.
	 * @return array
	 */
	public static function args( $extra = array() ) {
		return array_merge(
			array(
				'timeout'             => 8,
				'redirection'         => 0,
				'cookies'             => array(),
				'limit_response_size' => 4096,
				/** This filter is documented in wp-includes/class-wp-http-streams.php */
				'sslverify'           => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
				'user-agent'          => 'DottorMarcSecurityCheckup/' . DMSC_VERSION . '; ' . home_url( '/' ),
			),
			$extra
		);
	}

	/**
	 * GET as an anonymous visitor.
	 *
	 * @param string $url  URL.
	 * @param array  $args Extra arguments.
	 * @return array|WP_Error
	 */
	public static function get( $url, $args = array() ) {
		return wp_remote_get( $url, self::args( $args ) );
	}

	/**
	 * POST as an anonymous visitor.
	 *
	 * @param string $url  URL.
	 * @param array  $args Extra arguments.
	 * @return array|WP_Error
	 */
	public static function post( $url, $args = array() ) {
		return wp_remote_post( $url, self::args( $args ) );
	}

	/**
	 * Status code of the home page requested by the site itself, 0 if it
	 * could not be requested.
	 *
	 * @return int
	 */
	private static function home_code() {
		if ( null === self::$home ) {
			self::$home = (int) wp_remote_retrieve_response_code( self::get( home_url( '/' ) ) );
		}
		return self::$home;
	}

	/**
	 * Whether the site can send requests to itself. The answer may still be a
	 * refusal: see conclusive() before reporting a pass.
	 *
	 * @return bool
	 */
	public static function loopback_ok() {
		return self::home_code() > 0;
	}

	/**
	 * Whether a response proves that something is NOT reachable.
	 *
	 * What a response shows is always a fact, but its absence proves nothing
	 * when the request failed (time-out, server error, too many requests),
	 * when it was only sent to the same address with another scheme or host
	 * name, or when the home page itself is refused: then a firewall is
	 * answering the site differently from any other visitor.
	 *
	 * @param array|WP_Error $response Response.
	 * @param string         $url      Requested URL.
	 * @return bool
	 */
	public static function conclusive( $response, $url ) {
		foreach ( array( self::home_code(), (int) wp_remote_retrieve_response_code( $response ) ) as $code ) {
			if ( 0 === $code || 429 === $code || $code >= 500 ) {
				return false;
			}
		}
		if ( in_array( self::home_code(), array( 401, 403, 407 ), true ) ) {
			return false;
		}
		$location = wp_remote_retrieve_header( $response, 'location' );
		if ( is_array( $location ) ) {
			$location = end( $location );
		}
		return ! $location || ! self::same_address( $location, $url );
	}

	/**
	 * Whether two URLs differ at most in scheme and host name.
	 *
	 * @param string $a URL.
	 * @param string $b URL.
	 * @return bool
	 */
	private static function same_address( $a, $b ) {
		$address = static function ( $url ) {
			$p = wp_parse_url( $url );
			$p = is_array( $p ) ? $p : array();
			return ( isset( $p['path'] ) ? $p['path'] : '/' ) . '?' . ( isset( $p['query'] ) ? $p['query'] : '' );
		};
		return $address( $a ) === $address( $b );
	}

	/**
	 * "Not verifiable" finding for checks that need the loopback.
	 *
	 * @param string $id      Machine id.
	 * @param string $section Section.
	 * @param string $what    What could not be checked.
	 * @param string $why     Reason, if it is not that requests are blocked.
	 * @return array
	 */
	public static function unknown( $id, $section, $what, $why = '' ) {
		return DMSC_Report::finding(
			$id,
			$section,
			'unknown',
			$what,
			'' !== $why ? $why : __( 'The site cannot send requests to itself (the host or a firewall blocks them), so this check cannot run from here. It is not a pass: it has to be verified from outside.', 'dottor-marc-security-checkup' )
		);
	}

	/**
	 * Reason for a check that started but got answers that prove nothing.
	 *
	 * @return string
	 */
	public static function inconclusive_reason() {
		return __( 'Some requests of the site to itself got no usable answer (time-out, server error, refused or redirected request), so this check could not be completed from here. It is not a pass: it has to be verified from outside.', 'dottor-marc-security-checkup' );
	}
}
