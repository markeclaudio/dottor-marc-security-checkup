<?php
/**
 * Protections the administrator can switch on and off.
 *
 * They are filters applied while the plugin is active, not changes to files or
 * to the web server: switching one off, or deactivating the plugin, puts the
 * site back exactly as it was.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

/**
 * Protections switched on and off by the administrator.
 */
class DMSC_Protect {

	const OPTION = 'dmsc_protections';

	const KEYS = array( 'block_xmlrpc', 'hide_users', 'no_app_passwords', 'no_file_edit' );

	/**
	 * Applies the active protections. Runs while plugins are being loaded.
	 */
	public static function init() {
		if ( self::active( 'block_xmlrpc' ) ) {
			add_action( 'plugins_loaded', array( __CLASS__, 'refuse_xmlrpc' ), 0 );
		}
		if ( self::active( 'hide_users' ) ) {
			add_filter( 'rest_endpoints', array( __CLASS__, 'hide_users_endpoint' ) );
			add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'hide_users_sitemap' ), 10, 2 );
			add_action( 'template_redirect', array( __CLASS__, 'refuse_author_query' ), 1 );
		}
		if ( self::active( 'no_app_passwords' ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
		if ( self::active( 'no_file_edit' ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- WordPress constant.
		}
	}

	/**
	 * Whether a protection is on.
	 *
	 * @param string $key Key.
	 * @return bool
	 */
	public static function active( $key ) {
		$o = get_option( self::OPTION, array() );
		return is_array( $o ) && ! empty( $o[ $key ] );
	}

	/**
	 * Switches a protection on. It works from the next request.
	 *
	 * @param string $key Key.
	 */
	public static function enable( $key ) {
		$o         = get_option( self::OPTION, array() );
		$o         = is_array( $o ) ? $o : array();
		$o[ $key ] = true;
		update_option( self::OPTION, self::sanitize( $o ) );
	}

	/**
	 * Keeps only the known keys, as booleans.
	 *
	 * @param mixed $input Input.
	 * @return array
	 */
	public static function sanitize( $input ) {
		$input = is_array( $input ) ? $input : array();
		$out   = array();
		foreach ( self::KEYS as $key ) {
			$out[ $key ] = ! empty( $input[ $key ] );
		}
		return $out;
	}

	/**
	 * Labels and side effects, for the settings tab.
	 *
	 * @return array key => array( label, description )
	 */
	public static function labels() {
		return array(
			'block_xmlrpc'     => array(
				__( 'Block XML-RPC', 'dottor-marc-security-checkup' ),
				__( 'Every request to xmlrpc.php is refused. Jetpack and some mobile apps need it.', 'dottor-marc-security-checkup' ),
			),
			'hide_users'       => array(
				__( 'Hide usernames', 'dottor-marc-security-checkup' ),
				__( 'Visitors who are not logged in cannot list the users with the REST API, ?author=N or the sitemap. Author pages keep working.', 'dottor-marc-security-checkup' ),
			),
			'no_app_passwords' => array(
				__( 'Disable application passwords', 'dottor-marc-security-checkup' ),
				__( 'Integrations that use an application password stop working. The passwords are not deleted.', 'dottor-marc-security-checkup' ),
			),
			'no_file_edit'     => array(
				__( 'Disable the plugin and theme editor', 'dottor-marc-security-checkup' ),
				__( 'PHP files can no longer be edited from the dashboard. Updates keep working.', 'dottor-marc-security-checkup' ),
			),
		);
	}

	/**
	 * Refuses XML-RPC requests before WordPress reads them.
	 */
	public static function refuse_xmlrpc() {
		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return;
		}
		status_header( 403 );
		exit;
	}

	/**
	 * Removes the users endpoints for visitors.
	 *
	 * @param array $endpoints Endpoints.
	 * @return array
	 */
	public static function hide_users_endpoint( $endpoints ) {
		if ( ! is_user_logged_in() ) {
			foreach ( array_keys( $endpoints ) as $route ) {
				if ( 0 === strpos( $route, '/wp/v2/users' ) ) {
					unset( $endpoints[ $route ] );
				}
			}
		}
		return $endpoints;
	}

	/**
	 * Removes the users from the sitemap.
	 *
	 * @param WP_Sitemaps_Provider $provider Provider.
	 * @param string               $name     Name.
	 * @return WP_Sitemaps_Provider|false
	 */
	public static function hide_users_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Sends ?author=N to the home page before WordPress turns it into the
	 * address of the author page.
	 */
	public static function refuse_author_query() {
		if ( isset( $_GET['author'] ) && ! is_user_logged_in() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public address, nothing is changed.
			wp_safe_redirect( home_url( '/' ) );
			exit;
		}
	}
}
