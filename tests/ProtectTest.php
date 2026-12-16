<?php
/**
 * Protections: off by default, and they close only what they say.
 */
class ProtectTest extends DMSC_TestCase {

	private function users_status() {
		$GLOBALS['wp_rest_server'] = null;
		return rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/users' ) )->get_status();
	}

	public function tear_down() {
		$GLOBALS['wp_rest_server'] = null;
		parent::tear_down();
	}

	public function test_everything_is_off_by_default() {
		foreach ( DMSC_Protect::KEYS as $key ) {
			$this->assertFalse( DMSC_Protect::active( $key ) );
		}
		$this->assertSame( 200, $this->users_status() );
	}

	public function test_users_are_hidden_from_visitors_only() {
		$editor = self::factory()->user->create( array( 'role' => 'editor' ) );
		DMSC_Protect::enable( 'hide_users' );
		DMSC_Protect::init();
		$this->assertSame( 404, $this->users_status() );
		$this->assertFalse( apply_filters( 'wp_sitemaps_add_provider', new stdClass(), 'users' ) );
		$this->assertInstanceOf( 'stdClass', apply_filters( 'wp_sitemaps_add_provider', new stdClass(), 'posts' ) );

		wp_set_current_user( $editor );
		$this->assertSame( 200, $this->users_status(), 'The block editor needs the users.' );
	}

	public function test_author_query_goes_to_the_home_page() {
		DMSC_Protect::enable( 'hide_users' );
		DMSC_Protect::init();
		add_filter(
			'wp_redirect',
			static function ( $to ) {
				throw new RuntimeException( $to );
			}
		);
		$_GET['author'] = '1';
		try {
			DMSC_Protect::refuse_author_query();
			$this->fail( 'Not redirected.' );
		} catch ( RuntimeException $e ) {
			$this->assertSame( home_url( '/' ), $e->getMessage() );
		}
		$this->login_as( 'editor' );
		DMSC_Protect::refuse_author_query();
		unset( $_GET['author'] );
		wp_set_current_user( 0 );
		DMSC_Protect::refuse_author_query();
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_xmlrpc_is_refused() {
		add_filter(
			'status_header',
			static function ( $header, $code ) {
				throw new RuntimeException( (string) $code );
			},
			10,
			2
		);
		DMSC_Protect::refuse_xmlrpc(); // Not an XML-RPC request: nothing happens.
		DMSC_Protect::enable( 'block_xmlrpc' );
		DMSC_Protect::init();
		$this->assertSame( 0, has_action( 'plugins_loaded', array( 'DMSC_Protect', 'refuse_xmlrpc' ) ) );
		define( 'XMLRPC_REQUEST', true );
		$this->expectExceptionMessage( '403' );
		DMSC_Protect::refuse_xmlrpc();
	}

	public function test_application_passwords() {
		DMSC_Protect::enable( 'no_app_passwords' );
		DMSC_Protect::init();
		$this->assertFalse( wp_is_application_passwords_available() );
		$this->assertSame( 'ok', $this->by_id( DMSC_Auth::run() )['app-passwords-off']['severity'] );
	}

	public function test_only_known_settings_are_saved() {
		$this->assertSame(
			array(
				'block_xmlrpc'     => true,
				'hide_users'       => false,
				'no_app_passwords' => false,
				'no_file_edit'     => false,
			),
			DMSC_Protect::sanitize( array( 'block_xmlrpc' => '1', 'other' => '1' ) )
		);
		$this->assertNotContains( true, DMSC_Protect::sanitize( 'x' ) );
	}
}
