<?php
/**
 * The endpoint for Dottor Box: closed to everybody else and indistinguishable
 * from a missing route.
 *
 * The private keys of Dottor Box are not here, of course: the tests use a copy
 * of the class in which only the public keys are replaced.
 */
class RemoteTest extends DMSC_TestCase {

	const ROUTE = '/dmsc/v1/inventory';

	private static $sign;
	private static $box;

	public static function set_up_before_class() {
		parent::set_up_before_class();
		self::$sign = sodium_crypto_sign_keypair();
		self::$box  = sodium_crypto_box_keypair();
		if ( ! class_exists( 'DMSC_Remote_Copy', false ) ) {
			$code = file_get_contents( DMSC_PLUGIN_DIR . '/includes/class-dmsc-remote.php' );
			$code = preg_replace( "/'k1' => '[^']+'/", "'k1' => '" . base64_encode( sodium_crypto_sign_publickey( self::$sign ) ) . "'", $code, 1, $a );
			$code = preg_replace( "/'e1' => '[^']+'/", "'e1' => '" . base64_encode( sodium_crypto_box_publickey( self::$box ) ) . "'", $code, 1, $b );
			$code = str_replace( 'class DMSC_Remote {', 'class DMSC_Remote_Copy {', $code, $c );
			self::assertSame( 3, $a + $b + $c );
			$file = wp_tempnam( 'dmsc-remote' );
			file_put_contents( $file, $code );
			require $file;
			unlink( $file );
		}
	}

	public function set_up() {
		parent::set_up();
		$GLOBALS['wp_rest_server'] = null;
		update_option( 'dmsc_settings', array( 'remote' => true ) );
		remove_filter( 'rest_pre_dispatch', array( 'DMSC_Remote', 'dispatch' ) );
		add_filter( 'rest_pre_dispatch', array( 'DMSC_Remote_Copy', 'dispatch' ), 10, 3 );
		$this->official_core();
	}

	public function tear_down() {
		$GLOBALS['wp_rest_server'] = null;
		parent::tear_down();
	}

	private function body( $changes = array() ) {
		return array_merge(
			array(
				'v'     => 1,
				'kid'   => 'k1',
				'enc'   => 'e1',
				'host'  => 'example.org',
				'ts'    => time(),
				'nonce' => base64_encode( random_bytes( 16 ) ),
				'lang'  => 'en_US',
			),
			$changes
		);
	}

	private function send( $body, $signature = null, $method = 'POST', $route = self::ROUTE ) {
		$raw     = is_string( $body ) ? $body : wp_json_encode( $body );
		$request = new WP_REST_Request( $method, $route );
		$request->set_header( 'Content-Type', 'application/json' );
		$request->set_header( 'X-DMSC-Signature', null === $signature ? base64_encode( sodium_crypto_sign_detached( $raw, sodium_crypto_sign_secretkey( self::$sign ) ) ) : $signature );
		$request->set_body( $raw );
		return rest_do_request( $request );
	}

	/** Decrypts as the scanner does: if this changes, the scanner breaks. */
	private function open( $data ) {
		$this->assertSame( array( 'v', 'kid', 'epk', 'nonce', 'ct' ), array_keys( $data ) );
		$this->assertSame( array( 1, 'e1' ), array( $data['v'], $data['kid'] ) );
		$epk  = base64_decode( $data['epk'] );
		$key  = hash_hkdf( 'sha256', sodium_crypto_scalarmult( sodium_crypto_box_secretkey( self::$box ), $epk ), 32, 'dmsc-v1-inventory', $epk . sodium_crypto_box_publickey( self::$box ) );
		$text = sodium_crypto_aead_chacha20poly1305_ietf_decrypt( base64_decode( $data['ct'] ), $epk, base64_decode( $data['nonce'] ), $key );
		$this->assertIsString( $text );
		return json_decode( $text, true );
	}

	private function assert_missing_route( $response, $method = 'POST', $message = '' ) {
		$other = $this->send( '{}', 'x', $method, '/dmsc/v1/does-not-exist' );
		$this->assertSame( $other->get_status(), $response->get_status(), $message );
		$this->assertSame( $other->get_data(), $response->get_data(), $message );
		$this->assertSame( $other->get_headers(), $response->get_headers(), $message );
	}

	public function test_valid_request() {
		$r = $this->send( $this->body( array( 'host' => 'www.example.org' ) ) );
		$this->assertSame( 200, $r->get_status() );
		$this->assertSame( 'no-store', $r->get_headers()['Cache-Control'] );
		$data = $this->open( $r->get_data() );
		$this->assertSame( array( 'v', 'plugin', 'host', 'time', 'inventory', 'findings' ), array_keys( $data ) );
		$this->assertSame( array( 'wordpress', 'php', 'database', 'server', 'plugins', 'mu_plugins', 'dropins', 'themes', 'collected' ), array_keys( $data['inventory'] ) );
		$this->assertNotEmpty( $data['findings'] );
		foreach ( $data['findings'] as $f ) {
			$this->assertSame( array( 'id', 'section', 'severity', 'title', 'detail', 'fix', 'items', 'count' ), array_keys( $f ) );
		}
		$this->assertGreaterThan( time() - 60, DMSC_Remote::last_verified() );
	}

	public function test_no_personal_data_and_no_server_paths() {
		$id = self::factory()->user->create( array( 'role' => 'administrator', 'user_login' => 'privateperson', 'user_email' => 'private@example.net' ) );
		( new WP_User( $id ) )->add_cap( 'private_cap' );
		WP_Application_Passwords::create_new_application_password( $id, array( 'name' => 'app' ) );
		add_filter( 'wp_is_application_passwords_available', '__return_true' );
		$this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.log' );
		$this->web[ content_url( 'dmsc-test/a.log' ) ] = array( 200, 'x' );

		// The report of this site does name the user: the test is not empty.
		$this->assertStringContainsString( 'privateperson', wp_json_encode( DMSC_Plugin::run_all() ) );

		$text = wp_json_encode( $this->open( $this->send( $this->body() )->get_data() ), JSON_UNESCAPED_SLASHES );
		$this->assertStringContainsString( 'dmsc-test/a.log', $text );
		$this->assertStringNotContainsString( 'privateperson', $text );
		$this->assertStringNotContainsString( 'private@example.net', $text );
		$this->assertStringNotContainsString( untrailingslashit( ABSPATH ), $text );
	}

	public function test_refused_requests_look_like_a_missing_route() {
		$other = sodium_crypto_sign_detached( '{}', sodium_crypto_sign_secretkey( sodium_crypto_sign_keypair() ) );
		$cases = array(
			'no signature'    => array( $this->body(), '' ),
			'wrong signature' => array( $this->body(), base64_encode( $other ) ),
			'not base64'      => array( $this->body(), '***' ),
			'other host'      => array( $this->body( array( 'host' => 'example.net' ) ), null ),
			'too old'         => array( $this->body( array( 'ts' => time() - 400 ) ), null ),
			'in the future'   => array( $this->body( array( 'ts' => time() + 400 ) ), null ),
			'unknown key'     => array( $this->body( array( 'kid' => 'k9' ) ), null ),
			'short nonce'     => array( $this->body( array( 'nonce' => 'abc' ) ), null ),
			// On PHP 8 an array used as a key was a fatal error: a 500 gave the endpoint away.
			'kid is a list'   => array( $this->body( array( 'kid' => array() ) ), '' ),
			'enc is a list'   => array( $this->body( array( 'enc' => array() ) ), '' ),
			'nonce is a list' => array( $this->body( array( 'nonce' => array( 'a' ) ) ), null ),
			'malformed JSON'  => array( '{"v":', '' ),
			'empty'           => array( '', '' ),
			'too long'        => array( $this->body( array( 'lang' => str_repeat( 'a', 3000 ) ) ), null ),
		);
		foreach ( $cases as $name => $case ) {
			$this->assert_missing_route( $this->send( $case[0], $case[1] ), 'POST', $name );
		}
		$this->assertSame( 0, DMSC_Remote::last_verified() );
	}

	public function test_the_endpoint_cannot_be_discovered() {
		foreach ( array( 'GET', 'OPTIONS', 'PUT' ) as $method ) {
			$this->assert_missing_route( $this->send( '{}', 'x', $method ), $method );
		}
		$index = wp_json_encode( rest_do_request( new WP_REST_Request( 'GET', '/' ) )->get_data() );
		$this->assertStringNotContainsString( 'dmsc', $index );
		$this->assertSame( 404, rest_do_request( new WP_REST_Request( 'GET', '/dmsc/v1' ) )->get_status() );
	}

	public function test_off_by_default() {
		delete_option( 'dmsc_settings' );
		$this->assert_missing_route( $this->send( $this->body() ) );
	}

	public function test_a_request_is_accepted_once() {
		$body = $this->body();
		$this->assertSame( 200, $this->send( $body )->get_status() );
		$this->assert_missing_route( $this->send( $body ) );
	}

	public function test_strangers_cannot_use_up_the_allowance() {
		for ( $i = 0; $i < 40; $i++ ) {
			$this->send( $this->body(), 'x' );
		}
		$this->assertSame( 200, $this->send( $this->body() )->get_status() );
	}

	public function test_allowance_for_valid_requests() {
		set_transient( 'dmsc_rate', array( 'm' => (int) floor( time() / 60 ), 'n' => 30 ), 120 );
		$this->assert_missing_route( $this->send( $this->body() ) );
	}

	public function test_the_shipped_keys_are_public_and_valid() {
		foreach ( DMSC_Remote::SIGN_KEYS + DMSC_Remote::ENC_KEYS as $key ) {
			$this->assertSame( 32, strlen( base64_decode( $key, true ) ) );
		}
	}
}
