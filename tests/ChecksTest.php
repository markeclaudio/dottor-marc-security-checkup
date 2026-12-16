<?php
/**
 * The checks: what is found, and above all that "OK" is never said about
 * something that was not verified.
 */
class ChecksTest extends DMSC_TestCase {

	const METHODS = '<?xml version="1.0"?><methodResponse><string>system.multicall</string></methodResponse>';

	private function auth() {
		return $this->by_id( DMSC_Auth::run() );
	}

	private function files() {
		return $this->by_id( DMSC_Files::run() );
	}

	public function inconclusive_answers() {
		return array(
			'time-out'             => array( 'error' ),
			'server error'         => array( array( 503, '' ) ),
			'too many requests'    => array( array( 429, '' ) ),
			'other scheme'         => array( 'scheme' ),
		);
	}

	private function inconclusive( $answer, $url ) {
		if ( 'error' === $answer ) {
			return new WP_Error( 'http_request_failed', 'timed out' );
		}
		if ( 'scheme' === $answer ) {
			return array( 301, '', array( 'location' => set_url_scheme( $url, 'https' ) ) );
		}
		return $answer;
	}

	public function test_xmlrpc_found_and_refused() {
		$this->web[ site_url( 'xmlrpc.php' ) ] = array( 200, self::METHODS );
		$this->assertSame( 'medium', $this->auth()['xmlrpc-on']['severity'] );

		$this->web[ site_url( 'xmlrpc.php' ) ] = array( 403, '' );
		$this->assertSame( 'ok', $this->auth()['xmlrpc-off']['severity'] );
	}

	/** @dataProvider inconclusive_answers */
	public function test_xmlrpc_without_a_usable_answer_is_not_a_pass( $answer ) {
		$url               = site_url( 'xmlrpc.php' );
		$this->web[ $url ] = $this->inconclusive( $answer, $url );
		$found             = $this->auth();
		$this->assertArrayNotHasKey( 'xmlrpc-off', $found );
		$this->assertSame( 'unknown', $found['xmlrpc-unknown']['severity'] );
	}

	public function test_user_enumeration_found_and_hidden() {
		$this->web[ rest_url( 'wp/v2/users' ) ] = array( 200, '[{"slug":"mario"}]' );
		$this->assertSame( 'low', $this->auth()['user-enum']['severity'] );

		// 401 is how most security plugins close the endpoint.
		$this->web[ rest_url( 'wp/v2/users' ) ] = array( 401, '{}' );
		$this->assertSame( 'ok', $this->auth()['user-enum-off']['severity'] );
	}

	/** @dataProvider inconclusive_answers */
	public function test_user_enumeration_without_a_usable_answer_is_not_a_pass( $answer ) {
		$url               = rest_url( 'wp/v2/users' );
		$this->web[ $url ] = $this->inconclusive( $answer, $url );
		$found             = $this->auth();
		$this->assertArrayNotHasKey( 'user-enum-off', $found );
		$this->assertSame( 'unknown', $found['user-enum-unknown']['severity'] );
	}

	public function home_refusals() {
		return array( array( 401 ), array( 403 ), array( 429 ), array( 503 ) );
	}

	/** @dataProvider home_refusals */
	public function test_nothing_passes_when_the_home_page_is_refused( $code ) {
		$this->web[ home_url( '/' ) ] = array( $code, '' );
		$auth                         = $this->auth();
		$files                        = $this->files();
		$this->assertArrayNotHasKey( 'xmlrpc-off', $auth );
		$this->assertArrayNotHasKey( 'user-enum-off', $auth );
		$this->assertArrayNotHasKey( 'files-ok', $files );
		$this->assertSame( 'unknown', $files['files-unknown']['severity'] );
	}

	public function test_what_is_found_is_reported_even_when_the_home_page_is_refused() {
		$this->web[ home_url( '/' ) ]                 = array( 403, '' );
		$this->web[ site_url( 'wp-config.php.bak' ) ] = array( 200, '<?php define' );
		$this->assertSame( 'critical', $this->files()['secret-files']['severity'] );
	}

	public function test_no_loopback_means_not_verifiable() {
		$this->web[ home_url( '/' ) ] = new WP_Error( 'http_request_failed', 'blocked' );
		$this->assertSame( array( 'files-unknown' ), array_keys( $this->files() ) );
		$auth = $this->auth();
		$this->assertArrayHasKey( 'xmlrpc-unknown', $auth );
		$this->assertArrayHasKey( 'user-enum-unknown', $auth );
	}

	public function test_served_files_are_found() {
		$base = WP_CONTENT_DIR . '/dmsc-test';
		$this->make_file( $base . '/dump.sql', 'CREATE TABLE' );
		$this->make_file( $base . '/app.log', 'error' );
		$this->make_file( $base . '/hidden.log', 'error' );
		$this->web[ content_url( 'dmsc-test/dump.sql' ) ] = array( 200, 'CREATE TABLE' );
		$this->web[ content_url( 'dmsc-test/app.log' ) ]  = array( 200, 'error' );

		$found = $this->files();
		$this->assertSame( 'critical', $found['served-archive']['severity'] );
		$this->assertSame( 1, $found['served-log']['count'], 'A file that is not served is not a finding.' );
		$this->assertSame( array( wp_normalize_path( $base . '/app.log' ) ), $found['served-log']['targets'] );
		$this->assertArrayNotHasKey( 'files-ok', $found );
	}

	public function test_files_ok_only_when_everything_was_checked() {
		$this->assertArrayHasKey( 'files-ok', $this->files() );

		$this->make_file( WP_CONTENT_DIR . '/dmsc-test/app.log' );
		$this->web[ content_url( 'dmsc-test/app.log' ) ] = new WP_Error( 'http_request_failed', 'timed out' );
		$found = $this->files();
		$this->assertArrayNotHasKey( 'files-ok', $found );
		$this->assertArrayHasKey( 'files-unknown', $found );
	}

	public function test_core_that_matches() {
		$this->official_core();
		$found = $this->by_id( DMSC_Integrity::core() );
		$this->assertSame( array( 'core-ok' ), array_keys( $found ) );
	}

	public function test_core_modified_missing_and_unknown_files() {
		$this->make_file( ABSPATH . 'wp-includes/dmsc-unknown.php', '<?php' );
		$this->make_file( ABSPATH . 'dmsc-root.php', '<?php' );
		$this->official_core();
		$key  = 'dmsc_core_cs_' . md5( $GLOBALS['wp_version'] . 'en_US' );
		$sums = get_transient( $key );
		unset( $sums['wp-includes/dmsc-unknown.php'], $sums['dmsc-root.php'] );
		$sums['wp-login.php']               = str_repeat( '0', 32 );
		$sums['wp-includes/dmsc-gone.php']  = str_repeat( '0', 32 );
		$sums['dmsc-deleted-readme.html']   = str_repeat( '0', 32 );
		$sums['wp-admin/install-gone.php']  = str_repeat( '0', 32 );
		set_transient( $key, $sums, HOUR_IN_SECONDS );

		$found = $this->by_id( DMSC_Integrity::core() );
		$this->assertSame( array( 'wp-login.php' ), $found['core-modified']['items'] );
		$this->assertSame( array( 'wp-includes/dmsc-gone.php', 'wp-admin/install-gone.php' ), $found['core-missing']['items'] );
		$this->assertSame( array( 'wp-includes/dmsc-unknown.php' ), $found['core-extra-php']['items'] );
		$this->assertSame( array( 'dmsc-root.php' ), $found['root-extra-php']['items'] );
		$this->assertArrayNotHasKey( 'core-ok', $found );
	}

	private function a_plugin( $code = '<?php /* Plugin Name: Sample */' ) {
		$file = $this->make_file( WP_PLUGIN_DIR . '/dmsc-sample/dmsc-sample.php', "<?php\n/**\n * Plugin Name: Sample\n * Version: 1.2.3\n */\n" );
		wp_cache_delete( 'plugins', 'plugins' );
		return $file;
	}

	const SUMS = 'https://downloads.wordpress.org/plugin-checksums/dmsc-sample/1.2.3.json';

	private function plugin() {
		return $this->by_id( DMSC_Integrity::plugin( 'dmsc-sample/dmsc-sample.php' ) );
	}

	public function test_plugin_against_the_checksums() {
		$file                      = $this->a_plugin();
		$this->web[ self::SUMS ] = array( 200, wp_json_encode( array( 'files' => array( 'dmsc-sample.php' => array( 'md5' => md5_file( $file ) ) ) ) ) );
		$this->assertSame( array(), $this->plugin() );

		file_put_contents( $file, '// changed', FILE_APPEND );
		$this->make_file( WP_PLUGIN_DIR . '/dmsc-sample/shell.php', '<?php' );
		$found = $this->plugin();
		$this->assertSame( 'critical', $found['plugin-modified:dmsc-sample']['severity'] );
		$this->assertSame( array( 'dmsc-sample/shell.php' ), $found['plugin-extra-php:dmsc-sample']['items'] );
	}

	public function test_plugin_not_on_wordpress_org_is_only_information() {
		$this->a_plugin();
		$this->assertSame( 'info', $this->plugin()['plugin-not-verifiable:dmsc-sample']['severity'] );
	}

	public function test_failed_download_of_the_checksums_is_unknown_and_retried() {
		$file = $this->a_plugin();
		foreach ( array( new WP_Error( 'http_request_failed', '' ), array( 500, '' ), array( 200, '<html>' ) ) as $answer ) {
			$this->web[ self::SUMS ] = $answer;
			$this->assertSame( 'unknown', $this->plugin()['plugin-not-verifiable:dmsc-sample']['severity'] );
		}
		$this->web[ self::SUMS ] = array( 200, wp_json_encode( array( 'files' => array( 'dmsc-sample.php' => array( 'md5' => md5_file( $file ) ) ) ) ) );
		$this->assertSame( array(), $this->plugin() );
	}

	public function test_plugins_pass_only_if_at_least_one_was_verified() {
		$file = $this->a_plugin();
		$this->official_core();
		$this->assertArrayNotHasKey( 'plugins-ok', $this->by_id( DMSC_Plugin::run_all() ), 'No plugin could be verified.' );

		delete_transient( 'dmsc_plugin_cs_' . md5( 'dmsc-sample|1.2.3' ) );
		$this->web[ self::SUMS ] = array( 200, wp_json_encode( array( 'files' => array( 'dmsc-sample.php' => array( 'md5' => md5_file( $file ) ) ) ) ) );
		$this->assertArrayHasKey( 'plugins-ok', $this->by_id( DMSC_Plugin::run_all() ) );

		file_put_contents( $file, '// changed', FILE_APPEND );
		$this->assertArrayNotHasKey( 'plugins-ok', $this->by_id( DMSC_Plugin::run_all() ) );
	}

	public function test_long_lists_are_cut_and_keep_the_total() {
		$f = DMSC_Report::finding( 'x', 'files', 'low', 't', '', '', range( 1, 60 ), range( 1, 60 ) );
		$this->assertSame( 60, $f['count'] );
		$this->assertCount( 51, $f['items'] );
		$this->assertCount( 50, $f['targets'] );
	}
}
