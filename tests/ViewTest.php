<?php
/**
 * Files and settings shown from the report.
 */
class ViewTest extends DMSC_TestCase {

	public function set_up() {
		parent::set_up();
		$this->login_as( 'administrator' );
	}

	private function report( $id, $item, $target = '' ) {
		DMSC_Report::save( array( DMSC_Report::finding( $id, 'files', 'high', 'Title', '', '', array( $item ), array( $target ) ) ) );
	}

	private function view( $id, $item ) {
		return DMSC_View::file( $id, md5( $item ) );
	}

	private function text_of( $content ) {
		$path = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.log', $content );
		$this->report( 'served-log', 'a.log', $path );
		return $this->view( 'served-log', 'a.log' )['text'];
	}

	public function test_every_kind_of_file() {
		$up    = wp_get_upload_dir()['basedir'];
		$files = array(
			array( 'served-backup', 'x', WP_CONTENT_DIR . '/dmsc-test/a.php.bak' ),
			array( 'served-archive', 'x', WP_CONTENT_DIR . '/dmsc-test/a.sql' ),
			array( 'backup-public-plugin', 'x', WP_PLUGIN_DIR . '/dmsc-sample/a.php.old' ),
			array( 'secret-files', '.env', ABSPATH . '.env' ),
			array( 'core-extra-php', 'wp-includes/dmsc-unknown.php', ABSPATH . 'wp-includes/dmsc-unknown.php' ),
			array( 'root-extra-php', 'dmsc-root.php', ABSPATH . 'dmsc-root.php' ),
			array( 'plugin-modified:dmsc-sample', 'dmsc-sample/a.php', WP_PLUGIN_DIR . '/dmsc-sample/a.php' ),
			array( 'plugin-extra-php:dmsc-sample', 'dmsc-sample/b.php', WP_PLUGIN_DIR . '/dmsc-sample/b.php' ),
			array( 'uploads-php', 'uploads/dmsc-test/a.php', $up . '/dmsc-test/a.php' ),
			array( 'uploads-php-handler', 'uploads/dmsc-test/.htaccess', $up . '/dmsc-test/.htaccess' ),
		);
		foreach ( $files as $f ) {
			$path = $this->make_file( $f[2], 'content of ' . $f[0] );
			$this->report( $f[0], $f[1], $path );
			$this->assertSame( 'content of ' . $f[0], $this->view( $f[0], $f[1] )['text'] );
		}
		$this->report( 'core-modified', 'wp-login.php' );
		$this->assertStringStartsWith( '<?php', $this->view( 'core-modified', 'wp-login.php' )['text'] );
	}

	public function test_code_is_shown_and_not_run() {
		$code = '<?php define( "DMSC_TEST_RUN", 1 );';
		$path = $this->make_file( wp_get_upload_dir()['basedir'] . '/dmsc-test/a.php', $code );
		$this->report( 'uploads-php', 'uploads/dmsc-test/a.php', $path );
		$this->assertSame( $code, $this->view( 'uploads-php', 'uploads/dmsc-test/a.php' )['text'] );
		$this->assertFalse( defined( 'DMSC_TEST_RUN' ) );
		$this->assertSame( array(), $this->requested );
	}

	/** An altered report must not turn the plugin into a file reader. */
	public function test_files_outside_the_finding_are_never_shown() {
		$outside = $this->make_file( get_temp_dir() . 'dmsc-outside/secret.log', 'secret' );
		$this->make_file( ABSPATH . 'wp-config.php', '<?php // secret' );
		$php = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.php', 'secret' );
		$this->make_file( WP_PLUGIN_DIR . '/dmsc-other/a.php', 'secret' );
		$this->make_file( WP_PLUGIN_DIR . '/dmsc-sample/a.php', 'x' );
		$this->make_file( wp_get_upload_dir()['basedir'] . '/dmsc-test/a.jpg' );
		$link = wp_get_upload_dir()['basedir'] . '/dmsc-test/link.php';
		symlink( $outside, $link );
		$this->will_delete( $link );
		// A link inside the site, to a file that this finding does not report.
		$this->make_file( ABSPATH . '.env', 'secret' );
		symlink( ABSPATH . '.env', ABSPATH . 'dmsc-link.php' );
		$this->will_delete( ABSPATH . 'dmsc-link.php' );
		$up = str_repeat( '../', 20 ) . ltrim( $outside, '/' );

		$cases = array(
			array( 'served-log', 'x', $outside ),
			array( 'served-log', 'x', $php ),
			array( 'served-log', 'x', ABSPATH . 'wp-config.php' ),
			array( 'root-extra-php', 'wp-config.php' ),
			array( 'core-modified', 'wp-config.php' ),
			array( 'root-extra-php', 'dmsc-link.php' ),
			array( 'core-modified', 'wp-admin/../wp-config.php' ),
			array( 'core-modified', $up ),
			array( 'plugin-modified:dmsc-sample', 'dmsc-sample/' . $up ),
			array( 'plugin-modified:dmsc-sample', 'dmsc-other/a.php' ),
			array( 'plugin-modified:', 'dmsc-other/a.php' ),
			array( 'uploads-php', 'uploads/dmsc-test/link.php' ),
			array( 'uploads-php', 'uploads/../../wp-login.php' ),
			array( 'user-direct-caps', 'x', $outside ),
			array( 'salts-weak', 'wp-login.php' ),
		);
		foreach ( $cases as $c ) {
			$this->report( $c[0], $c[1], isset( $c[2] ) ? $c[2] : '' );
			$this->assertWPError( $this->view( $c[0], $c[1] ), implode( ' ', $c ) );
		}
	}

	public function test_who_cannot_see_files() {
		$path = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.log', 'secret' );
		$this->report( 'served-log', 'a.log', $path );
		$this->assertNotWPError( $this->view( 'served-log', 'a.log' ) );

		// DISALLOW_FILE_MODS: the administrator has no access to the files.
		add_filter(
			'map_meta_cap',
			static function ( $caps, $cap ) {
				return 'install_plugins' === $cap ? array( 'do_not_allow' ) : $caps;
			},
			10,
			2
		);
		$this->assertWPError( $this->view( 'served-log', 'a.log' ) );
		remove_all_filters( 'map_meta_cap' );

		foreach ( array( 'editor', 'subscriber' ) as $role ) {
			$this->login_as( $role );
			$this->assertWPError( $this->view( 'served-log', 'a.log' ) );
		}
	}

	public function test_content_is_always_readable_text() {
		$this->assertSame( '', $this->text_of( '' ) );
		$this->assertSame( "perché\n", $this->text_of( "perché\n" ) );
		$this->assertSame( "GIF89a..<?php evil();", $this->text_of( "GIF89a\0\xFF<?php evil();" ) );
		$this->assertSame( 'perch? no', $this->text_of( "perch\xE9 no" ) );
		$this->assertSame( 'a[U+202E]b[U+200B]c', $this->text_of( "a\xE2\x80\xAEb\xE2\x80\x8Bc" ), 'Invisible characters can hide code.' );
		foreach ( array( "\xFF\xFE", str_repeat( "\xE2\x80", 10 ), "\x1B[31m" ) as $odd ) {
			$this->assertNotFalse( json_encode( $this->text_of( $odd ) ) );
		}
	}

	public function test_long_files_show_the_start_and_the_end() {
		$text = $this->text_of( 'FIRST' . str_repeat( 'è', 100000 ) . 'LAST' );
		$this->assertStringStartsWith( 'FIRST', $text );
		$this->assertStringEndsWith( 'LAST', $text );
		$this->assertStringContainsString( 'not shown', $text );
		$this->assertStringContainsString( 'èèè', $text );
		$this->assertLessThan( 70000, strlen( $text ) );
		$this->assertNotFalse( json_encode( $text ) );
	}

	public function test_settings_and_secret_keys() {
		$this->assertSame( array( 'WP_DEBUG', 'WP_DEBUG_DISPLAY', 'display_errors (PHP)' ), array_keys( DMSC_View::settings( 'debug-display' ) ) );
		$this->assertSame( 'true', DMSC_View::settings( 'debug-display' )['WP_DEBUG'] );
		$this->assertSame( array(), DMSC_View::settings( 'served-log' ) );

		$text = wp_json_encode( DMSC_View::settings( 'salts-weak' ) );
		foreach ( DMSC_Auth::SALTS as $name ) {
			$this->assertStringContainsString( $name, $text );
			if ( defined( $name ) && constant( $name ) ) {
				$this->assertStringNotContainsString( constant( $name ), $text );
			}
		}
	}
}
