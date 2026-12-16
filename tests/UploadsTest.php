<?php
/**
 * PHP in the uploads folder.
 */
class UploadsTest extends DMSC_TestCase {

	const SHELL = '<?php eval( $_POST["x"] );';

	private function base() {
		return wp_get_upload_dir()['basedir'] . '/dmsc-test';
	}

	private function uploads() {
		return $this->by_id( DMSC_Integrity::uploads() );
	}

	private function items( $id ) {
		$found = $this->uploads();
		$items = isset( $found[ $id ] ) ? $found[ $id ]['items'] : array();
		sort( $items );
		return $items;
	}

	public function test_media_only_is_a_pass() {
		$this->make_file( $this->base() . '/2026/photo.jpg' );
		$this->make_file( $this->base() . '/2026/photo.php_.jpg', 'Name given by WordPress to photo.php.jpg' );
		$this->make_file( $this->base() . '/2026/php.pdf' );
		$this->assertSame( array( 'uploads-ok' ), array_keys( $this->uploads() ) );
	}

	public function test_php_files_are_found_by_every_name() {
		$names = array( 'a.php', 'b.PHP', 'c.php7', 'd.phtml', 'e.phar', 'f.php.jpg', 'deep/er/g.php', '.hidden.php' );
		foreach ( $names as $name ) {
			$this->make_file( $this->base() . '/' . $name, self::SHELL );
		}
		$found = $this->uploads();
		$this->assertSame( 'high', $found['uploads-php']['severity'] );
		$this->assertSame( count( $names ), $found['uploads-php']['count'] );
		$this->assertArrayNotHasKey( 'uploads-ok', $found );
		$this->assertContains( 'uploads/dmsc-test/deep/er/g.php', $found['uploads-php']['items'] );
	}

	public function test_the_files_are_never_requested() {
		$this->make_file( $this->base() . '/a.php', self::SHELL );
		$this->uploads();
		$this->assertSame( array(), $this->requested );
	}

	public function harmless() {
		return array(
			'empty'       => array( '' ),
			'silence'     => array( "<?php\n// Silence is golden.\n" ),
			'docblock'    => array( "<?php\n/**\n * Nothing here.\n */\n?>\n" ),
			'exit'        => array( "<?php\nexit;" ),
			'die'         => array( '<?php die();' ),
		);
	}

	/** @dataProvider harmless */
	public function test_files_that_do_nothing_are_not_reported( $code ) {
		$this->make_file( $this->base() . '/index.php', $code );
		$this->assertSame( array( 'uploads-ok' ), array_keys( $this->uploads() ) );
	}

	public function hidden() {
		return array(
			'after the comment' => array( "<?php\n// Silence is golden.\n" . self::SHELL ),
			'second block'      => array( "<?php // Silence is golden. ?>\n" . self::SHELL ),
			'comment closed'    => array( "<?php // Silence is golden. ?><?= `id` ?>" ),
			'short echo'        => array( '<?= $_GET["x"] ?>' ),
			'backticks'         => array( '<?php `$_GET[x]`;' ),
			'include'           => array( '<?php include "photo.jpg";' ),
			'exit with code'    => array( '<?php exit( system( "id" ) );' ),
			'after the limit'   => array( '<?php //' . str_repeat( ' ', 5000 ) . "\n" . self::SHELL ),
			'data at the end'   => array( '<?php __halt_compiler(); data' ),
		);
	}

	/** @dataProvider hidden */
	public function test_code_behind_an_innocent_file_is_reported( $code ) {
		$this->make_file( $this->base() . '/index.php', $code );
		$this->assertSame( array( 'uploads/dmsc-test/index.php' ), $this->items( 'uploads-php' ) );
	}

	public function test_settings_that_enable_php() {
		$on  = array(
			'AddType application/x-httpd-php .jpg',
			'AddHandler php-script .png',
			"<Files *>\n  SetHandler \"proxy:unix:/run/php.sock|fcgi://localhost\"\n</Files>",
			'php_value auto_prepend_file photo.jpg',
		);
		$off = array(
			'php_flag engine off',
			'AddType text/plain .php .phtml',
			"<Files *.php>\ndeny from all\n</Files>",
			"# SetHandler application/x-httpd-php\nRemoveHandler .php",
			'SetHandler none',
		);
		foreach ( $on as $i => $text ) {
			$this->make_file( $this->base() . "/on$i/.htaccess", $text );
		}
		foreach ( $off as $i => $text ) {
			$this->make_file( $this->base() . "/off$i/.htaccess", $text );
		}
		$this->make_file( $this->base() . '/ini/.user.ini', 'auto_prepend_file = photo.jpg' );
		$this->make_file( $this->base() . '/ini-off/.user.ini', 'upload_max_filesize = 8M' );
		$this->assertSame(
			array( 'uploads/dmsc-test/ini/.user.ini', 'uploads/dmsc-test/on0/.htaccess', 'uploads/dmsc-test/on1/.htaccess', 'uploads/dmsc-test/on2/.htaccess', 'uploads/dmsc-test/on3/.htaccess' ),
			$this->items( 'uploads-php-handler' )
		);
	}

	public function test_a_partial_search_is_not_a_pass() {
		foreach ( range( 1, 5 ) as $i ) {
			$this->make_file( $this->base() . "/$i.jpg" );
		}
		$found = $this->by_id( DMSC_Integrity::uploads( 2 ) );
		$this->assertSame( array( 'uploads-unknown' ), array_keys( $found ) );
	}

	public function test_linked_folders_are_not_followed_and_not_a_pass() {
		$this->make_file( get_temp_dir() . 'dmsc-outside/a.php', self::SHELL );
		$this->make_file( $this->base() . '/photo.jpg' );
		symlink( get_temp_dir() . 'dmsc-outside', $this->base() . '/link' );
		$this->will_delete( $this->base() . '/link' );
		$this->assertSame( array( 'uploads-unknown' ), array_keys( $this->uploads() ) );
	}

	public function test_linked_files_cannot_be_chosen() {
		$outside = $this->make_file( get_temp_dir() . 'dmsc-outside/a.php', self::SHELL );
		$this->make_file( $this->base() . '/photo.jpg' );
		symlink( $outside, $this->base() . '/a.php' );
		$this->will_delete( $this->base() . '/a.php' );
		$this->assertSame( array( '' ), $this->uploads()['uploads-php']['targets'] );
	}

	/** With uploads moved to wp-content or to the root, plugins and themes would look like backdoors. */
	public function test_uploads_folder_that_contains_code() {
		$this->login_as( 'administrator' );
		foreach ( array( WP_CONTENT_DIR, ABSPATH ) as $dir ) {
			$filter = static function ( $u ) use ( $dir ) {
				$u['basedir'] = untrailingslashit( $dir );
				return $u;
			};
			add_filter( 'upload_dir', $filter );
			$this->assertSame( array( 'uploads-unknown' ), array_keys( $this->uploads() ) );
			$this->assertFalse( DMSC_Integrity::is_uploads_php( wp_normalize_path( ABSPATH . 'wp-login.php' ) ) );
			remove_filter( 'upload_dir', $filter );
		}
	}

	public function test_uploads_moved_outside_wp_content() {
		$dir = get_temp_dir() . 'dmsc-media';
		$this->make_file( $dir . '/a.php', self::SHELL );
		add_filter(
			'upload_dir',
			static function ( $u ) use ( $dir ) {
				$u['basedir'] = $dir;
				return $u;
			}
		);
		$this->assertSame( array( 'dmsc-media/a.php' ), $this->items( 'uploads-php' ) );
	}
}
