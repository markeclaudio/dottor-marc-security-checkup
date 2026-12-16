<?php
/**
 * The fixes: they do what they say, and nothing else.
 */
class FixTest extends DMSC_TestCase {

	public function set_up() {
		parent::set_up();
		$this->login_as( 'administrator' );
	}

	private function report( $id, $items = array(), $targets = array() ) {
		DMSC_Report::save( array( DMSC_Report::finding( $id, 'files', 'high', 'Title', '', '', $items, $targets ) ) );
	}

	private function fix( $id, $items = array() ) {
		return DMSC_Fix::apply( $id, array_map( 'md5', $items ) );
	}

	public function test_only_the_chosen_files_are_deleted() {
		$a = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.log' );
		$b = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/b.log' );
		$this->report( 'served-log', array( 'a.log', 'b.log' ), array( $a, $b ) );

		$this->assertSame( array( 'a.log' ), $this->fix( 'served-log', array( 'a.log' ) )['done'] );
		$this->assertFileDoesNotExist( $a );
		$this->assertFileExists( $b );

		$left = DMSC_Report::get( 'served-log' );
		$this->assertSame( array( 'b.log' ), $left['items'] );
		$this->assertSame( array( $b ), $left['targets'] );
		$this->assertSame( 1, $left['count'] );

		$this->fix( 'served-log', array( 'b.log' ) );
		$this->assertNull( DMSC_Report::get( 'served-log' ) );
		$this->assertTrue( DMSC_Report::load()['fixed'] );
	}

	public function test_every_kind_of_reported_file_can_be_deleted() {
		$this->official_core();
		$files = array(
			'served-backup'        => WP_CONTENT_DIR . '/dmsc-test/a.php.bak',
			'served-archive'       => WP_CONTENT_DIR . '/dmsc-test/a.sql',
			'backup-public-plugin' => WP_PLUGIN_DIR . '/dmsc-sample/a.php.old',
			'secret-files'         => ABSPATH . 'wp-config.php.bak',
			'core-extra-php'       => ABSPATH . 'wp-includes/dmsc-unknown.php',
			'root-extra-php'       => ABSPATH . 'dmsc-root.php',
			'uploads-php'          => wp_get_upload_dir()['basedir'] . '/dmsc-test/shell.php',
		);
		foreach ( $files as $id => $path ) {
			$path = $this->make_file( $path );
			$this->report( $id, array( 'f' ), array( $path ) );
			$this->assertSame( array( 'f' ), $this->fix( $id, array( 'f' ) )['done'], $id );
			$this->assertFileDoesNotExist( $path );
		}
	}

	/**
	 * An altered report must not turn the plugin into a way to delete anything.
	 */
	public function test_a_target_outside_the_finding_is_never_deleted() {
		$this->official_core();
		$outside = $this->make_file( get_temp_dir() . 'dmsc-outside/secret.log' );
		$php     = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/code.php' );
		$log     = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/real.log' );
		$config  = $this->make_file( ABSPATH . 'wp-config.php', '<?php' );
		$env     = $this->make_file( ABSPATH . '.env', 'A=1' );
		$photo   = $this->make_file( wp_get_upload_dir()['basedir'] . '/dmsc-test/photo.jpg' );
		$silence = $this->make_file( wp_get_upload_dir()['basedir'] . '/dmsc-test/index.php', '<?php // Silence is golden.' );
		$link    = WP_CONTENT_DIR . '/dmsc-test/link.log';
		symlink( $outside, $link );
		$this->will_delete( $link );

		$cases = array(
			array( 'served-log', $outside ),
			array( 'served-log', WP_CONTENT_DIR . '/dmsc-test/../../../../' . ltrim( $outside, '/' ) ),
			array( 'served-log', $php ),
			array( 'served-log', $link ),
			array( 'served-log', WP_CONTENT_DIR . '/dmsc-test' ),
			array( 'served-backup', $log ),
			array( 'root-extra-php', $config ),
			array( 'root-extra-php', ABSPATH . 'wp-login.php' ),
			array( 'core-extra-php', ABSPATH . 'wp-includes/version.php' ),
			array( 'core-extra-php', $php ),
			array( 'secret-files', $config ),
			array( 'secret-files', $env ),
			array( 'version-files', ABSPATH . 'index.php' ),
			array( 'uploads-php', $php ),
			array( 'uploads-php', ABSPATH . 'wp-login.php' ),
			array( 'uploads-php', $photo ),
			array( 'uploads-php', $silence ),
		);
		foreach ( $cases as $case ) {
			$this->report( $case[0], array( 'f' ), array( $case[1] ) );
			$r = $this->fix( $case[0], array( 'f' ) );
			$this->assertSame( array( 'f' ), $r['failed'], implode( ' ', $case ) );
			$this->assertNotNull( DMSC_Report::get( $case[0] ) );
		}
		foreach ( array( $outside, $php, $log, $config, $env, $photo, $silence, ABSPATH . 'wp-login.php', ABSPATH . 'wp-includes/version.php' ) as $path ) {
			$this->assertFileExists( $path );
		}
		$this->assertTrue( is_link( $link ) );
	}

	public function test_core_files_are_kept_when_the_official_list_is_not_available() {
		$path = $this->make_file( ABSPATH . 'dmsc-root.php', '<?php' );
		$this->report( 'root-extra-php', array( 'f' ), array( $path ) );
		$this->assertSame( array( 'f' ), $this->fix( 'root-extra-php', array( 'f' ) )['failed'] );
		$this->assertFileExists( $path );
	}

	public function test_env_and_git_are_never_offered() {
		$this->make_file( ABSPATH . '.env', 'A=1' );
		$this->make_file( ABSPATH . 'wp-config.php.bak', '<?php' );
		$this->web[ site_url( '.env' ) ]              = array( 200, 'A=1' );
		$this->web[ site_url( 'wp-config.php.bak' ) ] = array( 200, '<?php' );
		$f = $this->by_id( DMSC_Files::run() )['secret-files'];
		$this->assertSame( array( '.env', 'wp-config.php.bak' ), $f['items'] );
		$this->assertSame( array( '', wp_normalize_path( ABSPATH . 'wp-config.php.bak' ) ), $f['targets'] );
	}

	public function test_who_cannot_fix() {
		$path = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.log' );
		$this->report( 'served-log', array( 'a.log' ), array( $path ) );
		foreach ( array( 'editor', 'subscriber' ) as $role ) {
			$this->login_as( $role );
			$this->assertWPError( $this->fix( 'served-log', array( 'a.log' ) ) );
		}
		wp_set_current_user( 0 );
		$this->assertWPError( $this->fix( 'served-log', array( 'a.log' ) ) );
		$this->assertFileExists( $path );
	}

	public function test_disallow_file_mods_is_respected() {
		$path = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.log' );
		$this->report( 'served-log', array( 'a.log' ), array( $path ) );
		add_filter( 'file_mod_allowed', '__return_false' );
		$this->assertWPError( $this->fix( 'served-log', array( 'a.log' ) ) );
		$this->assertFileExists( $path );
	}

	public function test_findings_that_are_not_in_the_report_or_have_no_fix() {
		$this->report( 'served-log', array( 'a.log' ), array( '/x' ) );
		$this->assertWPError( $this->fix( 'served-backup', array( 'a.log' ) ) );
		$this->assertWPError( $this->fix( 'php-eol' ) );
		$this->assertWPError( $this->fix( 'core-modified' ) );
		$this->assertWPError( $this->fix( 'served-log' ), 'Nothing was chosen.' );
	}

	public function test_capabilities_added_to_a_role() {
		get_role( 'editor' )->add_cap( 'install_plugins' );
		get_role( 'editor' )->add_cap( 'shop_thing' );
		$f = $this->by_id( DMSC_Users::run() )['role-extra-caps:editor'];
		DMSC_Report::save( array( $f ) );

		$this->assertSame( array( 'install_plugins' ), $this->fix( 'role-extra-caps:editor', array( 'install_plugins' ) )['done'] );
		$this->assertFalse( get_role( 'editor' )->has_cap( 'install_plugins' ) );
		$this->assertTrue( get_role( 'editor' )->has_cap( 'shop_thing' ) );

		// A capability of the role itself cannot be removed, whatever the report says.
		$this->report( 'role-extra-caps:administrator', array( 'manage_options' ), array( 'manage_options' ) );
		$this->assertSame( array( 'manage_options' ), $this->fix( 'role-extra-caps:administrator', array( 'manage_options' ) )['failed'] );
		$this->assertTrue( get_role( 'administrator' )->has_cap( 'manage_options' ) );
	}

	public function test_capabilities_written_into_a_user() {
		$id   = self::factory()->user->create( array( 'role' => 'author' ) );
		$user = new WP_User( $id );
		$user->add_cap( 'manage_options' );
		$f = $this->by_id( DMSC_Users::run() )['user-direct-caps'];
		DMSC_Report::save( array( $f ) );
		$this->assertCount( 1, $this->fix( 'user-direct-caps', $f['items'] )['done'] );
		$user = new WP_User( $id );
		$this->assertFalse( $user->has_cap( 'manage_options' ) );
		$this->assertSame( array( 'author' ), $user->roles );
	}

	public function test_nobody_can_lock_themselves_out() {
		$id   = self::factory()->user->create( array( 'role' => 'editor' ) );
		$user = new WP_User( $id );
		foreach ( array( 'manage_options', 'promote_users', 'edit_users' ) as $cap ) {
			$user->add_cap( $cap );
		}
		if ( is_multisite() ) {
			grant_super_admin( $id );
		}
		wp_set_current_user( $id );
		$this->report( 'user-direct-caps', array( 'me' ), array( $id ) );
		$this->assertSame( array( 'me' ), $this->fix( 'user-direct-caps', array( 'me' ) )['failed'] );
		$this->assertTrue( ( new WP_User( $id ) )->has_cap( 'manage_options' ) );
	}

	public function test_wp_config_permissions() {
		$config = $this->make_file( ABSPATH . 'wp-config.php', '<?php' );
		chmod( $config, 0666 );
		$f = $this->by_id( DMSC_Auth::run() )['wpconfig-world-writable'];
		DMSC_Report::save( array( $f ) );
		$this->assertNotWPError( $this->fix( 'wpconfig-world-writable' ) );
		clearstatcache();
		$this->assertSame( 0640, fileperms( $config ) & 0777 );
		$this->assertSame( '<?php', file_get_contents( $config ) );
	}

	/** The package is built here: the download from wordpress.org is replaced. */
	public function test_plugin_reinstalled_from_the_official_package() {
		$code = "<?php\n/**\n * Plugin Name: Sample\n * Version: 1.2.3\n */\n";
		$file = $this->make_file( WP_PLUGIN_DIR . '/dmsc-sample/dmsc-sample.php', $code . 'evil();' );
		$bad  = $this->make_file( WP_PLUGIN_DIR . '/dmsc-sample/shell.php', '<?php' );
		wp_cache_delete( 'plugins', 'plugins' );
		$this->web['https://downloads.wordpress.org/plugin-checksums/dmsc-sample/1.2.3.json'] = array( 200, wp_json_encode( array( 'files' => array( 'dmsc-sample.php' => array( 'md5' => md5( $code ) ) ) ) ) );

		$asked = array();
		add_filter(
			'upgrader_pre_download',
			static function ( $reply, $package ) use ( $code, &$asked ) {
				$asked[] = $package;
				$zip     = new ZipArchive();
				$path    = wp_tempnam( 'dmsc-sample.zip' );
				$zip->open( $path, ZipArchive::OVERWRITE );
				$zip->addFromString( 'dmsc-sample/dmsc-sample.php', $code );
				$zip->close();
				return $path;
			},
			10,
			2
		);

		DMSC_Report::save( DMSC_Integrity::plugin( 'dmsc-sample/dmsc-sample.php' ) );
		$this->assertNotWPError( $this->fix( 'plugin-modified:dmsc-sample' ) );
		$this->assertSame( array( 'https://downloads.wordpress.org/plugin/dmsc-sample.1.2.3.zip' ), $asked );
		$this->assertSame( $code, file_get_contents( $file ) );
		$this->assertFileDoesNotExist( $bad );
		$this->assertSame( array(), DMSC_Report::load()['findings'] );
	}

	public function test_failed_reinstall_leaves_the_plugin_there() {
		$file = $this->make_file( WP_PLUGIN_DIR . '/dmsc-sample/dmsc-sample.php', "<?php\n/**\n * Plugin Name: Sample\n * Version: 1.2.3\n */\nevil();" );
		wp_cache_delete( 'plugins', 'plugins' );
		$this->web['https://downloads.wordpress.org/plugin-checksums/dmsc-sample/1.2.3.json'] = array( 200, '{"files":{"dmsc-sample.php":{"md5":"0"}}}' );
		$this->report( 'plugin-modified:dmsc-sample' );
		$this->assertWPError( $this->fix( 'plugin-modified:dmsc-sample' ) );
		$this->assertFileExists( $file );
		$this->assertNotNull( DMSC_Report::get( 'plugin-modified:dmsc-sample' ) );
	}

	public function test_protections_from_the_report() {
		foreach ( DMSC_Fix::PROTECT as $id => $key ) {
			$this->assertFalse( DMSC_Protect::active( $key ) );
			$this->report( $id );
			$this->assertNotWPError( $this->fix( $id ) );
			$this->assertTrue( DMSC_Protect::active( $key ) );
			$this->assertNull( DMSC_Report::get( $id ) );
		}
		$this->assertSame( array_fill_keys( DMSC_Protect::KEYS, true ), get_option( DMSC_Protect::OPTION ) );
	}
}
