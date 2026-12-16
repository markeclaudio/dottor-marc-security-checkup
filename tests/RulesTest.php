<?php
/**
 * Rules of CLAUDE.md that can be read in the code.
 */
class RulesTest extends WP_UnitTestCase {

	private function sources() {
		$out = array();
		$it  = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( DMSC_PLUGIN_DIR, FilesystemIterator::SKIP_DOTS ) );
		foreach ( $it as $file ) {
			$out[ str_replace( '\\', '/', substr( $file->getPathname(), strlen( DMSC_PLUGIN_DIR ) + 1 ) ) ] = file_get_contents( $file->getPathname() );
		}
		return $out;
	}

	private function php() {
		return array_filter(
			$this->sources(),
			static function ( $name ) {
				return '.php' === substr( $name, -4 );
			},
			ARRAY_FILTER_USE_KEY
		);
	}

	/** Names of the functions and methods called in a source. */
	private function calls( $code ) {
		$tokens = array_values(
			array_filter(
				token_get_all( $code ),
				static function ( $t ) {
					return ! is_array( $t ) || ! in_array( $t[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true );
				}
			)
		);
		$out    = array();
		foreach ( $tokens as $i => $t ) {
			if ( is_array( $t ) && in_array( $t[0], array( T_STRING, T_EVAL, T_INCLUDE, T_INCLUDE_ONCE ), true ) && ( T_STRING !== $t[0] || ( isset( $tokens[ $i + 1 ] ) && '(' === $tokens[ $i + 1 ] ) ) ) {
				$out[] = strtolower( $t[1] );
			}
		}
		return array_unique( $out );
	}

	public function test_files_cannot_be_opened_directly() {
		foreach ( $this->php() as $name => $code ) {
			$guard = 'uninstall.php' === $name ? "defined( 'WP_UNINSTALL_PLUGIN' ) || exit;" : "defined( 'ABSPATH' ) || exit;";
			$this->assertStringContainsString( $guard, $code, $name );
		}
	}

	public function test_no_code_execution() {
		foreach ( $this->php() as $name => $code ) {
			$this->assertSame( array(), array_values( array_intersect( $this->calls( $code ), array( 'eval', 'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen', 'assert', 'create_function', 'unserialize', 'extract', 'call_user_func' ) ) ), $name );
		}
	}

	/** Only the class of the fixes changes files, roles and users. */
	public function test_checks_only_read() {
		$writes = array( 'unlink', 'wp_delete_file', 'rename', 'chmod', 'mkdir', 'rmdir', 'file_put_contents', 'fopen', 'fwrite', 'copy', 'move_uploaded_file', 'add_cap', 'remove_cap', 'add_role', 'remove_role', 'wp_update_user', 'wp_insert_user', 'wp_delete_user', 'install', 'upgrade' );
		foreach ( $this->php() as $name => $code ) {
			if ( 'includes/class-dmsc-fix.php' === $name ) {
				continue;
			}
			$this->assertSame( array(), array_values( array_intersect( $this->calls( $code ), $writes ) ), $name );
		}
	}

	/** A fix starts only from the admin page, never from Dottor Box or a schedule. */
	public function test_fixes_start_only_from_the_admin_page() {
		foreach ( $this->php() as $name => $code ) {
			$this->assertSame( 'includes/class-dmsc-plugin.php' === $name ? 1 : 0, substr_count( $code, 'DMSC_Fix::apply(' ), $name );
			$this->assertStringNotContainsString( 'wp_schedule_', $code, $name );
			$this->assertStringNotContainsString( 'wp_ajax_nopriv_', $code, $name );
		}
	}

	public function test_only_declared_external_services() {
		$allowed = array( 'downloads.wordpress.org', 'api.wordpress.org', 'dottorbox.it', 'my.dottorbox.it', 'www.dottormarc.it', 'www.gnu.org' );
		foreach ( $this->php() as $name => $code ) {
			preg_match_all( '#https?://([a-z0-9.-]+)#i', $code, $m );
			$this->assertSame( array(), array_values( array_diff( array_unique( $m[1] ), $allowed ) ), $name );
		}
	}

	public function test_only_expected_files_are_shipped() {
		foreach ( array_keys( $this->sources() ) as $name ) {
			$this->assertMatchesRegularExpression( '#^[a-z0-9/_.-]+\.(php|js|css|txt|pot)$#', $name );
		}
	}

	public function test_texts_use_the_text_domain() {
		foreach ( $this->php() as $name => $code ) {
			preg_match_all( '/\b(?:__|_n|_x|esc_html__|esc_attr__|esc_html_e|esc_attr_e|_e)\(/', $code, $calls );
			$this->assertGreaterThanOrEqual( count( $calls[0] ), substr_count( $code, "'dottor-marc-security-checkup' )" ), $name );
		}
	}

	/**
	 * The scanner of Dottor Box knows these ids: adding one is fine (add it
	 * here too), renaming or removing one is not.
	 */
	public function test_finding_ids_are_stable() {
		$ids  = 'admin-no-https admin-username admins-count admins-recent app-passwords app-passwords-off autoupdate-core-disabled autoupdate-disabled autoupdate-plugins backup-public-plugin components-outdated core-checksums-unavailable core-extra-php core-missing core-modified core-ok core-outdated debug-display directory-listing file-editor files-ok files-truncated files-unknown https login-limit no-2fa no-https no-login-limit php-eol php-eol-soon plugin-extra-php: plugin-modified: plugin-not-verifiable: plugins-ok role-extra-caps: roles-extra roles-extra-dangerous root-extra-php salts-ok salts-weak secret-files served- uploads-ok uploads-php uploads-php-handler uploads-unknown user-direct-caps user-enum user-enum-off user-enum-unknown version-files wpconfig-world-readable wpconfig-world-writable xmlrpc-off xmlrpc-on xmlrpc-unknown';
		$code = implode( '', $this->php() );
		preg_match_all( "/DMSC_Report::finding\(\s*'([a-z0-9:-]+)'/", $code, $a );
		preg_match_all( "/DMSC_Http::unknown\(\s*'([a-z0-9:-]+)'/", $code, $b );
		$found = array_unique( array_merge( $a[1], $b[1] ) );
		sort( $found );
		$this->assertSame( explode( ' ', $ids ), $found );
	}

	/** One of the workflows receives the password of WordPress.org. */
	public function test_github_actions_are_pinned_to_a_commit() {
		foreach ( glob( dirname( DMSC_PLUGIN_DIR ) . '/.github/workflows/*.yml' ) as $file ) {
			preg_match_all( '/uses:\s*(\S+)/', file_get_contents( $file ), $m );
			foreach ( $m[1] as $action ) {
				$this->assertMatchesRegularExpression( '#^(\./|[^@]+@[0-9a-f]{40}$)#', $action, basename( $file ) );
			}
		}
	}
}
