<?php
/**
 * Admin page, AJAX calls and removal of the plugin.
 */
class AdminTest extends WP_Ajax_UnitTestCase {

	use DMSC_Test_Helpers;

	public function set_up() {
		parent::set_up();
		$this->start_web();
		$this->official_core();
		foreach ( array( 'start', 'step', 'finish', 'fix', 'view' ) as $action ) {
			add_action( 'wp_ajax_dmsc_' . $action, array( 'DMSC_Plugin', 'ajax_' . $action ) );
		}
	}

	public function tear_down() {
		$this->delete_created();
		$_POST = array();
		$_GET  = array();
		parent::tear_down();
	}

	/** @return array|null Decoded answer, null if the request was refused before answering. */
	private function ajax( $action, $post = array(), $nonce = true ) {
		$this->_last_response = '';
		$_POST                = $post;
		if ( $nonce ) {
			$_POST['nonce'] = wp_create_nonce( in_array( $action, array( 'dmsc_fix', 'dmsc_view' ), true ) ? $action : 'dmsc_run' );
		}
		$_REQUEST = $_POST;
		try {
			$this->_handleAjax( $action );
		} catch ( WPAjaxDieContinueException $e ) {
			return json_decode( $this->_last_response, true );
		} catch ( WPAjaxDieStopException $e ) {
			return null;
		}
		return null;
	}

	private function page( $tab = '' ) {
		$_GET = $tab ? array( 'tab' => $tab ) : array();
		ob_start();
		DMSC_Plugin::page();
		return ob_get_clean();
	}

	private function log_in_the_report() {
		$path = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.log' );
		DMSC_Report::save( array( DMSC_Report::finding( 'served-log', 'files', 'high', 'Logs', '', '', array( 'a.log' ), array( $path ) ) ) );
		return $path;
	}

	public function test_whole_run_and_fix_from_the_page() {
		$this->login_as( 'administrator' );
		$path = $this->make_file( WP_CONTENT_DIR . '/dmsc-test/a.log' );
		$this->web[ content_url( 'dmsc-test/a.log' ) ] = array( 200, 'x' );

		$steps = $this->ajax( 'dmsc_start' )['data']['labels'];
		foreach ( array_keys( $steps ) as $i ) {
			$this->assertTrue( $this->ajax( 'dmsc_step', array( 'index' => $i ) )['success'], $steps[ $i ] );
		}
		$this->assertTrue( $this->ajax( 'dmsc_finish' )['success'] );

		$finding = DMSC_Report::get( 'served-log' );
		$html    = $this->page();
		$hash    = md5( $finding['items'][0] );
		$this->assertStringContainsString( 'value="' . $hash . '"', $html );
		$this->assertStringContainsString( 'data-id="served-log"', $html );
		$this->assertStringNotContainsString( wp_normalize_path( WP_CONTENT_DIR ) . '/dmsc-test', $html, 'The page does not need server paths.' );

		$this->assertTrue( $this->ajax( 'dmsc_fix', array( 'id' => 'served-log', 'items' => array( $hash ) ) )['success'] );
		$this->assertFileDoesNotExist( $path );
		$this->assertStringContainsString( 'run it again to verify', $this->page() );
	}

	public function test_the_two_ways_to_run_give_the_same_findings() {
		$this->login_as( 'administrator' );
		foreach ( array_keys( $this->ajax( 'dmsc_start' )['data']['labels'] ) as $i ) {
			$this->ajax( 'dmsc_step', array( 'index' => $i ) );
		}
		$this->ajax( 'dmsc_finish' );
		$a = wp_list_pluck( DMSC_Report::load()['findings'], 'id' );
		$b = wp_list_pluck( DMSC_Plugin::run_all(), 'id' );
		sort( $a );
		sort( $b );
		$this->assertSame( $b, $a );
	}

	public function actions() {
		return array( array( 'dmsc_start' ), array( 'dmsc_step' ), array( 'dmsc_finish' ), array( 'dmsc_fix' ), array( 'dmsc_view' ) );
	}

	/** @dataProvider actions */
	public function test_calls_without_a_nonce_are_refused( $action ) {
		$this->login_as( 'administrator' );
		$path = $this->log_in_the_report();
		$this->assertNull( $this->ajax( $action, array( 'id' => 'served-log', 'items' => array( md5( 'a.log' ) ) ), false ) );
		$this->assertFileExists( $path );
	}

	/** @dataProvider actions */
	public function test_calls_by_other_users_are_refused( $action ) {
		$path = $this->log_in_the_report();
		foreach ( array( 'editor', 'subscriber' ) as $role ) {
			$this->login_as( $role );
			$this->assertFalse( $this->ajax( $action, array( 'id' => 'served-log', 'items' => array( md5( 'a.log' ) ) ) )['success'] );
		}
		$this->assertFileExists( $path );
	}

	public function test_the_nonce_of_the_checkup_does_not_allow_fixes() {
		$this->login_as( 'administrator' );
		$path = $this->log_in_the_report();
		$this->assertNull( $this->ajax( 'dmsc_fix', array( 'nonce' => wp_create_nonce( 'dmsc_run' ), 'id' => 'served-log', 'items' => array( md5( 'a.log' ) ) ), false ) );
		$this->assertFileExists( $path );
	}

	public function test_file_shown_from_the_page() {
		$this->login_as( 'administrator' );
		$this->log_in_the_report();
		file_put_contents( WP_CONTENT_DIR . '/dmsc-test/a.log', '<script>alert(1)</script>' );
		$html = $this->page();
		$this->assertStringContainsString( 'class="button-link dmsc-view" data-id="served-log" data-item="' . md5( 'a.log' ) . '"', $html );
		$this->assertStringNotContainsString( 'alert(1)', $html, 'The content is loaded only on request.' );

		$answer = $this->ajax( 'dmsc_view', array( 'id' => 'served-log', 'item' => md5( 'a.log' ) ) );
		$this->assertSame( '<script>alert(1)</script>', $answer['data']['text'] );
		$this->assertStringNotContainsString( '<script>', $this->_last_response, 'Not HTML even if opened directly.' );
		$this->assertFalse( $this->ajax( 'dmsc_view', array( 'id' => 'served-log', 'item' => md5( 'b.log' ) ) )['success'] );
	}

	/** The page must use textContent: innerHTML would run what is in the file. */
	public function test_the_script_never_inserts_html() {
		$this->assertDoesNotMatchRegularExpression( '/innerHTML|outerHTML|insertAdjacentHTML|document\.write/', file_get_contents( DMSC_PLUGIN_DIR . '/assets/admin.js' ) );
	}

	public function test_only_administrators_see_the_page() {
		$this->login_as( 'editor' );
		$this->assertSame( '', $this->page() );
	}

	public function test_names_from_the_site_are_escaped() {
		$this->login_as( 'administrator' );
		$evil = '"><script>alert(1)</script>';
		DMSC_Report::save( array( DMSC_Report::finding( 'served-log', 'files', 'high', $evil, $evil, $evil, array( $evil ), array( '/x' ) ) ) );
		$html = $this->page();
		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertStringContainsString( '&lt;script&gt;', $html );
	}

	public function test_every_tab_is_printed() {
		$this->login_as( 'administrator' );
		$this->assertStringContainsString( 'dmsc-start', $this->page() );
		$this->assertStringContainsString( PHP_VERSION, $this->page( 'inventory' ) );
		$this->assertStringContainsString( 'dmsc_protections[block_xmlrpc]', $this->page( 'protect' ) );
		$this->assertStringContainsString( 'dmsc_settings[remote]', $this->page( 'settings' ) );
	}

	/** A report saved by 1.0.4 has no targets: it must be shown, without fixes for its lines. */
	public function test_report_of_an_older_version() {
		$this->login_as( 'administrator' );
		$f = DMSC_Report::finding( 'served-log', 'files', 'high', 'Logs', '', '', array( 'a.log' ) );
		unset( $f['targets'] );
		DMSC_Report::save( array( $f ) );
		$html = $this->page();
		$this->assertStringContainsString( 'a.log', $html );
		$this->assertStringNotContainsString( 'dmsc-apply', $html );
	}

	public function test_badge_needs_consent_and_a_recent_verification() {
		update_option( 'dmsc_settings', array( 'remote' => true, 'badge' => true ) );
		update_option( 'dmsc_last_verified', time() - 31 * DAY_IN_SECONDS );
		$this->assertSame( '', get_echo( array( 'DMSC_Badge', 'render' ) ) );
		update_option( 'dmsc_last_verified', time() );
		$this->assertStringContainsString( 'Dottor Marc', get_echo( array( 'DMSC_Badge', 'render' ) ) );
		update_option( 'dmsc_settings', array( 'remote' => true ) );
		$this->assertSame( '', get_echo( array( 'DMSC_Badge', 'render' ) ) );
	}

	public function test_uninstall_leaves_nothing() {
		global $wpdb;
		foreach ( array( 'dmsc_settings', 'dmsc_protections', 'dmsc_report', 'dmsc_last_verified', 'dmsc_nonces' ) as $option ) {
			update_option( $option, array( 'x' ) );
		}
		set_transient( 'dmsc_rate', 1, 60 );
		set_transient( 'dmsc_remote_it_IT', 1, 60 );
		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
			define( 'WP_UNINSTALL_PLUGIN', 'dottor-marc-security-checkup/dottor-marc-security-checkup.php' );
		}
		include DMSC_PLUGIN_DIR . '/uninstall.php';
		$this->assertSame( array(), $wpdb->get_col( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '%dmsc%'" ) );
	}
}
