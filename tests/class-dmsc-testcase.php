<?php
/**
 * What the tests have in common: no request ever leaves the machine, and files
 * created by a test are deleted at the end even if it fails.
 */
trait DMSC_Test_Helpers {

	/** @var array URL => response (array( code, body, headers ) or WP_Error). */
	protected $web = array();

	/** @var array Answer for every other address. */
	protected $web_default = array( 404, 'Not found' );

	/** @var array URLs requested. */
	protected $requested = array();

	/** @var array Files and folders to delete. */
	private $created = array();

	protected function start_web() {
		$this->web = array( home_url( '/' ) => array( 200, '<!doctype html><title>Home</title>' ) );
		add_filter( 'pre_http_request', array( $this, 'answer' ), 10, 3 );
		$home = new ReflectionProperty( 'DMSC_Http', 'home' );
		if ( PHP_VERSION_ID < 80100 ) {
			$home->setAccessible( true );
		}
		$home->setValue( null, null );
	}

	public function answer( $pre, $args, $url ) {
		$this->requested[] = $url;
		$r                 = isset( $this->web[ $url ] ) ? $this->web[ $url ] : $this->web_default;
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		return array(
			'headers'  => isset( $r[2] ) ? $r[2] : array(),
			'body'     => $r[1],
			'response' => array(
				'code'    => $r[0],
				'message' => '',
			),
			'cookies'  => array(),
			'filename' => null,
		);
	}

	protected function make_file( $path, $content = 'x' ) {
		if ( ! is_dir( dirname( $path ) ) ) {
			for ( $new = dirname( $path ); ! is_dir( dirname( $new ) ); $new = dirname( $new ) ) {
				continue; // Up to the first folder that does not exist yet.
			}
			$this->created[] = $new;
			mkdir( dirname( $path ), 0755, true );
		}
		file_put_contents( $path, $content );
		$this->created[] = $path;
		return wp_normalize_path( $path );
	}

	protected function will_delete( $path ) {
		$this->created[] = $path;
	}

	protected function delete_created() {
		foreach ( array_reverse( $this->created ) as $path ) {
			$this->delete_path( $path );
		}
		$this->created = array();
	}

	private function delete_path( $path ) {
		if ( is_link( $path ) || is_file( $path ) ) {
			unlink( $path );
		} elseif ( is_dir( $path ) ) {
			foreach ( array_diff( scandir( $path ), array( '.', '..' ) ) as $name ) {
				$this->delete_path( $path . '/' . $name );
			}
			rmdir( $path );
		}
	}

	/** Official checksums of the core, computed from the files of the test site. */
	protected function official_core( $changes = array() ) {
		static $sums = null;
		if ( null === $sums ) {
			$sums = array();
			foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
				foreach ( DMSC_Integrity::list_files( ABSPATH . $dir ) as $rel ) {
					$sums[ $dir . '/' . $rel ] = md5_file( ABSPATH . $dir . '/' . $rel );
				}
			}
			foreach ( glob( ABSPATH . '*.*' ) as $file ) {
				$sums[ basename( $file ) ] = md5_file( $file );
			}
			unset( $sums['wp-config.php'] );
		}
		set_transient( 'dmsc_core_cs_' . md5( $GLOBALS['wp_version'] . 'en_US' ), array_merge( $sums, $changes ), HOUR_IN_SECONDS );
	}

	protected function by_id( $findings ) {
		$out = array();
		foreach ( $findings as $f ) {
			$out[ $f['id'] ] = $f;
		}
		return $out;
	}

	protected function login_as( $role ) {
		$id = self::factory()->user->create( array( 'role' => $role ) );
		if ( is_multisite() && 'administrator' === $role ) {
			grant_super_admin( $id );
		}
		wp_set_current_user( $id );
		return $id;
	}
}

abstract class DMSC_TestCase extends WP_UnitTestCase {

	use DMSC_Test_Helpers;

	public function set_up() {
		parent::set_up();
		$this->start_web();
	}

	public function tear_down() {
		$this->delete_created();
		parent::tear_down();
	}
}
