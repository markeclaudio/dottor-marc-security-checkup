<?php
/**
 * Loads WordPress, its test library and the plugin.
 */

$dmsc_tests = dirname( __DIR__ ) . '/.wordpress/tests/includes';
if ( ! is_file( $dmsc_tests . '/bootstrap.php' ) ) {
	echo "WordPress is missing: run bash bin/setup-wordpress.sh\n";
	exit( 1 );
}

define( 'WP_TESTS_CONFIG_FILE_PATH', __DIR__ . '/wp-tests-config.php' );
define( 'WP_TESTS_PHPUNIT_POLYFILLS_PATH', dirname( __DIR__ ) . '/vendor/yoast/phpunit-polyfills' );
define( 'DMSC_PLUGIN_DIR', dirname( __DIR__ ) . '/dottor-marc-security-checkup' );

require_once $dmsc_tests . '/functions.php';
tests_add_filter(
	'muplugins_loaded',
	static function () {
		require DMSC_PLUGIN_DIR . '/dottor-marc-security-checkup.php';
	}
);
require $dmsc_tests . '/bootstrap.php';
require __DIR__ . '/class-dmsc-testcase.php';
