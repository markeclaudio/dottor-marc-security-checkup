<?php
/**
 * Configuration of the WordPress used by the tests. Its database is emptied at
 * every run: never point it to a real site.
 */

define( 'ABSPATH', dirname( __DIR__ ) . '/.wordpress/core/' );
define( 'DB_NAME', getenv( 'DMSC_DB_NAME' ) ? getenv( 'DMSC_DB_NAME' ) : 'dmsc_tests' );
define( 'DB_USER', getenv( 'DMSC_DB_USER' ) ? getenv( 'DMSC_DB_USER' ) : 'root' );
define( 'DB_PASSWORD', (string) getenv( 'DMSC_DB_PASSWORD' ) );
define( 'DB_HOST', getenv( 'DMSC_DB_HOST' ) ? getenv( 'DMSC_DB_HOST' ) : '127.0.0.1' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

$table_prefix = 'wptests_';

define( 'WP_TESTS_DOMAIN', 'example.org' );
define( 'WP_TESTS_EMAIL', 'admin@example.org' );
define( 'WP_TESTS_TITLE', 'Tests' );
define( 'WP_PHP_BINARY', PHP_BINARY );
define( 'WP_DEBUG', true );
define( 'FS_METHOD', 'direct' );
