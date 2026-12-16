<?php
/**
 * What is behind a finding: the content of a reported file, the current value
 * of a setting. It helps to decide before fixing.
 *
 * A file is read from the disk and shown as text, never requested or included:
 * a backdoor can be read without running it. As for the fixes, the browser
 * sends which line was chosen, never a path.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

/**
 * Files and settings shown from the report.
 */
class DMSC_View {

	/**
	 * Bytes shown from the start and from the end of a file: code added by an
	 * attack is usually in one of the two.
	 */
	const START = 49152;
	const END   = 16384;

	/**
	 * Whether the current user may read the files.
	 *
	 * Only who can install plugins, and so can already read every file of the
	 * site: backups and logs may contain passwords and personal data. On a
	 * network, or with DISALLOW_FILE_MODS, an administrator may not have it.
	 *
	 * @return bool
	 */
	public static function allowed() {
		return current_user_can( 'manage_options' ) && current_user_can( 'install_plugins' );
	}

	/**
	 * Path of the file of a line, checked again now.
	 *
	 * @param array $finding Finding.
	 * @param int   $i       Position of the line.
	 * @return string Empty if the line is not a file that can be shown.
	 */
	public static function path( $finding, $i ) {
		$id   = $finding['id'];
		$item = isset( $finding['items'][ $i ] ) ? $finding['items'][ $i ] : '';
		$slug = substr( (string) strstr( $id, ':' ), 1 );
		$type = 0 === strpos( $id, 'served-' ) ? substr( $id, strlen( 'served-' ) ) : ( 'backup-public-plugin' === $id ? 'backup' : '' );

		if ( '' !== $type ) {
			// These lines also have the size: the path is in the target.
			$path = isset( $finding['targets'][ $i ] ) ? (string) $finding['targets'][ $i ] : '';
			$root = '';
		} elseif ( in_array( $id, array( 'core-modified', 'core-extra-php', 'root-extra-php', 'version-files', 'secret-files' ), true ) ) {
			$path = ABSPATH . $item;
			$root = ABSPATH;
		} elseif ( '' !== $slug && ( 0 === strpos( $id, 'plugin-modified:' ) || 0 === strpos( $id, 'plugin-extra-php:' ) ) ) {
			$path = WP_PLUGIN_DIR . '/' . $item;
			$root = WP_PLUGIN_DIR . '/' . $slug;
		} elseif ( 'uploads-php' === $id || 'uploads-php-handler' === $id ) {
			$root = DMSC_Integrity::uploads_dir();
			$path = '' === $root ? '' : dirname( $root ) . '/' . $item;
		} else {
			return '';
		}

		if ( '' === $path || is_link( $path ) || ! is_file( $path ) || ! is_readable( $path ) ) {
			return '';
		}
		$real = wp_normalize_path( (string) realpath( $path ) );
		if ( '' === $real || 'wp-config.php' === basename( $real ) ) {
			return '';
		}
		if ( '' !== $type ) {
			return DMSC_Files::is_candidate( $real, $type ) ? $real : '';
		}
		return 0 === strpos( $real, trailingslashit( wp_normalize_path( (string) realpath( $root ) ) ) ) ? $real : '';
	}

	/**
	 * Content of the file of a line of the saved report.
	 *
	 * @param string $id   Finding id.
	 * @param string $hash Hash (md5) of the line.
	 * @return array|WP_Error array( info, text )
	 */
	public static function file( $id, $hash ) {
		$finding = self::allowed() ? DMSC_Report::get( $id ) : null;
		foreach ( $finding ? $finding['items'] : array() as $i => $item ) {
			$path = md5( $item ) === $hash ? self::path( $finding, $i ) : '';
			if ( '' === $path ) {
				continue;
			}
			$size = (int) filesize( $path );
			$text = self::printable( DMSC_Integrity::read( $path, 0, self::START + self::END ) );
			if ( $size > self::START + self::END ) {
				$text = self::printable( DMSC_Integrity::read( $path, 0, self::START ) ) . "\n\n" . sprintf(
					/* translators: %s: size, e.g. 5.7 MB. */
					__( '[… %s not shown …]', 'dottor-marc-security-checkup' ),
					size_format( $size - self::START - self::END )
				) . "\n\n" . self::printable( DMSC_Integrity::read( $path, $size - self::END, self::END ) );
			}
			return array(
				'info' => sprintf(
					/* translators: 1: size, 2: date and time, 3: permissions, e.g. 0644. */
					__( '%1$s, modified on %2$s, permissions %3$s', 'dottor-marc-security-checkup' ),
					$size ? size_format( $size ) : '0 B',
					wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), filemtime( $path ) ),
					sprintf( '%04o', fileperms( $path ) & 0777 )
				),
				'text' => $text,
			);
		}
		return new WP_Error( 'dmsc_view', __( 'The file cannot be shown: it is no longer there, it cannot be read or your user may not see it.', 'dottor-marc-security-checkup' ) );
	}

	/**
	 * Text that can be shown as it is: no binary bytes, and the invisible
	 * characters that change the order of the text (used to hide code) written
	 * in clear.
	 *
	 * @param string $text Content.
	 * @return string
	 */
	private static function printable( $text ) {
		if ( false !== strpos( $text, "\0" ) ) {
			return (string) preg_replace( '/[^\x09\x0A\x0D\x20-\x7E]/', '.', $text );
		}
		// A character cut in half at the edges, or a file that is not UTF-8.
		if ( ! preg_match( '//u', $text ) ) {
			$text = (string) preg_replace( '/^[\x80-\xBF]{1,3}|[\xC0-\xFF][\x80-\xBF]{0,2}$/', '', $text );
		}
		if ( ! preg_match( '//u', $text ) ) {
			$text = (string) preg_replace( '/[\x80-\xFF]/', '?', $text );
		}
		$text = (string) preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '.', $text );
		return (string) preg_replace_callback(
			'/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]/u',
			static function ( $m ) {
				$b = array_values( unpack( 'C*', $m[0] ) );
				return sprintf( '[U+%04X]', ( ( $b[0] & 15 ) << 12 ) | ( ( $b[1] & 63 ) << 6 ) | ( $b[2] & 63 ) );
			},
			$text
		);
	}

	/**
	 * Current value of the settings behind a finding. Secret keys are only
	 * described, never shown.
	 *
	 * @param string $id Finding id.
	 * @return array name => value
	 */
	public static function settings( $id ) {
		switch ( $id ) {
			case 'debug-display':
				return self::constants( array( 'WP_DEBUG', 'WP_DEBUG_DISPLAY' ) ) + array( 'display_errors (PHP)' => (string) ini_get( 'display_errors' ) );
			case 'file-editor':
				return self::constants( array( 'DISALLOW_FILE_EDIT', 'DISALLOW_FILE_MODS' ) );
			case 'autoupdate-disabled':
				return self::constants( array( 'AUTOMATIC_UPDATER_DISABLED', 'DISALLOW_FILE_MODS' ) );
			case 'autoupdate-core-disabled':
				return self::constants( array( 'WP_AUTO_UPDATE_CORE' ) );
			case 'no-https':
				return array(
					'home'    => home_url(),
					'siteurl' => site_url(),
				);
			case 'admin-no-https':
				return self::constants( array( 'FORCE_SSL_ADMIN' ) ) + array( 'siteurl' => site_url() );
			case 'wpconfig-world-writable':
			case 'wpconfig-world-readable':
				$file = DMSC_Auth::wp_config_path();
				return is_file( $file ) ? array( $file => sprintf( '%04o', fileperms( $file ) & 0777 ) ) : array();
			case 'xmlrpc-on':
				return array( 'XML-RPC' => site_url( 'xmlrpc.php' ) );
			case 'user-enum':
				return array(
					'REST API'  => rest_url( 'wp/v2/users' ),
					'?author=N' => add_query_arg( 'author', 1, home_url( '/' ) ),
				);
			case 'salts-weak':
				$out = array();
				foreach ( DMSC_Auth::SALTS as $name ) {
					$out[ $name ] = defined( $name ) ? sprintf(
						/* translators: %d: number of characters. */
						__( '%d characters (the value is not shown)', 'dottor-marc-security-checkup' ),
						strlen( (string) constant( $name ) )
					) : __( 'not defined', 'dottor-marc-security-checkup' );
				}
				return $out;
		}
		return array();
	}

	/**
	 * Values of some constants.
	 *
	 * @param array $names Names.
	 * @return array name => value
	 */
	private static function constants( $names ) {
		$out = array();
		foreach ( $names as $name ) {
			$out[ $name ] = defined( $name ) ? (string) wp_json_encode( constant( $name ) ) : __( 'not defined', 'dottor-marc-security-checkup' );
		}
		return $out;
	}
}
