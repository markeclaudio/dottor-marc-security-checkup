<?php
/**
 * Files that are served but should not be.
 *
 * Checked by downloading them as an anonymous visitor, not by reading the
 * configuration. Measured on real sites: 54 of 55 .bak/~ files in the
 * document root returned 200 with the full source, and nine .log files in
 * wp-content (a debug.log among them, with SQL queries and payloads) were
 * served without credentials. chmod 0600 does not help: the web server user
 * owns the file. A "secret" name such as md5(home_url()) is a fixed name.
 *
 * A .bak of a plugin hosted on wordpress.org is not a finding when it is
 * identical to the published file: that source is public anyway.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

/**
 * Checks on the files served to visitors.
 */
class DMSC_Files {

	/**
	 * Most files downloaded in one run.
	 */
	const MAX_PROBES = 150;

	/**
	 * Most directory entries visited while looking for candidates.
	 */
	const MAX_VISIT = 60000;

	/**
	 * Archives and dumps above this size are reported.
	 */
	const BIG = 1048576;

	/**
	 * Secret files that can be deleted from the report. Not .env, .git and
	 * .svn: the site or its deployment may depend on them.
	 */
	const REMOVABLE_SECRETS = array( '.DS_Store', 'wp-config.php.bak', 'wp-config.php~', 'wp-config.php.old', 'wp-config.php.save', 'wp-config.php.orig', 'wp-config.bak', '.wp-config.php.swp' );

	/**
	 * Requests whose answer proves nothing.
	 *
	 * @var int
	 */
	private static $inconclusive = 0;

	/**
	 * Whether the search stopped at MAX_VISIT.
	 *
	 * @var bool
	 */
	private static $partial = false;

	/**
	 * Runs the checks.
	 *
	 * @return array Findings.
	 */
	public static function run() {
		if ( ! DMSC_Http::loopback_ok() ) {
			return array( DMSC_Http::unknown( 'files-unknown', 'files', __( 'Exposed files not verifiable', 'dottor-marc-security-checkup' ) ) );
		}
		self::$inconclusive = 0;
		self::$partial      = false;

		$candidates = self::candidates();
		$findings   = array_merge( self::fixed_urls(), self::directory_listing(), $candidates );
		$reasons    = array();
		if ( self::$inconclusive ) {
			$reasons[] = DMSC_Http::inconclusive_reason();
		}
		if ( self::$partial ) {
			$reasons[] = sprintf(
				/* translators: %d: number of files examined. */
				__( 'The site has too many files: the search stopped after %d, the others were not examined.', 'dottor-marc-security-checkup' ),
				self::MAX_VISIT
			);
		}
		if ( $reasons ) {
			$findings[] = DMSC_Http::unknown( 'files-unknown', 'files', __( 'Exposed files not verifiable', 'dottor-marc-security-checkup' ), implode( ' ', $reasons ) );
		} elseif ( ! $candidates ) {
			$findings[] = DMSC_Report::finding( 'files-ok', 'files', 'ok', __( 'No backup, log or archive is served', 'dottor-marc-security-checkup' ) );
		}
		return $findings;
	}

	/**
	 * Files with a fixed name: readme.html, license.txt, .git, .env.
	 *
	 * @return array
	 */
	private static function fixed_urls() {
		$findings = array();

		$version = array();
		foreach ( array( 'readme.html', 'license.txt' ) as $name ) {
			if ( self::served( site_url( $name ) ) ) {
				$version[] = $name;
			}
		}
		if ( $version ) {
			$findings[] = DMSC_Report::finding(
				'version-files',
				'files',
				'low',
				__( 'readme.html or license.txt are served', 'dottor-marc-security-checkup' ),
				__( 'They tell anyone that the site runs WordPress and help guess its version.', 'dottor-marc-security-checkup' ),
				__( 'Delete them (they come back with each update) or block them on the web server.', 'dottor-marc-security-checkup' ),
				$version,
				array_map( array( __CLASS__, 'root_file' ), $version )
			);
		}

		$secrets = array();
		foreach ( array_merge( array( '.git/HEAD', '.git/config', '.env', '.svn/entries' ), self::REMOVABLE_SECRETS ) as $name ) {
			if ( self::served( site_url( $name ), true ) ) {
				$secrets[] = $name;
			}
		}
		if ( $secrets ) {
			$findings[] = DMSC_Report::finding(
				'secret-files',
				'files',
				'critical',
				__( 'Configuration or source control files are served to anyone', 'dottor-marc-security-checkup' ),
				__( 'A copy of wp-config.php gives the database password; a .git folder gives the whole source code and its history; .env usually contains passwords and API keys.', 'dottor-marc-security-checkup' ),
				__( 'Remove them from the web root now, then change every password they contain.', 'dottor-marc-security-checkup' ),
				$secrets,
				array_map(
					static function ( $name ) {
						return in_array( $name, self::REMOVABLE_SECRETS, true ) ? self::root_file( $name ) : '';
					},
					$secrets
				)
			);
		}
		return $findings;
	}

	/**
	 * Path of a file of the site root, empty if it is served from elsewhere.
	 *
	 * @param string $name File name.
	 * @return string
	 */
	private static function root_file( $name ) {
		$path = wp_normalize_path( ABSPATH . $name );
		return is_file( $path ) ? $path : '';
	}

	/**
	 * Whether a file is, now, a suspicious file of a type inside the folders
	 * this class scans.
	 *
	 * @param string $real Real path, normalized.
	 * @param string $type Type: backup, log or archive.
	 * @return bool
	 */
	public static function is_candidate( $real, $type ) {
		if ( self::classify( basename( $real ), (int) filesize( $real ) ) !== $type ) {
			return false;
		}
		foreach ( self::scan_roots() as $root ) {
			$dir = trailingslashit( wp_normalize_path( (string) realpath( $root[0] ) ) );
			if ( '/' !== $dir && 0 === strpos( $real, $dir ) && ( $root[1] || dirname( $real ) === untrailingslashit( $dir ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Directory listing in the usual folders.
	 *
	 * @return array
	 */
	private static function directory_listing() {
		$listed = array();
		$dirs   = array(
			plugins_url( '/' ),
			trailingslashit( get_theme_root_uri() ),
			content_url( '/' ),
			includes_url( '/' ),
		);
		$upload = wp_get_upload_dir();
		if ( empty( $upload['error'] ) ) {
			$dirs[] = trailingslashit( $upload['baseurl'] );
			$dirs[] = trailingslashit( $upload['baseurl'] ) . gmdate( 'Y' ) . '/';
		}
		foreach ( array_unique( $dirs ) as $url ) {
			$r = DMSC_Http::get( $url, array( 'limit_response_size' => 8192 ) );
			if ( 200 === wp_remote_retrieve_response_code( $r ) && preg_match( '/<title>\s*Index of|<h1>\s*Index of|Directory listing for/i', wp_remote_retrieve_body( $r ) ) ) {
				$listed[] = wp_make_link_relative( $url );
			} elseif ( ! DMSC_Http::conclusive( $r, $url ) ) {
				++self::$inconclusive;
			}
		}
		if ( ! $listed ) {
			return array();
		}
		return array(
			DMSC_Report::finding(
				'directory-listing',
				'files',
				'medium',
				__( 'Folder contents are listed to anyone', 'dottor-marc-security-checkup' ),
				__( 'Anyone can browse these folders and find backups, logs and files that were never meant to be linked.', 'dottor-marc-security-checkup' ),
				__( 'Disable directory listing on the web server (Options -Indexes on Apache).', 'dottor-marc-security-checkup' ),
				$listed
			),
		);
	}

	/**
	 * Backups, logs, dumps and archives found on disk and then requested.
	 *
	 * @return array
	 */
	private static function candidates() {
		$found = self::find_candidates();
		$probe = array_slice( $found, 0, self::MAX_PROBES );

		$groups = array(
			'backup'  => array(),
			'log'     => array(),
			'archive' => array(),
		);
		$paths  = $groups;
		$sizes  = array_fill_keys( array_keys( $groups ), 0 );
		$public = array();
		$copies = array();

		foreach ( $probe as $c ) {
			if ( 'backup' === $c['type'] && self::is_public_plugin_copy( $c['path'] ) ) {
				$public[] = $c['rel'];
				$copies[] = $c['path'];
				continue;
			}
			if ( ! self::served( $c['url'] ) ) {
				continue;
			}
			$groups[ $c['type'] ][] = sprintf( '%s (%s)', $c['rel'], size_format( $c['size'] ) );
			$paths[ $c['type'] ][]  = $c['path'];
			$sizes[ $c['type'] ]   += $c['size'];
		}

		$findings = array();
		$meta     = array(
			'backup'  => array(
				'high',
				__( 'Backup copies of files are downloadable', 'dottor-marc-security-checkup' ),
				__( 'A .bak, .old or ~ copy of a PHP file is not executed: the web server sends its source code, with whatever it contains (passwords, keys, logic of custom code).', 'dottor-marc-security-checkup' ),
			),
			'log'     => array(
				'high',
				__( 'Log files are downloadable', 'dottor-marc-security-checkup' ),
				__( 'Logs such as debug.log contain file paths, SQL queries, sometimes personal data and the payloads of past attacks.', 'dottor-marc-security-checkup' ),
			),
			'archive' => array(
				'critical',
				__( 'Archives or database dumps are downloadable', 'dottor-marc-security-checkup' ),
				__( 'A .zip or .sql file left in the web root is often a full backup: the whole database, users and password hashes included.', 'dottor-marc-security-checkup' ),
			),
		);
		foreach ( $groups as $type => $items ) {
			if ( ! $items ) {
				continue;
			}
			$findings[] = DMSC_Report::finding(
				'served-' . $type,
				'files',
				$meta[ $type ][0],
				$meta[ $type ][1],
				$meta[ $type ][2] . ' ' . sprintf(
					/* translators: %s: total size, e.g. 5.7 MB. */
					__( 'Total downloadable: %s.', 'dottor-marc-security-checkup' ),
					size_format( $sizes[ $type ] )
				),
				__( 'Delete them or move them outside the web root. Changing permissions does not help: the web server owns the files.', 'dottor-marc-security-checkup' ),
				$items,
				$paths[ $type ]
			);
		}
		if ( $public ) {
			$findings[] = DMSC_Report::finding(
				'backup-public-plugin',
				'files',
				'info',
				__( 'Backup copies identical to public plugin files', 'dottor-marc-security-checkup' ),
				__( 'Their content is already published on wordpress.org, so they reveal nothing. They can be deleted anyway.', 'dottor-marc-security-checkup' ),
				'',
				$public,
				$copies
			);
		}
		if ( count( $found ) > self::MAX_PROBES ) {
			$findings[] = DMSC_Report::finding(
				'files-truncated',
				'files',
				'info',
				sprintf(
					/* translators: 1: files checked, 2: files found. */
					__( 'Checked %1$d of %2$d suspicious files', 'dottor-marc-security-checkup' ),
					self::MAX_PROBES,
					count( $found )
				),
				__( 'The rest were not requested to keep the check light. Run it again after cleaning up.', 'dottor-marc-security-checkup' )
			);
		}
		return $findings;
	}

	/**
	 * Directories to scan, each with the URL it is served at.
	 *
	 * Uploads, plugins and themes can be moved outside the content directory
	 * (or to another host name), so each one is scanned on its own with the
	 * URL WordPress reports for it.
	 *
	 * @return array List of array( path, recursive, base URL ).
	 */
	private static function scan_roots() {
		$roots  = array(
			array( ABSPATH, false, site_url( '/' ) ),
			array( WP_CONTENT_DIR, true, content_url( '/' ) ),
		);
		$upload = wp_get_upload_dir();
		if ( empty( $upload['error'] ) && ! empty( $upload['basedir'] ) ) {
			$roots[] = array( $upload['basedir'], true, $upload['baseurl'] );
		}
		$roots[] = array( WP_PLUGIN_DIR, true, plugins_url( '/' ) );
		$roots[] = array( get_theme_root(), true, get_theme_root_uri() );

		$out  = array();
		$seen = array();
		foreach ( $roots as $root ) {
			$dir = trailingslashit( wp_normalize_path( $root[0] ) );
			if ( '/' === $dir || isset( $seen[ $dir ] ) || ! is_dir( $dir ) ) {
				continue;
			}
			$seen[ $dir ] = true;
			$out[]        = array( $dir, $root[1], trailingslashit( $root[2] ) );
		}
		return $out;
	}

	/**
	 * Looks for candidate files in the root (not recursive) and in the
	 * content, uploads, plugins and themes directories (recursive),
	 * archives first.
	 *
	 * @return array
	 */
	private static function find_candidates() {
		$out     = array();
		$visited = 0;
		$roots   = self::scan_roots();

		// A directory that is also a root of its own is scanned only as that
		// root, so every file is matched with the URL it is really served at.
		$own = array();
		foreach ( $roots as $root ) {
			if ( $root[1] ) {
				$own[ untrailingslashit( $root[0] ) ] = true;
			}
		}

		foreach ( $roots as $root ) {
			list( $dir, $recursive, $base_url ) = $root;
			try {
				$inner = new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS );
				if ( $recursive ) {
					$self  = untrailingslashit( $dir );
					$inner = new RecursiveCallbackFilterIterator(
						$inner,
						static function ( $f ) use ( $own, $self ) {
							if ( ! $f->isDir() ) {
								return true;
							}
							$p = wp_normalize_path( $f->getPathname() );
							return $p === $self || ! isset( $own[ $p ] );
						}
					);
					$it    = new RecursiveIteratorIterator( $inner, RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD );
				} else {
					$it = new IteratorIterator( $inner );
				}
				foreach ( $it as $f ) {
					if ( ++$visited > self::MAX_VISIT ) {
						self::$partial = true;
						break 2;
					}
					if ( ! $f->isFile() ) {
						continue;
					}
					$type = self::classify( $f->getFilename(), $f->getSize() );
					if ( ! $type ) {
						continue;
					}
					$path  = wp_normalize_path( $f->getPathname() );
					$rel   = substr( $path, strlen( $dir ) );
					$url   = $base_url . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) );
					$out[] = array(
						'type' => $type,
						'path' => $path,
						'rel'  => ltrim( rawurldecode( (string) wp_make_link_relative( $url ) ), '/' ),
						'url'  => $url,
						'size' => $f->getSize(),
					);
				}
			} catch ( Exception $e ) {
				continue;
			}
		}
		$rank = array(
			'archive' => 0,
			'log'     => 1,
			'backup'  => 2,
		);
		usort(
			$out,
			static function ( $a, $b ) use ( $rank ) {
				$order = $rank[ $a['type'] ] <=> $rank[ $b['type'] ];
				return 0 !== $order ? $order : $b['size'] <=> $a['size'];
			}
		);
		return $out;
	}

	/**
	 * Type of a suspicious file, or null.
	 *
	 * @param string $name File name.
	 * @param int    $size Size in bytes.
	 * @return string|null
	 */
	private static function classify( $name, $size ) {
		if ( preg_match( '/(\.(bak|old|orig|save|swp|backup|copy|tmp)|~)$/i', $name ) ) {
			return 'backup';
		}
		if ( preg_match( '/\.log$/i', $name ) || in_array( $name, array( 'error_log', 'php_errorlog', 'debug.txt' ), true ) ) {
			return 'log';
		}
		if ( preg_match( '/\.sql(\.gz|\.zip|\.bz2)?$/i', $name ) ) {
			return 'archive';
		}
		if ( $size > self::BIG && preg_match( '/\.(zip|tar|tgz|gz|bz2|7z|rar|wpress|jpa)$/i', $name ) ) {
			return 'archive';
		}
		return null;
	}

	/**
	 * Whether a URL is served to an anonymous visitor with some content.
	 *
	 * @param string $url    URL.
	 * @param bool   $strict Also reject HTML pages (custom 404s answering 200).
	 * @return bool
	 */
	private static function served( $url, $strict = false ) {
		$r = DMSC_Http::get( $url, array( 'limit_response_size' => 2048 ) );
		if ( is_wp_error( $r ) || 200 !== wp_remote_retrieve_response_code( $r ) || '' === wp_remote_retrieve_body( $r ) ) {
			if ( ! DMSC_Http::conclusive( $r, $url ) ) {
				++self::$inconclusive;
			}
			return false;
		}
		if ( $strict ) {
			$type = (string) wp_remote_retrieve_header( $r, 'content-type' );
			$body = ltrim( wp_remote_retrieve_body( $r ) );
			if ( false !== stripos( $type, 'text/html' ) || 0 === stripos( $body, '<!doctype' ) || 0 === stripos( $body, '<html' ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Whether a backup file inside a wordpress.org plugin is identical to the
	 * published original (so it reveals nothing).
	 *
	 * @param string $path Absolute path of the backup.
	 * @return bool
	 */
	private static function is_public_plugin_copy( $path ) {
		$plugins = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) );
		if ( 0 !== strpos( $path, $plugins ) ) {
			return false;
		}
		$rel   = substr( $path, strlen( $plugins ) );
		$parts = explode( '/', $rel, 2 );
		if ( count( $parts ) < 2 ) {
			return false;
		}
		list( $slug, $inner ) = $parts;
		$original             = preg_replace( '/(\.(bak|old|orig|save|swp|backup|copy|tmp)|~)$/i', '', $inner );

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $file => $data ) {
			if ( DMSC_Inventory::plugin_slug( $file ) !== $slug ) {
				continue;
			}
			$sums = DMSC_Integrity::plugin_checksums( $slug, $data['Version'] );
			return is_array( $sums ) && isset( $sums[ $original ] ) && in_array( md5_file( $path ), $sums[ $original ], true );
		}
		return false;
	}
}
