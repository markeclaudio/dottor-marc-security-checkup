<?php
/**
 * Integrity: core and plugin files against the official wordpress.org
 * checksums, plus PHP and WordPress versions and automatic updates.
 *
 * A modified core file is reported as critical: core files should never be
 * edited, and a change is often the sign of a compromise.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

/**
 * Checks on versions and on core and plugin files.
 */
class DMSC_Integrity {

	/**
	 * Extensions that the web server may execute.
	 */
	const EXECUTABLE = '/\.(php\d?|phtml|phar|inc|pht)$/i';

	/**
	 * Images and documents that a badly configured server runs as PHP because
	 * of the first extension, for example photo.php.jpg. WordPress never saves
	 * an upload with such a name.
	 */
	const DISGUISED = '/\.(php\d?|phtml|phar|pht)\.(jpe?g|png|gif|webp|avif|svg|ico|bmp|pdf)$/i';

	/**
	 * Most entries examined in the uploads folder, and most seconds spent there.
	 */
	const UPLOADS_VISIT   = 200000;
	const UPLOADS_SECONDS = 20;

	/**
	 * PHP files of the site root that do not come with WordPress but are expected.
	 */
	const KNOWN_ROOT = array( 'wp-config.php', 'wordfence-waf.php' );

	/**
	 * PHP branches and the end of their security support (php.net).
	 */
	const PHP_EOL = array(
		'5.6' => '2018-12-31',
		'7.0' => '2019-01-10',
		'7.1' => '2019-12-01',
		'7.2' => '2020-11-30',
		'7.3' => '2021-12-06',
		'7.4' => '2022-11-28',
		'8.0' => '2023-11-26',
		'8.1' => '2025-12-31',
		'8.2' => '2026-12-31',
		'8.3' => '2027-12-31',
		'8.4' => '2028-12-31',
		'8.5' => '2029-12-31',
	);

	/**
	 * Core files against the official checksums.
	 *
	 * @return array Findings.
	 */
	public static function core() {
		global $wp_version;

		$checksums = self::core_checksums();
		if ( ! $checksums ) {
			return array(
				DMSC_Report::finding(
					'core-checksums-unavailable',
					'integrity',
					'unknown',
					__( 'Core integrity not verifiable', 'dottor-marc-security-checkup' ),
					__( 'The official checksums could not be downloaded from wordpress.org (the site may not reach the internet, or this version is not an official release).', 'dottor-marc-security-checkup' )
				),
			);
		}

		// A site whose language was changed after installation keeps the
		// English copies of the few localized files (readme.html,
		// wp-config-sample.php...): a file is modified only if it matches
		// neither the site language nor English.
		$english  = 'en_US' !== get_locale() ? self::core_checksums( 'en_US' ) : null;
		$modified = array();
		$missing  = array();
		foreach ( $checksums as $path => $md5 ) {
			if ( 0 === strpos( $path, 'wp-content/' ) ) {
				continue; // Themes and plugins shipped with core change legitimately.
			}
			$file = ABSPATH . $path;
			if ( ! is_file( $file ) ) {
				// Files of the root and install.php are often deleted on purpose,
				// files only in the localized package may never have been there.
				if ( preg_match( '#^wp-(admin|includes)/#', $path ) && 'wp-admin/install.php' !== $path && ( ! $english || isset( $english[ $path ] ) ) ) {
					$missing[] = $path;
				}
				continue;
			}
			$actual = md5_file( $file );
			if ( $actual !== $md5 && ! ( isset( $english[ $path ] ) && $english[ $path ] === $actual ) ) {
				$modified[] = $path;
			}
		}
		if ( $english ) {
			$checksums += $english; // Also for the "unknown files" check below.
		}

		$findings = array();
		if ( $modified ) {
			$findings[] = DMSC_Report::finding(
				'core-modified',
				'integrity',
				'critical',
				__( 'WordPress core files have been modified', 'dottor-marc-security-checkup' ),
				__( 'These files differ from the official release. WordPress core files should never be edited: a change is often the sign of a compromise, but it can also come from a manual edit or an incomplete update.', 'dottor-marc-security-checkup' ),
				__( 'Find out who changed these files and why. If nobody did it on purpose, treat the site as compromised: reinstall WordPress from Dashboard > Updates ("Re-install"), change all passwords and look for the entry point.', 'dottor-marc-security-checkup' ),
				$modified
			);
		}

		if ( $missing ) {
			$findings[] = DMSC_Report::finding(
				'core-missing',
				'integrity',
				'medium',
				__( 'WordPress core files are missing', 'dottor-marc-security-checkup' ),
				__( 'These files are part of the official release but are not on the site: an update may have been interrupted, or someone deleted them.', 'dottor-marc-security-checkup' ),
				__( 'Reinstall WordPress from Dashboard > Updates ("Re-install").', 'dottor-marc-security-checkup' ),
				$missing
			);
		}

		// Files that are not part of WordPress inside wp-admin and wp-includes.
		$extra = array();
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			foreach ( self::list_files( ABSPATH . $dir ) as $rel ) {
				$path = $dir . '/' . $rel;
				if ( ! isset( $checksums[ $path ] ) ) {
					$extra[] = $path;
				}
			}
		}
		$extra_exec = preg_grep( self::EXECUTABLE, $extra );
		if ( $extra_exec ) {
			$findings[] = DMSC_Report::finding(
				'core-extra-php',
				'integrity',
				'high',
				__( 'Unknown PHP files inside wp-admin or wp-includes', 'dottor-marc-security-checkup' ),
				__( 'WordPress never puts these files there and no plugin should. Hiding a backdoor among core files is a common technique.', 'dottor-marc-security-checkup' ),
				__( 'Check each file: if nobody knows where it comes from, investigate it as a possible compromise.', 'dottor-marc-security-checkup' ),
				array_values( $extra_exec ),
				array_map( array( __CLASS__, 'core_path' ), array_values( $extra_exec ) )
			);
		}

		// PHP files in the root that are not part of WordPress.
		$root_extra = array();
		foreach ( (array) glob( ABSPATH . '*.php' ) as $file ) {
			$name = basename( $file );
			if ( ! isset( $checksums[ $name ] ) && ! in_array( $name, self::KNOWN_ROOT, true ) ) {
				$root_extra[] = $name;
			}
		}
		if ( $root_extra ) {
			$findings[] = DMSC_Report::finding(
				'root-extra-php',
				'integrity',
				'medium',
				__( 'PHP files in the site root that are not part of WordPress', 'dottor-marc-security-checkup' ),
				__( 'They may be legitimate (hosting tools, verification files) but they are also where uploaded web shells usually end up.', 'dottor-marc-security-checkup' ),
				__( 'Make sure you know what each file is for and remove the ones nobody uses.', 'dottor-marc-security-checkup' ),
				$root_extra,
				array_map( array( __CLASS__, 'core_path' ), $root_extra )
			);
		}

		if ( ! $modified && ! $missing && ! $extra_exec ) {
			$findings[] = DMSC_Report::finding(
				'core-ok',
				'integrity',
				'ok',
				sprintf(
					/* translators: %s: WordPress version. */
					__( 'WordPress %s core files match the official release', 'dottor-marc-security-checkup' ),
					$wp_version
				)
			);
		}
		return $findings;
	}

	/**
	 * Absolute path of a file relative to the site root.
	 *
	 * @param string $path Relative path.
	 * @return string
	 */
	private static function core_path( $path ) {
		return wp_normalize_path( ABSPATH . $path );
	}

	/**
	 * Whether a file is, now, PHP that does not belong to WordPress, in
	 * wp-admin, in wp-includes or directly in the site root.
	 *
	 * @param string $path Path relative to the site root.
	 * @return bool False also when the official list is not available.
	 */
	public static function is_unknown_php( $path ) {
		if ( ! preg_match( '#^(wp-(admin|includes)/.+|[^/]+)$#', $path ) || ! preg_match( self::EXECUTABLE, $path ) || in_array( $path, self::KNOWN_ROOT, true ) ) {
			return false;
		}
		$checksums = self::core_checksums();
		$english   = self::core_checksums( 'en_US' );
		return $checksums && $english && ! isset( $checksums[ $path ] ) && ! isset( $english[ $path ] );
	}

	/**
	 * One plugin against the wordpress.org checksums.
	 *
	 * @param string $file Plugin file relative to the plugins folder.
	 * @return array Findings.
	 */
	public static function plugin( $file ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$all = get_plugins();
		if ( ! isset( $all[ $file ] ) || '.' === dirname( $file ) ) {
			return array(); // Single-file plugins have no checksums.
		}
		$data    = $all[ $file ];
		$slug    = DMSC_Inventory::plugin_slug( $file );
		$version = $data['Version'];
		$sums    = self::plugin_checksums( $slug, $version );
		$title   = sprintf(
			/* translators: 1: plugin name, 2: version. */
			__( '%1$s %2$s: integrity not verifiable', 'dottor-marc-security-checkup' ),
			$data['Name'],
			$version
		);
		if ( false === $sums ) {
			return array(
				DMSC_Report::finding(
					'plugin-not-verifiable:' . $slug,
					'integrity',
					'unknown',
					$title,
					__( 'The official checksums could not be downloaded from wordpress.org (the site may not reach the internet, or this version is not an official release).', 'dottor-marc-security-checkup' )
				),
			);
		}
		if ( null === $sums ) {
			return array(
				DMSC_Report::finding(
					'plugin-not-verifiable:' . $slug,
					'integrity',
					'info',
					$title,
					__( 'No official checksums for this plugin and version: it is not hosted on wordpress.org (premium or custom plugin) or this version is not published there.', 'dottor-marc-security-checkup' )
				),
			);
		}

		$dir      = WP_PLUGIN_DIR . '/' . $slug;
		$modified = array();
		foreach ( $sums as $path => $hashes ) {
			$f = $dir . '/' . $path;
			if ( is_file( $f ) && ! in_array( md5_file( $f ), $hashes, true ) ) {
				$modified[] = $slug . '/' . $path;
			}
		}
		$extra = array();
		foreach ( self::list_files( $dir ) as $rel ) {
			if ( ! isset( $sums[ $rel ] ) && preg_match( self::EXECUTABLE, $rel ) ) {
				$extra[] = $slug . '/' . $rel;
			}
		}

		$findings = array();
		if ( $modified ) {
			$findings[] = DMSC_Report::finding(
				'plugin-modified:' . $slug,
				'integrity',
				'critical',
				sprintf(
					/* translators: 1: plugin name, 2: version. */
					__( '%1$s %2$s: files differ from wordpress.org', 'dottor-marc-security-checkup' ),
					$data['Name'],
					$version
				),
				__( 'These files are not the ones published on wordpress.org for this version. A developer may have edited them on purpose; if nobody did, the site may have been compromised.', 'dottor-marc-security-checkup' ),
				__( 'If the changes were not made on purpose, delete the plugin folder, reinstall it from wordpress.org and investigate how the files were changed.', 'dottor-marc-security-checkup' ),
				$modified
			);
		}
		if ( $extra ) {
			$findings[] = DMSC_Report::finding(
				'plugin-extra-php:' . $slug,
				'integrity',
				'high',
				sprintf(
					/* translators: 1: plugin name, 2: version. */
					__( '%1$s %2$s: PHP files that are not part of the plugin', 'dottor-marc-security-checkup' ),
					$data['Name'],
					$version
				),
				__( 'The official package of this version does not contain these files.', 'dottor-marc-security-checkup' ),
				__( 'Check where they come from; reinstalling the plugin from wordpress.org removes them.', 'dottor-marc-security-checkup' ),
				$extra
			);
		}
		return $findings;
	}

	/**
	 * PHP in the uploads folder, where WordPress saves only media.
	 *
	 * The files are never requested: opening a backdoor would run it. A file is
	 * reported because it is there, whether or not the server executes it.
	 *
	 * @param int $max Most entries examined.
	 * @return array Findings.
	 */
	public static function uploads( $max = self::UPLOADS_VISIT ) {
		$title = __( 'PHP in the uploads folder not verifiable', 'dottor-marc-security-checkup' );
		$dir   = self::uploads_dir();
		if ( '' === $dir ) {
			return array(
				DMSC_Report::finding(
					'uploads-unknown',
					'integrity',
					'unknown',
					$title,
					__( 'WordPress does not report a usable uploads folder, or the folder also contains WordPress, its plugins or its themes: PHP files there cannot be told apart.', 'dottor-marc-security-checkup' )
				),
			);
		}

		$php      = array();
		$paths    = array();
		$handlers = array();
		$complete = true;
		$visited  = 0;
		$deadline = microtime( true ) + self::UPLOADS_SECONDS;
		$label    = basename( $dir ) . '/';
		if ( is_dir( $dir ) ) {
			try {
				$it = new RecursiveIteratorIterator(
					new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
					RecursiveIteratorIterator::SELF_FIRST,
					RecursiveIteratorIterator::CATCH_GET_CHILD
				);
				foreach ( $it as $f ) {
					if ( ++$visited > $max || microtime( true ) > $deadline ) {
						$complete = false;
						break;
					}
					if ( $f->isDir() ) {
						// Linked folders are not followed, unreadable ones are skipped.
						$complete = $complete && ! $f->isLink() && $f->isReadable();
						continue;
					}
					$path = wp_normalize_path( $f->getPathname() );
					$rel  = $label . substr( $path, strlen( $dir ) + 1 );
					if ( self::is_php_upload( $path ) ) {
						$php[]   = $rel;
						$paths[] = $f->isLink() ? '' : $path;
					} elseif ( self::enables_php( $path ) ) {
						$handlers[] = $rel;
					}
				}
			} catch ( Exception $e ) {
				$complete = false;
			}
		}

		$findings = array();
		if ( $php ) {
			$findings[] = DMSC_Report::finding(
				'uploads-php',
				'integrity',
				'high',
				__( 'PHP files in the uploads folder', 'dottor-marc-security-checkup' ),
				__( 'WordPress saves only images and documents there: a PHP file is often a backdoor left after an attack. Some plugins do keep templates, caches or logs in PHP files there. Empty index.php files are not listed.', 'dottor-marc-security-checkup' ),
				__( 'Check each file without opening it in the browser. If nobody knows where it comes from, treat the site as compromised: deleting the file does not close the way it came in.', 'dottor-marc-security-checkup' ),
				$php,
				$paths
			);
		}
		if ( $handlers ) {
			$findings[] = DMSC_Report::finding(
				'uploads-php-handler',
				'integrity',
				'high',
				__( 'Server settings in the uploads folder make PHP run', 'dottor-marc-security-checkup' ),
				__( 'These files tell the server to run PHP in this folder, even inside files that look like images, or to load a PHP file with every page. Attackers use them to hide a backdoor.', 'dottor-marc-security-checkup' ),
				__( 'Open them with an editor, by FTP or from the host panel, and remove the lines nobody added on purpose.', 'dottor-marc-security-checkup' ),
				$handlers
			);
		}
		if ( ! $complete ) {
			$findings[] = DMSC_Report::finding(
				'uploads-unknown',
				'integrity',
				'unknown',
				$title,
				__( 'The uploads folder could not be examined completely: it has too many files, or folders that cannot be read or are links to other places. What is listed was found; the rest was not checked.', 'dottor-marc-security-checkup' )
			);
		} elseif ( ! $findings ) {
			$findings[] = DMSC_Report::finding( 'uploads-ok', 'integrity', 'ok', __( 'No PHP files in the uploads folder', 'dottor-marc-security-checkup' ) );
		}
		return $findings;
	}

	/**
	 * Uploads folder, without a trailing slash. Empty if WordPress does not
	 * report one or if it also contains code, where PHP files are normal.
	 *
	 * @return string
	 */
	public static function uploads_dir() {
		$upload = wp_get_upload_dir();
		if ( ! empty( $upload['error'] ) || empty( $upload['basedir'] ) ) {
			return '';
		}
		$dir  = untrailingslashit( wp_normalize_path( $upload['basedir'] ) );
		$real = trailingslashit( self::real( $dir ) );
		foreach ( array( ABSPATH, WP_CONTENT_DIR, WP_PLUGIN_DIR, WPMU_PLUGIN_DIR, get_theme_root() ) as $code ) {
			if ( 0 === strpos( trailingslashit( self::real( $code ) ), $real ) ) {
				return '';
			}
		}
		return $dir;
	}

	/**
	 * Real path, normalized; the path itself if it does not exist.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function real( $path ) {
		$real = realpath( $path );
		return wp_normalize_path( $real ? $real : $path );
	}

	/**
	 * Whether a file is, now, PHP inside the uploads folder.
	 *
	 * @param string $real Real path, normalized.
	 * @return bool
	 */
	public static function is_uploads_php( $real ) {
		$dir = self::uploads_dir();
		return '' !== $dir && 0 === strpos( $real, trailingslashit( self::real( $dir ) ) ) && self::is_php_upload( $real );
	}

	/**
	 * Whether a file is PHP by its name and does something.
	 *
	 * @param string $path Path.
	 * @return bool
	 */
	private static function is_php_upload( $path ) {
		$name = basename( $path );
		return preg_match( self::DISGUISED, $name ) || ( preg_match( self::EXECUTABLE, $name ) && ! self::does_nothing( $path ) );
	}

	/**
	 * Whether a PHP file has only comments and exit, like the index.php files
	 * ("Silence is golden") that plugins add to hide the contents of a folder.
	 *
	 * @param string $path Path.
	 * @return bool False also when the file cannot be read.
	 */
	private static function does_nothing( $path ) {
		if ( ! function_exists( 'token_get_all' ) || ! is_readable( $path ) || filesize( $path ) > 4096 ) {
			return false;
		}
		foreach ( token_get_all( self::read( $path ) ) as $token ) {
			if ( is_string( $token ) ) {
				if ( ! in_array( $token, array( ';', '(', ')' ), true ) ) {
					return false;
				}
			} elseif ( T_INLINE_HTML === $token[0] ) {
				if ( '' !== trim( $token[1] ) ) {
					return false;
				}
			} elseif ( ! in_array( $token[0], array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_EXIT ), true ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Part of a file of the site, 64 KB from the beginning if not specified.
	 *
	 * @param string $path   Path.
	 * @param int    $offset First byte.
	 * @param int    $length Most bytes.
	 * @return string Empty if it cannot be read.
	 */
	public static function read( $path, $offset = 0, $length = 65536 ) {
		return (string) file_get_contents( $path, false, null, $offset, $length ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file, not a URL.
	}

	/**
	 * Whether a .htaccess or .user.ini makes the server run PHP. The usual
	 * protections (engine off, text/plain, deny) do not match.
	 *
	 * @param string $path Path.
	 * @return bool
	 */
	private static function enables_php( $path ) {
		$rules = array(
			'.htaccess' => '/^\s*((AddHandler|SetHandler|AddType|ForceType)\s+["\']?[^\s"\']*(php|fcgi:)|php_value\s+auto_(prepend|append)_file\b)/mi',
			'.user.ini' => '/^\s*auto_(prepend|append)_file\s*=/mi',
		);
		$name  = strtolower( basename( $path ) );
		if ( ! isset( $rules[ $name ] ) || ! is_readable( $path ) ) {
			return false;
		}
		return (bool) preg_match( $rules[ $name ], self::read( $path ) );
	}

	/**
	 * PHP and WordPress versions, automatic updates.
	 *
	 * @return array Findings.
	 */
	public static function versions() {
		global $wp_version;
		$findings = array();

		// PHP end of life.
		$branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
		if ( isset( self::PHP_EOL[ $branch ] ) && strtotime( self::PHP_EOL[ $branch ] ) < time() ) {
			$findings[] = DMSC_Report::finding(
				'php-eol',
				'integrity',
				'high',
				sprintf(
					/* translators: 1: PHP version, 2: date. */
					__( 'PHP %1$s no longer receives security fixes (since %2$s)', 'dottor-marc-security-checkup' ),
					PHP_VERSION,
					date_i18n( get_option( 'date_format' ), strtotime( self::PHP_EOL[ $branch ] ) )
				),
				__( 'Vulnerabilities found in this PHP version are not fixed any more.', 'dottor-marc-security-checkup' ),
				__( 'Ask your host to move the site to a supported PHP version, after testing it on a staging copy.', 'dottor-marc-security-checkup' )
			);
		} elseif ( isset( self::PHP_EOL[ $branch ] ) && strtotime( self::PHP_EOL[ $branch ] ) < time() + 180 * DAY_IN_SECONDS ) {
			$findings[] = DMSC_Report::finding(
				'php-eol-soon',
				'integrity',
				'low',
				sprintf(
					/* translators: 1: PHP version, 2: date. */
					__( 'PHP %1$s stops receiving security fixes on %2$s', 'dottor-marc-security-checkup' ),
					PHP_VERSION,
					date_i18n( get_option( 'date_format' ), strtotime( self::PHP_EOL[ $branch ] ) )
				),
				'',
				__( 'Plan the upgrade with your host.', 'dottor-marc-security-checkup' )
			);
		}

		// WordPress against the latest release.
		$inv = DMSC_Inventory::collect();
		if ( $inv['wordpress']['update'] ) {
			$findings[] = DMSC_Report::finding(
				'core-outdated',
				'integrity',
				version_compare( self::branch( $wp_version ), self::branch( $inv['wordpress']['update'] ), '<' ) ? 'medium' : 'high',
				sprintf(
					/* translators: 1: installed version, 2: latest version. */
					__( 'WordPress %1$s is not the latest version (%2$s)', 'dottor-marc-security-checkup' ),
					$wp_version,
					$inv['wordpress']['update']
				),
				__( 'Minor releases (for example 6.5.1 to 6.5.2) are mostly security fixes and should be installed as soon as they come out.', 'dottor-marc-security-checkup' ),
				__( 'Update from Dashboard > Updates.', 'dottor-marc-security-checkup' )
			);
		}

		$outdated = array();
		foreach ( $inv['plugins'] as $p ) {
			if ( $p['update'] ) {
				$outdated[] = sprintf( '%s %s → %s%s', $p['name'], $p['version'], $p['update'], $p['active'] ? '' : ' (' . __( 'inactive', 'dottor-marc-security-checkup' ) . ')' );
			}
		}
		foreach ( $inv['themes'] as $t ) {
			if ( $t['update'] ) {
				$outdated[] = sprintf( '%s %s → %s', $t['name'], $t['version'], $t['update'] );
			}
		}
		if ( $outdated ) {
			$findings[] = DMSC_Report::finding(
				'components-outdated',
				'integrity',
				'medium',
				__( 'Plugins or themes with an update available', 'dottor-marc-security-checkup' ),
				__( 'Most attacks on WordPress sites use vulnerabilities in plugins that have already been fixed. Inactive plugins count too: their files are still reachable.', 'dottor-marc-security-checkup' ),
				__( 'Update them, and delete the inactive ones you do not use.', 'dottor-marc-security-checkup' ),
				$outdated
			);
		}

		// Automatic updates.
		if ( ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) || ! wp_is_file_mod_allowed( 'automatic_updater' ) ) {
			$findings[] = DMSC_Report::finding(
				'autoupdate-disabled',
				'integrity',
				'medium',
				__( 'Automatic updates are disabled, security releases included', 'dottor-marc-security-checkup' ),
				__( 'AUTOMATIC_UPDATER_DISABLED or DISALLOW_FILE_MODS stop even the minor security releases of WordPress.', 'dottor-marc-security-checkup' ),
				__( 'Re-enable them unless updates are managed by your host or by a deployment process.', 'dottor-marc-security-checkup' )
			);
		} elseif ( defined( 'WP_AUTO_UPDATE_CORE' ) && false === WP_AUTO_UPDATE_CORE ) {
			$findings[] = DMSC_Report::finding(
				'autoupdate-core-disabled',
				'integrity',
				'medium',
				__( 'Automatic WordPress security releases are disabled', 'dottor-marc-security-checkup' ),
				__( 'WP_AUTO_UPDATE_CORE is false in wp-config.php.', 'dottor-marc-security-checkup' ),
				__( "Set it to 'minor' at least.", 'dottor-marc-security-checkup' )
			);
		}

		$auto       = (array) get_site_option( 'auto_update_plugins', array() );
		$total      = count( $inv['plugins'] );
		$findings[] = DMSC_Report::finding(
			'autoupdate-plugins',
			'integrity',
			'info',
			sprintf(
				/* translators: 1: plugins with automatic updates, 2: total plugins. */
				__( 'Automatic updates enabled for %1$d of %2$d plugins', 'dottor-marc-security-checkup' ),
				count( array_intersect( $auto, wp_list_pluck( $inv['plugins'], 'file' ) ) ),
				$total
			)
		);

		return $findings;
	}

	/**
	 * Official core checksums, cached for a day.
	 *
	 * @param string|null $locale Locale, null for the language of the site.
	 * @return array|null path => md5
	 */
	private static function core_checksums( $locale = null ) {
		global $wp_version;
		$locale = $locale ? $locale : ( get_locale() ? get_locale() : 'en_US' );
		$key    = 'dmsc_core_cs_' . md5( $wp_version . $locale );
		$sums   = get_transient( $key );
		if ( is_array( $sums ) ) {
			return $sums;
		}
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$sums = get_core_checksums( $wp_version, $locale );
		if ( ( ! is_array( $sums ) || ! $sums ) && 'en_US' !== $locale ) {
			$sums = get_core_checksums( $wp_version, 'en_US' );
		}
		if ( ! is_array( $sums ) || ! $sums ) {
			return null;
		}
		set_transient( $key, $sums, DAY_IN_SECONDS );
		return $sums;
	}

	/**
	 * Official checksums of a plugin version, cached for a day.
	 *
	 * @param string $slug    Plugin slug.
	 * @param string $version Version.
	 * @return array|null|false path => list of accepted md5, null if not on wordpress.org, false if the download failed.
	 */
	public static function plugin_checksums( $slug, $version ) {
		$key    = 'dmsc_plugin_cs_' . md5( $slug . '|' . $version );
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached['files'];
		}
		$url   = sprintf(
			'https://downloads.wordpress.org/plugin-checksums/%s/%s.json',
			rawurlencode( $slug ),
			rawurlencode( $version )
		);
		$r     = wp_remote_get( $url, array( 'timeout' => 15 ) );
		$code  = wp_remote_retrieve_response_code( $r );
		$files = null;
		if ( 404 !== $code ) {
			$body = 200 === $code ? json_decode( wp_remote_retrieve_body( $r ), true ) : null;
			if ( empty( $body['files'] ) || ! is_array( $body['files'] ) ) {
				return false; // Failed download: not cached, retried next time.
			}
			$files = array();
			foreach ( $body['files'] as $path => $h ) {
				$files[ $path ] = isset( $h['md5'] ) ? array_values( (array) $h['md5'] ) : array();
			}
		}
		set_transient( $key, array( 'files' => $files ), DAY_IN_SECONDS );
		return $files;
	}

	/**
	 * Files under a folder, relative paths with forward slashes.
	 *
	 * @param string $dir   Folder.
	 * @param int    $limit Maximum files.
	 * @return array
	 */
	public static function list_files( $dir, $limit = 20000 ) {
		$out = array();
		if ( ! is_dir( $dir ) ) {
			return $out;
		}
		$dir = rtrim( wp_normalize_path( $dir ), '/' ) . '/';
		try {
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY,
				RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $it as $f ) {
				if ( $f->isFile() ) {
					$out[] = substr( wp_normalize_path( $f->getPathname() ), strlen( $dir ) );
					if ( count( $out ) >= $limit ) {
						break;
					}
				}
			}
		} catch ( Exception $e ) {
			return $out;
		}
		return $out;
	}

	/**
	 * Major branch of a version: 6.5.2 → 6.5.
	 *
	 * @param string $v Version.
	 * @return string
	 */
	private static function branch( $v ) {
		return implode( '.', array_slice( explode( '.', $v ), 0, 2 ) );
	}
}
