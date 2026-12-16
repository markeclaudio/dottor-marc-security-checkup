<?php
/**
 * Fixes: what the administrator can correct from the report.
 *
 * Nothing is fixed on its own. A fix starts only from the admin page, after a
 * confirmation, for a finding of the saved report. The browser never sends a
 * path: it sends which lines of the finding were chosen. The target of each
 * line comes from the saved report and is checked again before touching it,
 * so a stale or altered report cannot make the plugin delete anything else.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

/**
 * Fixes applied from the report.
 */
class DMSC_Fix {

	/**
	 * Findings whose files can be deleted.
	 */
	const DELETE = array( 'served-backup', 'served-log', 'served-archive', 'backup-public-plugin', 'version-files', 'secret-files', 'core-extra-php', 'root-extra-php', 'uploads-php' );

	/**
	 * Findings solved by a protection: id => key in DMSC_Protect.
	 */
	const PROTECT = array(
		'xmlrpc-on'     => 'block_xmlrpc',
		'user-enum'     => 'hide_users',
		'app-passwords' => 'no_app_passwords',
		'file-editor'   => 'no_file_edit',
	);

	/**
	 * Findings solved in a WordPress screen: id => address in wp-admin.
	 */
	const SCREENS = array(
		'core-modified'         => 'update-core.php',
		'core-missing'          => 'update-core.php',
		'core-outdated'         => 'update-core.php',
		'components-outdated'   => 'update-core.php',
		'autoupdate-plugins'    => 'plugins.php',
		'roles-extra'           => 'users.php',
		'roles-extra-dangerous' => 'users.php',
		'admins-recent'         => 'users.php?role=administrator',
		'admins-count'          => 'users.php?role=administrator',
		'admin-username'        => 'users.php?role=administrator',
		'no-2fa'                => 'plugin-install.php?tab=search&type=term&s=two-factor',
		'no-login-limit'        => 'plugin-install.php?tab=search&type=term&s=limit+login+attempts',
		'no-https'              => 'options-general.php',
	);

	/**
	 * Kind of fix for a finding: delete, role-caps, user-caps, reinstall,
	 * chmod, protect, screen, or an empty string if there is none.
	 *
	 * @param string $id Finding id.
	 * @return string
	 */
	public static function kind( $id ) {
		if ( in_array( $id, self::DELETE, true ) ) {
			return 'delete';
		}
		if ( isset( self::PROTECT[ $id ] ) ) {
			return 'protect';
		}
		if ( isset( self::SCREENS[ $id ] ) ) {
			return 'screen';
		}
		if ( 'user-direct-caps' === $id ) {
			return 'user-caps';
		}
		if ( 'wpconfig-world-writable' === $id || 'wpconfig-world-readable' === $id ) {
			return 'chmod';
		}
		if ( 0 === strpos( $id, 'role-extra-caps:' ) ) {
			return 'role-caps';
		}
		if ( 0 === strpos( $id, 'plugin-modified:' ) || 0 === strpos( $id, 'plugin-extra-php:' ) ) {
			return 'reinstall';
		}
		return '';
	}

	/**
	 * Whether the lines of the finding are chosen one by one.
	 *
	 * @param string $kind Kind.
	 * @return bool
	 */
	public static function by_item( $kind ) {
		return in_array( $kind, array( 'delete', 'role-caps', 'user-caps' ), true );
	}

	/**
	 * Whether the current user may apply a kind of fix on this site.
	 *
	 * Files, roles and plugins of a network belong to its super administrators,
	 * and DISALLOW_FILE_MODS means that nobody changes files from WordPress.
	 *
	 * @param string $kind Kind.
	 * @return bool
	 */
	public static function allowed( $kind ) {
		if ( ! current_user_can( 'manage_options' ) || ( is_multisite() && ! is_super_admin() ) ) {
			return false;
		}
		switch ( $kind ) {
			case 'delete':
			case 'chmod':
				return wp_is_file_mod_allowed( 'dmsc_fix' );
			case 'reinstall':
				require_once ABSPATH . 'wp-admin/includes/file.php';
				return current_user_can( 'update_plugins' ) && wp_is_file_mod_allowed( 'dmsc_fix' ) && 'direct' === get_filesystem_method( array(), WP_PLUGIN_DIR );
			case 'role-caps':
			case 'user-caps':
				return current_user_can( 'promote_users' );
			case 'protect':
				return true;
		}
		return false;
	}

	/**
	 * Button text and confirmation of a kind of fix.
	 *
	 * @param string $kind Kind.
	 * @return array array( button, confirmation )
	 */
	public static function texts( $kind ) {
		switch ( $kind ) {
			case 'delete':
				return array(
					__( 'Delete the selected files', 'dottor-marc-security-checkup' ),
					__( 'The selected files will be deleted permanently: there is no undo. Make sure nobody needs them and, if you suspect a compromise, keep a copy for the investigation. Continue?', 'dottor-marc-security-checkup' ),
				);
			case 'role-caps':
				return array(
					__( 'Remove the selected capabilities', 'dottor-marc-security-checkup' ),
					__( 'The selected capabilities will be removed from the role. Plugins that are still active may need them. Continue?', 'dottor-marc-security-checkup' ),
				);
			case 'user-caps':
				return array(
					__( 'Remove the capabilities of the selected users', 'dottor-marc-security-checkup' ),
					__( 'The selected users will keep only what their role grants. Continue?', 'dottor-marc-security-checkup' ),
				);
			case 'reinstall':
				return array(
					__( 'Reinstall from wordpress.org', 'dottor-marc-security-checkup' ),
					__( 'The plugin folder will be replaced with the official package of the same version: custom changes and any other file in the folder are lost. Settings are kept. Continue?', 'dottor-marc-security-checkup' ),
				);
			case 'chmod':
				return array(
					__( 'Set the permissions to 0640', 'dottor-marc-security-checkup' ),
					__( 'The permissions of wp-config.php will be changed to 0640. Continue?', 'dottor-marc-security-checkup' ),
				);
		}
		return array( '', '' );
	}

	/**
	 * Applies a fix to a finding of the saved report.
	 *
	 * @param string $id     Finding id.
	 * @param array  $chosen Hashes (md5) of the chosen lines, if any.
	 * @return array|WP_Error array( done => lines fixed, failed => lines not fixed )
	 */
	public static function apply( $id, $chosen = array() ) {
		$kind = self::kind( $id );
		if ( ! $kind || ! self::allowed( $kind ) ) {
			return new WP_Error( 'dmsc_not_allowed', __( 'This fix is not available on this site or for your user.', 'dottor-marc-security-checkup' ) );
		}
		$finding = DMSC_Report::get( $id );
		if ( ! $finding ) {
			return new WP_Error( 'dmsc_stale', __( 'The report has changed: reload the page and try again.', 'dottor-marc-security-checkup' ) );
		}

		if ( ! self::by_item( $kind ) ) {
			if ( 'protect' === $kind ) {
				DMSC_Protect::enable( self::PROTECT[ $id ] );
				$ok = true;
			} elseif ( 'chmod' === $kind ) {
				$ok = self::protect_wp_config();
			} else {
				$ok = self::reinstall( substr( $id, strpos( $id, ':' ) + 1 ) );
			}
			if ( is_wp_error( $ok ) ) {
				return $ok;
			}
			if ( 'reinstall' === $kind ) {
				// The same package solves both findings of a plugin.
				$slug = substr( $id, strpos( $id, ':' ) + 1 );
				DMSC_Report::resolve( 'plugin-modified:' . $slug );
				DMSC_Report::resolve( 'plugin-extra-php:' . $slug );
			} else {
				DMSC_Report::resolve( $id );
			}
			return array(
				'done'   => array( $id ),
				'failed' => array(),
			);
		}

		$done   = array();
		$failed = array();
		foreach ( $finding['items'] as $i => $item ) {
			if ( ! in_array( md5( $item ), $chosen, true ) ) {
				continue;
			}
			$target = isset( $finding['targets'][ $i ] ) ? (string) $finding['targets'][ $i ] : '';
			if ( '' === $target ) {
				$ok = false;
			} elseif ( 'delete' === $kind ) {
				$ok = self::delete_file( $id, $target );
			} elseif ( 'role-caps' === $kind ) {
				$ok = self::remove_role_cap( substr( $id, strlen( 'role-extra-caps:' ) ), $target );
			} else {
				$ok = self::remove_user_caps( (int) $target );
			}
			if ( $ok ) {
				$done[] = $item;
			} else {
				$failed[] = $item;
			}
		}
		if ( ! $done && ! $failed ) {
			return new WP_Error( 'dmsc_none', __( 'Select at least one line.', 'dottor-marc-security-checkup' ) );
		}
		if ( $done ) {
			DMSC_Report::resolve( $id, $done );
		}
		return array(
			'done'   => $done,
			'failed' => $failed,
		);
	}

	/**
	 * Deletes a file reported by a finding.
	 *
	 * @param string $id   Finding id.
	 * @param string $path Absolute path.
	 * @return bool True if the file is no longer there.
	 */
	private static function delete_file( $id, $path ) {
		if ( ! self::deletable( $id, $path ) ) {
			return false;
		}
		wp_delete_file( $path );
		clearstatcache( true, $path );
		return ! file_exists( $path );
	}

	/**
	 * Whether a path is still a file that the finding would report.
	 *
	 * @param string $id   Finding id.
	 * @param string $path Absolute path.
	 * @return bool
	 */
	public static function deletable( $id, $path ) {
		// Links are refused: what they point to may be outside the site.
		if ( is_link( $path ) || ! is_file( $path ) ) {
			return false;
		}
		$real = wp_normalize_path( (string) realpath( $path ) );
		$root = trailingslashit( wp_normalize_path( (string) realpath( ABSPATH ) ) );
		$name = basename( $real );
		if ( '' === $real || 'wp-config.php' === $name || '.htaccess' === $name ) {
			return false;
		}
		switch ( $id ) {
			case 'version-files':
				return in_array( $real, array( $root . 'readme.html', $root . 'license.txt' ), true );
			case 'secret-files':
				return $real === $root . $name && in_array( $name, DMSC_Files::REMOVABLE_SECRETS, true );
			case 'core-extra-php':
			case 'root-extra-php':
				return 0 === strpos( $real, $root ) && DMSC_Integrity::is_unknown_php( substr( $real, strlen( $root ) ) );
			case 'uploads-php':
				return DMSC_Integrity::is_uploads_php( $real );
			case 'served-backup':
			case 'served-log':
			case 'served-archive':
				return DMSC_Files::is_candidate( $real, substr( $id, strlen( 'served-' ) ) );
			case 'backup-public-plugin':
				return DMSC_Files::is_candidate( $real, 'backup' );
		}
		return false;
	}

	/**
	 * Removes from a default role a capability WordPress does not give it.
	 *
	 * @param string $role Role.
	 * @param string $cap  Capability.
	 * @return bool
	 */
	private static function remove_role_cap( $role, $cap ) {
		$defaults = require DMSC_DIR . 'includes/data/default-caps.php';
		$object   = get_role( $role );
		if ( ! $object || ! isset( $defaults[ $role ] ) || in_array( $cap, $defaults[ $role ], true ) ) {
			return false;
		}
		$object->remove_cap( $cap );
		return ! get_role( $role )->has_cap( $cap );
	}

	/**
	 * Removes the capabilities written straight into a user.
	 *
	 * @param int $user_id User.
	 * @return bool
	 */
	private static function remove_user_caps( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user || ! current_user_can( 'edit_user', $user_id ) ) {
			return false;
		}
		// Without the role, the current user would lose access to this page.
		if ( get_current_user_id() === $user_id && ! in_array( 'administrator', $user->roles, true ) ) {
			return false;
		}
		foreach ( DMSC_Users::direct_caps( $user ) as $cap ) {
			$user->remove_cap( $cap );
		}
		return ! DMSC_Users::direct_caps( new WP_User( $user_id ) );
	}

	/**
	 * Removes from wp-config.php the permissions of the other server users.
	 *
	 * Only the owner of a file can change its permissions: if it works, PHP
	 * runs as the owner and keeps reading the file.
	 *
	 * @return bool|WP_Error
	 */
	private static function protect_wp_config() {
		$file  = DMSC_Auth::wp_config_path();
		$error = new WP_Error( 'dmsc_chmod', __( 'The permissions could not be changed from here: change them with your host panel or by FTP.', 'dottor-marc-security-checkup' ) );
		if ( ! is_file( $file ) ) {
			return $error;
		}
		$before = fileperms( $file ) & 0777;
		// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod, WordPress.PHP.NoSilencedErrors.Discouraged -- One local file; a failure is reported to the user.
		$ok = @chmod( $file, 0640 );
		clearstatcache( true, $file );
		if ( $ok && ! is_readable( $file ) ) {
			@chmod( $file, $before );
			$ok = false;
		}
		// phpcs:enable
		clearstatcache( true, $file );
		return $ok && 0640 === ( fileperms( $file ) & 0777 ) ? true : $error;
	}

	/**
	 * Replaces a plugin with the official package of the same version.
	 *
	 * @param string $slug Plugin folder.
	 * @return bool|WP_Error
	 */
	private static function reinstall( $slug ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

		$error = new WP_Error( 'dmsc_reinstall', __( 'The plugin could not be reinstalled: delete it and install it again from Plugins > Add New.', 'dottor-marc-security-checkup' ) );
		foreach ( get_plugins() as $file => $data ) {
			if ( dirname( $file ) !== $slug ) {
				continue;
			}
			if ( ! is_array( DMSC_Integrity::plugin_checksums( $slug, $data['Version'] ) ) ) {
				return $error;
			}
			$skin     = new WP_Ajax_Upgrader_Skin();
			$upgrader = new Plugin_Upgrader( $skin );
			$buffers  = ob_get_level();
			$result   = $upgrader->install(
				sprintf( 'https://downloads.wordpress.org/plugin/%s.%s.zip', rawurlencode( $slug ), rawurlencode( $data['Version'] ) ),
				array( 'overwrite_package' => true )
			);
			while ( ob_get_level() > $buffers ) {
				ob_end_clean(); // A failed installation leaves the output of the skin open.
			}
			if ( true !== $result ) {
				return $error;
			}
			// Believe the checksums, not the installer.
			wp_clean_plugins_cache( false );
			return DMSC_Integrity::plugin( $file ) ? $error : true;
		}
		return $error;
	}
}
