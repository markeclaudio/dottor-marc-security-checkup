<?php
/**
 * Hooks, settings, admin page and the step-by-step run.
 *
 * The checkup runs in steps from the browser (one request per step) so that a
 * site with many plugins never hits the PHP time limit of a single request.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

/**
 * Hooks, settings, admin page and the run.
 */
class DMSC_Plugin {

	const SETTINGS = 'dmsc_settings';
	const PAGE     = 'dottor-marc-security-checkup';
	const RUN      = 'dmsc_run_';

	/**
	 * Registers the hooks.
	 */
	public static function init() {
		DMSC_Protect::init();
		add_filter( 'rest_pre_dispatch', array( 'DMSC_Remote', 'dispatch' ), 10, 3 );
		add_action( 'wp_footer', array( 'DMSC_Badge', 'render' ) );

		if ( is_admin() ) {
			add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
			add_action( 'admin_init', array( __CLASS__, 'register_settings' ) );
			add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
			add_action( 'wp_ajax_dmsc_start', array( __CLASS__, 'ajax_start' ) );
			add_action( 'wp_ajax_dmsc_step', array( __CLASS__, 'ajax_step' ) );
			add_action( 'wp_ajax_dmsc_finish', array( __CLASS__, 'ajax_finish' ) );
			add_action( 'wp_ajax_dmsc_fix', array( __CLASS__, 'ajax_fix' ) );
			add_action( 'wp_ajax_dmsc_view', array( __CLASS__, 'ajax_view' ) );
			add_filter( 'plugin_action_links_' . plugin_basename( DMSC_FILE ), array( __CLASS__, 'action_links' ) );
		}
	}

	/**
	 * A setting: remote (verification by Dottor Box), badge.
	 *
	 * @param string $key Key.
	 * @return bool
	 */
	public static function setting( $key ) {
		$s = get_option( self::SETTINGS, array() );
		return ! empty( $s[ $key ] );
	}

	/**
	 * Top-level menu entry "Security Checkup".
	 */
	public static function menu() {
		add_menu_page(
			__( 'Dottor Marc Security Checkup', 'dottor-marc-security-checkup' ),
			__( 'Security Checkup', 'dottor-marc-security-checkup' ),
			'manage_options',
			self::PAGE,
			array( __CLASS__, 'page' ),
			'dashicons-shield',
			80
		);
	}

	/**
	 * URL of the admin page, optionally on a tab.
	 *
	 * @param string $tab Tab.
	 * @return string
	 */
	public static function page_url( $tab = '' ) {
		$args = array( 'page' => self::PAGE );
		if ( $tab ) {
			$args['tab'] = $tab;
		}
		return add_query_arg( $args, admin_url( 'admin.php' ) );
	}

	/**
	 * Settings link in the plugins list.
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public static function action_links( $links ) {
		array_unshift(
			$links,
			sprintf(
				'<a href="%s">%s</a>',
				esc_url( self::page_url() ),
				esc_html__( 'Run checkup', 'dottor-marc-security-checkup' )
			)
		);
		return $links;
	}

	/**
	 * Settings API.
	 */
	public static function register_settings() {
		register_setting(
			'dmsc',
			self::SETTINGS,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( __CLASS__, 'sanitize_settings' ),
				'default'           => array(
					'remote' => false,
					'badge'  => false,
				),
				'show_in_rest'      => false,
			)
		);
		register_setting(
			'dmsc_protect',
			DMSC_Protect::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( 'DMSC_Protect', 'sanitize' ),
				'default'           => array(),
				'show_in_rest'      => false,
			)
		);
	}

	/**
	 * Sanitizes the settings. The badge needs a recent verification.
	 *
	 * @param mixed $input Input.
	 * @return array
	 */
	public static function sanitize_settings( $input ) {
		$input  = is_array( $input ) ? $input : array();
		$remote = ! empty( $input['remote'] );
		$badge  = ! empty( $input['badge'] ) && $remote && DMSC_Remote::last_verified() > time() - DMSC_Badge::VALID_FOR;
		return array(
			'remote' => $remote,
			'badge'  => $badge,
		);
	}

	/**
	 * Scripts and styles, on our page only.
	 *
	 * @param string $hook Admin page hook.
	 */
	public static function assets( $hook ) {
		if ( 'toplevel_page_' . self::PAGE !== $hook ) {
			return;
		}
		wp_enqueue_style( 'dmsc-admin', DMSC_URL . 'assets/admin.css', array(), DMSC_VERSION );
		wp_enqueue_script( 'dmsc-admin', DMSC_URL . 'assets/admin.js', array(), DMSC_VERSION, true );
		wp_localize_script(
			'dmsc-admin',
			'dmscData',
			array(
				'ajax'  => admin_url( 'admin-ajax.php' ),
				'nonce' => wp_create_nonce( 'dmsc_run' ),
				'fix'   => wp_create_nonce( 'dmsc_fix' ),
				'view'  => wp_create_nonce( 'dmsc_view' ),
				'i18n'  => array(
					'select'   => __( 'Select at least one line.', 'dottor-marc-security-checkup' ),
					'empty'    => __( '(empty file)', 'dottor-marc-security-checkup' ),
					'noview'   => __( 'The file could not be read. Reload the page and try again.', 'dottor-marc-security-checkup' ),
					'fixing'   => __( 'Working…', 'dottor-marc-security-checkup' ),
					'failed'   => __( 'The fix did not work. Reload the page and try again.', 'dottor-marc-security-checkup' ),
					'starting' => __( 'Starting…', 'dottor-marc-security-checkup' ),
					'saving'   => __( 'Saving the report…', 'dottor-marc-security-checkup' ),
					'error'    => __( 'The checkup stopped with an error. Reload the page and try again.', 'dottor-marc-security-checkup' ),
				),
			)
		);
	}

	/**
	 * Common checks of the AJAX calls.
	 */
	private static function ajax_guard() {
		check_ajax_referer( 'dmsc_run', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
	}

	/**
	 * Starts a run: the list of steps.
	 */
	public static function ajax_start() {
		self::ajax_guard();
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$steps = array(
			array( 'versions', __( 'Versions and updates', 'dottor-marc-security-checkup' ) ),
			array( 'core', __( 'WordPress core files', 'dottor-marc-security-checkup' ) ),
			array( 'uploads', __( 'PHP in the uploads folder', 'dottor-marc-security-checkup' ) ),
		);
		foreach ( get_plugins() as $file => $data ) {
			if ( '.' !== dirname( $file ) ) {
				$steps[] = array(
					'plugin:' . $file,
					/* translators: %s: plugin name. */
					sprintf( __( 'Plugin files: %s', 'dottor-marc-security-checkup' ), $data['Name'] ),
				);
			}
		}
		$steps[] = array( 'users', __( 'Users, roles and capabilities', 'dottor-marc-security-checkup' ) );
		$steps[] = array( 'auth', __( 'Authentication surface', 'dottor-marc-security-checkup' ) );
		$steps[] = array( 'files', __( 'Files served to visitors', 'dottor-marc-security-checkup' ) );

		set_transient(
			self::RUN . get_current_user_id(),
			array(
				'steps'    => wp_list_pluck( $steps, 0 ),
				'findings' => array(),
			),
			HOUR_IN_SECONDS
		);
		wp_send_json_success( array( 'labels' => wp_list_pluck( $steps, 1 ) ) );
	}

	/**
	 * Runs one step.
	 */
	public static function ajax_step() {
		self::ajax_guard();
		$run   = get_transient( self::RUN . get_current_user_id() );
		$index = isset( $_POST['index'] ) ? absint( $_POST['index'] ) : -1; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in ajax_guard().
		if ( ! is_array( $run ) || ! isset( $run['steps'][ $index ] ) ) {
			wp_send_json_error( null, 400 );
		}
		$step = $run['steps'][ $index ];
		if ( 'versions' === $step ) {
			$found = DMSC_Integrity::versions();
		} elseif ( 'core' === $step ) {
			$found = DMSC_Integrity::core();
		} elseif ( 'uploads' === $step ) {
			$found = DMSC_Integrity::uploads();
		} elseif ( 0 === strpos( $step, 'plugin:' ) ) {
			$found = DMSC_Integrity::plugin( substr( $step, 7 ) );
		} elseif ( 'users' === $step ) {
			$found = DMSC_Users::run();
		} elseif ( 'auth' === $step ) {
			$found = DMSC_Auth::run();
		} elseif ( 'files' === $step ) {
			$found = DMSC_Files::run();
		} else {
			$found = array();
		}
		$run['findings'] = array_merge( $run['findings'], $found );
		set_transient( self::RUN . get_current_user_id(), $run, HOUR_IN_SECONDS );
		wp_send_json_success();
	}

	/**
	 * Saves the report of the run.
	 */
	public static function ajax_finish() {
		self::ajax_guard();
		$run = get_transient( self::RUN . get_current_user_id() );
		if ( ! is_array( $run ) ) {
			wp_send_json_error( null, 400 );
		}
		$findings = $run['findings'];
		$checked  = count(
			array_filter(
				$run['steps'],
				static function ( $s ) {
					return 0 === strpos( $s, 'plugin:' );
				}
			)
		);
		$findings = array_merge( $findings, self::plugins_summary( $checked, $findings ) );
		DMSC_Report::save( $findings );
		delete_transient( self::RUN . get_current_user_id() );
		wp_send_json_success();
	}

	/**
	 * Applies a fix chosen in the report.
	 */
	public static function ajax_fix() {
		check_ajax_referer( 'dmsc_fix', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		$id     = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$chosen = isset( $_POST['items'] ) && is_array( $_POST['items'] ) ? array_map( 'sanitize_key', wp_unslash( $_POST['items'] ) ) : array();
		$result = DMSC_Fix::apply( $id, $chosen );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ) );
		}
		if ( $result['failed'] ) {
			wp_send_json_error(
				array(
					'message' => sprintf(
						/* translators: 1: number of lines fixed, 2: list of lines not fixed. */
						__( 'Fixed: %1$d. Not possible from here: %2$s', 'dottor-marc-security-checkup' ),
						count( $result['done'] ),
						implode( ', ', $result['failed'] )
					),
				)
			);
		}
		wp_send_json_success();
	}

	/**
	 * Content of a file of the report.
	 */
	public static function ajax_view() {
		check_ajax_referer( 'dmsc_view', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		$id     = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$item   = isset( $_POST['item'] ) ? sanitize_key( $_POST['item'] ) : '';
		$result = DMSC_View::file( $id, $item );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ) );
		}
		wp_send_json_success( $result, null, JSON_HEX_TAG | JSON_HEX_AMP ); // Never HTML, even if opened directly.
	}

	/**
	 * One summary line when the plugins that could be verified have no finding.
	 * Plugins without checksums do not count: they have a line of their own.
	 *
	 * @param int   $checked  Plugins examined.
	 * @param array $findings Findings so far.
	 * @return array Findings to add: one or none.
	 */
	private static function plugins_summary( $checked, $findings ) {
		foreach ( $findings as $f ) {
			if ( 0 === strpos( $f['id'], 'plugin-modified:' ) || 0 === strpos( $f['id'], 'plugin-extra-php:' ) ) {
				return array();
			}
			if ( 0 === strpos( $f['id'], 'plugin-not-verifiable:' ) ) {
				--$checked;
			}
		}
		if ( $checked < 1 ) {
			return array();
		}
		return array( DMSC_Report::finding( 'plugins-ok', 'integrity', 'ok', __( 'Plugin files match wordpress.org', 'dottor-marc-security-checkup' ) ) );
	}

	/**
	 * Runs every check in one go (used for the Dottor Box verification; the
	 * admin page runs the same steps one request at a time).
	 *
	 * @return array Findings, worst first.
	 */
	public static function run_all() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$findings = array_merge( DMSC_Integrity::versions(), DMSC_Integrity::core(), DMSC_Integrity::uploads() );
		$checked  = 0;
		foreach ( array_keys( get_plugins() ) as $file ) {
			if ( '.' !== dirname( $file ) ) {
				++$checked;
				$findings = array_merge( $findings, DMSC_Integrity::plugin( $file ) );
			}
		}
		$findings = array_merge( $findings, self::plugins_summary( $checked, $findings ) );
		$findings = array_merge( $findings, DMSC_Users::run(), DMSC_Auth::run(), DMSC_Files::run() );
		return DMSC_Report::sort( $findings );
	}

	/**
	 * The admin page.
	 */
	public static function page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$tabs = array(
			'report'    => __( 'Checkup', 'dottor-marc-security-checkup' ),
			'inventory' => __( 'Inventory', 'dottor-marc-security-checkup' ),
			'protect'   => __( 'Protections', 'dottor-marc-security-checkup' ),
			'settings'  => __( 'Dottor Box', 'dottor-marc-security-checkup' ),
		);
		$tab  = isset( $_GET['tab'] ) && isset( $tabs[ $_GET['tab'] ] ) ? sanitize_key( $_GET['tab'] ) : 'report'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.
		echo '<div class="wrap dmsc">';
		echo '<h1>' . esc_html__( 'Dottor Marc Security Checkup', 'dottor-marc-security-checkup' ) . '</h1>';
		echo '<nav class="nav-tab-wrapper">';
		foreach ( $tabs as $key => $label ) {
			printf(
				'<a href="%s" class="nav-tab%s">%s</a>',
				esc_url( self::page_url( $key ) ),
				$key === $tab ? ' nav-tab-active' : '',
				esc_html( $label )
			);
		}
		echo '</nav>';
		if ( 'inventory' === $tab ) {
			self::page_inventory();
		} elseif ( 'protect' === $tab ) {
			self::page_protect();
		} elseif ( 'settings' === $tab ) {
			self::page_settings();
		} else {
			self::page_report();
		}
		echo '</div>';
	}

	/**
	 * Checkup tab.
	 */
	private static function page_report() {
		$report = DMSC_Report::load();
		echo '<div class="dmsc-run">';
		printf( '<button type="button" class="button button-primary button-hero" id="dmsc-start">%s</button>', esc_html__( 'Run the checkup', 'dottor-marc-security-checkup' ) );
		echo '<div class="dmsc-progress" hidden><progress max="100" value="0"></progress> <span class="dmsc-progress-label"></span></div>';
		if ( $report ) {
			printf(
				'<p class="description">%s</p>',
				esc_html(
					sprintf(
						/* translators: %s: date and time. */
						__( 'Last checkup: %s', 'dottor-marc-security-checkup' ),
						wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $report['time'] )
					)
				)
			);
		}
		echo '</div>';

		if ( ! $report ) {
			echo '<p>' . esc_html__( 'The checkup looks for modified core and plugin files, risky users and roles, weak spots in authentication and files that should not be downloadable. The checkup only reads: nothing on the site is changed unless you choose a fix.', 'dottor-marc-security-checkup' ) . '</p>';
			return;
		}

		if ( ! empty( $report['fixed'] ) ) {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'You fixed something after this checkup: run it again to verify the result.', 'dottor-marc-security-checkup' ) . '</p></div>';
		}

		$labels = DMSC_Report::severity_labels();
		$counts = DMSC_Report::counts( $report['findings'] );
		echo '<ul class="dmsc-summary">';
		foreach ( $counts as $sev => $n ) {
			if ( $n ) {
				printf( '<li class="dmsc-sev dmsc-sev-%1$s"><strong>%2$d</strong> %3$s</li>', esc_attr( $sev ), (int) $n, esc_html( $labels[ $sev ] ) );
			}
		}
		echo '</ul>';

		foreach ( DMSC_Report::sections() as $section => $title ) {
			$items = array_filter(
				$report['findings'],
				static function ( $f ) use ( $section ) {
					return $f['section'] === $section;
				}
			);
			if ( ! $items ) {
				continue;
			}
			echo '<h2>' . esc_html( $title ) . '</h2><div class="dmsc-findings">';
			foreach ( $items as $f ) {
				self::render_finding( $f, $labels );
			}
			echo '</div>';
		}

		echo '<div class="dmsc-box"><h2>' . esc_html__( 'What a plugin cannot see', 'dottor-marc-security-checkup' ) . '</h2><p>';
		echo esc_html__( 'Some risks are only visible from outside the site, and some vulnerabilities are known before they are public. Dottor Box checks the site from outside every week and tells you what to fix.', 'dottor-marc-security-checkup' );
		printf( ' <a href="%s" target="_blank" rel="noopener">%s</a>', esc_url( 'https://dottorbox.it/' ), esc_html__( 'Discover Dottor Box', 'dottor-marc-security-checkup' ) );
		echo '</p></div>';
	}

	/**
	 * One finding.
	 *
	 * @param array $f      Finding.
	 * @param array $labels Severity labels.
	 */
	private static function render_finding( $f, $labels ) {
		printf( '<div class="dmsc-finding dmsc-sev-%s">', esc_attr( $f['severity'] ) );
		printf( '<span class="dmsc-badge-sev">%s</span> <strong>%s</strong>', esc_html( $labels[ $f['severity'] ] ), esc_html( $f['title'] ) );
		if ( '' !== $f['detail'] ) {
			echo '<p>' . esc_html( $f['detail'] ) . '</p>';
		}
		if ( '' !== $f['fix'] ) {
			echo '<p class="dmsc-fix"><em>' . esc_html__( 'What to do:', 'dottor-marc-security-checkup' ) . '</em> ' . esc_html( $f['fix'] ) . '</p>';
		}
		$kind    = DMSC_Fix::kind( $f['id'] );
		$targets = isset( $f['targets'] ) ? array_filter( $f['targets'], 'strlen' ) : array();
		$fixable = DMSC_Fix::allowed( $kind ) && ( $targets || ! DMSC_Fix::by_item( $kind ) );
		$choose  = $fixable && DMSC_Fix::by_item( $kind );
		if ( $f['items'] ) {
			printf(
				'<details><summary>%s</summary><ul>',
				esc_html(
					sprintf(
						/* translators: %d: number of items. */
						_n( '%d item', '%d items', $f['count'], 'dottor-marc-security-checkup' ),
						$f['count']
					)
				)
			);
			$view = DMSC_View::allowed();
			foreach ( $f['items'] as $i => $item ) {
				echo '<li>';
				if ( $choose && isset( $targets[ $i ] ) ) {
					printf( '<label><input type="checkbox" class="dmsc-item" value="%s"> <code>%s</code></label>', esc_attr( md5( $item ) ), esc_html( $item ) );
				} else {
					echo '<code>' . esc_html( $item ) . '</code>';
				}
				if ( $view && '' !== DMSC_View::path( $f, $i ) ) {
					printf(
						' <button type="button" class="button-link dmsc-view" data-id="%s" data-item="%s" aria-expanded="false">%s</button>',
						esc_attr( $f['id'] ),
						esc_attr( md5( $item ) ),
						esc_html__( 'View', 'dottor-marc-security-checkup' )
					);
				}
				echo '</li>';
			}
			echo '</ul></details>';
		}
		$settings = DMSC_View::settings( $f['id'] );
		if ( $settings ) {
			echo '<details><summary>' . esc_html__( 'Current setting', 'dottor-marc-security-checkup' ) . '</summary><ul>';
			foreach ( $settings as $name => $value ) {
				printf( '<li><code>%s</code>: <code>%s</code></li>', esc_html( $name ), esc_html( $value ) );
			}
			echo '</ul></details>';
		}
		self::render_fix( $f['id'], $kind, $fixable );
		echo '</div>';
	}

	/**
	 * Button of the fix, or link to the WordPress screen that solves a finding.
	 *
	 * @param string $id      Finding id.
	 * @param string $kind    Kind of fix.
	 * @param bool   $fixable Whether the fix can be applied here.
	 */
	private static function render_fix( $id, $kind, $fixable ) {
		if ( 'screen' === $kind ) {
			printf( '<p><a class="button" href="%s">%s</a></p>', esc_url( admin_url( DMSC_Fix::SCREENS[ $id ] ) ), esc_html__( 'Go to the WordPress screen', 'dottor-marc-security-checkup' ) );
			return;
		}
		if ( ! $fixable ) {
			return;
		}
		if ( 'protect' === $kind ) {
			$labels                  = DMSC_Protect::labels();
			list( $button, $effect ) = $labels[ DMSC_Fix::PROTECT[ $id ] ];
			/* translators: %s: side effect of the protection. */
			$confirm = sprintf( __( '%s You can switch it off in the Protections tab. Continue?', 'dottor-marc-security-checkup' ), $effect );
		} else {
			list( $button, $confirm ) = DMSC_Fix::texts( $kind );
		}
		printf(
			'<p class="dmsc-actions"><button type="button" class="button dmsc-apply" data-id="%s" data-choose="%d" data-confirm="%s">%s</button> <span class="dmsc-message" role="status"></span></p>',
			esc_attr( $id ),
			DMSC_Fix::by_item( $kind ) ? 1 : 0,
			esc_attr( $confirm ),
			esc_html( $button )
		);
	}

	/**
	 * Protections tab.
	 */
	private static function page_protect() {
		echo '<p>' . esc_html__( 'Protections work while this plugin is active. They do not change any file: switch one off and the site goes back to how it was.', 'dottor-marc-security-checkup' ) . '</p>';
		echo '<form method="post" action="options.php">';
		settings_fields( 'dmsc_protect' );
		echo '<table class="form-table" role="presentation"><tbody>';
		foreach ( DMSC_Protect::labels() as $key => $text ) {
			printf(
				'<tr><th scope="row">%1$s</th><td><label><input type="checkbox" name="%2$s[%3$s]" value="1" %4$s> %1$s</label><p class="description">%5$s</p></td></tr>',
				esc_html( $text[0] ),
				esc_attr( DMSC_Protect::OPTION ),
				esc_attr( $key ),
				checked( DMSC_Protect::active( $key ), true, false ),
				esc_html( $text[1] )
			);
		}
		echo '</tbody></table>';
		submit_button();
		echo '</form>';
	}

	/**
	 * Inventory tab.
	 */
	private static function page_inventory() {
		$inv = DMSC_Inventory::collect();
		$yes = __( 'yes', 'dottor-marc-security-checkup' );
		$no  = __( 'no', 'dottor-marc-security-checkup' );
		echo '<table class="widefat striped dmsc-table"><tbody>';
		$rows = array(
			__( 'WordPress', 'dottor-marc-security-checkup' ) => $inv['wordpress']['version'] . ( $inv['wordpress']['update'] ? ' → ' . $inv['wordpress']['update'] : '' ),
			__( 'PHP', 'dottor-marc-security-checkup' ) => $inv['php'],
			__( 'Database', 'dottor-marc-security-checkup' ) => $inv['database'],
			__( 'Web server', 'dottor-marc-security-checkup' ) => $inv['server'],
			__( 'Language', 'dottor-marc-security-checkup' ) => $inv['wordpress']['locale'],
			__( 'Multisite', 'dottor-marc-security-checkup' ) => $inv['wordpress']['multisite'] ? $yes : $no,
		);
		foreach ( $rows as $k => $v ) {
			printf( '<tr><th>%s</th><td>%s</td></tr>', esc_html( $k ), esc_html( $v ) );
		}
		echo '</tbody></table>';

		printf( '<h2>%s</h2>', esc_html( sprintf( /* translators: %d: number of plugins. */ __( 'Plugins (%d)', 'dottor-marc-security-checkup' ), count( $inv['plugins'] ) ) ) );
		echo '<table class="widefat striped dmsc-table"><thead><tr>';
		foreach ( array( __( 'Plugin', 'dottor-marc-security-checkup' ), __( 'Version', 'dottor-marc-security-checkup' ), __( 'Active', 'dottor-marc-security-checkup' ), __( 'Update', 'dottor-marc-security-checkup' ), __( 'Auto-update', 'dottor-marc-security-checkup' ) ) as $h ) {
			echo '<th>' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $inv['plugins'] as $p ) {
			printf(
				'<tr><td>%s<br><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>',
				esc_html( $p['name'] ),
				esc_html( $p['slug'] ),
				esc_html( $p['version'] ),
				esc_html( $p['active'] ? $yes : $no ),
				esc_html( $p['update'] ? $p['update'] : '—' ),
				esc_html( $p['auto_update'] ? $yes : $no )
			);
		}
		echo '</tbody></table>';

		printf( '<h2>%s</h2>', esc_html( sprintf( /* translators: %d: number of themes. */ __( 'Themes (%d)', 'dottor-marc-security-checkup' ), count( $inv['themes'] ) ) ) );
		echo '<table class="widefat striped dmsc-table"><thead><tr>';
		foreach ( array( __( 'Theme', 'dottor-marc-security-checkup' ), __( 'Version', 'dottor-marc-security-checkup' ), __( 'Active', 'dottor-marc-security-checkup' ), __( 'Update', 'dottor-marc-security-checkup' ) ) as $h ) {
			echo '<th>' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $inv['themes'] as $t ) {
			$state = $t['active'] ? $yes : ( $t['parent'] ? __( 'parent', 'dottor-marc-security-checkup' ) : $no );
			printf(
				'<tr><td>%s<br><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>',
				esc_html( $t['name'] ),
				esc_html( $t['slug'] ),
				esc_html( $t['version'] ),
				esc_html( $state ),
				esc_html( $t['update'] ? $t['update'] : '—' )
			);
		}
		echo '</tbody></table>';

		if ( $inv['mu_plugins'] || $inv['dropins'] ) {
			echo '<h2>' . esc_html__( 'Must-use plugins and drop-ins', 'dottor-marc-security-checkup' ) . '</h2><ul>';
			foreach ( $inv['mu_plugins'] as $m ) {
				echo '<li><code>' . esc_html( $m['file'] ) . '</code> ' . esc_html( $m['name'] . ' ' . $m['version'] ) . '</li>';
			}
			foreach ( $inv['dropins'] as $d ) {
				echo '<li><code>' . esc_html( $d ) . '</code></li>';
			}
			echo '</ul>';
		}
	}

	/**
	 * Dottor Box tab: verification consent and badge.
	 */
	private static function page_settings() {
		$last      = DMSC_Remote::last_verified();
		$available = DMSC_Badge::available();
		echo '<form method="post" action="options.php">';
		settings_fields( 'dmsc' );
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row">' . esc_html__( 'Verification by Dottor Box', 'dottor-marc-security-checkup' ) . '</th><td><label>';
		printf( '<input type="checkbox" name="%s[remote]" value="1" %s> ', esc_attr( self::SETTINGS ), checked( self::setting( 'remote' ), true, false ) );
		echo esc_html__( 'Allow the Dottor Box scanner to read the inventory of this site', 'dottor-marc-security-checkup' ) . '</label>';
		echo '<p class="description">' . esc_html__( 'Off by default. When on, the site answers only requests signed by Dottor Box for this site address, at most five minutes old and never repeated; any other request gets "not found". The answer is encrypted and contains the versions of WordPress, PHP, plugins and themes and the findings of a checkup run at that moment, never user names, e-mail addresses, passwords or content. The site never contacts Dottor Box by itself.', 'dottor-marc-security-checkup' ) . '</p>';
		echo '<p class="description">' . esc_html(
			$last
				? sprintf(
					/* translators: %s: date and time. */
					__( 'Last verification by Dottor Box: %s', 'dottor-marc-security-checkup' ),
					wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $last )
				)
				: __( 'Dottor Box has never verified this site.', 'dottor-marc-security-checkup' )
		) . '</p></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Badge', 'dottor-marc-security-checkup' ) . '</th><td><label>';
		printf(
			'<input type="checkbox" name="%s[badge]" value="1" %s %s> ',
			esc_attr( self::SETTINGS ),
			checked( self::setting( 'badge' ) && $available, true, false ),
			disabled( $available, false, false )
		);
		echo esc_html__( 'Show "Site protected by Dottor Marc" in the site footer', 'dottor-marc-security-checkup' ) . '</label>';
		echo '<p class="description">' . esc_html__( 'Available only while Dottor Box is verifying the site (a verification in the last 30 days). The badge links to Dottor Box (my.dottorbox.it).', 'dottor-marc-security-checkup' ) . '</p></td></tr>';

		echo '</tbody></table>';
		submit_button();
		echo '</form>';
	}
}
