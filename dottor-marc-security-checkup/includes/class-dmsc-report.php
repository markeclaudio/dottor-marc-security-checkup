<?php
/**
 * Findings and the stored report.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

/**
 * A finding is a plain array:
 *   id       stable machine id, also used by the Dottor Box scanner
 *   section  integrity | users | auth | files | inventory
 *   severity critical | high | medium | low | info | ok | unknown
 *   title    one line, translated
 *   detail   explanation, translated
 *   fix      what to do, translated (optional)
 *   items    list of strings (files, users, roles...) (optional)
 *   targets  what DMSC_Fix acts on for each item: path, capability or user id,
 *            empty if the item cannot be fixed. Never leaves the site (optional)
 *
 * "unknown" means the check could not run from here (for example the site
 * cannot request itself): it is never reported as passed.
 */
class DMSC_Report {

	const OPTION = 'dmsc_report';

	const SEVERITIES = array( 'critical', 'high', 'medium', 'low', 'info', 'unknown', 'ok' );

	/**
	 * Most items shown for a single finding: the rest is summarised.
	 */
	const MAX_ITEMS = 50;

	/**
	 * Builds a finding.
	 *
	 * @param string $id       Machine id.
	 * @param string $section  Section.
	 * @param string $severity Severity.
	 * @param string $title    Title.
	 * @param string $detail   Detail.
	 * @param string $fix      Suggested fix.
	 * @param array  $items    Affected items.
	 * @param array  $targets  What a fix acts on, in the order of the items.
	 * @return array
	 */
	public static function finding( $id, $section, $severity, $title, $detail = '', $fix = '', $items = array(), $targets = array() ) {
		$total = count( $items );
		if ( $total > self::MAX_ITEMS ) {
			$items   = array_slice( $items, 0, self::MAX_ITEMS );
			$items[] = sprintf(
				/* translators: %d: number of further items not listed. */
				__( '…and %d more', 'dottor-marc-security-checkup' ),
				$total - self::MAX_ITEMS
			);
		}
		return array(
			'id'       => $id,
			'section'  => $section,
			'severity' => $severity,
			'title'    => $title,
			'detail'   => $detail,
			'fix'      => $fix,
			'items'    => array_values( $items ),
			'count'    => $total,
			'targets'  => array_slice( array_values( $targets ), 0, self::MAX_ITEMS ),
		);
	}

	/**
	 * Section labels, in display order.
	 *
	 * @return array
	 */
	public static function sections() {
		return array(
			'integrity' => __( 'Integrity and updates', 'dottor-marc-security-checkup' ),
			'users'     => __( 'Who can do what', 'dottor-marc-security-checkup' ),
			'auth'      => __( 'Authentication surface', 'dottor-marc-security-checkup' ),
			'files'     => __( 'Files that should not be served', 'dottor-marc-security-checkup' ),
		);
	}

	/**
	 * Severity labels.
	 *
	 * @return array
	 */
	public static function severity_labels() {
		return array(
			'critical' => __( 'Critical', 'dottor-marc-security-checkup' ),
			'high'     => __( 'High', 'dottor-marc-security-checkup' ),
			'medium'   => __( 'Medium', 'dottor-marc-security-checkup' ),
			'low'      => __( 'Low', 'dottor-marc-security-checkup' ),
			'info'     => __( 'Info', 'dottor-marc-security-checkup' ),
			'unknown'  => __( 'Not verifiable', 'dottor-marc-security-checkup' ),
			'ok'       => __( 'OK', 'dottor-marc-security-checkup' ),
		);
	}

	/**
	 * Sorts findings by severity, worst first.
	 *
	 * @param array $findings Findings.
	 * @return array
	 */
	public static function sort( $findings ) {
		$order = array_flip( self::SEVERITIES );
		usort(
			$findings,
			function ( $a, $b ) use ( $order ) {
				return $order[ $a['severity'] ] <=> $order[ $b['severity'] ];
			}
		);
		return $findings;
	}

	/**
	 * Counts findings per severity.
	 *
	 * @param array $findings Findings.
	 * @return array
	 */
	public static function counts( $findings ) {
		$counts = array_fill_keys( self::SEVERITIES, 0 );
		foreach ( $findings as $f ) {
			++$counts[ $f['severity'] ];
		}
		return $counts;
	}

	/**
	 * Saves a finished report.
	 *
	 * @param array $findings Findings.
	 */
	public static function save( $findings ) {
		update_option(
			self::OPTION,
			array(
				'time'     => time(),
				'version'  => DMSC_VERSION,
				'findings' => self::sort( $findings ),
			),
			false
		);
	}

	/**
	 * A finding of the saved report.
	 *
	 * @param string $id Finding id.
	 * @return array|null
	 */
	public static function get( $id ) {
		$r = self::load();
		foreach ( $r ? $r['findings'] : array() as $f ) {
			if ( $f['id'] === $id ) {
				return $f;
			}
		}
		return null;
	}

	/**
	 * Takes what was fixed out of the saved report. Nothing is marked as
	 * passed: only a new checkup can say that.
	 *
	 * @param string     $id    Finding id.
	 * @param array|null $items Items fixed, null for the whole finding.
	 */
	public static function resolve( $id, $items = null ) {
		$r = self::load();
		if ( ! $r ) {
			return;
		}
		foreach ( $r['findings'] as $k => $f ) {
			if ( $f['id'] !== $id ) {
				continue;
			}
			$left = null === $items ? array() : array_diff( $f['items'], $items );
			if ( ! $left ) {
				unset( $r['findings'][ $k ] );
				continue;
			}
			$f['count']         -= count( $f['items'] ) - count( $left );
			$f['targets']        = array_values( array_intersect_key( $f['targets'], $left ) );
			$f['items']          = array_values( $left );
			$r['findings'][ $k ] = $f;
		}
		$r['findings'] = array_values( $r['findings'] );
		$r['fixed']    = true;
		update_option( self::OPTION, $r, false );
	}

	/**
	 * Last saved report, or null.
	 *
	 * @return array|null
	 */
	public static function load() {
		$r = get_option( self::OPTION );
		return is_array( $r ) && isset( $r['findings'] ) ? $r : null;
	}
}
