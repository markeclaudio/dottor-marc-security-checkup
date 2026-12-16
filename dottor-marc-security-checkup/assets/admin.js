/* Dottor Marc Security Checkup: runs the checkup one step per request, applies the fixes, shows the files. */
( function () {
	'use strict';

	var button = document.getElementById( 'dmsc-start' );
	if ( ! button || ! window.dmscData ) {
		return;
	}
	var box = document.querySelector( '.dmsc-progress' );
	var bar = box.querySelector( 'progress' );
	var label = box.querySelector( '.dmsc-progress-label' );

	function call( action, extra ) {
		var body = new URLSearchParams( { action: action, nonce: dmscData.nonce } );
		Object.keys( extra || {} ).forEach( function ( k ) {
			body.append( k, extra[ k ] );
		} );
		return fetch( dmscData.ajax, { method: 'POST', credentials: 'same-origin', body: body } )
			.then( function ( r ) {
				return r.json();
			} )
			.then( function ( j ) {
				if ( ! j || ! j.success ) {
					throw new Error( action );
				}
				return j.data;
			} );
	}

	function fail() {
		label.textContent = dmscData.i18n.error;
		button.disabled = false;
	}

	document.querySelectorAll( '.dmsc-view' ).forEach( function ( view ) {
		var box = null;

		// Only textContent: the file may contain code meant for the browser.
		function show( info, text ) {
			box = document.createElement( 'div' );
			box.className = 'dmsc-file';
			var line = document.createElement( 'p' );
			line.className = 'description';
			line.textContent = info;
			box.appendChild( line );
			if ( null !== text ) {
				var pre = document.createElement( 'pre' );
				pre.tabIndex = 0;
				pre.textContent = '' === text ? dmscData.i18n.empty : text;
				box.appendChild( pre );
			}
			view.parentNode.appendChild( box );
			view.setAttribute( 'aria-expanded', 'true' );
		}

		view.addEventListener( 'click', function () {
			if ( box ) {
				box.remove();
				box = null;
				view.setAttribute( 'aria-expanded', 'false' );
				return;
			}
			view.disabled = true;
			fetch( dmscData.ajax, {
				method: 'POST',
				credentials: 'same-origin',
				body: new URLSearchParams( { action: 'dmsc_view', nonce: dmscData.view, id: view.dataset.id, item: view.dataset.item } )
			} )
				.then( function ( r ) {
					return r.json();
				} )
				.then( function ( j ) {
					if ( j && j.success ) {
						show( j.data.info, j.data.text );
					} else {
						show( j && j.data && j.data.message ? j.data.message : dmscData.i18n.noview, null );
					}
				} )
				.catch( function () {
					show( dmscData.i18n.noview, null );
				} )
				.then( function () {
					view.disabled = false;
				} );
		} );
	} );

	document.querySelectorAll( '.dmsc-apply' ).forEach( function ( apply ) {
		var finding = apply.closest( '.dmsc-finding' );
		var message = finding.querySelector( '.dmsc-message' );

		apply.addEventListener( 'click', function () {
			var chosen = finding.querySelectorAll( '.dmsc-item:checked' );
			var details = finding.querySelector( 'details' );
			if ( '1' === apply.dataset.choose && ! chosen.length ) {
				if ( details ) {
					details.open = true;
				}
				message.textContent = dmscData.i18n.select;
				return;
			}
			if ( ! window.confirm( apply.dataset.confirm ) ) {
				return;
			}
			var body = new URLSearchParams( { action: 'dmsc_fix', nonce: dmscData.fix, id: apply.dataset.id } );
			chosen.forEach( function ( item ) {
				body.append( 'items[]', item.value );
			} );
			apply.disabled = true;
			message.textContent = dmscData.i18n.fixing;
			fetch( dmscData.ajax, { method: 'POST', credentials: 'same-origin', body: body } )
				.then( function ( r ) {
					return r.json();
				} )
				.then( function ( j ) {
					if ( j && j.success ) {
						window.location.reload();
						return;
					}
					message.textContent = j && j.data && j.data.message ? j.data.message : dmscData.i18n.failed;
					apply.disabled = false;
				} )
				.catch( function () {
					message.textContent = dmscData.i18n.failed;
					apply.disabled = false;
				} );
		} );
	} );

	button.addEventListener( 'click', function () {
		button.disabled = true;
		box.hidden = false;
		bar.value = 0;
		label.textContent = dmscData.i18n.starting;

		call( 'dmsc_start' )
			.then( function ( data ) {
				var labels = data.labels;
				var i = 0;
				function next() {
					if ( i >= labels.length ) {
						label.textContent = dmscData.i18n.saving;
						return call( 'dmsc_finish' ).then( function () {
							window.location.reload();
						} );
					}
					label.textContent = labels[ i ];
					bar.value = Math.round( ( i / labels.length ) * 100 );
					return call( 'dmsc_step', { index: i } ).then( function () {
						i++;
						return next();
					} );
				}
				return next();
			} )
			.catch( fail );
	} );
}() );
