=== Dottor Marc Security Checkup ===
Contributors: dottormarc
Tags: security, integrity, checksum, hardening, audit
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Finds the risks that matter: modified core and plugin files, risky users and roles, weak login surface, backups and logs anyone can download.

== Description ==

Dottor Marc Security Checkup looks at your site the way an attacker would, and tells you what to fix first. The checkup only reads: nothing on the site is changed unless you choose a fix and confirm it.

**Integrity**

* WordPress core files against the official wordpress.org checksums. Core files should never be edited: a modified file is reported as critical because it is often the sign of a compromise, though it can also come from a manual edit or an incomplete update.
* Plugins hosted on wordpress.org against their official checksums, and PHP files that are not part of the plugin.
* Unknown PHP files inside wp-admin, wp-includes and the site root.
* PHP files in the uploads folder, where backdoors are often left, and server settings there that make PHP run. The files are never opened through the web.
* PHP versions that no longer receive security fixes, outdated WordPress, plugins and themes, automatic updates.

**Who can do what**

* Roles compared with the capabilities WordPress gives them, not with themselves: plugins add capabilities on activation and leave them behind when deactivated.
* Capabilities written straight into single users, which survive a change of role.
* Roles left by plugins that were removed long ago.
* Administrators created recently, an administrator called "admin", no two-factor authentication.

**Authentication surface**

* XML-RPC and system.multicall (hundreds of passwords in one request).
* Usernames readable through the REST API or ?author=N.
* Application passwords, limits on login attempts, debug output, the file editor.
* wp-config.php permissions, HTTPS, secret keys missing or repeated.

**Files that should not be served**

Checked by actually downloading them as an anonymous visitor, not by reading the configuration:

* .bak, .old, ~ copies of files (a copy of a PHP file is sent as source code);
* .log files such as debug.log;
* .sql dumps and large archives;
* copies of wp-config.php, .git, .env;
* readme.html, license.txt and directory listings.

A backup copy inside a wordpress.org plugin that is identical to the published file is not reported: that code is public anyway.

**Fixes, when you ask for them**

* Delete the backups, logs, dumps and unknown PHP files you select in the report.
* Reinstall a modified plugin from wordpress.org, same version.
* Remove capabilities left in roles and users, restrict the permissions of wp-config.php.
* Switch on protections that do not change any file and can be switched off at any time: block XML-RPC, hide usernames, disable application passwords, disable the plugin and theme editor.
* Before deciding, read the reported file as text, without running it, or see the current value of the setting.
* For everything else, a link to the WordPress screen that solves it or an explanation of what to do.

Only administrators can apply a fix (on a network, only super administrators), one at a time and after a confirmation.

**Dottor Box**

Some risks can only be seen from outside the site, and some vulnerabilities are known before they are public. [Dottor Box](https://dottorbox.it/) checks sites from outside every week. If you use it, you can let its scanner read this site's inventory (see "External services") and show a "Site protected by Dottor Marc" badge. Both are off by default and the plugin works fully without them.

== External services ==

This plugin connects to:

* **WordPress.org checksums** – `api.wordpress.org/core/checksums/` and `downloads.wordpress.org/plugin-checksums/`, when you run a checkup, to download the official checksums of your WordPress version and of your plugins. Only the WordPress version, locale, plugin slugs and versions are sent, as part of the URL. If you choose to reinstall a plugin, its package is downloaded from `downloads.wordpress.org/plugin/`. [Terms](https://wordpress.org/about/privacy/).
* **Your own site** – during a checkup the site sends requests to itself to check which files and endpoints an anonymous visitor can reach.

**Dottor Box (optional, off by default).** The plugin never contacts Dottor Box. If you turn on "Verification by Dottor Box", the site answers requests from the Dottor Box scanner that are signed with its private key for this site address; any other request gets "not found". The answer is encrypted and contains the versions of WordPress, PHP, plugins and themes, the findings of a checkup run at that moment (at most once every ten minutes). It never contains user names, e-mail addresses, passwords or content. Service provided by Dottor Marc S.r.l.: [privacy policy](https://dottorbox.it/privacy/).

== Frequently Asked Questions ==

= Does the checkup change anything on my site? =

No. The checkup reads files, settings and users and sends requests to the site itself. Something changes only when you press the button of a fix and confirm.

= Can I undo a fix? =

Protections can be switched off in the Protections tab. Deleted files, removed capabilities and custom changes to a reinstalled plugin cannot be recovered: keep a backup.

= Why is a check "not verifiable"? =

Some checks need the site to send requests to itself, and some hosts block them. A check that cannot run is never shown as passed.

= Will it slow down my site? =

No. The checkup runs only when you start it, one step at a time, from the Security Checkup menu.

== Changelog ==

= 1.1.0 =
* New: PHP files in the uploads folder are reported, also when disguised as images (photo.php.jpg), and can be deleted from the report. The empty index.php files of many plugins are not reported.
* New: .htaccess and .user.ini files in the uploads folder that make PHP run are reported.
* New: "View" shows a reported file as text, without running it; findings about the configuration show the current setting.

= 1.0.5 =
* New: fixes from the report, chosen and confirmed by the administrator. Delete exposed and unknown files, reinstall a modified plugin, remove leftover capabilities, restrict wp-config.php.
* New: protections that can be switched on and off. Block XML-RPC, hide usernames, disable application passwords and the file editor.
* New: missing WordPress core files are reported.
* A check whose requests fail (time-out, server error, refused or redirected request) is "not verifiable" and no longer passed.
* Plugins are reported as matching wordpress.org only if at least one could be verified; a failed download of the checksums is "not verifiable" and is tried again.
* Dottor Box verification: refused requests get exactly the answer of a missing route, and they no longer use up the limit of valid requests.

= 1.0.4 =
* Exposed files: uploads, plugins and themes are also found when moved outside the content directory, each checked at the URL WordPress reports for it.

= 1.0.3 =
* New name: Dottor Marc Security Checkup.
* Clearer wording for modified core and plugin files: they can also come from a manual edit.
* The answer to Dottor Box no longer contains anything derived from the secret keys.
* Translations are now provided by translate.wordpress.org.

= 1.0.2 =
* The "Site protected by Dottor Marc" badge links to my.dottorbox.it.

= 1.0.1 =
* Translations are loaded by WordPress itself (no load_plugin_textdomain()), as Plugin Check recommends.
* Readme: privacy policy of the Dottor Box service, more accurate tags.

= 1.0.0 =
* First public release.
* Integrity of core and wordpress.org plugins against the official checksums; English copies of localized core files are not reported on sites whose language was changed after installation.
* Roles and capabilities compared with the WordPress defaults, capabilities written into single users, leftover roles.
* Authentication surface: XML-RPC and system.multicall, user enumeration, application passwords, login limits, wp-config.php, HTTPS, secret keys.
* Files that should not be served, checked by downloading them.
* Optional verification by Dottor Box and "Site protected by Dottor Marc" badge, both off by default.
* Dedicated admin menu. Translations: Italian, German, Spanish.
