# CLAUDE.md

WordPress plugin **Dottor Marc Security Checkup**, published on WordPress.org with the slug `dottor-marc-security-checkup`. It only reads the site and reports security risks.

Talk with the maintainer in Italian. Code, comments, commit messages, `readme.txt` and interface strings are in English.

This repository is public: never write passwords, tokens, customer names or e-mail addresses in files, commits or issues.

## Layout

- `dottor-marc-security-checkup/`: the plugin. Everything in this folder is shipped to users, so no notes, tests or tooling here.
- `.wordpress-org/`: icons, banners and screenshots of the plugin page.
- `bin/`: checks. `.github/workflows/`: the same checks on every push, and the release.

There is no build step, no Composer and no npm.

## Commands

Run from the repository root (on Windows use Git Bash):

```
bash bin/lint.sh            # PHP syntax of every file
bash bin/check-version.sh   # same version everywhere, changelog entry present
```

There is no automated test suite. Lint does not prove that a check works: try behaviour changes on a real WordPress, and say so clearly when that was not done.

## Architecture

Static classes, prefix `DMSC_`, one per file in `includes/`, loaded with `require_once` by the main file.

| Class | Role |
| --- | --- |
| `DMSC_Plugin` | Hooks, settings, admin page, step-by-step run over AJAX, `run_all()` |
| `DMSC_Report` | Builds, sorts and stores findings |
| `DMSC_Http` | Requests from the site to itself, as an anonymous visitor |
| `DMSC_Integrity` | Versions, core and plugin files against the WordPress.org checksums |
| `DMSC_Users` | Roles, capabilities, administrators, two-factor |
| `DMSC_Auth` | XML-RPC, user enumeration, application passwords, wp-config, HTTPS, salts |
| `DMSC_Files` | Backups, logs, dumps and directory listings that are actually served |
| `DMSC_Inventory` | Versions of WordPress, PHP, plugins and themes |
| `DMSC_Remote` | Signed and encrypted endpoint for the Dottor Box scanner |
| `DMSC_Badge` | Optional footer badge |

Checks return arrays made by `DMSC_Report::finding()`; its docblock describes the fields.

The checks run in two places: one AJAX request per step from the admin page (`ajax_start()` and `ajax_step()`), and all together in `run_all()` for Dottor Box. A new step must be added to both.

## Rules that must hold

- **Read only.** The plugin never changes the site. It writes only its own options and transients.
- **Never report a pass that was not verified.** If a check cannot run, return severity `unknown`, for example with `DMSC_Http::unknown()`.
- **Exposed files are verified by requesting them**, not by reading permissions or configuration.
- **Finding ids are stable.** The Dottor Box scanner uses them: do not rename them.
- **No personal data leaves the site.** A finding whose `items` contain user names must have its id in `DMSC_Remote::PERSONAL`.
- **Dottor Box access and badge are off by default**, and the plugin never contacts Dottor Box. The badge also needs a valid request in the last 30 days.
- **Any refused request to the endpoint gets the same 404** as a missing route. Do not add messages that explain why.
- **The request and response format in `DMSC_Remote` is shared with the scanner.** Do not change fields, keys or cryptography without a coordinated change there. Only public keys belong in the code.
- **New external services** must be described in `readme.txt` under "External services".

Settings are in the option `dmsc_settings`, with the keys `remote` and `badge`. Every new option must also be deleted in `uninstall.php`; transients starting with `dmsc_` are already covered.

## WordPress conventions

- Supports PHP 7.4 and WordPress 6.2: no newer syntax or functions without a fallback.
- WordPress Coding Standards: tabs, long `array()` syntax, Yoda conditions, docblocks.
- Every PHP file starts with `defined( 'ABSPATH' ) || exit;` (`uninstall.php` uses `WP_UNINSTALL_PLUGIN`).
- Escape on output, sanitize input. Admin actions need a nonce and `manage_options`.
- **Do not assume that uploads, plugins and themes are inside `WP_CONTENT_DIR`**: they can be elsewhere. Use `wp_get_upload_dir()`, `WP_PLUGIN_DIR`, `plugins_url()`, `get_theme_root()` and `get_theme_root_uri()`, as `DMSC_Files::scan_roots()` does. The WordPress.org review team raised this.
- A new `phpcs:ignore` names the rule and gives the reason.

## Translations

- Text domain `dottor-marc-security-checkup`, always written as a literal string. Add a `translators:` comment to strings with placeholders.
- Translations are made on translate.wordpress.org. Do not add `.po` or `.mo` files.
- Do not produce translations for submission there: the Italian team rejects machine and AI translations.
- Changing an English string discards its translations, so do it only for a good reason.

## Releases

Pushing a tag such as `1.0.5` (no `v`) starts the publication on WordPress.org, which waits for approval in the `wordpress-org` environment. **Do not create or push tags unless the maintainer explicitly asks for that release.**

1. Update the version in the plugin header, in `DMSC_VERSION` and in `Stable tag`, and add the changelog entry in `readme.txt`.
2. Change `Tested up to` only after trying the plugin on that WordPress version.
3. Run both scripts in `bin/` and push to `main`.
4. Optional rehearsal, which publishes nothing: `gh workflow run deploy.yml`.
5. Tag, push the tag, approve.

- Never commit to the WordPress.org SVN by hand: the next release overwrites it.
- A published version cannot be replaced: a fix needs a new number.
- GitHub Actions are pinned to a commit SHA because one of them receives the SVN password. Keep them pinned when updating.
