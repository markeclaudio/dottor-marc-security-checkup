# CLAUDE.md

WordPress plugin **Dottor Marc Security Checkup**, published on WordPress.org with the slug `dottor-marc-security-checkup`. It reports security risks and, only when the administrator asks, fixes them.

Talk with the maintainer in Italian. Code, comments, commit messages, `readme.txt` and interface strings are in English.

This repository is public: never write passwords, tokens, customer names or e-mail addresses in files, commits or issues.

## Layout

- `dottor-marc-security-checkup/`: the plugin. Everything in this folder is shipped to users, so no notes, tests or tooling here.
- `.wordpress-org/`: icons, banners and screenshots of the plugin page.
- `tests/`: PHPUnit tests on a real WordPress.
- `bin/`: checks. `.github/workflows/`: the release, which runs the same checks first. A push to `main` starts nothing.

There is no build step and no npm. Composer installs only development tools: `vendor/` and `.wordpress/` are not committed and not shipped.

## Commands

Run from the repository root (on Windows use Git Bash):

```
bash bin/lint.sh            # PHP syntax of every file
bash bin/check-version.sh   # same version everywhere, changelog entry present
composer install            # once
bash bin/setup-wordpress.sh # once: WordPress and its test library in .wordpress/, on SQLite
vendor/bin/phpunit          # add WP_MULTISITE=1 for a network
vendor/bin/phpcs            # WordPress security rules and standards, PHP 7.4 compatibility
```

The tests decide what reaches users, because a release has no other approval:

- A new check, fix or protection comes with its tests; a bug is fixed together with a test that reproduces it.
- Tests never use the network (`pre_http_request` answers for it) and delete the files they create even when they fail: use `make_file()` and `will_delete()`.
- Do not skip or weaken a test, or exclude a rule, to make a release pass.
- The browser side (`assets/admin.js`) has no tests: try it by hand, and say so clearly when that was not done.

## Architecture

Static classes, prefix `DMSC_`, one per file in `includes/`, loaded with `require_once` by the main file.

| Class | Role |
| --- | --- |
| `DMSC_Plugin` | Hooks, settings, admin page, step-by-step run over AJAX, `run_all()` |
| `DMSC_Report` | Builds, sorts and stores findings |
| `DMSC_Http` | Requests from the site to itself, as an anonymous visitor |
| `DMSC_Integrity` | Versions, core and plugin files against the WordPress.org checksums, PHP in the uploads folder (never requested: a backdoor would run) |
| `DMSC_Users` | Roles, capabilities, administrators, two-factor |
| `DMSC_Auth` | XML-RPC, user enumeration, application passwords, wp-config, HTTPS, salts |
| `DMSC_Files` | Backups, logs, dumps and directory listings that are actually served |
| `DMSC_Inventory` | Versions of WordPress, PHP, plugins and themes |
| `DMSC_Remote` | Signed and encrypted endpoint for the Dottor Box scanner |
| `DMSC_Fix` | Fixes applied from the report: which ones exist, who may use them, what they touch |
| `DMSC_View` | Content of the reported files and current value of the settings, for the admin page only |
| `DMSC_Protect` | Protections switched on and off by the administrator (filters, no file is changed) |
| `DMSC_Badge` | Optional footer badge |

Checks return arrays made by `DMSC_Report::finding()`; its docblock describes the fields.

The checks run in two places: one AJAX request per step from the admin page (`ajax_start()` and `ajax_step()`), and all together in `run_all()` for Dottor Box. A new step must be added to both.

## Rules that must hold

- **Checks only read.** They write only the options and transients of the plugin. Everything that changes the site is in `DMSC_Fix`.
- **A fix is always a choice.** It starts only from the admin page, with its own nonce, the right capability and a confirmation: never by itself, on a schedule or on request of Dottor Box.
- **A fix does not trust the report.** The browser sends which lines were chosen, never a path; the target is checked again (`DMSC_Fix::deletable()`) before touching it. Links, `wp-config.php`, `.env` and `.git` are never deleted.
- **A reported file is shown, never run.** `DMSC_View` reads it from the disk for users who can install plugins, and the page inserts it with `textContent`. It never shows `wp-config.php` or the value of the secret keys.
- **A fix is not a pass.** It takes the finding out of the report; only a new checkup can say "OK".
- **Never report a pass that was not verified.** If a check cannot run, return severity `unknown`, for example with `DMSC_Http::unknown()`. Before saying that something is not reachable, ask `DMSC_Http::conclusive()`.
- **Exposed files are verified by requesting them**, not by reading permissions or configuration.
- **Finding ids are stable.** The Dottor Box scanner uses them: do not rename them.
- **No personal data leaves the site.** A finding whose `items` contain user names must have its id in `DMSC_Remote::PERSONAL`. The field `targets` (server paths, user ids) is always removed.
- **Dottor Box access and badge are off by default**, and the plugin never contacts Dottor Box. The badge also needs a valid request in the last 30 days.
- **Any refused request to the endpoint gets the same 404** as a missing route. Do not add messages that explain why, and do not register the route: a registered route can be discovered.
- **The request and response format in `DMSC_Remote` is shared with the scanner.** Do not change fields, keys or cryptography without a coordinated change there. Only public keys belong in the code.
- **New external services** must be described in `readme.txt` under "External services".

Settings are in the option `dmsc_settings`, with the keys `remote` and `badge`; protections in `dmsc_protections`. Every new option must also be deleted in `uninstall.php`; transients starting with `dmsc_` are already covered.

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

Pushing a tag such as `staging-v1.0.5` publishes version 1.0.5 on WordPress.org, the real one despite the name, as soon as the checks pass, with no further approval. **Do not create or push tags unless the maintainer explicitly asks for that release.**

1. Update the version in the plugin header, in `DMSC_VERSION` and in `Stable tag`, and add the changelog entry in `readme.txt`.
2. Change `Tested up to` only after trying the plugin on that WordPress version.
3. Run all the checks above and push to `main`.
4. Optional rehearsal, which runs every check and publishes nothing: `gh workflow run deploy.yml`.
5. Tag and push the tag.

- Never commit to the WordPress.org SVN by hand: the next release overwrites it.
- A published version cannot be replaced: a fix needs a new number.
- Release tags `staging-v*` cannot be moved or deleted, and `main` refuses forced pushes (GitHub rulesets). If a check fails because of the code, release the next number.
- The SVN password is readable only from tags `staging-v*`.
- GitHub Actions are pinned to a commit SHA because one of them receives the SVN password. Keep them pinned when updating.
