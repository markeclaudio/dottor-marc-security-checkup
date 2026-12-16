# Dottor Marc Security Checkup

WordPress plugin that finds the main security risks of a site: modified core and plugin files, risky users and roles, authentication weak spots and files that should not be served.

- Plugin page: https://wordpress.org/plugins/dottor-marc-security-checkup/
- Full description and changelog: [readme.txt](dottor-marc-security-checkup/readme.txt)
- Requires WordPress 6.2 and PHP 7.4

## Repository layout

| Path | Content |
| --- | --- |
| `dottor-marc-security-checkup/` | The plugin. This folder, and nothing else, becomes the SVN `trunk`. |
| `.wordpress-org/` | Icons, banners and screenshots. Becomes the SVN `assets` folder. |
| `tests/` | Automated tests, on a real WordPress. |
| `bin/` | Checks, run by GitHub Actions and usable locally. |

This repository is the source. Do not commit to the WordPress.org SVN by hand: the next release overwrites it, and files missing here are deleted there.

## Releasing

1. Update the version in the plugin header, in `DMSC_VERSION` and in `Stable tag`, and add the changelog entry to `readme.txt`.
2. Run the checks (see below).
3. Push to `main`. It does not start any workflow.
4. Optional: run the *Deploy to WordPress.org* workflow by hand. It is a rehearsal that runs every check and lists the changes without publishing.
5. Push the tag `staging-v` followed by the version:

   ```
   git tag staging-v1.0.5
   git push origin staging-v1.0.5
   ```

6. Version 1.0.5 is published on WordPress.org as soon as every check passes, with no further approval: follow it in the *Actions* tab. If a check fails, nothing is published: run it again if the cause was temporary (network, GitHub); otherwise fix it and release the next number, because release tags cannot be moved or deleted.

A version already published on WordPress.org is never overwritten: fixes need a new version number.

## Checks

```
composer install                  # development tools, never shipped
bash bin/setup-wordpress.sh       # WordPress for the tests, on SQLite
vendor/bin/phpunit                # tests
vendor/bin/phpcs                  # WordPress security rules and standards, PHP 7.4
bash bin/lint.sh
bash bin/check-version.sh
```

GitHub Actions also runs the tests on MySQL with the oldest and the latest supported versions and on a network, the official Plugin Check of WordPress.org and `composer audit`.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

GPL-2.0-or-later, see [LICENSE](LICENSE)
