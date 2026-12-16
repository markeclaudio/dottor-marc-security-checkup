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
| `bin/` | Checks, run by GitHub Actions and usable locally. |

This repository is the source. Do not commit to the WordPress.org SVN by hand: the next release overwrites it, and files missing here are deleted there.

## Releasing

1. Update the version in the plugin header, in `DMSC_VERSION` and in `Stable tag`, and add the changelog entry to `readme.txt`.
2. Run `bash bin/check-version.sh` and `bash bin/lint.sh`.
3. Push to `main` and wait for the checks.
4. Optional: run the *Deploy to WordPress.org* workflow by hand. It is a rehearsal that lists the changes without publishing.
5. Push a tag equal to the version, without `v`:

   ```
   git tag 1.0.5
   git push origin 1.0.5
   ```

6. The release is published as soon as the checks pass: follow it in the *Actions* tab.

A version already published on WordPress.org is never overwritten: fixes need a new version number.

## License

GPL-2.0-or-later
