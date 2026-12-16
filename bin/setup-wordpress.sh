#!/usr/bin/env bash
# Downloads a WordPress and its official test library into .wordpress/ (not committed).
# Usage: bash bin/setup-wordpress.sh [version|latest] [mysql|sqlite]
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:-latest}
database=${2:-sqlite}
get() { curl -fsSL --retry 3 "$@"; }

if [[ "$version" == latest ]]; then
	version=$(get https://api.wordpress.org/core/version-check/1.7/ | grep -oE '"version":"[0-9.]+"' | head -1 | cut -d'"' -f4)
fi
[[ "$version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || { echo "ERROR: version '$version' not valid" >&2; exit 1; }

dir=.wordpress
rm -rf "$dir"
mkdir -p "$dir/core" "$dir/tests" "$dir/tmp"

get "https://wordpress.org/wordpress-$version.tar.gz" -o "$dir/tmp/core.tar.gz"
echo "$(get "https://wordpress.org/wordpress-$version.tar.gz.sha1")  $dir/tmp/core.tar.gz" | sha1sum -c - > /dev/null
tar -xzf "$dir/tmp/core.tar.gz" -C "$dir/core" --strip-components=1

# The tag of a first release is 6.2 or 7.2.0, depending on the version.
for tag in "$version" "$version.0"; do
	if get "https://codeload.github.com/WordPress/wordpress-develop/tar.gz/refs/tags/$tag" -o "$dir/tmp/tests.tar.gz" 2> /dev/null; then
		break
	fi
done
tar -xzf "$dir/tmp/tests.tar.gz" -C "$dir/tests" --strip-components=3 --wildcards '*/tests/phpunit/includes' '*/tests/phpunit/data'

if [[ "$database" == sqlite ]]; then
	get https://downloads.wordpress.org/plugin/sqlite-database-integration.latest-stable.zip -o "$dir/tmp/sqlite.zip"
	# PHP instead of unzip, which is not installed everywhere.
	php -r '$z = new ZipArchive(); exit( true === $z->open( $argv[1] ) && $z->extractTo( $argv[2] ) ? 0 : 1 );' \
		"$dir/tmp/sqlite.zip" "$dir/core/wp-content/plugins" < /dev/null
	cp "$dir/core/wp-content/plugins/sqlite-database-integration/db.copy" "$dir/core/wp-content/db.php"
fi

rm -rf "$dir/tmp"
echo "WordPress $version ready in $dir ($database)"
