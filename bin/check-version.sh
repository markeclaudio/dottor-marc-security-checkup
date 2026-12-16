#!/usr/bin/env bash
# Checks that the version is the same everywhere before a release.
# Usage: bash bin/check-version.sh [tag]   (the tag of 1.0.5 is staging-v1.0.5)
set -euo pipefail
cd "$(dirname "$0")/.."

dir=dottor-marc-security-checkup
main="$dir/dottor-marc-security-checkup.php"
readme="$dir/readme.txt"

header=$(sed -nE 's/^ \* Version:[[:space:]]+([^[:space:]]+).*/\1/p' "$main")
constant=$(sed -nE "s/^define\( 'DMSC_VERSION', '([^']+)' \);.*/\1/p" "$main")
stable=$(sed -nE 's/^Stable tag:[[:space:]]*([^[:space:]]+).*/\1/p' "$readme")

errors=0
fail() { echo "ERROR: $1" >&2; errors=1; }

echo "Plugin header: $header"
echo "DMSC_VERSION:  $constant"
echo "Stable tag:    $stable"

[[ "$header" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "the header version '$header' is not in the form 1.2.3"
[[ "$constant" == "$header" ]] || fail "DMSC_VERSION differs from the plugin header"
[[ "$stable" == "$header" ]] || fail "Stable tag differs from the plugin header"
grep -qxF "= $header =" "$readme" || fail "the readme has no changelog entry for $header"

if [[ $# -gt 0 ]]; then
	echo "Git tag:       $1"
	[[ "$1" == "staging-v$header" ]] || fail "the git tag must be staging-v$header"
fi

[[ $errors -eq 0 ]] || exit 1
echo "OK"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
	echo "version=$header" >> "$GITHUB_OUTPUT"
fi
