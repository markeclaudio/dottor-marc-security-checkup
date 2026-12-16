#!/usr/bin/env bash
# Checks the syntax of every PHP file of the plugin.
set -euo pipefail
cd "$(dirname "$0")/.."

errors=0
count=0
while IFS= read -r -d '' file; do
	count=$((count + 1))
	php -l "$file" < /dev/null > /dev/null || { echo "ERROR: $file" >&2; errors=1; }
done < <(find dottor-marc-security-checkup -name '*.php' -print0)

[[ $count -gt 0 ]] || { echo "ERROR: no PHP files found" >&2; exit 1; }
[[ $errors -eq 0 ]] || exit 1
echo "OK: $count files"
