#!/usr/bin/env bash
# Download a release file from GitHub and print it, but only if its checksum is right.
# A version that is not in checksums.txt is not checked, and a message says so.
set -euo pipefail

file=$(mktemp)
trap 'rm -f "$file"' EXIT
curl -sSfL --retry 3 -o "$file" "https://github.com/$1"

expected=$(awk -v name="$1" '$2 == name { print $1 }' "$(dirname "$0")/checksums.txt")
if [ -z "$expected" ]; then
  echo "No checksum for $1, so it was not checked" >&2
elif [ "$(sha256sum "$file" | cut -d ' ' -f 1)" != "$expected" ]; then
  echo "Wrong checksum for $1" >&2
  exit 1
fi
cat "$file"
