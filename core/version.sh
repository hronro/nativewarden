#!/bin/sh
# Prints the workspace version from core/Cargo.toml (e.g., 1.2.0).
#
# core/Cargo.toml is the single source of truth for the version used by the core, `nw`,
# desktop apps, installers, packages, and releases (windows/version.ps1 reads the same line).
#
# Versions must be strictly three numeric components (MAJOR.MINOR.PATCH) with no pre-release
# suffix, so macOS bundles, Windows executables, MSIX packages, and release tags all match.
set -eu

if [ "$#" -ne 0 ]; then
  echo "usage: version.sh" >&2
  exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$here/Cargo.toml")
if [ -z "$version" ]; then
  echo "error: could not find workspace version in core/Cargo.toml." >&2
  exit 1
fi
case "$version" in
  *[!0-9.]* | *.*.*.* | .* | *. | *..*) wrong=yes ;;
  *.*.*) wrong=no ;;
  *) wrong=yes ;;
esac
if [ "$wrong" = yes ]; then
  echo "error: invalid version '$version' in core/Cargo.toml; expected three numbers like 1.2.0." >&2
  exit 1
fi
echo "$version"
