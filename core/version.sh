#!/bin/sh
# Says which version this is.
#
#   core/version.sh            1.2.0-beta.1
#   core/version.sh numbers    1.2.0
#
# The version is written in one place, Cargo.toml here, as the version of the workspace's
# packages. The core is built with it, and so is `nw`, which is what `nw --version` and the
# apps say. Everything else that has to be told the version asks here, or of version.ps1 in
# windows/, which reads the same line: an app's project, an installer, a package, a release.
# Nothing else in the repository says which version it is.
#
# A version is three numbers, and a pre-release has more after them. Some things count a
# version in numbers only, a Mac app's bundle among them, and are given the three.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$here/Cargo.toml")
if [ -z "$version" ]; then
  echo "error: core/Cargo.toml does not say what the version is." >&2
  exit 1
fi
numbers=${version%%[-+]*}
case "$numbers" in
  *[!0-9.]* | *.*.*.* | .* | *. | *..*) numbers= ;;
  *.*.*) ;;
  *) numbers= ;;
esac
if [ -z "$numbers" ]; then
  echo "error: core/Cargo.toml says the version is '$version', which does not begin with three numbers." >&2
  exit 1
fi

case "${1:-}" in
  "") echo "$version" ;;
  numbers) echo "$numbers" ;;
  *)
    echo "usage: version.sh [numbers]" >&2
    exit 2
    ;;
esac
