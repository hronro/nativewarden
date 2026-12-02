#!/bin/sh
# Says which version this is: 1.2.0.
#
# The version is written in one place, Cargo.toml here, as the version of the workspace's
# packages. The core is built with it, and so is `nw`, which is what `nw --version` and the
# apps say. Everything else that has to be told the version asks here, or of version.ps1 in
# windows/, which reads the same line: an app's project, an installer, a package, a release.
# Nothing else in the repository says which version it is.
#
# A version is three numbers and nothing more. There are no pre-releases: what is not ready
# is not given a version of its own, and a release is tagged with exactly what this says. A
# Mac app's bundle, a Windows program and a Windows package all count a version in numbers,
# and with nothing after the numbers each of them says the same as the core.
set -eu

if [ "$#" -ne 0 ]; then
  echo "usage: version.sh" >&2
  exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$here/Cargo.toml")
if [ -z "$version" ]; then
  echo "error: core/Cargo.toml does not say what the version is." >&2
  exit 1
fi
case "$version" in
  *[!0-9.]* | *.*.*.* | .* | *. | *..*) wrong=yes ;;
  *.*.*) wrong=no ;;
  *) wrong=yes ;;
esac
if [ "$wrong" = yes ]; then
  echo "error: core/Cargo.toml says the version is '$version'. A version is three numbers and nothing more, as in 1.2.0." >&2
  exit 1
fi
echo "$version"
