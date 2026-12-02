#!/bin/bash
# Writes down which version the app is, for Xcode to read.
#
# The scheme runs this before every build. It writes Version.detected.xcconfig next to
# itself, which Signing.xcconfig reads. The version is the core's, from core/Cargo.toml,
# where it is written once: see core/version.sh. A Mac app's bundle counts its version in
# numbers only, so it is given the three, and the app says the whole of it where it says
# which version it is.
#
# It reads one file and writes one, and runs nothing else: no cargo, so that a build that
# signs can run it too.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
detected="$here/Version.detected.xcconfig"
numbers=$("$here/../core/version.sh" numbers)

written="// Written by write-version.sh before each build, from core/Cargo.toml. Not kept.
MARKETING_VERSION = $numbers"
# Only when it says something else, so that nothing is built again for nothing.
if [ ! -f "$detected" ] || [ "$(cat "$detected")" != "$written" ]; then
  printf '%s\n' "$written" > "$detected"
fi
echo "This is version $numbers."
