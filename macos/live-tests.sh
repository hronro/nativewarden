#!/bin/bash
# Runs the app's tests, including the one that needs a server.
#
# Start a throwaway server first, as for the core's own tests:
#
#   cd core && eval "$(./test-server.sh start)"
#   ../macos/live-tests.sh
#
# This creates an account with a few items on that server and tells the tests how to log in
# to it. Set NW_RENDER_DIR to a directory to get a picture of every screen the tests visit.
set -euo pipefail

: "${NW_TEST_SERVER:?start a test server first; see the top of this script}"
here=$(cd "$(dirname "$0")" && pwd)
xcode=(xcodebuild -project "$here/NativeWarden.xcodeproj" -scheme NativeWarden
  -destination 'platform=macOS' "$@")

# Build first: the code that completes the two-step login is good for half a minute.
"${xcode[@]}" build-for-testing -quiet

# Two accounts: one for the test that changes things, and one with two-step login for the
# test that logs in through the screen. That one last, since its code does not keep.
seed() {
  (cd "$here/../core" && cargo run --quiet --package nw-testkit --example seed -- "$@")
}
plain=$(seed)
account=$(seed --two-factor)
value() {
  printf '%s' "$1" | plutil -extract "$2" raw -o - -
}

# xcodebuild hands the tests every variable that starts with TEST_RUNNER_, without the prefix.
TEST_RUNNER_NW_TEST_SERVER=$(value "$account" server) \
TEST_RUNNER_NW_TEST_EMAIL=$(value "$account" email) \
TEST_RUNNER_NW_TEST_PASSWORD=$(value "$account" password) \
TEST_RUNNER_NW_TEST_CODE=$(value "$account" code) \
TEST_RUNNER_NW_TEST_PLAIN_EMAIL=$(value "$plain" email) \
TEST_RUNNER_NW_TEST_PLAIN_PASSWORD=$(value "$plain" password) \
TEST_RUNNER_NW_RENDER_DIR=${NW_RENDER_DIR:-} \
  "${xcode[@]}" test-without-building
