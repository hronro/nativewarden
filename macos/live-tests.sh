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

# Four accounts: one each for the three tests that change things, and one with two-step
# login for the test that logs in through the screen. That one last, since its code does
# not keep.
seed() {
  (cd "$here/../core" && cargo run --quiet --package nw-testkit --example seed -- "$@")
}
plain=$(seed)
other=$(seed)
typing=$(seed)
# A server looks for a website's icon the first time it is asked for one, and one that is
# cut off from the internet takes most of a minute to give up and answer with a placeholder.
# Asked here, it has its answer ready when the app asks.
curl --silent --noproxy '*' --max-time 120 --output /dev/null \
  "$NW_TEST_SERVER/icons/github.com/icon.png" || true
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
TEST_RUNNER_NW_TEST_OTHER_EMAIL=$(value "$other" email) \
TEST_RUNNER_NW_TEST_OTHER_PASSWORD=$(value "$other" password) \
TEST_RUNNER_NW_TEST_TYPING_EMAIL=$(value "$typing" email) \
TEST_RUNNER_NW_TEST_TYPING_PASSWORD=$(value "$typing" password) \
TEST_RUNNER_NW_RENDER_DIR=${NW_RENDER_DIR:-} \
  "${xcode[@]}" test-without-building
