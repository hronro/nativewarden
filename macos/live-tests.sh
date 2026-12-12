#!/bin/bash
# Runs the macOS app test suite, including live integration tests against a Vaultwarden server.
#
# Start a throwaway test server first:
#
#   cd core && eval "$(./test-server.sh start)"
#   ../macos/live-tests.sh
#
# Seeds temporary accounts with sample items on `$NW_TEST_SERVER` and passes their credentials
# to the test runner. Set `NW_RENDER_DIR` to save screenshots of every screen visited by tests.
set -euo pipefail

: "${NW_TEST_SERVER:?Start a test server first; see the usage comments at the top of this script.}"
here=$(cd "$(dirname "$0")" && pwd)
xcode=(xcodebuild -project "$here/NativeWarden.xcodeproj" -scheme NativeWarden
  -destination 'platform=macOS' "$@")

# Build before seeding accounts so the TOTP code for the two-step login test stays fresh.
"${xcode[@]}" build-for-testing -quiet

# Seed four isolated accounts: three for mutating tests and one with TOTP enabled (seeded last
# because its 30-second verification code expires quickly).
seed() {
  (cd "$here/../core" && cargo run --quiet --package nw-testkit --example seed -- "$@")
}
plain=$(seed)
other=$(seed)
typing=$(seed)
# Warm the server's icon cache up front: in offline environments Vaultwarden can take nearly a
# minute to time out and fall back to a placeholder icon on the first request.
curl --silent --noproxy '*' --max-time 120 --output /dev/null \
  "$NW_TEST_SERVER/icons/github.com/icon.png" || true
account=$(seed --two-factor)
value() {
  printf '%s' "$1" | plutil -extract "$2" raw -o - -
}

# xcodebuild forwards any `TEST_RUNNER_*` environment variable to the test process with the
# prefix stripped.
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
