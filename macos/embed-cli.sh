#!/bin/bash
# Puts `nw`, the command line, into the app. Xcode runs this after it has built the app's
# own parts and before it signs the app; it is not meant to be run by hand.
#
# The app is handed out with the command line inside it, beside the app's own program:
# NativeWarden.app/Contents/MacOS/nw. It is a client of the same core and talks to the app
# while the app is running, so whoever has the app has both, of one version.
#
# A program inside an app is signed for itself, before the app is signed around it: a
# signature of the app's says what the programs inside it are signed as, and one that was
# not signed would make the whole of it not hold. It is signed as the app is: with whatever
# this build signs with, ad hoc where that is nothing, with the hardened runtime where the
# app has it, which is what Apple notarises, and with a time stamp where the build is one
# that is handed out.
set -euo pipefail

: "${TARGET_BUILD_DIR:?}" "${EXECUTABLE_FOLDER_PATH:?}" "${DERIVED_FILE_DIR:?}"
built="$DERIVED_FILE_DIR/nw"
inside="$TARGET_BUILD_DIR/$EXECUTABLE_FOLDER_PATH/nw"

if [ ! -f "$built" ]; then
  echo "error: nw was to have been built, and is not at $built." >&2
  exit 1
fi
mkdir -p "$(dirname "$inside")"
cp -f "$built" "$inside"
chmod 755 "$inside"

identity=${EXPANDED_CODE_SIGN_IDENTITY:-}
if [ -z "$identity" ]; then
  identity=-
fi
arguments=(--force --sign "$identity" --identifier "${PRODUCT_BUNDLE_IDENTIFIER:-app.nativewarden}.nw")
if [ "${ENABLE_HARDENED_RUNTIME:-NO}" = YES ]; then
  arguments+=(--options runtime)
fi
# An archive is what a copy that is handed out is made from. Anything else is a build to
# run here, which is not to wait for Apple's clock, or need the network at all.
if [ "$identity" != - ] && [ "${ACTION:-}" = install ]; then
  arguments+=(--timestamp)
else
  arguments+=(--timestamp=none)
fi
# What the build was told to pass on to codesign, a keychain to look in for one.
# shellcheck disable=SC2086
codesign "${arguments[@]}" ${OTHER_CODE_SIGN_FLAGS:-} "$inside"
echo "The command line is in the app."
