#!/bin/bash
# Puts the AutoFill extension into the app, or keeps it out. Xcode runs this after it has
# built the app's own parts and before it signs the app; it is not meant to be run by hand.
#
# The system only loads the extension from an app that was signed for it: with provisioning
# profiles that carry Apple's AutoFill capability. NW_AUTOFILL says whether this build is
# such a one. See Signing.xcconfig.
#
# A build that is not has no extension inside it at all. One that could not work would only
# be in the way: the system would still find it and might list it, on a tester's Mac and on
# the Mac the tests run on, where it would then do nothing.
set -euo pipefail

: "${TARGET_BUILD_DIR:?}" "${PLUGINS_FOLDER_PATH:?}" "${BUILT_PRODUCTS_DIR:?}"
name=NativeWardenAutoFill.appex
plugins="$TARGET_BUILD_DIR/$PLUGINS_FOLDER_PATH"
inside="$plugins/$name"

# Whatever an earlier build left is taken out first, so that nothing stale is signed in.
if [ -e "$inside" ]; then
  rm -r "$inside"
fi
if [ "${NW_AUTOFILL:-NO}" != "YES" ]; then
  # The directory goes too if the extension was all it held.
  rmdir "$plugins" 2>/dev/null || true
  echo "The AutoFill extension is left out: this build is not signed for it."
  exit 0
fi

mkdir -p "$plugins"
# The extension was signed when it was built, and is taken as it is, signature and all.
ditto "$BUILT_PRODUCTS_DIR/$name" "$inside"
echo "The AutoFill extension is in the app."
