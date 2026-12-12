#!/bin/bash
# Embeds the AutoFill app extension into NativeWarden.app when `NW_AUTOFILL=YES`, or removes
# it otherwise. Invoked by Xcode before code signing; not intended to be run manually.
#
# macOS only loads AutoFill extensions signed with provisioning profiles that include the
# AutoFill Credential Provider entitlement (controlled by `NW_AUTOFILL` in `Signing.xcconfig`).
# Omitting the `.appex` from unsigned/ad-hoc builds avoids registering a broken provider with
# the system on developer or test machines.
set -euo pipefail

: "${TARGET_BUILD_DIR:?}" "${PLUGINS_FOLDER_PATH:?}" "${BUILT_PRODUCTS_DIR:?}"
name=NativeWardenAutoFill.appex
plugins="$TARGET_BUILD_DIR/$PLUGINS_FOLDER_PATH"
inside="$plugins/$name"

# Remove any previously embedded extension so stale artifacts are never signed into the bundle.
if [ -e "$inside" ]; then
  rm -r "$inside"
fi
if [ "${NW_AUTOFILL:-NO}" != "YES" ]; then
  # Remove the PlugIns directory if it is now empty.
  rmdir "$plugins" 2>/dev/null || true
  echo "Skipping AutoFill extension: this build is not signed for AutoFill."
  exit 0
fi

mkdir -p "$plugins"
# Copy the already-signed extension bundle intact with its signature and metadata.
ditto "$BUILT_PRODUCTS_DIR/$name" "$inside"
echo "Embedded AutoFill extension."
