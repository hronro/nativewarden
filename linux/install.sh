#!/bin/sh
# Installs the Linux app and the `nw` command-line client, with the app's desktop entry and
# icons.
#
#   ./install.sh                 # into ~/.local
#   ./install.sh /usr/local      # into another prefix (run as a user who may write there)
#   ./install.sh --uninstall [prefix]
#
# Run from a release archive, this installs the programs that came in it. Run from the source
# tree, it builds them first: set NW_PROFILE=dev for an unoptimized build, which is quicker to
# make, or NW_BUILT to the folder of programs already built, to install those.
#
# `nw` goes beside the app because that is how each finds the other: the app registers `nw`
# with browsers for the extension, and `nw` brings the app forward when the extension asks.
#
# With DESTDIR set, everything goes under that folder instead of into the system, as packages
# are made.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
uninstall=
if [ "${1:-}" = "--uninstall" ]; then
    uninstall=yes
    shift
fi
prefix=${1:-$HOME/.local}
profile=${NW_PROFILE:-release}

bin=${DESTDIR:-}$prefix/bin
share=${DESTDIR:-}$prefix/share

if [ -n "$uninstall" ]; then
    rm -f "$bin/nativewarden" "$bin/nw" \
        "$share/applications/app.nativewarden.desktop" \
        "$share/metainfo/app.nativewarden.metainfo.xml"
    find "$share/icons/hicolor" -name 'app.nativewarden.*' -delete 2>/dev/null || true
    echo "Removed NativeWarden from $prefix. Your vault's local data is untouched."
    exit 0
fi

if [ -x "$here/bin/nativewarden" ]; then
    # A release archive: the programs are beside this script, with what goes with them.
    programs=$here/bin
    entry=$here/share/applications/app.nativewarden.desktop
    about=$here/share/metainfo/app.nativewarden.metainfo.xml
    icons=$here/share/icons/hicolor
else
    entry=$here/data/app.nativewarden.desktop
    about=$here/data/app.nativewarden.metainfo.xml
    icons=$here/../icons/linux/hicolor
    if [ -n "${NW_BUILT:-}" ]; then
        programs=$NW_BUILT
    else
        case $profile in
        release) built=release ;;
        dev) built=debug ;;
        *)
            echo "NW_PROFILE must be release or dev" >&2
            exit 2
            ;;
        esac
        (cd "$here/../core" && cargo build --locked --profile "$profile" -p nw-linux -p nw-cli)
        programs=${CARGO_TARGET_DIR:-$here/../core/target}/$built
    fi
fi

install -Dm755 "$programs/nativewarden" "$bin/nativewarden"
install -Dm755 "$programs/nw" "$bin/nw"
install -Dm644 "$entry" "$share/applications/app.nativewarden.desktop"
install -Dm644 "$about" "$share/metainfo/app.nativewarden.metainfo.xml"
(cd "$icons" && find . -type f -name 'app.nativewarden.*') | while read -r icon; do
    install -Dm644 "$icons/$icon" "$share/icons/hicolor/$icon"
done
# A package's own tools see to the rest once it is installed.
if [ -n "${DESTDIR:-}" ]; then
    exit 0
fi
# Desktops look the files up unless a cache says what is there, so a cache that exists is
# brought up to date, and none is made where there was none.
if [ -f "$share/icons/hicolor/icon-theme.cache" ] && command -v gtk4-update-icon-cache >/dev/null 2>&1; then
    gtk4-update-icon-cache -q -t -f "$share/icons/hicolor" || true
fi
if [ -f "$share/applications/mimeinfo.cache" ] && command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "$share/applications" || true
fi

echo "Installed NativeWarden in $prefix."
case ":$PATH:" in
*":$bin:"*) ;;
*) echo "Add $bin to your PATH to run nativewarden and nw from a terminal." ;;
esac
