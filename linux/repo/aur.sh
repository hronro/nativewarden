#!/bin/sh
# NativeWarden's two packages in the AUR, each a release's own PKGBUILD with the .SRCINFO the
# AUR wants beside it:
#
#   nativewarden       builds the Linux app and `nw` from the release's source
#                      (../packaging/PKGBUILD.in)
#   nativewarden-bin   installs them as the release built them, from its archive
#                      (../packaging/PKGBUILD-bin.in)
#
#   linux/repo/aur.sh write <PKGBUILD> <out>   # that package's two files, into <out>
#   linux/repo/aur.sh push <out>               # commits them to its repository in the AUR and pushes
#
# `write` is for Arch Linux, whose makepkg writes .SRCINFO. As root, as in a container, it
# runs makepkg as nobody, since makepkg refuses to run as root.
#
# `push` wants git, and ssh set up for the AUR account that maintains the packages
# (README.md). It pushes nothing when the AUR has these very files, and refuses when the AUR
# has a newer version. $AUR_REMOTES is where the packages' repositories are, the AUR unless
# set: for a test, a folder of repositories of its own.
set -eu

# Who the commits in the AUR are by.
author_name=hronro
author_email=hronro@gmail.com

usage() {
    echo "usage: aur.sh write <PKGBUILD> <out> | push <out>" >&2
    exit 2
}

write() {
    pkgbuild=$1
    out=$(mkdir -p "$2" && cd "$2" && pwd)
    if grep -Eq "^sha256sums(_[a-z0-9_]+)?=\('SKIP'\)" "$pkgbuild"; then
        echo "$pkgbuild does not name the checksum of its source: it is not a release's." >&2
        exit 1
    fi
    [ "$pkgbuild" -ef "$out/PKGBUILD" ] || cp "$pkgbuild" "$out/PKGBUILD"
    # makepkg wants a folder it may write to, even for this.
    build=$(mktemp -d)
    cp "$out/PKGBUILD" "$build/"
    if [ "$(id -u)" -eq 0 ]; then
        chown -R nobody "$build"
        (cd "$build" && runuser -u nobody -- makepkg --printsrcinfo) >"$out/.SRCINFO"
    else
        (cd "$build" && makepkg --printsrcinfo) >"$out/.SRCINFO"
    fi
    rm -r "$build"
}

push() {
    tree=$(cd "$1" && pwd)
    package=$(sed -n 's/^pkgname=//p' "$tree/PKGBUILD")
    version=$(sed -n 's/^pkgver=//p' "$tree/PKGBUILD")
    if [ -z "$version" ] || [ ! -f "$tree/.SRCINFO" ]; then
        echo "$tree does not hold the AUR's files: run aur.sh write first." >&2
        exit 1
    fi
    case $package in
    nativewarden | nativewarden-bin) ;;
    *)
        echo "$tree/PKGBUILD is for \"$package\", which is not one of NativeWarden's packages." >&2
        exit 1
        ;;
    esac
    remote=${AUR_REMOTES:-ssh://aur@aur.archlinux.org}/$package.git

    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    # Empty the first time, which git warns of: pushing to the AUR is what makes a package
    # there.
    git clone --quiet "$remote" "$work/aur"
    there=""
    if [ -f "$work/aur/PKGBUILD" ]; then
        there=$(sed -n 's/^pkgver=//p' "$work/aur/PKGBUILD")
    fi
    if [ -n "$there" ] && [ "$there" != "$version" ] &&
        [ "$(printf '%s\n%s\n' "$there" "$version" | sort -V | tail -n 1)" = "$there" ]; then
        echo "The AUR has $package $there, which is newer than $version: nothing is pushed." >&2
        exit 1
    fi

    cp "$tree/PKGBUILD" "$tree/.SRCINFO" "$work/aur/"
    cd "$work/aur"
    git add PKGBUILD .SRCINFO
    if git diff --cached --quiet; then
        echo "The AUR has $package $version already."
        return
    fi
    git -c user.name="$author_name" -c user.email="$author_email" commit --quiet -m "Update to $version"
    # The AUR takes one branch, master.
    git push --quiet origin HEAD:master
    echo "Pushed $package $version to the AUR."
}

case ${1:-} in
write)
    [ "$#" -eq 3 ] || usage
    write "$2" "$3"
    ;;
push)
    [ "$#" -eq 2 ] || usage
    push "$2"
    ;;
*) usage ;;
esac
