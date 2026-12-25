#!/bin/sh
# Tries NativeWarden's two AUR packages the way a release publishes them (../aur.sh), with
# repositories on this machine in the AUR's place:
#
#   - each PKGBUILD as a release fills it in, and the .SRCINFO that Arch Linux's makepkg
#     writes for it, in a container;
#   - nativewarden-bin built there by makepkg from an archive that the packaging script made
#     (../../packaging/package.sh), with stand-ins for the two programs, and what the package
#     then holds;
#   - the pushes: the first, which makes a package, the same files again, a newer version,
#     and an older one, which is refused.
#
#   linux/repo/test/aur.sh
#
# nativewarden itself, which compiles the app, is not built here. It wants a container
# engine (docker, or the one $DOCKER names), git, and strip.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
source=$(cd "$here/../../.." && pwd)
aur=$here/../aur.sh
docker=${DOCKER:-docker}
image=${ARCH_IMAGE:-docker.io/library/archlinux:latest}

work=$(mktemp -d)
# A container may have left files there that are not this user's to remove.
trap 'rm -rf "$work" 2>/dev/null || true' EXIT

fail() {
    echo "FAILED: $*" >&2
    exit 1
}

# write <PKGBUILD> <out>: on Arch Linux, with no network: makepkg only reads the PKGBUILD.
write() {
    $docker run --rm --network none -v "$source:/src:ro" -v "$work:/work" "$image" \
        /src/linux/repo/aur.sh write "/work/$1" "/work/$2"
}

# has <file> <line>...: whether the file has each of the lines.
has() {
    file=$1
    shift
    for line; do
        grep -qxF "$line" "$file" || fail "$(basename "$file") has no \"$line\""
    done
}

# commits <package>: how many its stand-in for the AUR has.
commits() {
    git --git-dir "$work/aur/$1.git" rev-list --count master 2>/dev/null || echo 0
}

version=$("$source/core/version.sh")
machine=$(uname -m)

# A release's archive for this machine, with stand-ins for the two programs, and its
# checksum where a release fills it in. The other architecture's is never downloaded here.
# Any small program will do for the two: the packaging script strips them, so a real one.
mkdir "$work/built"
cp "$(command -v env)" "$work/built/nativewarden"
cp "$(command -v env)" "$work/built/nw"
# It also makes a .deb and an .rpm where this machine has the tools, which are not used here.
NW_BUILT=$work/built "$source/linux/packaging/package.sh" "$work/packages" >"$work/package.log" 2>&1 ||
    fail "package.sh: $(tail -n 5 "$work/package.log")"
archive=nativewarden-$version-linux-$machine.tar.gz
[ -f "$work/packages/$archive" ] || fail "package.sh made no $archive"
ours=$(sha256sum "$work/packages/$archive" | cut -d' ' -f1)
other=$(printf 'the other archive' | sha256sum | cut -d' ' -f1)
case $machine in
aarch64) x86_64=$other aarch64=$ours ;;
*) x86_64=$ours aarch64=$other ;;
esac
checksum=$(printf 'the source of a release' | sha256sum | cut -d' ' -f1)
"$source/linux/packaging/package.sh" --pkgbuild "$checksum" >"$work/PKGBUILD"
"$source/linux/packaging/package.sh" --pkgbuild-bin "$x86_64" "$aarch64" >"$work/PKGBUILD-bin"
"$source/linux/packaging/package.sh" --pkgbuild >"$work/PKGBUILD.unreleased"
"$source/linux/packaging/package.sh" --pkgbuild-bin >"$work/PKGBUILD-bin.unreleased"

echo "==> The AUR's files"
write PKGBUILD nativewarden
write PKGBUILD-bin nativewarden-bin
cmp -s "$work/PKGBUILD" "$work/nativewarden/PKGBUILD" || fail "the PKGBUILD is not the release's"
cmp -s "$work/PKGBUILD-bin" "$work/nativewarden-bin/PKGBUILD" || fail "the other PKGBUILD is not the release's"
releases=https://github.com/hronro/nativewarden/releases/download/v$version
has "$work/nativewarden/.SRCINFO" "pkgbase = nativewarden" "pkgname = nativewarden" "	pkgver = $version" \
    "	pkgrel = 1" "	arch = x86_64" "	arch = aarch64" "	depends = gtk4" "	depends = libadwaita" \
    "	makedepends = cargo" "	sha256sums = $checksum" \
    "	source = nativewarden-$version.tar.gz::https://github.com/hronro/nativewarden/archive/refs/tags/v$version.tar.gz"
has "$work/nativewarden-bin/.SRCINFO" "pkgbase = nativewarden-bin" "pkgname = nativewarden-bin" \
    "	pkgver = $version" "	pkgrel = 1" "	arch = x86_64" "	arch = aarch64" "	depends = gtk4" \
    "	depends = libadwaita" "	provides = nativewarden=$version" "	conflicts = nativewarden" \
    "	source_x86_64 = $releases/nativewarden-$version-linux-x86_64.tar.gz" "	sha256sums_x86_64 = $x86_64" \
    "	source_aarch64 = $releases/nativewarden-$version-linux-aarch64.tar.gz" "	sha256sums_aarch64 = $aarch64"
grep -q makedepends "$work/nativewarden-bin/.SRCINFO" && fail "nativewarden-bin wants something to build with"
for unreleased in PKGBUILD.unreleased PKGBUILD-bin.unreleased; do
    if write "$unreleased" unreleased 2>/dev/null; then
        fail "$unreleased, without its checksums, was taken for a release's"
    fi
done

echo "==> nativewarden-bin, built from the archive"
# As a user's makepkg builds it, but with the archive beside the PKGBUILD, where makepkg
# looks before it downloads, and without what the programs need, which the stand-ins do not.
# makepkg wants fakeroot, which the image has to fetch.
if ! $docker run --rm --network host -v "$work:/work" \
    -e http_proxy="${http_proxy:-${HTTP_PROXY:-}}" -e https_proxy="${https_proxy:-${HTTPS_PROXY:-}}" \
    "$image" sh -euc '
        pacman -Syu --noconfirm --needed fakeroot
        build=$(mktemp -d)
        cp /work/nativewarden-bin/PKGBUILD "/work/packages/'"$archive"'" "$build/"
        chown -R nobody "$build"
        cd "$build"
        runuser -u nobody -- makepkg --nodeps
        bsdtar -tf nativewarden-bin-*.pkg.tar.zst | sort >/work/files
        bsdtar -xOf nativewarden-bin-*.pkg.tar.zst .PKGINFO >/work/PKGINFO' >"$work/build.log" 2>&1; then
    tail -n 40 "$work/build.log" >&2
    fail "makepkg did not build nativewarden-bin"
fi
has "$work/files" usr/bin/nativewarden usr/bin/nw usr/share/applications/app.nativewarden.desktop \
    usr/share/metainfo/app.nativewarden.metainfo.xml usr/share/icons/hicolor/scalable/apps/app.nativewarden.svg \
    usr/share/licenses/nativewarden-bin/LICENSE
grep -q 'install\.sh' "$work/files" && fail "the package holds the archive's install script"
has "$work/PKGINFO" "pkgname = nativewarden-bin" "pkgver = $version-1" "arch = $machine" \
    "provides = nativewarden=$version" "conflict = nativewarden" "depend = gtk4" "depend = libadwaita"

echo "==> The pushes"
mkdir "$work/aur"
export AUR_REMOTES="$work/aur"
for package in nativewarden nativewarden-bin; do
    git init --quiet --bare --initial-branch=master "$work/aur/$package.git"
    "$aur" push "$work/$package" 2>/dev/null || fail "the first push of $package"
    [ "$(commits "$package")" = 1 ] || fail "the first push of $package made $(commits "$package") commits"
    [ "$(git --git-dir "$work/aur/$package.git" ls-tree --name-only master | tr '\n' ' ')" = ".SRCINFO PKGBUILD " ] ||
        fail "the AUR does not have the two files of $package, and nothing else"
    [ "$(git --git-dir "$work/aur/$package.git" log -1 --format='%s' master)" = "Update to $version" ] ||
        fail "the commit of $package does not say what it is"
    git --git-dir "$work/aur/$package.git" show master:PKGBUILD | grep -qx "pkgname=$package" ||
        fail "$package was pushed to the other package's repository"

    "$aur" push "$work/$package" | grep -q "already" || fail "the same files of $package were pushed again"
    [ "$(commits "$package")" = 1 ] || fail "the same files of $package made another commit"

    # The next release, as far as these two files say.
    mkdir "$work/next-$package"
    sed "s/^pkgver=.*/pkgver=999.0.0/" "$work/$package/PKGBUILD" >"$work/next-$package/PKGBUILD"
    sed "s/pkgver = .*/pkgver = 999.0.0/" "$work/$package/.SRCINFO" >"$work/next-$package/.SRCINFO"
    "$aur" push "$work/next-$package" || fail "the push of a newer version of $package"
    [ "$(commits "$package")" = 2 ] || fail "a newer version of $package did not make a second commit"

    if "$aur" push "$work/$package" 2>"$work/refused"; then
        fail "an older version of $package was pushed over a newer one"
    fi
    grep -q "newer than $version" "$work/refused" || fail "an older version of $package was refused without saying why"
    [ "$(commits "$package")" = 2 ] || fail "an older version of $package made a commit"
done

# Nothing but NativeWarden's packages is pushed.
mkdir "$work/another"
sed "s/^pkgname=.*/pkgname=another/" "$work/nativewarden/PKGBUILD" >"$work/another/PKGBUILD"
cp "$work/nativewarden/.SRCINFO" "$work/another/"
"$aur" push "$work/another" 2>/dev/null && fail "a package that is not NativeWarden's was pushed"

echo "==> The AUR packages work: their files are written, nativewarden-bin builds, and each is pushed once for each version."
