#!/bin/sh
# Makes the Linux app's packages for the machine it runs on.
#
#   linux/packaging/package.sh <folder>            # the archive, and a .deb and an .rpm
#   linux/packaging/package.sh --pkgbuild [sha256] # prints the PKGBUILD for Arch Linux
#   linux/packaging/package.sh --pkgbuild-bin [sha256-x86_64 sha256-aarch64]
#                                                  # prints the PKGBUILD that installs the archive
#
# The archive holds the app and `nw` with the script that installs them. The .deb and the
# .rpm hold the same files under /usr, and are only made where the tools that make them are
# installed: dpkg-deb, and rpmbuild. Each names the libraries the programs were linked to,
# so a package made on the oldest supported system installs on every newer one.
#
# The programs are built first, unless NW_BUILT names the folder of programs already built.
#
# The .rpm is left unsigned. A release signs it afterwards with the key of the package
# repositories (sign-rpm.sh), as dnf and zypper want of each package they install from one;
# a .deb is not signed itself, since apt checks it against the repository's signed index.
#
# The PKGBUILD builds from the source archive of the version's tag, whose SHA-256 goes into
# it: the one given, or SKIP until a release fills it in. The other PKGBUILD, for the AUR's
# nativewarden-bin, builds nothing: it installs the release's archive for the machine, and
# names the SHA-256 of each architecture's.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repository=$(cd "$here/../.." && pwd)
version=$("$repository/core/version.sh")
summary="Unofficial client for Bitwarden and Vaultwarden"
homepage=https://github.com/hronro/nativewarden
# Who answers for the packages. A .deb has to name someone.
maintainer="hronro <hronro@gmail.com>"

if [ "${1:-}" = "--pkgbuild" ]; then
    sed -e "s/@VERSION@/$version/" -e "s/@SHA256@/${2:-SKIP}/" "$here/PKGBUILD.in"
    exit 0
fi
if [ "${1:-}" = "--pkgbuild-bin" ]; then
    sed -e "s/@VERSION@/$version/" -e "s/@SHA256_X86_64@/${2:-SKIP}/" -e "s/@SHA256_AARCH64@/${3:-SKIP}/" \
        "$here/PKGBUILD-bin.in"
    exit 0
fi
if [ "$#" -ne 1 ]; then
    echo "usage: package.sh <folder> | --pkgbuild [sha256] | --pkgbuild-bin [sha256-x86_64 sha256-aarch64]" >&2
    exit 2
fi
mkdir -p "$1"
out=$(cd "$1" && pwd)
machine=$(uname -m)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -z "${NW_BUILT:-}" ]; then
    (cd "$repository/core" && cargo build --locked --release -p nw-linux -p nw-cli)
    NW_BUILT=${CARGO_TARGET_DIR:-$repository/core/target}/release
fi

# Everything as it is installed, under a root of its own.
root=$work/root
NW_BUILT=$NW_BUILT DESTDIR=$root "$repository/linux/install.sh" /usr
strip --strip-unneeded "$root/usr/bin/nativewarden" "$root/usr/bin/nw"

# The archive: the same files with the script that installs them from where they are.
name=nativewarden-$version-linux-$machine
mkdir -p "$work/$name"
cp -a "$root/usr/bin" "$root/usr/share" "$work/$name/"
cp "$repository/linux/install.sh" "$repository/LICENSE" "$work/$name/"
tar -czf "$out/$name.tar.gz" --owner=0 --group=0 -C "$work" "$name"
echo "$out/$name.tar.gz"

if command -v dpkg-deb >/dev/null 2>&1; then
    package=$work/deb
    mkdir -p "$package/DEBIAN" "$package/usr/share/doc/nativewarden"
    cp -a "$root/usr/." "$package/usr/"
    cp "$repository/LICENSE" "$package/usr/share/doc/nativewarden/copyright"
    # The libraries the programs need, as this system's packages provide them.
    mkdir -p "$work/shlibs/debian"
    touch "$work/shlibs/debian/control"
    needs=$(cd "$work/shlibs" && dpkg-shlibdeps -O \
        -e"$package/usr/bin/nativewarden" -e"$package/usr/bin/nw" 2>/dev/null |
        sed -n 's/^shlibs:Depends=//p')
    cat >"$package/DEBIAN/control" <<CONTROL
Package: nativewarden
Version: $version
Architecture: $(dpkg --print-architecture)
Maintainer: $maintainer
Installed-Size: $(du -sk "$package/usr" | cut -f1)
Depends: $needs
Recommends: libglib2.0-bin, xdg-desktop-portal
Suggests: openssh-client
Section: utils
Priority: optional
Homepage: $homepage
Description: $summary
 NativeWarden is a native password manager for your Bitwarden account. It works
 with Bitwarden's hosted service and with self-hosted servers such as
 Vaultwarden.
 .
 This package has the desktop app and the nw command-line client.
 .
 NativeWarden is an unofficial client and is not created by, affiliated with,
 or endorsed by Bitwarden, Inc.
CONTROL
    deb=$out/nativewarden_${version}_$(dpkg --print-architecture).deb
    dpkg-deb --root-owner-group --build "$package" "$deb" >/dev/null
    echo "$deb"
fi

if command -v rpmbuild >/dev/null 2>&1; then
    # rpmbuild finds what the programs need by itself, from the libraries they name.
    cat >"$work/nativewarden.spec" <<SPEC
Name: nativewarden
Version: $version
Release: 1
Summary: $summary
License: GPL-3.0-or-later
URL: $homepage
Recommends: /usr/bin/gsettings
Recommends: xdg-desktop-portal
%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none

%description
NativeWarden is a native password manager for your Bitwarden account. It works
with Bitwarden's hosted service and with self-hosted servers such as
Vaultwarden.

This package has the desktop app and the nw command-line client.

NativeWarden is an unofficial client and is not created by, affiliated with,
or endorsed by Bitwarden, Inc.

%install
mkdir -p %{buildroot}/usr/share/licenses/nativewarden
cp -a $root/usr/. %{buildroot}/usr/
cp $repository/LICENSE %{buildroot}/usr/share/licenses/nativewarden/LICENSE

%files
/usr/bin/nativewarden
/usr/bin/nw
/usr/share/applications/app.nativewarden.desktop
/usr/share/metainfo/app.nativewarden.metainfo.xml
/usr/share/icons/hicolor/*/apps/app.nativewarden.*
%license /usr/share/licenses/nativewarden/LICENSE
SPEC
    rpmbuild -bb --quiet --define "_topdir $work/rpm" --define "_rpmdir $out" \
        --define "_rpmfilename %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm" \
        --target "$machine" "$work/nativewarden.spec"
    echo "$out/nativewarden-$version-1.$machine.rpm"
fi
