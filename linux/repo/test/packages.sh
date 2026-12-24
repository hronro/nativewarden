#!/bin/sh
# Makes what try.sh needs of releases without building NativeWarden: a throwaway key, and
# for each version stand-in packages, named as a release names its own, that install one
# file saying their version. The .rpm are signed the way a release's are
# (../../packaging/sign-rpm.sh).
#
# Usage: packages.sh <keys> <assets> [--unsigned] <version>...
#
# The key is made in <keys> unless it is there: key.asc, its passphrase `throwaway`. The
# packages go to <assets>/v<version>/. After --unsigned, the .rpm are left unsigned, as a
# release built without the key would leave them. It wants dpkg-deb, rpmbuild, rpmsign, and
# gpg.
set -eu

keys=$1 assets=$2
shift 2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ ! -f "$keys/key.asc" ]; then
    GNUPGHOME=$work/gnupg
    export GNUPGHOME
    mkdir -m 700 "$GNUPGHOME"
    # As the real key is made (../README.md).
    gpg --batch --quiet --pinentry-mode loopback --passphrase throwaway \
        --quick-generate-key 'NativeWarden test packages <packages@invalid.example>' rsa4096 sign never
    gpg --batch --pinentry-mode loopback --passphrase throwaway --armor --export-secret-keys >"$keys/key.asc"
    gpgconf --kill gpg-agent 2>/dev/null || true
    unset GNUPGHOME
fi

sign=yes
for version; do
    if [ "$version" = --unsigned ]; then
        sign=no
        continue
    fi
    out=$assets/v$version
    mkdir -p "$out"

    for arch in amd64 arm64; do
        root=$work/deb-$version-$arch
        mkdir -p "$root/DEBIAN" "$root/usr/share/nativewarden-repo-test"
        echo "$version" >"$root/usr/share/nativewarden-repo-test/version"
        cat >"$root/DEBIAN/control" <<CONTROL
Package: nativewarden
Version: $version
Architecture: $arch
Maintainer: NativeWarden's repository test <packages@invalid.example>
Description: Stand-in for NativeWarden, for testing its package repositories
CONTROL
        dpkg-deb --root-owner-group --build "$root" "$out/nativewarden_${version}_$arch.deb" >/dev/null
    done

    cat >"$work/nativewarden.spec" <<SPEC
Name: nativewarden
Version: $version
Release: 1
Summary: Stand-in for NativeWarden, for testing its package repositories
License: GPL-3.0-or-later
%global debug_package %{nil}

%description
Stand-in for NativeWarden, for testing its package repositories.

%install
mkdir -p %{buildroot}/usr/share/nativewarden-repo-test
echo $version > %{buildroot}/usr/share/nativewarden-repo-test/version

%files
/usr/share/nativewarden-repo-test/version
SPEC
    for arch in x86_64 aarch64; do
        rpmbuild -bb --quiet --define "_topdir $work/rpm" --define "_rpmdir $out" \
            --define "_rpmfilename %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm" \
            --target "$arch" "$work/nativewarden.spec"
    done
    if [ "$sign" = yes ]; then
        NW_PACKAGES_GPG_KEY=$keys/key.asc NW_PACKAGES_GPG_PASSPHRASE=throwaway \
            "$here/../../packaging/sign-rpm.sh" "$out"/nativewarden-*.rpm
    fi
done
