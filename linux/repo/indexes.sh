#!/bin/sh
# Builds and signs the index files of NativeWarden's package repositories, which the Worker
# (worker.js) serves at repo.nativewarden.app, from every release's packages:
#
#   apt/      Debian and Ubuntu: one suite, `stable`, for every release of both, as the .deb
#             is built to run on all of them. Its packages are pool/<tag>/<asset>.
#   rpm/      Fedora and openSUSE: one repository, for dnf and zypper alike, its packages
#             packages/<tag>/<asset>; nativewarden.repo describes it.
#   nativewarden.asc, nativewarden.gpg
#             the public key, armored and not.
#
# Usage: linux/repo/indexes.sh <assets> <out>
#
# <assets> holds every release's packages as <tag>/<asset>, as GitHub Releases names them.
# <out> receives the index files, laid out as they are served. The packages are not copied
# there: the Worker has the latest release's in its bucket (publish.sh), and fetches the
# others from their releases.
#
# An .rpm that is not signed with the key is left out, since dnf would refuse it; the script
# says which.
#
# It wants apt-ftparchive (apt-utils), createrepo_c, gpg, rpmkeys, gzip, and xz, which Debian
# and Ubuntu have, and the OpenPGP key, private and armored, in the file $GPG_KEY names, with
# its passphrase in $GPG_PASSPHRASE. $REPO_URL is where the repositories are served,
# https://repo.nativewarden.app unless set.
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: GPG_KEY=<file> GPG_PASSPHRASE=<passphrase> indexes.sh <assets> <out>" >&2
    exit 2
fi
assets=$(cd "$1" && pwd)
out=$(mkdir -p "$2" && cd "$2" && pwd)
url=${REPO_URL:-https://repo.nativewarden.app}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# A keyring of its own, with nothing in it but the key.
GNUPGHOME=$tmp/gnupg
export GNUPGHOME
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --import "$GPG_KEY"
fingerprint=$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr/ { print $10; exit }')
gpg --armor --export "$fingerprint" >"$out/nativewarden.asc"
gpg --export "$fingerprint" >"$out/nativewarden.gpg"

# gpg with the key, its passphrase on standard input.
gpg_sign() {
    printf '%s\n' "${GPG_PASSPHRASE:-}" |
        gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 --local-user "$fingerprint" "$@"
}

# The releases, as their tags: pre-releases, tagged with a suffix such as -rc1, stay out.
releases() {
    for dir in "$assets"/v*/; do
        [ -d "$dir" ] || continue
        tag=$(basename "$dir")
        case $tag in
        *-*) ;;
        *) echo "$tag" ;;
        esac
    done
}

# ---- apt ----

work=$tmp/apt
mkdir -p "$work/pool"
for tag in $(releases); do
    for file in "$assets/$tag"/nativewarden_*.deb; do
        [ -e "$file" ] || continue
        mkdir -p "$work/pool/$tag"
        ln -s "$file" "$work/pool/$tag/"
    done
done
(cd "$work" && apt-ftparchive packages pool >"$tmp/Packages")

for arch in amd64 arm64; do
    dir=$work/dists/stable/main/binary-$arch
    mkdir -p "$dir"
    # Each architecture's own: apt-ftparchive tells them apart by folders, and a release's
    # packages are in one.
    awk -v arch="$arch" 'BEGIN { RS = ""; ORS = "\n\n" }
        $0 ~ ("(^|\n)Architecture: " arch "(\n|$)") { print }' "$tmp/Packages" >"$dir/Packages"
    gzip -9nk "$dir/Packages"
    xz -k "$dir/Packages"
done

# SHA256 alone, the hash the by-hash folders are named by: apt fetches by the strongest hash
# a Release lists.
apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=NativeWarden \
    -o APT::FTPArchive::Release::Label=NativeWarden \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Architectures='amd64 arm64' \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Description='NativeWarden, an unofficial client for Bitwarden and Vaultwarden' \
    -o APT::FTPArchive::Release::Acquire-By-Hash=yes \
    -o APT::FTPArchive::Release::MD5=false \
    -o APT::FTPArchive::Release::SHA1=false \
    -o APT::FTPArchive::Release::SHA512=false \
    release "$work/dists/stable" >"$tmp/Release"
mv "$tmp/Release" "$work/dists/stable/Release"
gpg_sign --clearsign --output "$work/dists/stable/InRelease" "$work/dists/stable/Release"
gpg_sign --armor --detach-sign --output "$work/dists/stable/Release.gpg" "$work/dists/stable/Release"

# Each index again under its hash, which the signed Release names. apt fetches them so, and
# so a client that has the Release of one release and is given the indexes of the next, or
# the other way round, cannot mix the two: publish.sh keeps the last release's a while.
for arch in amd64 arm64; do
    dir=$work/dists/stable/main/binary-$arch
    mkdir "$dir/by-hash" "$dir/by-hash/SHA256"
    for index in "$dir"/Packages*; do
        cp "$index" "$dir/by-hash/SHA256/$(sha256sum "$index" | cut -d' ' -f1)"
    done
done

mkdir -p "$out/apt"
cp -R "$work/dists" "$out/apt/"

# ---- rpm ----

work=$tmp/rpm
mkdir -p "$work/packages" "$tmp/rpmdb"
rpmkeys --dbpath "$tmp/rpmdb" --import "$out/nativewarden.asc"
for tag in $(releases); do
    for file in "$assets/$tag"/nativewarden-*.rpm; do
        [ -e "$file" ] || continue
        # Only the key is in that database, so "signatures OK" is this key's signature.
        if ! rpmkeys --dbpath "$tmp/rpmdb" --checksig "$file" | grep -q 'signatures OK$'; then
            echo "$tag/$(basename "$file") is not signed with the repository's key: left out." >&2
            continue
        fi
        mkdir -p "$work/packages/$tag"
        ln -s "$file" "$work/packages/$tag/"
    done
done
# gzip, which every dnf and zypper reads.
createrepo_c --quiet --general-compress-type=gz "$work"
gpg_sign --armor --detach-sign --output "$work/repodata/repomd.xml.asc" "$work/repodata/repomd.xml"
gpg --armor --export "$fingerprint" >"$work/repodata/repomd.xml.key"

mkdir -p "$out/rpm"
cp -R "$work/repodata" "$out/rpm/"
cat >"$out/rpm/nativewarden.repo" <<REPO
[nativewarden]
name=NativeWarden
baseurl=$url/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$url/nativewarden.asc
REPO

gpgconf --kill gpg-agent 2>/dev/null || true
