#!/bin/sh
# Signs .rpm packages with the OpenPGP key NativeWarden's package repositories are signed
# with, so that dnf and zypper, which check each package they install, accept them.
#
#   linux/packaging/sign-rpm.sh <package.rpm>...
#
# The key, private and armored, is the file $NW_PACKAGES_GPG_KEY names, and its passphrase
# is in $NW_PACKAGES_GPG_PASSPHRASE. It wants gpg and rpmsign.
set -eu

if [ "$#" -eq 0 ] || [ -z "${NW_PACKAGES_GPG_KEY:-}" ]; then
    echo "usage: NW_PACKAGES_GPG_KEY=<file> NW_PACKAGES_GPG_PASSPHRASE=<passphrase> sign-rpm.sh <package.rpm>..." >&2
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A keyring of its own, with nothing in it but the key, and gone when this is done.
GNUPGHOME=$work/gnupg
export GNUPGHOME
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --import "$NW_PACKAGES_GPG_KEY"
fingerprint=$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr/ { print $10; exit }')
(umask 077 && printf '%s\n' "${NW_PACKAGES_GPG_PASSPHRASE:-}" >"$work/passphrase")

# rpm is told where gpg is: Debian's and Ubuntu's look for a gpg2 that is not there.
rpmsign --addsign \
    --define "__gpg $(command -v gpg)" \
    --define "_gpg_name $fingerprint" \
    --define "_gpg_digest_algo sha256" \
    --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $work/passphrase" \
    "$@" >/dev/null
gpgconf --kill gpg-agent 2>/dev/null || true
