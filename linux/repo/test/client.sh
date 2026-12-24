#!/bin/sh
# What a user's package manager does with NativeWarden's repositories, for try.sh, which
# runs it in a container of each distro: adds the repository as the README says to, and
# installs, upgrades, or goes back to a version. Then checks the version that is installed,
# which try.sh's stand-in packages say in a file.
#
# Usage: client.sh <url> install|upgrade|older <version>
#
# Only NativeWarden's repository is read: the stand-in packages need nothing else, and the
# distro's own mirrors are no part of what is tried. /work/served holds the key as the
# repository serves it, fetched by try.sh, since these images have no curl to fetch it with.
set -eu

url=$1 action=$2 version=$3

apt_get() {
    apt-get -qq -y -o Dir::Etc::sourcelist=sources.list.d/nativewarden.list -o Dir::Etc::sourceparts=- \
        -o APT::Get::List-Cleanup=0 "$@"
}
only_ours="--disablerepo=* --enablerepo=nativewarden"

if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    case $action in
    install)
        install -m 644 /work/served/nativewarden.gpg /usr/share/keyrings/nativewarden.gpg
        echo "deb [signed-by=/usr/share/keyrings/nativewarden.gpg] $url/apt stable main" \
            >/etc/apt/sources.list.d/nativewarden.list
        apt_get update
        apt_get install nativewarden
        ;;
    upgrade)
        apt_get update
        apt_get install --only-upgrade nativewarden
        ;;
    older) apt_get install --allow-downgrades "nativewarden=$version" ;;
    esac
elif command -v zypper >/dev/null; then
    case $action in
    install)
        zypper --quiet --non-interactive addrepo "$url/rpm/nativewarden.repo"
        zypper --quiet --non-interactive --gpg-auto-import-keys refresh nativewarden
        zypper --quiet --non-interactive install --repo nativewarden nativewarden
        ;;
    upgrade)
        zypper --quiet --non-interactive refresh nativewarden
        zypper --quiet --non-interactive update --repo nativewarden nativewarden
        ;;
    older) zypper --quiet --non-interactive install --oldpackage --repo nativewarden "nativewarden=$version" ;;
    esac
else
    case $action in
    install)
        if dnf config-manager --help >/dev/null 2>&1; then
            dnf -q -y config-manager addrepo --from-repofile="$url/rpm/nativewarden.repo"
        else
            curl -fsS -o /etc/yum.repos.d/nativewarden.repo "$url/rpm/nativewarden.repo"
        fi
        # shellcheck disable=SC2086
        dnf -q -y $only_ours install nativewarden
        ;;
    upgrade)
        # shellcheck disable=SC2086
        dnf -q -y $only_ours --refresh upgrade nativewarden
        ;;
    older)
        # shellcheck disable=SC2086
        dnf -q -y $only_ours downgrade "nativewarden-$version"
        ;;
    esac
fi

installed=$(cat /usr/share/nativewarden-repo-test/version)
if [ "$installed" != "$version" ]; then
    echo "$action left version $installed installed, not $version." >&2
    exit 1
fi
