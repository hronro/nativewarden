#!/bin/sh
# Puts NativeWarden's package repositories in the R2 bucket the Worker (worker.js) serves
# them from at repo.nativewarden.app: the index files (indexes.sh), and the packages of the
# latest release. Every other release's packages the Worker fetches from GitHub Releases.
#
# Usage: linux/repo/publish.sh <tree> <assets>
#
# <tree> holds the index files as indexes.sh left them, and <assets> every release's
# packages as <tag>/<asset>; the latest release is the one whose tag is the highest version.
#
# A package manager may be reading while this runs, so the order matters: the packages
# first, then the index files that are named by their hashes, and last the few that name
# them. What the release before put there is then taken out, but for its index files named
# by hash, which stay one release more for a client that had just read the files naming them.
#
# What the bucket holds is listed in manifest.json there, which is how the next run knows
# what to take out: `files`, the last release's, and `kept`, what is older and still there.
# Before anything is put there, the manifest also lists it as `pending`, so that a run that
# stops halfway leaves nothing the next run does not know of. Running this again is always
# safe.
#
# It wants jq and Wrangler, run through npx unless $WRANGLER names another way to run it,
# with an API token allowed to edit R2 storage in CLOUDFLARE_API_TOKEN and the account in
# CLOUDFLARE_ACCOUNT_ID, or a login. $R2_STORAGE is how Wrangler reaches the bucket, --remote
# unless set: for a test, `--local --persist-to <dir>`, the storage that
# `wrangler dev --persist-to <dir>` serves.
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: publish.sh <tree> <assets>" >&2
    exit 2
fi
tree=$(cd "$1" && pwd)
assets=$(cd "$2" && pwd)
bucket=nativewarden-repo
storage=${R2_STORAGE:---remote}
export WRANGLER_SEND_METRICS=false
# One order for sort and comm, whatever this machine's language is.
export LC_ALL=C

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

wrangler() {
    # shellcheck disable=SC2086
    ${WRANGLER:-npx --yes wrangler@4.164.0} r2 object "$@" $storage
}

put() {
    key=$1 file=$2
    case $key in
    *.deb) type=application/vnd.debian.binary-package ;;
    *.rpm) type=application/x-rpm ;;
    *.gz) type=application/gzip ;;
    *.xz) type=application/x-xz ;;
    *.xml) type=application/xml ;;
    *.json) type=application/json ;;
    *.gpg | */by-hash/*) type=application/octet-stream ;;
    *) type='text/plain; charset=utf-8' ;;
    esac
    wrangler put "$bucket/$key" --file "$file" --content-type "$type" >/dev/null
    echo "put $key"
}

# The index files that are named by their own hashes, among the keys on standard input.
named_by_hash() {
    grep -E '(/by-hash/SHA256/[0-9a-f]{64}|^rpm/repodata/[0-9a-f]{64}-[^/]+)$' || true
}

# The few files that name the others, which a client reads first.
names_the_others() {
    grep -E '^(apt/dists/stable/(InRelease|Release|Release\.gpg)|rpm/repodata/repomd\.xml(\.asc|\.key)?)$' || true
}

# Pre-releases, tagged with a suffix such as -rc1, are not in the repositories.
latest=$(cd "$assets" && for dir in v*/; do
    case $dir in *-*) continue ;; esac
    for file in "$dir"nativewarden_*.deb "$dir"nativewarden-*.rpm; do
        if [ -e "$file" ]; then
            echo "${dir%/}"
            break
        fi
    done
done | sort -V | tail -n 1)
if [ -z "$latest" ]; then
    echo "No release in $assets has a package." >&2
    exit 1
fi
echo "The latest release is $latest."

# What the bucket will hold: where each key's file is, and the keys alone.
: >"$tmp/files"
for file in "$assets/$latest"/nativewarden_*.deb; do
    [ -e "$file" ] && printf '%s\t%s\n' "apt/pool/$latest/$(basename "$file")" "$file" >>"$tmp/files"
done
for file in "$assets/$latest"/nativewarden-*.rpm; do
    [ -e "$file" ] && printf '%s\t%s\n' "rpm/packages/$latest/$(basename "$file")" "$file" >>"$tmp/files"
done
(cd "$tree" && find . -type f | sed 's|^\./||') | while IFS= read -r key; do
    printf '%s\t%s\n' "$key" "$tree/$key"
done >>"$tmp/files"
cut -f1 "$tmp/files" | sort -u >"$tmp/new"
for needed in apt/dists/stable/InRelease rpm/repodata/repomd.xml nativewarden.asc; do
    if ! grep -qxF "$needed" "$tmp/new"; then
        echo "$tree has no $needed: it does not hold the index files." >&2
        exit 1
    fi
done

# What the last run left there, and of that its own index files that are named by hash.
if wrangler get "$bucket/manifest.json" --file "$tmp/got.json" >/dev/null 2>&1 &&
    jq -e '(.files | type) == "array" and (.kept | type) == "array"' "$tmp/got.json" >/dev/null 2>&1; then
    cp "$tmp/got.json" "$tmp/manifest.json"
else
    echo "No manifest could be read from the bucket: nothing will be taken out of it."
    echo '{"latest": null, "files": [], "kept": []}' >"$tmp/manifest.json"
fi
jq -r '.files[], .kept[], (.pending // [])[]' "$tmp/manifest.json" | sort -u >"$tmp/old"
jq -r '.files[]' "$tmp/manifest.json" | named_by_hash | sort -u >"$tmp/old-by-hash"

# lines <file>: its lines as a JSON array.
lines() {
    jq -R . "$1" | jq -s .
}

jq --argjson pending "$(lines "$tmp/new")" '.pending = $pending' "$tmp/manifest.json" >"$tmp/pending.json"
put manifest.json "$tmp/pending.json"

names_the_others <"$tmp/new" >"$tmp/last"
grep -E '\.(deb|rpm)$' "$tmp/new" >"$tmp/first" || true
named_by_hash <"$tmp/new" >"$tmp/second"
sort -u "$tmp/first" "$tmp/second" "$tmp/last" | comm -23 "$tmp/new" - >"$tmp/third"
for part in first second third last; do
    while IFS= read -r key; do
        put "$key" "$(awk -F'\t' -v key="$key" '$1 == key { print $2; exit }' "$tmp/files")"
    done <"$tmp/$part"
done

# The last release's index files that are named by hash stay; the rest of what was there
# goes. What cannot be taken out now stays listed, for the next run to take out.
comm -23 "$tmp/old-by-hash" "$tmp/new" >"$tmp/kept"
sort -u "$tmp/new" "$tmp/kept" | comm -23 "$tmp/old" - >"$tmp/goes"
while IFS= read -r key; do
    if wrangler delete "$bucket/$key" >/dev/null; then
        echo "took out $key"
    else
        echo "$key could not be taken out of the bucket; the next run will try again." >&2
        echo "$key" >>"$tmp/kept"
    fi
done <"$tmp/goes"

jq -n --arg latest "$latest" --argjson files "$(lines "$tmp/new")" --argjson kept "$(lines "$tmp/kept")" \
    '{latest: $latest, files: $files, kept: $kept}' >"$tmp/manifest.json"
put manifest.json "$tmp/manifest.json"
