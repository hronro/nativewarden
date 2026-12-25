#!/bin/sh
# Tries NativeWarden's package repositories end to end, on this machine alone: the index
# files as a release builds and signs them (../indexes.sh), put in the bucket as a release
# puts them (../publish.sh), served by the Worker (../worker.js) as Cloudflare runs it, to the
# package managers of the distros the packages are for, each in a container.
#
#   linux/repo/test/try.sh
#
# Three releases follow one another, of stand-in packages that say their version
# (packages.sh), signed with a throwaway key:
#
#   1. 0.0.1 is released. Each package manager adds the repository and installs it.
#   2. 0.0.2 and then 0.0.3 are released. Each upgrades to 0.0.3, from the bucket, and then
#      goes back to 0.0.2, which the bucket never had: the Worker fetches it from a stand-in
#      for GitHub Releases (github.py), once, and has it in its cache for whoever asks next.
#      Each then goes back to 0.0.1, which the bucket no longer has and the cache still does.
#   3. 0.0.3 is released again, and putting it in the bucket stops halfway, as when the
#      network goes away. The package managers still read the repositories as release 2 left
#      them. Then it is released once more: what release 1 left in the bucket for clients
#      that were reading during release 2 is gone, and so is what the run that stopped left;
#      what release 2 left is still there.
#
# It wants a container engine (docker, or the one $DOCKER names), Node with npm, python3,
# curl, and jq. Wrangler is installed into a temporary folder unless $WRANGLER names one.
# $IMAGES are the distros' images, and $PORT the first of the two ports it listens on.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
source=$(cd "$repo/../.." && pwd)
docker=${DOCKER:-docker}
port=${PORT:-8780}
github=$((port + 1))
url=http://127.0.0.1:$port
images=${IMAGES:-docker.io/library/ubuntu:24.04 docker.io/library/debian:13 docker.io/library/fedora:44 docker.io/opensuse/tumbleweed:latest}
# Where the index files are built: what a release builds them on.
tools_image=docker.io/library/ubuntu:24.04
export WRANGLER_SEND_METRICS=false

work=$(mktemp -d)
mkdir "$work/keys" "$work/assets" "$work/served" "$work/r2"
# What this run's containers are called.
prefix=nw-repo-test-$$-
containers=""
worker=""
stand_in=""

cleanup() {
    status=$?
    [ -z "$worker" ] || kill "$worker" 2>/dev/null || true
    [ -z "$stand_in" ] || kill "$stand_in" 2>/dev/null || true
    # shellcheck disable=SC2086
    [ -z "$containers" ] || $docker rm -f $containers >/dev/null 2>&1 || true
    if [ "$status" -ne 0 ]; then
        for log in "$work"/*.log; do
            [ -f "$log" ] || continue
            echo "---- $(basename "$log")" >&2
            tail -n 40 "$log" >&2
        done
    fi
    # A container may have left files there that are not this user's to remove.
    rm -rf "$work" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say() {
    printf '\n==> %s\n' "$*"
}

fail() {
    echo "FAILED: $*" >&2
    exit 1
}

# Straight to this machine, whatever proxy this shell is told to use.
curl() {
    command curl --noproxy '*' "$@"
}

if [ -z "${WRANGLER:-}" ]; then
    say "Installing Wrangler"
    npm install --silent --no-audit --no-fund --prefix "$work/node" wrangler@4.164.0
    WRANGLER=$work/node/node_modules/.bin/wrangler
fi
export WRANGLER

# start <name> <image>: a container that stays, with the source and the work folder in it.
# No proxy is passed in: all it talks to is this machine.
start() {
    $docker run -d --name "$prefix$1" --network host -v "$source:/src:ro" -v "$work:/work" \
        -e http_proxy= -e https_proxy= -e HTTP_PROXY= -e HTTPS_PROXY= -e no_proxy='*' \
        "$2" sleep 3600 >/dev/null
    containers="$containers $prefix$1"
}

# bucket <key>: whether the bucket has it.
bucket() {
    $WRANGLER r2 object get "nativewarden-repo/$1" --file "$work/got" --local --persist-to "$work/r2" >/dev/null 2>&1
}

# indexes <name> <version>...: the index files as a release builds and signs them when these
# are the releases.
indexes() {
    name=$1
    shift
    mkdir "$work/$name" "$work/$name/assets"
    for version; do
        cp -R "$work/assets/v$version" "$work/$name/assets/"
    done
    $docker exec -e GPG_KEY=/work/keys/key.asc -e GPG_PASSPHRASE=throwaway -e REPO_URL="$url" "$tools" \
        /src/linux/repo/indexes.sh "/work/$name/assets" "/work/$name/tree" >"$work/indexes-$name.log" 2>&1 ||
        fail "indexes.sh, release $name"
    cat "$work/indexes-$name.log"
}

# publish <name>: the bucket as that release leaves it. The Worker is not running meanwhile:
# Wrangler's local storage is one process's at a time.
publish() {
    R2_STORAGE="--local --persist-to $work/r2" "$repo/publish.sh" "$work/$1/tree" "$work/$1/assets" \
        >"$work/publish-$1.log" 2>&1 || return 1
    grep -c '^put ' "$work/publish-$1.log" | sed 's/$/ files put in the bucket/'
}

# The Worker, as Cloudflare runs it, on the bucket and in front of the stand-in for GitHub.
serve() {
    $WRANGLER dev --config "$repo/wrangler.toml" --persist-to "$work/r2" --ip 127.0.0.1 --port "$port" \
        --var "RELEASES:http://127.0.0.1:$github/releases/" --show-interactive-dev-session=false \
        >>"$work/worker.log" 2>&1 &
    worker=$!
    attempt=0
    until curl -fsS -o /dev/null "$url/nativewarden.asc" 2>/dev/null; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 120 ] || fail "the Worker did not start"
        sleep 0.5
    done
}

stop_serving() {
    kill "$worker" 2>/dev/null || true
    wait "$worker" 2>/dev/null || true
    worker=""
}

# each <action> <version>: every distro's package manager does it.
each() {
    for name in $clients; do
        $docker exec "$name" /src/linux/repo/test/client.sh "$url" "$1" "$2" >"$work/client.log" 2>&1 ||
            fail "$1 $2 in ${name#"$prefix"}"
        echo "${name#"$prefix"}: $1 $2"
    done
}

# asked <pattern>: how many times the stand-in for GitHub was asked for a release's asset.
asked() {
    grep -c "^asked /releases/$1" "$work/github.log" || true
}

say "Making the tools, the key, and the stand-in packages"
start tools "$tools_image"
tools=${prefix}tools
# This container alone needs the network, for its packages.
$docker exec -e http_proxy="${http_proxy:-${HTTP_PROXY:-}}" -e https_proxy="${https_proxy:-${HTTPS_PROXY:-}}" \
    -e no_proxy="${no_proxy:-${NO_PROXY:-}}" "$tools" sh -euc '
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        apt-utils createrepo-c file gnupg rpm xz-utils >/dev/null' >"$work/tools.log" 2>&1 || fail "installing the tools"
$docker exec "$tools" /src/linux/repo/test/packages.sh /work/keys /work/assets 0.0.1 0.0.2 0.0.3 --unsigned 0.0.0 \
    >"$work/packages.log" 2>&1 || fail "making the packages"
# Release 0.0.0 has nothing but .rpm that nobody signed. Its .deb are taken out where they
# were made: under Docker, what a container makes is root's, and not this user's to remove.
$docker exec "$tools" sh -c 'rm /work/assets/v0.0.0/*.deb'
ls "$work"/assets/*

python3 "$here/github.py" "$github" "$work/assets" 2>"$work/github.log" &
stand_in=$!

clients=""
for image in $images; do
    distro=$(basename "${image%%:*}")
    start "$distro" "$image"
    clients="$clients $prefix$distro"
done

say "Release 1: 0.0.1, and before it 0.0.0, whose .rpm are not signed"
indexes one 0.0.0 0.0.1
publish one || fail "publish.sh, release one"
grep -q 'v0.0.0/nativewarden-0.0.0-1.x86_64.rpm is not signed' "$work/indexes-one.log" ||
    fail "the unsigned .rpm was not left out"
serve
curl -fsS -o "$work/served/nativewarden.gpg" "$url/nativewarden.gpg"
each install 0.0.1
[ "$(asked '')" = 0 ] || fail "the latest release's packages came from GitHub"

# What a file that never changes is served with, and one that does; and a client that has
# the file already is told so.
curl -fsS -D "$work/headers" -o "$work/InRelease" "$url/apt/dists/stable/InRelease"
grep -qi '^cache-control: no-cache' "$work/headers" || fail "InRelease is not read afresh"
etag=$(sed -n 's/^[Ee][Tt]ag: *\(.*\)\r$/\1/p' "$work/headers")
[ "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: $etag" "$url/apt/dists/stable/InRelease")" = 304 ] ||
    fail "a client that has InRelease is sent it again"
stop_serving
bucket manifest.json || fail "the bucket has no manifest"
cp "$work/got" "$work/manifest-one.json"
by_hash=$(jq -r '[.files[] | select(test("binary-amd64/by-hash/"))][0]' "$work/manifest-one.json")
repodata=$(jq -r '[.files[] | select(test("^rpm/repodata/[0-9a-f]{64}-primary"))][0]' "$work/manifest-one.json")
bucket apt/pool/v0.0.1/nativewarden_0.0.1_amd64.deb || fail "the bucket does not have the latest release's .deb"
bucket rpm/packages/v0.0.0/nativewarden-0.0.0-1.x86_64.rpm && fail "the bucket has an older release's package"

say "Release 2: 0.0.3, and 0.0.2 just before it"
indexes two 0.0.0 0.0.1 0.0.2 0.0.3
publish two || fail "publish.sh, release two"
bucket apt/pool/v0.0.1/nativewarden_0.0.1_amd64.deb && fail "the bucket still has the release before's .deb"
bucket rpm/packages/v0.0.1/nativewarden-0.0.1-1.x86_64.rpm && fail "the bucket still has the release before's .rpm"
bucket apt/pool/v0.0.2/nativewarden_0.0.2_amd64.deb && fail "the bucket has a package that is not the latest release's"
bucket rpm/packages/v0.0.3/nativewarden-0.0.3-1.aarch64.rpm || fail "the bucket does not have the latest release's .rpm"
bucket "$by_hash" || fail "the release before's index, by its hash, is gone already"
bucket "$repodata" || fail "the release before's rpm index is gone already"
serve
[ "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: $etag" "$url/apt/dists/stable/InRelease")" = 200 ] ||
    fail "a client that has the release before's InRelease is not sent the new one"
curl -fsS -D "$work/headers" -o /dev/null "$url/$by_hash"
grep -qi '^cache-control: public, max-age=31536000, immutable' "$work/headers" ||
    fail "an index named by its hash is not served as one that never changes"
each upgrade 0.0.3
[ "$(asked '')" = 0 ] || fail "the latest release's packages came from GitHub"

# 0.0.2 was never in the bucket: the first to ask for each package has the Worker fetch it
# from GitHub, and whoever asks next gets it from the cache.
case $(uname -m) in
aarch64 | arm64) deb=arm64 rpm=aarch64 other_deb=amd64 ;;
*) deb=amd64 rpm=x86_64 other_deb=arm64 ;;
esac
each older 0.0.2
for asset in "v0.0.2/nativewarden_0.0.2_$deb.deb" "v0.0.2/nativewarden-0.0.2-1.$rpm.rpm"; do
    [ "$(asked "$asset")" = 1 ] ||
        fail "$asset was fetched from GitHub $(asked "$asset") times, not once and then from the cache"
done
# 0.0.1 is in the cache since release 1 served it from the bucket.
each older 0.0.1
[ "$(asked 'v0.0.1')" = 0 ] || fail "a package the cache had was fetched from GitHub"
[ "$(asked 'v0.0.3')" = 0 ] || fail "the latest release's packages came from GitHub"

# By hand, a package nobody asked for yet: the file itself, not GitHub's redirect to it; then
# a part of it, as a download that was cut off asks for, from the cache.
other=apt/pool/v0.0.2/nativewarden_0.0.2_$other_deb.deb
[ "$(curl -s -o "$work/whole" -w '%{http_code}' "$url/$other")" = 200 ] || fail "$other was not served"
cmp -s "$work/whole" "$work/assets/v0.0.2/nativewarden_0.0.2_$other_deb.deb" || fail "$other is not the release's file"
[ "$(curl -s -o "$work/part" -w '%{http_code}' -r 0-9 "$url/$other")" = 206 ] ||
    fail "a part of a cached package was not served as a part"
[ "$(wc -c <"$work/part")" -eq 10 ] || fail "a part of a cached package has the wrong size"
[ "$(asked "v0.0.2/nativewarden_0.0.2_$other_deb.deb")" = 1 ] || fail "$other was fetched from GitHub more than once"
# Nothing else of a release is handed out, and nothing that is not a release's.
for path in /apt/pool/v0.0.1/key.asc /apt/pool/v0.0.1/nativewarden_0.0.2_amd64.deb /manifest.json \
    /releases/v0.0.1/nativewarden_0.0.1_amd64.deb /apt/pool/v0.0.9/nativewarden_0.0.9_amd64.deb; do
    [ "$(curl -s -o /dev/null -w '%{http_code}' "$url$path")" = 404 ] || fail "$path is served"
done
each upgrade 0.0.3
stop_serving

say "Release 3: 0.0.3 again, stopped halfway"
# A Wrangler that stops working once the index files named by hash are in the bucket, and
# before any of the files that name them is.
cat >"$work/stopping" <<STOPPING
#!/bin/sh
case "\$*" in
*"put nativewarden-repo/nativewarden.asc"*) exit 1 ;;
esac
exec "$WRANGLER" "\$@"
STOPPING
chmod +x "$work/stopping"
indexes three 0.0.0 0.0.1 0.0.2 0.0.3
if (WRANGLER=$work/stopping && publish three); then
    fail "publish.sh did not stop when Wrangler did"
fi
bucket manifest.json || fail "the bucket has no manifest"
cp "$work/got" "$work/manifest-stopped.json"
stale=$(jq -r '[.pending[] | select(test("^rpm/repodata/[0-9a-f]{64}-primary"))][0]' "$work/manifest-stopped.json")
bucket "$stale" || fail "the run that stopped did not get as far as the test means it to"
[ "$(jq -r .latest "$work/manifest-stopped.json")" = v0.0.3 ] || fail "the run that stopped lost the manifest"
serve
each upgrade 0.0.3
stop_serving

say "Release 3 once more, to the end"
indexes four 0.0.0 0.0.1 0.0.2 0.0.3
publish four || fail "publish.sh, release four"
bucket "$repodata" && fail "what release 1 left for release 2's readers is still in the bucket"
bucket "$stale" && fail "what the run that stopped left is still in the bucket"
bucket manifest.json || fail "the bucket has no manifest"
[ "$(jq -r .latest "$work/got")" = v0.0.3 ] || fail "the manifest does not name the latest release"
[ "$(jq -r 'has("pending")' "$work/got")" = false ] || fail "the manifest still lists what a finished run was going to put"
[ "$(jq -r '.kept | length' "$work/got")" -gt 0 ] || fail "nothing of release 2 was kept for release 3's readers"
serve
each upgrade 0.0.3
stop_serving

say "The repositories work: $(echo "$images" | wc -w) distros installed, upgraded, and went back a version."
