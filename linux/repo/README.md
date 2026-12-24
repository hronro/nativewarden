# The package repositories

`repo.nativewarden.app` is where apt, dnf, and zypper install the Linux app from and find its updates: a Cloudflare Worker (`worker.js`) in front of an R2 bucket. [Installing](../README.md#installing) says how a user adds the repositories; this is how they are made and served. Arch Linux installs from [the AUR](#the-aur) instead, which a release pushes to.

| Path | |
|---|---|
| `/apt/dists/stable/…` | apt's index files, for Debian and Ubuntu: one suite, `stable`, for every release of both, since the `.deb` is built to run on all of them |
| `/apt/pool/<tag>/<asset>` | a `.deb`, as apt's index names it |
| `/rpm/repodata/…` | the rpm repository's index files, for dnf and zypper alike |
| `/rpm/packages/<tag>/<asset>` | an `.rpm`, as that index names it |
| `/rpm/nativewarden.repo` | what dnf and zypper are given to add the repository |
| `/nativewarden.asc`, `/nativewarden.gpg` | the public key, armored and not |
| `/` | a redirect to the install steps |

## What is where

- **The bucket has the latest release only.** `nativewarden-repo` holds the index files, the public key, and the packages of the latest release, each under the path it is served at. Installing or updating to the latest version therefore asks nothing of GitHub.
- **Every release is in the index.** A package manager can install any published version, for instance to go back one. A package that is not in the bucket the Worker fetches from its release on GitHub, following GitHub's redirect to where the file is stored, so a package manager talks to this host alone.
- **A fetched package stays in Cloudflare's cache.** A release's files do not change, so a package, once served, is kept in the cache of the data center that served it, under its address here, and served from there: the bucket's packages too, which is why a version that was the latest keeps being served after it left the bucket.
- **GitHub's limits.** GitHub limits downloads per address, and the addresses Cloudflare fetches from, which every Worker shares, are often over that limit. When GitHub refuses a package (403, 429, or a server error), the Worker asks again, up to four more times over four seconds, and only then sends the client to GitHub's own address for it, a redirect every package manager here follows.
- **Pre-releases stay out,** and so does an `.rpm` that is not signed with the key, which `indexes.sh` names as it leaves it out.

Should a release's files ever be replaced after it was published, the cache would keep serving the old ones, which fail their checksums: purge their addresses from Cloudflare's cache (Caching → Configuration → Purge Cache, by URL).

## Signing

One OpenPGP key signs everything a package manager checks:

- **apt** checks the index: `InRelease` and `Release.gpg` are signed, and name the hash of every `Packages` file, which names the hash of every `.deb`. A `.deb` is not signed itself.
- **dnf and zypper** check the index, `repomd.xml` with `repomd.xml.asc` beside it, and each `.rpm` too, which a release signs as it builds it (`../packaging/sign-rpm.sh`).

## What a release does

`release.yml` signs the `.rpm` in the build (`build-linux.yml`), and once the GitHub Release is published runs `publish-linux-repository.yml`, which can also be run by hand:

1. It downloads the packages of every published release.
2. `indexes.sh` builds and signs the index files from them, with apt-ftparchive and createrepo_c.
3. `publish.sh` puts the latest release's packages in the bucket, then the index files, and takes the release before's packages out.

A package manager may be reading while that happens, so `publish.sh` goes in an order that never leaves a file naming one that is not there yet: packages first, then the index files that are named by their own hashes (apt's `by-hash` copies, and everything under `repodata` but `repomd.xml`), and last the few files that name those. The release before's hash-named index files stay in the bucket one release more, for a client that had read the files naming them a moment earlier. What the bucket holds is listed in `manifest.json` there, which the Worker does not serve; the next run reads it to know what to take out. A run that stops halfway can simply be run again: nothing is taken out before everything new is in, and the manifest lists what a run is about to put there before it puts it.

## Setup

Once, with the Cloudflare account that has `nativewarden.app`:

- Make the key:

  ```sh
  gpg --quick-generate-key 'NativeWarden packages <hronro@gmail.com>' rsa4096 sign never
  gpg --armor --export-secret-keys <fingerprint> > packages-gpg-private.asc
  ```

  RSA, as every apt, rpm, and zypper verifies it, and without an expiry, as apt stops trusting a repository whose key has expired and users' copies are not refreshed. Keep the key and gpg's revocation certificate (`~/.gnupg/openpgp-revocs.d/<fingerprint>.rev`) somewhere safe. Put the fingerprint in [installing](../README.md#installing), for users to check what dnf and zypper show them.
- Make the bucket, with R2 enabled on the account: `npx wrangler r2 bucket create nativewarden-repo`. `wrangler.toml` binds it to the Worker as `REPO`.
- Deploy the Worker, which changes only with `worker.js`, so a release does not deploy it: `npx wrangler deploy --config linux/repo/wrangler.toml`.
- In the repository's settings, add the Actions secrets `PACKAGES_GPG_KEY`, the whole of `packages-gpg-private.asc` with its `BEGIN` and `END` lines; `PACKAGES_GPG_PASSPHRASE`, its passphrase; `CLOUDFLARE_API_TOKEN`, an API token with the permission to edit R2 storage (**Workers R2 Storage: Edit**); and `CLOUDFLARE_ACCOUNT_ID`, that account's ID. Without them a release leaves the `.rpm` unsigned and publishes nothing here.

The next release then fills the repositories. A release made before the key was there has an unsigned `.rpm`, which stays out of the rpm repository; its `.deb` is in apt's all the same.

## The AUR

Arch Linux gets the app from the AUR, as two packages, each a `PKGBUILD` that every release has:

- **`nativewarden`** builds the app and `nw` from the release's source on the user's computer (`../packaging/PKGBUILD.in`, with the version and the checksum of the tag's source archive filled in).
- **`nativewarden-bin`** installs them as the release built them, from the release's archive for the machine, with the archive's own `install.sh` (`../packaging/PKGBUILD-bin.in`, with the checksums of both architectures' archives filled in). It provides `nativewarden` and conflicts with it, so the two replace each other. The programs are built on Ubuntu 24.04 and ask for nothing newer than it has, which Arch Linux always exceeds.

There is nothing to host for either: the AUR keeps each `PKGBUILD` and its `.SRCINFO`, and what they download is on GitHub.

Once a release is published, `publish-aur.yml`, which can also be run by hand with a release's tag, downloads the release's two `PKGBUILD`s, has `aur.sh write` make the `.SRCINFO` of each with Arch Linux's `makepkg` in a container, and has `aur.sh push` commit each to its repository in the AUR. A push of files the AUR already has does nothing, and a version older than the AUR's is refused.

To set it up, once:

- Make an [AUR account](https://aur.archlinux.org/register), and a key for it: `ssh-keygen -t ed25519 -C 'NativeWarden AUR publishing' -N '' -f aur-nativewarden`. Put `aur-nativewarden.pub` in the account's settings, under SSH Public Key.
- In the repository's settings, add the Actions secret `AUR_SSH_KEY`, the whole of `aur-nativewarden` with its `BEGIN` and `END` lines. Without it a release publishes nothing to the AUR.

The first push of each makes the package, owned by that account, if nobody has the name yet; on 2026-12-25 the AUR had neither name. The commits there are by the name and address at the top of `aur.sh`, which the `PKGBUILD`s also name as their maintainer.

## Tests

- `node --test linux/repo/worker.test.mjs` tests the Worker's routing with stand-ins for the bucket, the cache, and GitHub.
- `linux/repo/test/try.sh` tries all of it end to end on one machine, with stand-in packages and a throwaway key: `indexes.sh` and `publish.sh` as a release runs them, the Worker as Cloudflare runs it (`wrangler dev`, on local storage), a stand-in for GitHub Releases, and the package managers of Ubuntu 24.04, Debian 13, Fedora, and openSUSE Tumbleweed, each in a container. Over three releases they add the repository, install, upgrade, and go back to older versions, from the bucket, from GitHub through the Worker, and from its cache. It wants a container engine (`DOCKER=podman` for podman), Node, python3, curl, and jq.

- `linux/repo/test/aur.sh` tries the two AUR packages: each `PKGBUILD` as a release fills it in, its `.SRCINFO` written by `makepkg` in an Arch Linux container, `nativewarden-bin` built there from an archive that the packaging script made with stand-ins for the programs, and the pushes to repositories on this machine in the AUR's place: the first, the same files again, a newer version, and an older one. `nativewarden`, which compiles the app, is not built. It wants a container engine, git, and strip.

CI runs all three on every pull request, push, and release (`checks.yml`). None reaches Cloudflare or the AUR: the deployed Worker, the real bucket, the real key, and the AUR's repository are first used by a release.

To look at the Worker by hand, on local storage:

```sh
npx wrangler dev --config linux/repo/wrangler.toml --persist-to /tmp/r2 --port 8787
R2_STORAGE='--local --persist-to /tmp/r2' linux/repo/publish.sh <tree> <assets>     # with the Worker stopped
```

## Files

| | |
|---|---|
| `worker.js` | The Worker. |
| `wrangler.toml` | Its configuration: the address and the bucket. |
| `indexes.sh` | Builds and signs the index files. |
| `publish.sh` | Puts them, and the latest release's packages, in the bucket. |
| `aur.sh` | Writes an AUR package's files, and pushes them to the AUR. |
| `worker.test.mjs` | The Worker's tests. |
| `test/` | The end-to-end test: `try.sh`, with the stand-in packages (`packages.sh`), the stand-in for GitHub Releases (`github.py`), and what each package manager is told to do (`client.sh`). And the AUR packages' test, `aur.sh`. |
