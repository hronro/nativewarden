# Development

## Building and testing

```sh
cd core
cargo build        # builds all Rust crates, including the CLI at target/debug/nw
cargo test         # offline tests (no server needed); also fails if nativewarden.h is stale
```

`rust-toolchain.toml` pins the Rust version, so a new Rust release, which can bring new Clippy lints, is used only when that version is raised. rustup installs the pinned version the first time `cargo` runs in the repository. It keeps compilation targets separately for each version, so add the ones you need from inside the repository: for example, `rustup target add x86_64-apple-darwin` on an Apple silicon Mac, to build the universal Release app.

The Linux app is a crate of the same workspace, left out of the two commands above so that they do not need GTK. Building it takes the development files of GTK 4.14 and libadwaita 1.5 or later (see [the Linux app](../linux/README.md)), and its tests drive the real window on a display that nothing shows:

```sh
cargo run -p nw-linux                   # the app; its executable is target/debug/nativewarden
cargo test -p nw-linux                  # its offline tests; needs gtk4-broadwayd, which comes with GTK 4, and dbus-daemon
linux/packaging/package.sh out         # the archive, and a .deb and an .rpm where dpkg-deb and rpmbuild are installed
cargo clippy --workspace --all-targets -- -D warnings      # everything, the Linux app included
```

Set `NW_RENDER_DIR` to save a picture of each screen the window tests visit. The tests that type into a real compositor and X server, and read a copied secret back from their clipboards, are skipped unless `sway`, `wev`, `wl-paste`, `Xvfb`, `xev`, `openbox`, and `xclip` are installed; see [testing the Linux app](../linux/README.md#testing). With `-- --ignored` and the test server below, `cargo test -p nw-linux` runs the app's tests against the server instead. A warning from GTK or libadwaita fails the test it came from.

The macOS app includes its own tests, which drive the real AppKit window off-screen:

```sh
xcodebuild test -project macos/NativeWarden.xcodeproj -scheme NativeWarden -destination 'platform=macOS'
macos/live-tests.sh     # same tests plus full integration tests against the Docker test server
```

Set `NW_RENDER_DIR` when running `live-tests.sh` to save screenshots of every visited screen. The offline macOS tests require no server yet still cover the item list, detail view, and editor by seeding disk with one of Bitwarden's test vaults and unlocking it locally.

The Rust test suite also compiles and runs small C and C++ test harnesses (`core/crates/nw-ffi/tests/c`) against the committed `nativewarden.h` with warnings treated as errors, linked against the static library. This uses the platform C compiler (already required to build the core); the C++ test is skipped locally if no C++ compiler is installed.

Full end-to-end tests are marked `#[ignore]` and run against a throwaway Vaultwarden Docker container:

```sh
cd core
eval "$(./test-server.sh start)"      # exports NW_TEST_SERVER and NW_TEST_MAIL_PORT
cargo test -- --ignored
./test-server.sh stop
```

The test container forwards outgoing email to `NW_TEST_MAIL_PORT` on the host, where the test suite runs a local SMTP listener to test email-based two-step login.

If Bitwarden's official `bw` CLI is installed, two integration tests cross-check interoperability against it (using an isolated temporary data directory so your personal `bw` profile is untouched). They skip automatically when `bw` is absent.

GitHub Actions has seven top-level workflows plus five reusable build workflows (macOS app, Windows app, Linux app, Linux `nw` CLI, and browser extension):

- **Pull request checks (`check-pull-request.yml`):** Runs `rustfmt`, `clippy`, and offline Rust tests on Linux, macOS, and Windows; server-backed integration tests on Linux; offline macOS app tests; and x64 Windows app build + offline tests. The Linux app is part of the Rust workspace, so its lints and its offline and server-backed window tests run with the Rust ones on Linux, against the GTK 4 and libadwaita that the runner's Ubuntu release ships. Its tests bring their own display and session bus, and type into a compositor and an X server that draw nowhere, so the job installs those: `gtk4-broadwayd`, `dbus-daemon`, `sway` with `wev`, and `Xvfb` with `xev` and `openbox`. The oldest versions the app supports are those of Ubuntu 24.04, which the bindings enforce when compiling; a newer runner does not run the tests on them. The Linux package repositories are tested as well: their Worker's routing, and then all of it end to end, with stand-in packages installed by apt, dnf, and zypper in containers, and the two AUR packages' files written, `nativewarden-bin` built by `makepkg`, and both pushed to repositories in the AUR's place; see [the package repositories](../linux/repo/README.md#tests).
- **CLA check (`contributor-agreement.yml`):** Verifies that external pull request authors checked the [Contributor License Agreement](../CLA.md) box in the PR description (the maintainer's own PRs are exempt; see [CONTRIBUTING.md](../CONTRIBUTING.md#contributing)).
- **Push to `master` (`build-on-push.yml`):** Runs all checks and builds distributable artifacts: a release universal macOS `.dmg` (ad-hoc signed, uploaded as `nativewarden-macos`), Windows x64 and ARM64 zips/installers/MSIX packages verified on matching native runners (`nativewarden-windows-x64`, `nativewarden-windows-arm64`), the Linux app with `nw` beside it as an archive, a `.deb`, and an `.rpm`, built on Ubuntu 24.04 and tried there by installing the `.deb` and having the app answer `nw` (`nativewarden-linux-x86_64`, `nativewarden-linux-aarch64`, and the two `PKGBUILD`s as `nativewarden-pkgbuild`), standalone `nw` binaries for macOS (`nw-macos`), Windows (`nw-windows-x64`, `nw-windows-arm64`), and Linux (`nw-linux-x86_64`, `nw-linux-aarch64`), and Chromium/Firefox browser extension zips (`browser-extension`, verified with `browser/check.ts`). Triggering this workflow manually via `workflow_dispatch` performs a full dry-run release build from scratch—including macOS Developer ID signing and notarization—without publishing anything.
- **Release (`release.yml`):** Triggered by pushing a three-part version tag like `v1.2.0` (pre-release suffixes are ignored). Runs all checks, builds clean release artifacts from source, signs and notarizes the macOS app, verifies SHA-256 digests of every artifact against build job outputs, and creates a GitHub Release with the macOS `.dmg`, Windows zips and installers, the Linux app's archives, `.deb`s, and `.rpm`s, its two `PKGBUILD`s, one with the checksum of the tag's source archive filled in and `PKGBUILD-bin` with those of the release's archives, standalone `nw` archives, and browser extension zips. Once published, separate jobs submit the store-packaged browser extension zips to the Chrome Web Store and Firefox Add-ons (see [publishing to browser stores](../browser/README.md#publishing-to-browser-stores)), put the Linux packages in the package repositories, and push the two `PKGBUILD`s to the AUR, as below. The tag must match the version in `core/Cargo.toml`. Microsoft Store MSIX packages are retained as workflow artifacts rather than published on GitHub Releases, and are built with store identity only when `STORE_PACKAGE_NAME`, `STORE_PUBLISHER`, and `STORE_PUBLISHER_DISPLAY_NAME` (from Partner Center's "Product identity" page) are configured as repository secrets.
- **Linux package repositories (`publish-linux-repository.yml`):** Called by a release once it is published, and run by hand to publish again what GitHub Releases has. Downloads the packages of every published release, builds and signs the index files of the apt and rpm repositories, and puts them with the latest release's packages in the Cloudflare R2 bucket that `repo.nativewarden.app` is served from; see [the package repositories](../linux/repo/README.md). It needs four repository secrets: `PACKAGES_GPG_KEY` and `PACKAGES_GPG_PASSPHRASE`, the repositories' OpenPGP key, with which a release also signs each `.rpm` as it is built, and `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. Without them a release leaves the `.rpm` unsigned and publishes nothing to the repositories.
- **AUR (`publish-aur.yml`):** Called by a release once it is published, and run by hand with a release's tag. Takes the release's two `PKGBUILD`s, has Arch Linux's `makepkg` write the `.SRCINFO` of each in a container, and pushes them to the AUR as the packages `nativewarden`, which builds from source, and `nativewarden-bin`, which installs the release's archive; see [the AUR](../linux/repo/README.md#the-aur). It needs the repository secret `AUR_SSH_KEY`, the SSH key of the AUR account that maintains the package, and publishes nothing without it.
- **Security advisories (`advisories.yml`):** Runs `cargo audit` against the RustSec advisory database whenever `core/Cargo.lock` changes and every Monday morning UTC. Failures alert maintainers without blocking builds or releases.

Every job that builds Rust uses the version pinned in `rust-toolchain.toml`, the same as local builds.

Signed macOS builds isolate signing secrets from third-party build scripts: the Rust core (where Cargo downloads dependencies and executes build scripts and proc macros) is compiled first, before the signing certificate or notary API key is loaded onto the runner. Only after core compilation completes are secrets imported into a temporary keychain, and Xcode builds with `NW_CORE_PREBUILT=YES` so Cargo never runs while signing credentials are present. The Linux packages' key is kept apart the same way: it is given to the step that signs the `.rpm`, after the build, and to the step that signs the repositories' index files, and to no step that runs Cargo or Wrangler; the AUR's key is given to the step that pushes there. Secrets are never passed to push builds. Release publishing verifies every artifact's SHA-256 against the upstream build job output, third-party GitHub Actions are pinned to commit SHAs (GitHub's own `actions/*` use major version tags), and external test tools are pinned to exact versions.

macOS signing and notarization require six repository secrets: `APPLE_TEAM_ID`, `DEVELOPER_ID_CERTIFICATE_P12` (base64-encoded `.p12`), `DEVELOPER_ID_CERTIFICATE_PASSWORD`, and App Store Connect API credentials (`APPLE_API_KEY`, `APPLE_API_KEY_ID`, and `APPLE_API_ISSUER_ID`).

To create a test account with sample vault items on the local test server for manual CLI testing, run `cargo run -p nw-testkit --example seed`.

Offline tests include Bitwarden's official cryptographic test vectors (`core/crates/nw-core/tests/vectors/bitwarden`). Additional cross-check tests run `nw-crypto` directly against Bitwarden's `bitwarden-crypto` crate in both directions; because building the reference binary downloads dependencies and takes a few minutes, it is marked `#[ignore]`:

```sh
cargo test -p nw-crypto -- --ignored
```

After modifying the C ABI in `nw-ffi`, regenerate and commit `core/include/nativewarden.h`:

```sh
NW_UPDATE_HEADER=1 cargo test -p nw-ffi
```

On Windows, building for ARM64 requires Clang in addition to MSVC ("C++ Clang tools for Windows" in the Visual Studio Installer) because one cryptography dependency uses Clang to assemble ARM64 code. Always invoke `cargo` from inside `core/` (or a subdirectory) so `core/.cargo/config.toml` applies—otherwise the static library references an import library that non-Cargo linkers cannot resolve.

## Test coverage

- **Vaultwarden:** Full automated test suite runs on macOS, Linux, and Windows. The Linux app's window tests run against it on Linux: logging in through the form, two-step login with an authenticator app and with an emailed code, syncing, locking and unlocking, creating, changing, trashing, restoring, and deleting an item and showing its earlier password, folders, attachments added by dropping a file, shown, saved, and removed, a text Send and a file Send whose links are then opened the way their recipient would, an organization's item with its collection, a login's passkey shown and removed, a login typed in a browser saved and then updated, and a website's icon shown once the server has answered for it.
- **Bitwarden test vectors:** Automated offline tests verify decryption against Bitwarden's official test vectors.
- **Wiping freed memory:** The allocator that overwrites memory as it is freed has tests of its own that run on every system. That nothing of an item is left in a program's memory once the vault locks is checked on Linux only, by a test that unlocks a vault, looks at an item, locks, and searches the program's own memory for the item's name, username, password, notes, and website; without the allocator the same test finds them. On macOS and Windows the allocator is the same code, and no test looks at memory there. Memory the toolkits hold for their text controls is not wiped on any system.
- **Cryptography verification:** Tested three ways—against independent Python/OpenSSL reference values, bidirectionally against Bitwarden's official `bitwarden-crypto` crate, and with negative/tampering tests (altered, truncated, and relabeled ciphertexts).
- **Newer (v2) encryption:** Because NativeWarden only reads v2 encryption, tests verify decryption of everything produced by Bitwarden's implementation across all key-wrapping and sealed-item variants, while our test-only writer produces mutated edge cases verified against Bitwarden's implementation so neither accepts invalid inputs the other rejects.
- **Official `bw` CLI interoperability:** Automated tests cross-check writes in both directions—`bw` reads items created/edited by NativeWarden, and NativeWarden reads, downloads attachments from, and edits items created by `bw` (including per-item keys).
- **Passkeys:** Signing is checked against OpenSSL (a key and a signature it made) and the RFC 6979 known answer. Against Vaultwarden, automated tests create passkeys, sign in with them, and check each signature the way a website does, with RustCrypto's `p256`. There, `bw` reads a passkey NativeWarden created (the same fields and encodings, and the private half of the key the website was given), and NativeWarden signs in with one `bw` stored. Against Bitwarden's hosted service, they were checked with a test account: creating passkeys in a new login and in one that had none, signing in with them as AutoFill and as the browser extension ask, a passkey that counts its signatures, and removing one. The macOS app's tests check each signature with CryptoKit, and drive the AutoFill extension's passkey screens against the app with the system's part replaced by a stand-in. On Windows, the live UI tests show a login's passkey and remove it in the editor, and the browser extension's test in headless Edge has a page create a passkey into a login chosen in the popup, sign in with it and check the signature, and be refused a second one the vault already holds.
- **Bitwarden hosted service:** Manually verified with a dedicated test account across login, sync, reading, creating, editing, trashing, restoring, deleting, all item types, Sends (create, edit, password, delete, opened via `bw`), and bidirectional `bw` compatibility, in both the CLI and desktop apps. (Not automated because the hosted service does not allow automated account signup.)
- **The Linux app:** Its window tests drive the real GTK window against the real core on a display that nothing shows: offline with one of Bitwarden's test vaults, and against Vaultwarden as described above. Both sets pass on GTK 4.24 with libadwaita 1.10 and, in a container, on Ubuntu 24.04 with GTK 4.14 and libadwaita 1.5, the oldest versions it supports. The desktop's services are stand-ins in these tests: the system tray, the notification service, the screenshot portal, and the login manager are played by the tests on a session bus of their own, so what the real ones do on each desktop is unverified. OpenSSH's own `ssh-add` and `ssh-keygen` are run against the app's SSH agent. Auto-Type is tested on a stand-in for the desktop, and its display-server code by typing into `sway` and into an X server with and without `openbox`, all drawing nowhere, in the Ubuntu container, where a copied secret and its mark are also read back from sway's clipboard with `wl-paste` and from the X server's with `xclip`. The packages were made in that container too: the `.deb` was installed there and the app started from it and answered `nw`, the archive's script installed from the archive, and the `.rpm` was inspected there and installed on Fedora and openSUSE as described below; the `PKGBUILD` built a package with `makepkg` on Arch Linux, from a copy of the source tree in place of a release's archive. Nothing was built for aarch64, and the workflows that build, test, and release the Linux app have not run yet. The app has not been run against Bitwarden's hosted service; it has no server communication of its own, and the core's is verified there as described above. It was tried by hand in December 2026, in virtual machines, from the packages a release would have and against Vaultwarden: on Fedora 44 with KDE Plasma 6.7 on Wayland (the `.rpm`, installed with `dnf`), on openSUSE Tumbleweed with GNOME 50 on Wayland (the `.rpm`, with `zypper`), on Debian 13 with Xfce on X11 (the `.deb`, with `apt`), and on Arch Linux with sway 1.12, niri 26.04, and Hyprland 0.57 (the archive). Looked at there, each on the desktops it applies to: installing and removing the package, the app in the desktop's menu, whose title bar is drawn, logging in and unlocking by typing, the tray icon with its menu and closing to it, quitting on close where there is no tray, opening at login on GNOME, the notifications for a verification code and for saving a typed login with their buttons on KDE and GNOME and the code's on sway with `mako`, the bar in the window on Xfce where no notification service ran, the app's icons under KDE's and Xfce's icon themes, a copied secret's mark as another program reads it and Klipper leaving the secret out of its history, the clipboard cleared after the set time, the vault locking with the session, an authenticator key read through KDE's and GNOME's screenshot portals and from a copied picture, the app saying so where there is no portal, and Auto-Type typing a password with characters outside ASCII into a terminal on sway, niri, Hyprland, and Xfce: started by the key bound in the compositor, by the app's own shortcut and the fields' shortcuts on X11, and from an item's menu. The `.deb` was also offered to Ubuntu 22.04, which refuses it for its older libraries. The browser extension's part was played by a script that spoke its protocol to `nw`; no browser was used. Not tried by hand: the file chooser and dropping a file, the SSH agent's question, the computer going to sleep, two-step login, Sends, high contrast, large text, a screen reader, more than one monitor, and any desktop not named here, among them Cinnamon, MATE, COSMIC, and KDE Plasma on X11.
- **The Linux package repositories:** Tested end to end on every change with stand-in packages and a throwaway key: the index files are built, signed, and put in a bucket as a release does it, the Worker serves them as Cloudflare runs it, and apt on Ubuntu 24.04 and Debian 13, dnf on Fedora 44, and zypper on openSUSE Tumbleweed install, upgrade, and go back a version from it, in containers. A real package was signed with a throwaway key the way a release signs it. The two AUR packages' files are written by Arch Linux's `makepkg` in a container, `nativewarden-bin` is built there from an archive with stand-ins for the programs, and both are pushed to repositories that stand in for the AUR. By hand, once: `nativewarden-bin` was built from a real archive, made on Ubuntu 24.04, and installed in an Arch Linux container with what it depends on, and the app started from it and answered `nw`. The AUR's `nativewarden`, which compiles the app, is not built by a test; its `PKGBUILD` was built by hand once, as said above, from a copy of the source tree. Not tried: the repositories at `repo.nativewarden.app` and the AUR themselves. The deployed Worker, its bucket, the real key, a release's own packages through them, and a push to the AUR are first used by the first release that has them, and GitHub's refusals, which the Worker asks again after, are only met by stand-ins.
- **[nodewarden](https://github.com/shuaiplus/nodewarden):** Manually verified with a test account on Cloudflare Workers—`nw` login, sync, CRUD for all item types, attachments, and Sends; Windows app login, sync, lock, and unlock; and the full Edge browser extension test suite. Its SSH key items carry fingerprints under both field names used by Bitwarden clients, which `nw` reads cleanly. Note that permanently deleting a non-trashed item on nodewarden moves it to trash first (requiring a second `nw rm --permanent --trash` call), though `nw rm --permanent` reports success on the first call.

## The version

There is a single source of truth for the version number: `[workspace.package].version` in `core/Cargo.toml`. The Rust core, `nw`, the macOS and Windows apps, installers, Store packages, browser extension, and GitHub Releases all read from that line. To cut a new release, update that line, rename `## [Unreleased]` in `CHANGELOG.md` to the new version and date (see [Changelog](../AGENTS.md#changelog)), and tag the commit `vX.Y.Z`.

`core/version.sh` (Unix) and `windows/version.ps1` (Windows) parse and validate that version for scripts. `macos/write-version.sh` and `windows/write-version.ps1` inject it into Xcode and Windows resource files before building. Desktop apps query the core for their displayed version, and tests on each platform assert that built artifacts match the core version.

Versions are strictly three integers (`MAJOR.MINOR.PATCH`, e.g., `1.2.0`) with no pre-release suffixes. Unreleased work stays at its current version without tags, and `core/version.sh` rejects any non-numeric or malformed value. Platform-specific representations:

- **macOS app bundle and Windows executable:** Exact `MAJOR.MINOR.PATCH`.
- **Windows MSIX package:** Four parts (`MAJOR.MINOR.PATCH.0`). The Microsoft Store reserves the fourth field and rejects packages whose fourth component is non-zero or whose major version is `0`.
- **Browser extension:** Read by `browser/build.ts` from `core/Cargo.toml`. Because Chromium rejects an all-zero `version`, `0.0.0` is emitted as `0.0.0.1` with `version_name` set to `0.0.0`.

Wire-protocol version numbers (agent IPC `PROTOCOL` and browser native messaging `SPOKEN`) are completely separate from the app version and increment only on incompatible protocol changes.

## Updates

The desktop apps from GitHub Releases update themselves; copies from the Mac App Store or Microsoft Store leave that to their store. Each release publishes two signed update lists beside its other files, and the apps read them from `https://github.com/hronro/nativewarden/releases/latest/download/`:

- **`appcast.xml`**, for the macOS app's [Sparkle](https://sparkle-project.org). It is written and signed by Sparkle's own `generate_appcast`, which signs both the disk image and the list itself (the app sets `SURequireSignedFeed`, so it refuses an unsigned list), with the release notes embedded.
- **`update.json`**, for the Windows app. `.github/scripts/update-list.mjs` writes it: a manifest with the version, release page, notes, and each installer's address, size, and SHA-256, and an Ed25519 signature over the manifest's exact bytes. The core's `nw_core::update::read_update_list` verifies it with the key built into the app and parses it, and the Windows app does the rest (see [the Windows app](../windows/README.md)).

The release notes in both lists, and on the GitHub release, are the version's section of `CHANGELOG.md`.

Both lists are signed with one Ed25519 key. Its public half is built into both apps, as `NW_UPDATE_PUBLIC_KEY` in `macos/Signing.xcconfig` and `PublicKey` in `windows/NativeWarden/Updater.cpp`; its private half is only in the `UPDATE_SIGNING_KEY` repository secret. To make the key once:

1. Download Sparkle's release archive (`Sparkle-<version>.tar.xz`) from <https://github.com/sparkle-project/Sparkle/releases> and run its `bin/generate_keys`. It stores the private key in your login keychain and prints the public key.
2. Run `bin/generate_keys -x sparkle-private-key.txt` to export the private key: a base64 32-byte seed on one line. Keep a copy somewhere safe and offline; losing it means no installed copy can ever be updated again, because every copy trusts only this key.
3. Set the secret with `gh secret set UPDATE_SIGNING_KEY < sparkle-private-key.txt`, then delete the exported file.
4. Put the public key in `macos/Signing.xcconfig` and `windows/NativeWarden/Updater.cpp`.

`.github/workflows/build-update-lists.yml` makes both lists in the release workflow, from that run's own disk image and installers, and refuses to sign unless the secret's public key matches both apps. Build on push makes the same lists with a throwaway key on every push, to try making them.

The macOS build number (`CFBundleVersion`) is the version itself, because Sparkle compares build numbers to tell which version is newer.

For tests, `core/crates/nw-core/tests/vectors/update/update.json` is a list for version 9.8.7 signed with a test key, whose public half (`GX9rI+FshTLGq8g4+s1ep4m+DHaykgM0A5v6iz02jWE=`) only the core's tests and the Windows stand-in build accept. `windows/tests/Update.ps1` runs the Windows updater against it with a local server.

## The icon

All app icons are generated from a single source artwork file, `icons/source.svg`. Edit only `source.svg` by hand, then run `icons/generate.py` and commit the updated generated files so building an app requires no extra tools:

```sh
python3 icons/generate.py     # requires rsvg-convert (from librsvg)
```

Each platform uses the exact same artwork with platform-appropriate framing:

- **macOS:** Scales the rounded tile to 824×824 on a 1024×1024 canvas to match macOS Dock icon optical margins, output as `icons/macos/Assets.xcassets` and referenced directly by Xcode.
- **Windows:** Full-bleed framing so icons remain crisp down to 16×16 pixels. Outputs `icons/windows/NativeWarden.ico` (embedded in the executable for Explorer, window title bar, and system tray) plus MSIX package logos under `icons/windows/package/`.
- **Linux:** Renders standard Freedesktop hicolor sizes plus the scalable SVG under `icons/linux/hicolor/` using the `app.nativewarden` ID (ready for the future Linux app).
- **Browser extension:** Full-bleed toolbar icons plus a 96/128-framed 128×128 store icon under `icons/browser/`, packaged by `browser/build.ts`.

Icons are not verified automatically in CI because different versions of `librsvg` can produce slightly different pixel rounding.
