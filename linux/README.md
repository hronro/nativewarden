# The Linux app

The Linux app is written in Rust with GTK 4 and libadwaita, on the same core as the other apps. It follows GNOME's interface guidelines, and on desktops that draw title bars themselves it lets them, as described under [the title bar](#the-title-bar).

To run it from the source tree, you need a Rust toolchain and the development files of GTK 4.14 or later and libadwaita 1.5 or later: `libgtk-4-dev` and `libadwaita-1-dev` on Debian and Ubuntu (24.04 or later), `gtk4-devel` and `libadwaita-devel` on Fedora, `gtk4` and `libadwaita` on Arch. They bring GLib's `glib-compile-resources` along, which the build runs to put the app's icons into the program.

```sh
cd core
cargo run -p nw-linux           # the app's executable is called nativewarden
```

## Installing

The app comes as a package for x86_64 and aarch64, with `nw` beside it. It needs GTK 4.14 and libadwaita 1.5 or later, and nothing is bundled: the package names the libraries the programs were linked to. NativeWarden's own package repositories are at `repo.nativewarden.app`, and Arch Linux has it in the AUR; once one is added, your system's package manager installs the app and updates it with everything else.

- **Debian 13 and Ubuntu 24.04, or later:**

  ```sh
  curl -fsSL https://repo.nativewarden.app/nativewarden.gpg | sudo tee /usr/share/keyrings/nativewarden.gpg > /dev/null
  echo "deb [signed-by=/usr/share/keyrings/nativewarden.gpg] https://repo.nativewarden.app/apt stable main" | sudo tee /etc/apt/sources.list.d/nativewarden.list
  sudo apt update
  sudo apt install nativewarden
  ```

- **Fedora:**

  ```sh
  sudo dnf config-manager addrepo --from-repofile=https://repo.nativewarden.app/rpm/nativewarden.repo
  sudo dnf install nativewarden
  ```

- **openSUSE Tumbleweed:**

  ```sh
  sudo zypper addrepo https://repo.nativewarden.app/rpm/nativewarden.repo
  sudo zypper refresh
  sudo zypper install nativewarden
  ```

- **Arch Linux:** the AUR has it as two packages; install either with an AUR helper, which also finds its updates. [`nativewarden-bin`](https://aur.archlinux.org/packages/nativewarden-bin) installs the app and `nw` as the release built them, and [`nativewarden`](https://aur.archlinux.org/packages/nativewarden) builds them from the release's source on your computer, which takes a while and installs a Rust toolchain to build with. By hand:

  ```sh
  git clone https://aur.archlinux.org/nativewarden-bin.git
  cd nativewarden-bin
  makepkg -si
  ```

- **Anywhere else, or without a repository:** each release also has the `.deb`, the `.rpm`, and the two `PKGBUILD`s as files, and an archive (`nativewarden-<version>-linux-<arch>.tar.gz`) with an `install.sh` that installs into `~/.local` or the prefix you give it. Nothing tells you of a newer release then. From the source tree, `linux/install.sh` builds the app and `nw` first and installs the same way; `linux/install.sh --uninstall` removes them again.

The index files of both repositories are signed, and so is each `.rpm`; dnf and zypper ask once whether to trust the key. The packages are built on Ubuntu 24.04. How the repositories are made and served, and how a release reaches the AUR, is in [the package repositories](repo/README.md).

`nw` is installed beside the app because that is how each finds the other: the app registers `nw` with your browsers for the extension, and `nw` brings the app forward, or starts it, when the extension asks for it. `nw` only does that for an installed app, which it knows by the desktop entry under the same prefix, so nothing is launched from a build tree.

Features:

- **Login:** Supports Bitwarden's hosted service and self-hosted servers, two-step login (authenticator app, email code, or YubiKey), and emailed new-device verification codes. A plain HTTP server address needs a switch turned on before it is used.
- **Unlock, lock, and log out:** Unlocks with the master password, and locks after the idle time you set, when the computer goes to sleep, or when the session is locked. The app has the login manager hold sleep until the vault has locked, so its keys are gone from memory before the computer suspends or writes memory to disk to hibernate. Logging out asks first.
- **Three panes that fold:** Places in a sidebar (All Items, Favorites, item types, folders, organization collections, Sends, and Trash, each with its count), the items of the chosen place with search as you type, and the selected item beside them. Each item has its website's icon, where your server has one and you have not turned that off, or a symbol for its kind, in the same rounded square. A narrower window shows two panes, and a narrow one shows one at a time with a back button, starting at the list. Under the sidebar a line says what the app is doing, what went wrong, or when the vault was last synced; while the sidebar is folded away, the line is under the list.
- **Item details:** Fields in groups, with buttons to copy a value, show a hidden one, or open a website. Secrets show as dots until you ask, and a secret that is shown has its digits and its punctuation in other colors than its letters, so that a zero is not taken for an O. Verification codes are live, with a ring and the seconds they are still good for. Escape lets go of the item.
- **Master password reprompt:** An item that asks for the master password again does so before anything of it is shown, copied, edited, trashed, or deleted.
- **Creating and editing items:** Logins, cards, identities, secure notes, and SSH keys, with notes, folders, favorites, custom fields, and per-website match rules. Passwords and SSH keys can be generated in place, and an SSH key you already have can be pasted. Closing an editor with changes asks first.
- **Scanning an authenticator key:** When a website shows the key for two-step login only as a QR code, the camera button beside a login's Authenticator Key field reads it. **Select the QR Code on Screen** asks the desktop for a screenshot through its screenshot portal, with NativeWarden's window out of the picture, and where the desktop lets you, you select the area. **Use the Copied Picture** reads a picture of the code that you copied, for desktops whose own screenshot tool does it better. The core finds the code in the picture; the screenshot is removed once it has been read.
- **Password generator:** `Ctrl+G`, or **Password Generator** in the menu, makes passwords with the options you set there: how long, which kinds of character, and whether to leave out the ones that look alike. The same options are beside the button that generates a password in a login's editor, behind the gear, where changing them changes the next password generated. The generator works while the vault is locked as well; its options wait for the vault.
- **Folders, attachments, and the trash:** Create, rename, and delete folders; attach files by choosing them or by dropping them on the item, save them, and remove them; move items to the trash, restore them, or delete them for good.
- **Sends:** Create and edit text and file Sends, copy their links, and delete them. See [Sends](../cli/README.md#sends).
- **SSH agent:** While the app is open, `ssh` and `git` can use the SSH keys in your vault, and the app asks before each use as you have set it to. An SSH key item shows how to point `ssh` at it for one host. See [the SSH agent](../cli/README.md#the-ssh-agent).
- **`nw` and the browser extension:** While the app runs, they use the vault it unlocked, and the app keeps the browsers' registration of `nw` up to date. When the extension asks for a locked vault to be opened, the app asks for the master password in a small window of its own instead of bringing its whole window forward. See [the browser extension](../browser/README.md#the-browser-extension).
- **Verification codes and saving logins from the browser:** After the extension fills a login that has a verification code on a page that does not ask for one yet, and after a website accepts a login you typed that your vault does not have, the app says so in a desktop notification with buttons (**Copy Code**, **Save**, **Never for This Site**, **Edit…**) and in a bar at the top of its window. The code itself is never in the notification. The sites you chose never to be asked about are listed in Preferences. See [the code prompt](../docs/typing.md#verification-code-prompt-after-auto-fill) and [saving typed logins](../docs/typing.md#prompting-to-save-typed-logins).
- **Auto-Type:** Types a login into the window of another app, one field at a time, on X11 and on Wayland compositors that allow it (sway and others built on wlroots, Hyprland, and niri). See [Auto-Type on Linux](../docs/typing.md#on-linux).
- **In the background:** With **Keep Running in the System Tray** on, closing the window leaves the app running with an icon in the tray, so `nw`, the browser extension, and `ssh` keep the vault it unlocked; the icon's menu opens the window, locks the vault, and quits. This needs a desktop with a system tray, which Preferences says if there is none; without one, closing the window quits. **Open at Login** starts the app when you log in, without a window if it is kept in the tray; where no tray turns up within a few seconds, the window opens after all.
- **Clipboard:** A copied secret is marked so that clipboard managers that keep a history, such as KDE's Klipper, leave it out, and is cleared after the time you set unless you have copied something else since. GNOME on Wayland gives an app no way to mark it in full; see [what is missing](../docs/what-is-missing.md).
- **Preferences:** A page for each thing there is to set, as in the other apps: **General** (staying in the tray, opening at login, syncing, website icons, and the title bar), **Security** (locking and the clipboard), **Browser** (the extension, and the sites it never asks about saving), **Auto-Type** where the desktop allows it, **SSH Agent** with the lines that point `ssh` at it, and **Proxy** (none, the system's, or one entered by hand), which is also there before you log in, since that may take a proxy. They are the core's settings, except the title bar and opening at login, which are the app's own.
- **Appearance:** Follows the system's light or dark style, accent color, high contrast, and text size, as libadwaita apps do. Symbols are drawn by the desktop's icon theme, and the app carries a plain copy of each one that themes outside GNOME tend to lack.
- **Keyboard:** `Ctrl+F` searches, `Ctrl+N` starts a new login, `Ctrl+E` edits and `Ctrl+S` saves, `Ctrl+B`, `Ctrl+Shift+C`, and `Ctrl+T` copy the selected login's username, password, and verification code, `Ctrl+G` opens the password generator, `Ctrl+R` or `F5` syncs, `Ctrl+L` locks, `Ctrl+,` opens Preferences, and `Ctrl+Q` quits. Escape lets go of the selected item or closes the editor, once any open menu or dialog has closed.

What works differently here on purpose is under [different by design](#different-by-design). What the macOS and Windows apps have and this one does not have yet, or cannot have on some desktops, is listed in [what is missing](../docs/what-is-missing.md).

## Different by design

Some of what the macOS and Windows apps do is done another way here, or left out, on purpose:

- **The master password is the only way to unlock.** A Linux desktop can check a fingerprint: `fprintd` does it for the login screen, the lock screen, and `sudo`, and the desktop's own prompts can ask for one. Checking is all it does, though. Nothing keeps a key and gives it up only to a fingerprint, as the Secure Enclave does behind Touch ID and Windows Hello does on Windows. An app that unlocked by fingerprint would have to keep the secret that opens the vault where every program running as you can read it, and the fingerprint would be a question asked before reading it, not what protects it. There is no face unlock that desktops share at all. So the app does not offer either.
- **Updating is the package manager's.** The app does not look for new versions or replace itself: a package belongs to the system's package manager, which is what updates everything else on the computer. The repositories under [installing](#installing) are where it looks.
- **The browser's prompts are notifications.** After the extension fills a login that has a verification code, and after a website accepts a login you typed, the other apps float a panel beside the web page. A Wayland app is not told where a web page is and may not place a window beside it, so here the offer is a notification with buttons, and a bar in the app's window.
- **A locked vault is unlocked for the browser in a small window** of the app's own, which the compositor places, not in a panel over the browser.
- **A QR code on the screen is read from a screenshot the desktop takes.** Only the desktop may look at the screen on Wayland, so the app asks its screenshot portal, and whether you select an area or the whole screen is taken is the desktop's choice. There is no crosshair of the app's own.
- **Auto-Type's fields are in a window that takes the keyboard and hands it back,** not in a panel that never takes it; see [Auto-Type on Linux](../docs/typing.md#on-linux).

## The title bar

A libadwaita app draws its own title bar, a header bar with the window's buttons in it, which is what GNOME expects. KDE Plasma, most tiling window managers, and every X11 window manager decorate windows themselves, or deliberately not at all, and an app that brings its own title bar looks out of place there.

**Preferences → Window → Title Bar** chooses between the two:

- **Automatic** (the default) uses the window manager's title bar where the window manager draws one, and the app's own elsewhere. GTK already works this out for any window that brings no title bar: on X11 the window manager decorates, and on Wayland the compositor says which side it prefers. The app asks GTK by realizing a window it never shows and looking at whether GTK would decorate it.
- **Built-In** always draws the app's header bars with the window's buttons.
- **Window Manager** always leaves the title bar to the window manager. Where there is none to draw it, as on GNOME, GTK draws a plain one above the app's bars.

With the window manager's title bar, the window is a plain GTK window instead of a libadwaita one, and the app's header bars stay as toolbars inside it, without the window's buttons and without repeating the app's name. A window manager that draws no title bars at all, such as niri with `prefer-no-csd` or a tiling one, then shows the toolbars alone. The app's two small windows, for Auto-Type and for unlocking for the browser, keep a bar with nothing in it but the button that closes them, in the corner where a dialog has it: nothing says whether the window manager's title bar has one. Changing the choice replaces the window at once; nothing is lost, because everything a window shows comes from the core.

Dialogs still draw their own header, and libadwaita opens them as windows of their own when the main window is not a libadwaita one.

## How it is built

- **A crate of the core's workspace.** `linux/` is a member of the workspace in `core/`, like the CLI, so it shares the core's dependency versions and its version number. It is left out of a plain `cargo build` or `cargo test`, which therefore do not need GTK; name it with `-p nw-linux`, or use `--workspace`. On other systems the crate is empty.
- **The core through `App`, and nothing behind it.** The app starts the core with `nw_agent::ShellHost`, the same start the C library uses, and from then on talks to `nw_core::App`, the presentation layer the C library wraps for the other apps. That is where master password reprompt and confirmations are enforced. The core behind it hands decrypted items to whoever asks, which the CLI's agent needs and an app must not use, so `linux/clippy.toml` forbids naming `nw_core::Core` or reaching it through the host; the checks fail if the app does. The crate also forbids unsafe code.
- **Everything shown comes from the core.** `shell.rs` holds the latest view and hands each new one to the window, which draws it: which screen, which places and items, which commands are enabled, what is being asked. A command returns at once and its outcome arrives as the next view. The window keeps no copy of what the core decides, which is why it can be thrown away and built again.
- **What the app adds** is the window (`window.rs`, `login.rs`, `unlock.rs`, `vault.rs`, `detail.rs`, `editor.rs`, `settings.rs`, `proxy.rs`, `generator.rs`, `asks.rs`, `offers.rs`) and the two small windows that come up where the person is, to unlock for the browser (`unlock_prompt.rs`) and for Auto-Type (`autotype.rs`); its words (`words.rs`, the one place a translation would cover) and icons (`icons.rs`); and this desktop's mechanisms: the clipboard (`clipboard.rs`), the title bar (`chrome.rs`), the tray icon (`tray.rs`), starting at login (`autostart.rs`), a picture of a QR code (`scan.rs`), its own preferences (`preferences.rs`, kept in `linux-app.ini` in the profile's folder), and hearing from the login manager that you stepped away (`away.rs`). `application.rs` is the one instance per session that holds them together and puts up the notifications.
- **The desktop's services over D-Bus, through GTK's own client.** The tray icon (the StatusNotifierItem and its menu), notifications, the screenshot portal, and the login manager are all spoken to with GIO, so they need no library beyond GTK. Where one of them is missing, the app goes without it and says so where it matters.
- **A copied secret goes on the clipboard without GTK** (`clipboard/`). Clipboard managers know a secret by a type beside its text, `x-kde-passwordManagerHint`, under which they read the word `secret`. GTK only hands out types named like `text/plain`: it names this one and sends nothing when asked for it, on Wayland and on X11 alike. So the app puts a secret on the clipboard itself, on a connection of its own: through the compositor's clipboard protocol on Wayland (`ext-data-control`, or `wlr-data-control` where that is what there is), and as the window that has the clipboard on X11. Where a compositor offers neither protocol, as GNOME's does not, GTK's way is what is left. Everything else that is copied goes through GTK.
- **Icons the app may have to bring** (`data/icons`, `build.rs`). Fifteen of the symbols the app shows, and the pencil that libadwaita draws in a field, come with neither GTK nor libadwaita, and the icon themes of KDE Plasma and Xfce lack them. The app's own drawings of them are compiled into the program under the standard names, where GTK looks after the desktop's theme, so a theme that has an icon draws it and the app's copy shows only otherwise. The app's own icon is compiled in the same way, from the repository's `icons/linux`, so the login form shows it in a program run from wherever it was built, where nothing is installed for the system's icon theme to find.
- **Auto-Type speaks to the display server on a connection of its own** (`typing/`): to a Wayland compositor in its protocols for listing windows and for a virtual keyboard, and to an X server with its test extension. Both clients are written in Rust and need no system library, and neither depends on which display server GTK itself draws on.
- **Text from a vault is never markup.** libadwaita rows read their text as markup unless told otherwise before they are given any, so rows that show a vault's text are all made by `ui::plain_row`.

## Testing

```sh
cd core
cargo test -p nw-linux                  # needs gtk4-broadwayd, which comes with GTK 4, and dbus-daemon
NW_RENDER_DIR=/tmp/shots cargo test -p nw-linux --test ui    # also saves a picture of each screen
```

The window tests (`linux/tests/ui.rs`) drive the real window against the real core, with one of Bitwarden's test accounts on disk that unlocks without a server. GTK needs a display and the main thread, so they are a test program of their own: it starts `gtk4-broadwayd`, a display that nothing shows, and a session bus of its own that knows of no services to start, and runs itself again on them. Where there is no session, as in a container, it also gives the two a folder to find each other in. No window appears on your desktop, nothing of your desktop's reaches the tests, and nothing of theirs reaches your tray, your notifications, or your login manager: those are stand-ins that the tests put on their bus. A warning from GTK or libadwaita fails the test it came from.

- Without `gtk4-broadwayd` or `dbus-daemon` the window tests are skipped with a note. `NW_TEST_REQUIRE_DISPLAY=1` makes that a failure, as CI does. On Debian and Ubuntu they are in `libgtk-4-bin` and `dbus`. A GTK older than 4.20 draws icons with librsvg's loader (`librsvg2-common` there), which every desktop has and a bare container may not; without it the test of the app's icons fails.
- The SSH agent's question is tested with OpenSSH's own `ssh-add` and `ssh-keygen`, and the keyboard layout Auto-Type types on is checked with `xkbcli` where it is installed.
- Auto-Type's display-server code is tested by typing into a compositor and an X server that draw nowhere: `sway` with `wev`, and `Xvfb` with `xev` and `openbox`. A copied secret is read back from the same two the way a clipboard manager reads it, with `wl-paste` and `wl-copy` (wl-clipboard) and with `xclip`. Those four tests are skipped where the programs are missing; `NW_TEST_REQUIRE_DISPLAY_SERVERS=1` makes that a failure, as CI does. The rest of Auto-Type is tested on a stand-in for the desktop.
- `NW_RENDER_DIR=<folder>` saves a picture of the window at each step worth seeing.

The package repositories and the AUR packages have tests of their own, which install from the repositories with apt, dnf, and zypper in containers: see [the package repositories](repo/README.md#tests).
- An argument runs only the tests whose names contain it.
- With `-- --ignored` and `NW_TEST_SERVER` set (see [development](../docs/development.md#building-and-testing)), the tests that need a server run instead: they register accounts on it and log in through the login form, create, change, trash, restore, and delete an item and see its earlier password, create, rename, and delete a folder, show, add by dropping, and remove an attachment, create a text Send and a file Send and open their links, answer a two-step login by authenticator and by emailed code, show an organization's item with its collection, show and remove a passkey, save a login typed in a browser and then update its password, and show a website's icon when the server has answered for it, in the same rounded square as an item without one.

What a test cannot work is the system's file chooser, so choosing a file to attach or a place to save one is not covered; the tests ask the core the way the chooser's answer would. The screenshot portal, the tray, the notification service, and the login manager are stand-ins, so what the real ones do on each desktop is not covered either. That was tried by hand instead, on the desktops listed under [what is missing](../docs/what-is-missing.md#test-coverage).
