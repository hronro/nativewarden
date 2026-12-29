# Changelog

All notable changes to NativeWarden are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and NativeWarden uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- NativeWarden now connects through a proxy, HTTP or SOCKS. By default it follows the one in your system's network settings, along with the addresses you set to skip it; on Linux, it reads the settings of GNOME and KDE. In the new Proxy page of the settings you can enter another one instead, with a user name and password if it needs them, or choose none. The page can be opened before you log in, and a change takes effect without a restart. This covers everything NativeWarden asks of your server, in the apps and in `nw`: logging in, syncing, attachments, website icons, and live updates, which did not go through a proxy at all before. The `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` environment variables still work, and go before the system's proxy. Automatic proxy configuration (PAC) is not supported yet.
- When a proxy is down or refuses to connect, NativeWarden now says that it is the proxy, and not your server, and leads you to the setting for it. A proxy in the system's settings that needs a user name and password has to be entered in NativeWarden, which cannot take them from there.
- **Linux:** The browser extension now works in more browsers without any setup: Opera, Helium, Yandex Browser, Zen, Floorp, Mullvad Browser, LibreWolf, and Waterfox, besides Chrome, Chromium, Edge, Brave, Vivaldi, and Firefox. In Mullvad Browser, allow the extension in private windows, the only kind it has.

### Changed

- **macOS:** The bottom of the sidebar no longer shows your email address, which was usually too long to fit. The lock screen still shows which account you are logged in to. In a narrow sidebar, the time of the last sync now continues on a second line instead of being cut off.

### Fixed

- The lock screen no longer shows that a sync failed, for example because your proxy is down, as if you could not unlock because of it. Unlocking needs no connection, and the proxy can be changed in the settings once you have.
- A setting you change at the same moment as the vault is unlocked, for example by `nw`, is no longer undone.
- **Linux:** The browser extension now finds NativeWarden in Firefox for people who started using it with version 147 or later. It keeps their profiles in a new place, and NativeWarden did not notice the browser was there.
- **Linux:** A problem with logging in or unlocking is no longer said twice, on the page and in a notification over it.

## [0.1.5] - 2026-12-25

### Added

- **Windows:** The installer can now install NativeWarden for all users of the PC, in `C:\Program Files`, and asks for an administrator's permission itself. Installing it only for you, without that permission, is still the default.
- **Linux:** A desktop app for Linux, built with GTK 4 and libadwaita. Debian, Ubuntu, Fedora, and openSUSE install it from NativeWarden's own package repositories and Arch Linux from the AUR, and get its updates with the rest of the system's; it also comes as an archive with an install script, a `.deb`, and an `.rpm`. It logs in and unlocks, and shows, searches, creates, and edits everything in your vault, with attachments, folders, the trash, Sends, a password generator, and reading an authenticator key from a QR code on the screen. It can stay in the system tray and open at login, so that `nw`, the browser extension, and `ssh` use the vault it unlocked; it offers a verification code after the extension fills a login and offers to save a login you typed, as notifications; and on X11 and on the Wayland compositors that allow it, such as sway, Hyprland, and niri, it types logins into other apps with Auto-Type. It follows your light or dark style and accent color, and where your window manager draws title bars itself it lets it; Preferences has the choice. It unlocks with the master password only, and leaves updating to your system's package manager.
- **`nw`:** On Linux, choosing to open NativeWarden in the browser extension's popup brings the Linux app forward, or starts it.

### Fixed

- When the server refuses a login for another reason than a wrong password, NativeWarden now shows the reason the server gave. Before, it could say that your email address or master password was incorrect when they were not.
- **Windows:** Updating a copy installed in `C:\Program Files` no longer closes NativeWarden without installing anything. Windows asks for an administrator's permission, and the copy is installed for all users from then on; this also works when updating from the versions that had the problem.
- **Windows:** When an update can't be installed, NativeWarden now stays open or opens again and says so, instead of just closing.
- **Windows:** The installer tells you when a folder needs an administrator's permission, instead of failing with an error partway through.
- **Windows:** With Windows Hello turned on, NativeWarden now asks for it the first time you open its window after it starts. Before, it might not ask until you left the window and came back to it.
- **Windows:** The minimize, maximize, and close buttons stay visible when Windows switches between light and dark mode while NativeWarden is open.
- **Windows:** For an SSH key, the button that copies the `~/.ssh/config` snippet is no longer cut off when the window is narrow.
- **Windows:** On Windows 10, the button that hides a revealed password shows a crossed-out eye instead of an empty box.
- **Windows:** On Windows 10, the window is no longer white with white text in a dark high-contrast theme.

### Security

- What your vault decrypts no longer lingers in memory once it is done with. Item names, passwords you looked at, and every copy made along the way are now overwritten as soon as they are let go of, and all of them when the vault locks. Before, they stayed readable in freed memory until something else was written over them, and could reach a swap file or a hibernation image from there.

## [0.1.4] - 2026-12-20

### Added

- **macOS and Windows:** Type a login into another app without a keyboard shortcut: select it and choose **Type into Another App** (on Windows, click the keyboard button above the login). NativeWarden goes back to the app you were using and opens the panel with the login's fields beside it.

### Changed

- **Windows:** Auto-Type is now on by default. Its keyboard shortcut stays off until you turn it on in Settings, so it no longer takes a key combination from other apps unasked: on some keyboard layouts, `Ctrl+Alt+B` is how you type `{`.
- **macOS and Windows:** Auto-Type's keyboard shortcut can now be turned off on its own in Settings. Turning Auto-Type on turns its shortcut on too, and if you already use the shortcut, it stays on.
- **Browser extension:** The extension and the NativeWarden app need to be updated to this version together; until both are, the popup says which one to update.

### Fixed

- **Browser extension:** Login forms inside frames are filled, such as those on account.apple.com, mail.163.com, and jd.com. The first time on such a site, the popup asks you to allow access to the frame's site, and your browser asks for your permission; after that, the login is filled there without asking.
- **Browser extension:** The password is filled on websites that mark their sign-in password as a new one, such as passport.58.com and mail.163.com, and login fields inside web components are found.
- **Browser extension:** Username fields labeled in Chinese, Japanese, or Korean are recognized, and on a page that shows a QR code or text-message sign-in with its password field hidden, the popup tells you to switch to signing in with a password instead of filling the phone number field.
- **macOS:** Opening NativeWarden from the browser extension while the vault is locked no longer takes you from a browser in full screen to the desktop. A small panel over the browser asks for your master password, or offers Touch ID or Apple Watch, and your browser is back in front once the vault is unlocked.
- **macOS:** Auto-Type's login picker now appears over an app in full screen, instead of on another desktop where you could not see it while it took the keyboard. When the vault is locked, Auto-Type now asks for the master password in a small panel over the app you are typing into, instead of in NativeWarden's window.
- **Windows:** A `Ctrl+F` tooltip no longer pops up while the search box has the focus. The search box itself no longer shows the shortcut when you point at it; buttons still show theirs, such as `F5` on Sync.
- **macOS:** When your server is on your local network, the macOS prompt asking whether NativeWarden may find devices on local networks now says why it needs to.
- **Windows:** Editing an item now shows all of its notes, such as a secure note's text, instead of only the first line, so changing them no longer throws the other lines away. The same goes for the text of a Send and for an SSH private key.
- **Windows:** Line breaks you type in notes or in the text of a Send are now saved as the line feeds Bitwarden's own apps use, instead of carriage returns.
- **Windows:** Windows Hello no longer pops up on its own when you sign in to Windows with NativeWarden set to start then, or as soon as the vault locks while NativeWarden is in the system tray or behind other windows. It now asks when you open or switch to NativeWarden's window, and neither starting at sign-in nor locking in the background takes the keyboard focus from the app you are using.

## [0.1.3] - 2026-12-19

### Added

- **macOS and Windows:** When a website shows the authenticator key for two-step login only as a QR code, a scan button beside a login's Authenticator Key field lets you drag over the code on your screen, and reads the key from it. NativeWarden's own windows get out of the way while you select, so the code can be underneath them. On macOS this needs your permission for NativeWarden to record the screen, which the first scan asks for.
- **macOS and Windows:** A login that has a passkey now shows it, with the date it was created, and you can remove the passkey when editing the login.
- **macOS:** Sign in with the passkeys in your vault, and save new ones, in Safari and other apps through AutoFill on macOS 14 or later. They are stored the way Bitwarden stores them, so they also work in Bitwarden's own apps.
- **Browser extension:** Sign in to websites with the passkeys in your vault, and save new ones. Turn it on in the extension's settings; when NativeWarden has no passkey for a website, your browser's own passkeys and security keys work as before.
- **`nw`:** `nw get ITEM --json` shows a login's passkey (never its key), and `nw edit ITEM --remove-passkey` removes it.

### Fixed

- **Browser extension:** The optional button inside login fields no longer keeps the page busy on every frame while it is shown, so leaving an empty login field focused no longer costs CPU time or battery.
- **Windows:** A `Ctrl+F` tooltip no longer pops up wherever the pointer rests in the window; it now shows only over the search box.

## [0.1.2] - 2026-12-14

### Changed

- **macOS:** Refined the interface across login, lock, vault, editor, settings, password generator, and floating panels with elevated cards, hover-responsive icon buttons, subtle gradient item icons, keycap shortcut badges, and clearer verification code countdowns.
- **Windows:** Refined the Fluent 2 interface across login, lock, vault, editor, settings, password generator, and floating panels with centered auth cards, favorite stars and scope headings in the item list, hover highlights on detail fields, larger verification code readouts, and keycap shortcut badges.

### Fixed

- **Windows:** Turning a setting on or off no longer makes the other switches on the settings page flicker.
- **Windows:** The floating panels for saving logins, verification codes, and Auto-Type no longer cut off the bottom of their contents, such as the Update button when updating a login protected by your master password.
- **Windows:** At display scales above 100%, the Sync and Lock buttons sit next to the window's minimize, maximize, and close buttons instead of leaving a wide gap before them.

## [0.1.1] - 2026-12-13

### Added

- **macOS and Windows:** The app tells you when a new version is available and installs it with one click. Nothing is downloaded until you choose to update, and you can turn off checking for updates in Settings.

## [0.1.0] - 2026-12-12

The first release.

### Added

- **macOS:** A native Mac app for macOS 12 or later. Browse, search, add, and edit logins, cards, identities, secure notes, and SSH keys; attach files; share text and files with Send; unlock with Touch ID or Apple Watch; and fill in logins in Safari and other apps with AutoFill.
- **Windows:** A native Windows app for Windows 10 version 1809 or later, with the same vault features and unlocking with Windows Hello.
- **macOS and Windows:** Auto-Type types a login into programs that cannot be filled in otherwise; a small panel shows the verification code a website asks for after a login is filled in; and an optional SSH agent lets `ssh` and `git` use SSH keys from your vault.
- **Browser extension:** Fill in logins from the NativeWarden app in Chrome, Edge, Firefox, and other Chromium-based browsers, and optionally save logins you type into websites.
- **`nw`:** A command-line client for macOS, Windows, and Linux that shares its unlocked vault with the app.
