# nativewarden

An unofficial client for [Bitwarden](https://bitwarden.com) and
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) that uses each platform's native UI
toolkit. It is not affiliated with or endorsed by Bitwarden.

What exists today is the core and the command line, `nw`, which runs on macOS, Linux and
Windows and can log in, sync, read a vault and make changes to it. The three GUI apps have not
been started. See [what is missing](#what-is-missing).

## The command line

```sh
nw login                       # asks for the server, email and master password
nw get GitHub                  # prints the password of the item named GitHub
nw get GitHub --field totp     # or its current authenticator code
nw get github.com -f username  # an item can also be named by a login address, or by its id
nw get GitHub --json           # the whole item
nw list
nw status
nw lock

nw add Mail --username me@example.com --generate --uri https://mail.example
nw edit Mail --password-stdin --add-uri https://webmail.example
nw rm Mail                     # to the trash; `nw restore Mail` brings it back
nw attachment Papers           # lists an item's files; add a file name to save one
nw generate --length 32
```

It is meant to be safe to use from a shell start-up file:

```sh
export GITHUB_TOKEN=$(nw get "GitHub token")
```

- **Only the value goes to standard output.** Prompts are written to the terminal itself and
  messages to standard error, so a substitution captures the value and nothing else.
- **It never guesses.** A name has to match in full, and if more than one item matches, the
  command prints nothing and fails. Narrow it with `--username` or `--folder`, or use the id.
- **It is fast.** A lookup is one round trip on a local socket, a few milliseconds, with no key
  derivation and no network.
- **A locked vault asks once.** The first terminal prompts for the master password; later ones
  find the vault already unlocked. With `--no-prompt` a locked vault is an immediate failure
  instead, for places where nobody can answer.

`nw --help` lists every command and option.

### Changing the vault

`nw add` creates a login, `nw edit` changes any item, and `nw rm` moves one to the trash.

- **An edit changes only what you name.** The item is fetched fresh from the server, the
  values you asked to change are replaced, and everything else is sent back exactly as it was
  received, including parts this program has no notion of. Passkeys and anything a newer
  client added are therefore not lost.
- **A changed password goes into the item's history**, as it does in Bitwarden's own clients.
- **Passwords are never arguments.** They are read from standard input or generated, because
  arguments are visible to other programs and end up in shell history. Other values, such as a
  username or a custom field, are given as arguments, so think before putting a secret in one.
- **The server arbitrates.** An update names the revision it was based on, so if another
  client changed the item in the meantime the server refuses it rather than overwriting.

Changes need the server: there is no editing offline.

| Exit code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | The server refused, or something went wrong in the program |
| 2 | The command line or the input was not valid |
| 3 | No item, or no such field, matched |
| 4 | More than one item matched |
| 5 | The vault is locked and the master password could not be asked for |
| 6 | Not logged in, or the server ended the session |
| 7 | The master password or a login code was wrong, or a code is still needed |
| 8 | The server could not be reached |

### The agent

The vault stays unlocked in a background process, the agent, which `nw` starts on first use and
talks to over a local connection that only your user can reach: a Unix socket, or a named pipe
on Windows. The keys exist only in the agent's
memory: `nw lock`, `nw agent stop`, a reboot, or an hour without use (by default) all discard
them. When a GUI app exists, it will host the same agent.

### Files

Everything is kept in one directory: `~/Library/Application Support/nativewarden` on macOS,
`~/.local/share/nativewarden` on Linux (the socket goes in `$XDG_RUNTIME_DIR` when that is
set), and `%LOCALAPPDATA%\nativewarden` on Windows. `NW_DATA_DIR` overrides it.

- `account.json` holds the session tokens and your keys, still wrapped with the master key.
- `vault.json` is the last copy of the vault, still encrypted exactly as the server sent it.
- `settings.json` is optional. `lock_timeout_secs` (default 3600, 0 for never) and
  `sync_interval_secs` (default 3600, 0 for only on `nw sync`) are the settings so far.

Nothing on disk can be decrypted without the master password, which is never stored.

## Layout

```
core/                 the Rust workspace (run cargo from here)
  include/            nativewarden.h, the generated C header, committed
  crates/
    nw-core/          all logic: protocol, vault, sync, storage, session state
    nw-agent/         the local agent and its wire protocol
    nw-ffi/           the C ABI; builds the static library the GUI shells link
    nw-testkit/       test support: creates accounts and items on a test server
macos/                Swift + AppKit (not started)
windows/              C++/WinRT + WinUI 3 (not started)
linux/                Vala + GTK4 (not started)
cli/                  the `nw` command, a member of the core/ workspace
```

There is deliberately no `Cargo.toml` at the root. Each shell is a plain project in its own
toolchain, and the only thing it takes from `core/` is a static library and a header.

## How the pieces fit

- **The core owns the logic**, including presentation state such as which screen is showing, the
  filtered item list and form validation. A shell renders state and sends commands.
- **The shells own platform mechanism**: Keychain, Touch ID, Windows Hello, Secret Service, the
  clipboard. The core keeps the policy, such as what is stored, when to prompt and when to lock.
- **The GUI shells link the core statically** through the C ABI in `nw-ffi`.
- **The CLI is the fourth shell.** `nw` is a thin client of the agent; asking for the master
  password on a terminal is its platform mechanism.
- **Cryptography is Bitwarden's.** Key derivation and every decryption go through the
  `bitwarden-crypto` crate, and only `nw-core/src/crypto.rs` touches it. The vault model, the API
  client and everything else are written here.

## Building and testing

```sh
cd core
cargo build        # everything Rust, including the CLI at target/debug/nw
cargo test         # needs no server; also fails if the committed C header is stale
```

Most of what matters can only be tested against a real server. Those tests are ignored by
default and run against a throwaway Vaultwarden in Docker:

```sh
cd core
eval "$(./test-server.sh start)"      # sets NW_TEST_SERVER and NW_TEST_MAIL_PORT
cargo test -- --ignored
./test-server.sh stop
```

The test server is told to send its email to a port on your machine, where the tests listen for
it; that is how email codes for two-step login are tested.

If Bitwarden's own command-line client, `bw`, is installed, two of those tests use it as an
independent check on what this client writes. They are skipped when it is not. It is run with
a data directory of its own, so it does not touch whatever you use `bw` for.

On GitHub, every push to `master` and every pull request runs the formatter, the linter and the
tests on Linux, macOS and Windows, and the server-backed tests on Linux.

To try the CLI by hand, `cargo run -p nw-testkit --example seed` creates an account with a few
sample items on that server and prints its email and master password.

The offline tests include Bitwarden's own cryptographic test vectors
(`core/crates/nw-core/tests/vectors/bitwarden`), so decryption is checked against an
implementation other than this one.

After changing the C ABI in `nw-ffi`, regenerate the header and commit it:

```sh
NW_UPDATE_HEADER=1 cargo test -p nw-ffi
```

## What is missing

- **The GUI apps**, and with them unlocking by Touch ID, Windows Hello and the like.
- **Accounts that use Bitwarden's newer encryption can be read but not changed.** Their items
  are sealed as single blobs; this client opens them but does not yet write them.
- **Creating anything but a login**, and creating items in an organisation. Any item can be
  edited or removed. Folders cannot be created yet.
- **Uploading attachments.** They can be listed and downloaded.
- **Accounts without a master password**: single sign-on with trusted devices, and key connector.
- **Two-step login by passkey, security key or Duo.** Authenticator apps and email codes work
  and are tested. YubiKey one-time passwords are implemented but have not been tried.
- **Sends, and live updates** pushed by the server.

How far each part has been checked:

- Everything is tested against Vaultwarden, on macOS, Linux and Windows.
- Reading is also checked against Bitwarden's own test vectors, which include the newer
  encryption.
- Writing is cross-checked with Bitwarden's official command-line client, `bw`: it reads what
  this client creates and edits, and this client reads, downloads from and edits what `bw`
  creates, including items that have a key of their own.
- Against Bitwarden's hosted service, with a test account: logging in, syncing, reading,
  creating, editing, trashing, restoring and deleting all work, and this client and the
  official one read and edit each other's items there too. That was done by hand rather than
  by the test suite, which needs to create accounts and cannot do so on the hosted service.

On Windows, building for ARM64 needs clang as well as the usual MSVC tools, because one of the
cryptography libraries assembles its ARM64 code with it. The Visual Studio installer offers it
as "C++ Clang tools for Windows".

## License

Copyright (C) 2026 the nativewarden contributors

This program is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
[GNU General Public License](LICENSE) for more details.

The program links [`bitwarden-crypto`](https://crates.io/crates/bitwarden-crypto), which is
licensed under version 3 of the GPL only, so binaries are distributed under version 3. The test
vectors under `core/crates/nw-core/tests/vectors/bitwarden` are Bitwarden's; see the note there.
