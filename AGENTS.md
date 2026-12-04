# AGENTS.md

Guidance for anyone, AI agent or person, who changes this repository. The
[README](README.md) is the full description of the project. This file is the short
version: where things are, and the three design principles every change is held against.

## The codebase in brief

nativewarden is an unofficial client for [Bitwarden](https://bitwarden.com) and
[Vaultwarden](https://github.com/dani-garcia/vaultwarden): one Rust core, a native app for
each platform built on it, and a command line, `nw`.

```
core/                 the Rust workspace. Run cargo from here: there is no Cargo.toml at the root
  crates/nw-core/     all logic: protocol, vault, sync, storage, session state, what an app shows
  crates/nw-crypto/   Bitwarden's encryption scheme, on the RustCrypto libraries
  crates/nw-agent/    the local agent that holds the unlocked vault, and its wire protocol
  crates/nw-ffi/      the C ABI: the static library and header every app links
  crates/nw-testkit/  test support: accounts and items on a test server
  include/            nativewarden.h, generated from nw-ffi and committed
cli/                  the `nw` command
browser/              the extension for Chrome, Firefox and their relatives: it has no vault, and asks the app through `nw`
macos/                the macOS app: Swift + AppKit
windows/              the Windows app: C++/WinRT + WinUI 3 (not finished: see the README for what it lacks)
linux/                Vala + GTK4 (not started)
icons/                the app's icon: source.svg is drawn, everything else there is made from it by generate.py
```

```sh
cd core
cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings
cargo test                              # needs no server
xcodebuild test -project ../macos/NativeWarden.xcodeproj -scheme NativeWarden -destination 'platform=macOS'
```

After changing the C ABI, regenerate the header and commit it:
`NW_UPDATE_HEADER=1 cargo test -p nw-ffi`.

The version is written in one place, `core/Cargo.toml`. The apps, `nw`, their installers and
packages, and a release all take it from there, and nothing else is given a version of its
own: see "The version" in the README.

There is no first version yet. Until there is, the numbers that the parts tell each other
apart by stay at 1, whatever changes: the agent's protocol (`PROTOCOL` in `nw-agent`) and
the messages between the browser extension and `nw` (`SPOKEN`). Change what they say
freely, and do not raise a number for it.

## Design principles

### 1. A client is a UI layer plus platform integration. All logic lives in the Rust core.

That includes presentation logic. A client (the README calls it a shell) draws the state
the core hands it and sends commands back. It has the words, the pictures and the layout,
and no rule of its own.

- **The core decides.** Which screen is showing, what the list holds and in what order,
  which commands can be done just now, what each field is and how it is edited, what is
  valid, when the master password is asked for again, what the status line says.
- **A client does mechanism, the core keeps policy.** The Keychain, Touch ID, the
  clipboard, an AutoFill extension, windows and menus are the client's. What is stored,
  when to prompt and when to lock are the core's.
- **The test for where code goes:** would the next platform's client need the same `if`?
  Then it belongs in `nw-core`, is exposed through `nw-ffi` as something a snapshot says or
  a command does, and the client only reads it.
- **A rule is enforced in the core, not just followed by the client.** If a client must ask
  before it does something, the core's command also refuses when it was not asked. A client
  that forgets must fail safe.
- **The command line is a client too.** `nw` is a thin client of the agent.
- **So is the browser extension**, and the thinnest: it says which page it is at and what
  the page has to type into, and the core says which logins are for the page and which
  field gets what. It keeps nothing, is given a login for another page only where it
  says that the person was asked, and is told to fill one in without its being chosen
  only where it says that the browser's own button called it, and not a page.

Before adding logic to a client, look for it in the core first. If it is not there, add it
there.

### 2. Each client's UI follows its platform's native design.

Use the platform's own toolkit, controls and conventions: AppKit on macOS, WinUI 3 on
Windows, GTK 4 on Linux.

- **Design a new platform's UI from that platform's idioms, not from an existing client.**
  Start from its design guidelines: how its apps lay out navigation, where settings live,
  what its standard controls are, its keyboard and menu conventions. Do not port the macOS
  screens.
- **What clients share is the core's state and commands, never a layout.** The same
  snapshot may be a sidebar and a table on one platform and something else on another. The
  macOS app shows what the core offers; it is not a template for how to present it.
- **Prefer what the system provides** over custom controls, and follow the system's
  settings: appearance, accent colour, text size, accessibility.
- **Platform integration takes the platform's form.** System AutoFill and Touch ID on
  macOS have their counterparts elsewhere, such as Windows Hello or the Secret Service, and
  each is built the way that platform expects.

The aim is an app that feels as if it was written for the platform it runs on.

### 3. Stay compatible with both the official Bitwarden server and Vaultwarden, and test against both.

**Every time code that talks to the server is added or changed, test it against both
servers.** That covers API calls, how a sync is parsed, what is encrypted and sent,
logging in and two-step login, attachments, Sends and live updates. Passing against one
server says little about the other.

- **Vaultwarden** is automated, against a throwaway server in Docker:

  ```sh
  cd core
  eval "$(./test-server.sh start)"      # sets NW_TEST_SERVER
  cargo test -- --ignored
  ../macos/live-tests.sh                # the macOS app against the same server
  ./test-server.sh stop
  ```

- **The official server** cannot be automated the same way, because the tests create
  accounts and Bitwarden's hosted service does not allow that. Test it by hand, with an
  account made for testing and never a real vault: run the flows the change touches with
  `nw` (set `NW_DATA_DIR` to a scratch directory so no real profile is used), and
  cross-check what was written with Bitwarden's own `bw` client. If you have no such
  account, ask the maintainer.
- **The two servers differ in ways that have caused bugs.** The hosted service sends an
  item's `data` as a string where Vaultwarden sends an object, gives items keys of their
  own, takes file uploads at a storage service and not at the server, and announces changes
  from a host of its own.
- **Go by what a server says, not by which server it is.** Accept both shapes of an
  answer, or decide by what the server reports about itself, such as its version. Do not
  branch on the server's name.
- **Say what was not tested.** If a change could not be tried against one of the two, say
  so in the commit message and list it under "What is missing" in the README. Do not
  report it as working there.
