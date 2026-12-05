# nativewarden

An unofficial client for [Bitwarden](https://bitwarden.com) and
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) that uses each platform's native UI
toolkit. It is not affiliated with or endorsed by Bitwarden.

What exists today is the core, the command line `nw`, [the C library](#the-c-library) the apps
are built on, and [the macOS app](#the-macos-app). `nw` runs on macOS, Linux and Windows and
can log in, sync, read a vault, make changes to it and share by Send. The macOS app shows a
vault by kind and by folder, makes and edits items of every kind, and shares by Send. The
[Windows app](#the-windows-app) has been started: it logs in, locks and unlocks, and shows a
vault and what its items hold, and does not change one yet. The Linux app has not been
started. Browsers other than Safari have [an extension](#the-browser-extension), which
fills in the logins the app holds and has nothing of its own. See
[what is missing](#what-is-missing).

## The command line

```sh
nw login                       # asks for the server, email and master password
nw get GitHub                  # prints the password of the item named GitHub
nw get GitHub --field totp     # or its current authenticator code
nw get github.com -f username  # an item can also be named by a login address, or by its id
nw get GitHub --json           # the whole item
nw list
nw list --for https://example.com/login  # the logins that would be offered on that page
nw status
nw lock

nw add Mail --username me@example.com --generate --uri https://mail.example
nw add Visa --type card --set cardholder="A. Holder" --set exp-year=2031 --number-stdin
nw add Server --type ssh-key   # with a new key; --private-key-stdin takes one you have
nw ssh-agent on                # let ssh and git use the vault's SSH keys; see below
nw browser on                  # answer the browser extension; see "The browser extension"
nw edit Mail --password-stdin --add-uri https://webmail.example
nw rm Mail                     # to the trash; `nw restore Mail` brings it back
nw attachment Papers           # lists an item's files; add a file name to save one
nw attachment Papers --add scan.pdf   # attaches a file; --remove NAME takes one off
nw generate --length 32 --no-ambiguous
nw settings                    # every setting by name, with what it is set to
nw settings set lock_timeout_secs 900   # changes one; the vault has to be open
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
  instead, for places where nobody can answer, and so it is where there is no terminal to ask
  on: exit code 5, and a line that says to unlock with `nw unlock --password-stdin`.
- **A server over plain HTTP takes saying so.** `nw login` refuses an address that would send
  the login across the network unencrypted, unless `--allow-unencrypted` is given. A server on
  this machine needs no such thing.

- **A generated password is made the way the app's generator is set.** `nw generate`, and
  `--generate` on `add` and `edit`, start from the generator settings,
  which are the ones the app's Password Generator shows. What those are is known once the
  vault is open, since the file they are in is believed only then: `nw generate` with the
  vault locked makes a password the usual way, twenty characters of every kind, and says
  so. The flags say what is to differ for
  this one password: `--length`, and for each kind of character a flag to use it and one to
  leave it out, such as `--symbols` and `--no-symbols`.

`nw --help` lists every command and option.

### Where to get it

`nw` comes with the apps, and is handed out by itself as well.

- **With the macOS app**, inside it: `NativeWarden.app/Contents/MacOS/nw`. To have it by
  name, link it from somewhere your command lines look, for instance
  `ln -s /Applications/NativeWarden.app/Contents/MacOS/nw /usr/local/bin/nw`.
- **With the Windows app**, in a folder of its own inside the app's, `bin\nw.exe`. The
  installer adds that folder to the PATH if you leave its box ticked, and the package from
  the Microsoft Store starts it by its name without that.
- **By itself**, from a release: one program in an archive, for macOS (both kinds of Mac in
  one), for Windows on x64 and on ARM64, and for Linux on x86_64 and on aarch64. The one
  for Linux needs nothing of the system it is put on. The one for Windows needs no runtime
  beside it.

Whichever it is, it is the same `nw`, of the version the app is, and it shares the app's
profile: logged in through one, the other is too, and while the app is running `nw` asks the
app. The one exception is the Windows app as a package, which keeps its files where Windows
gives a package a folder: the `nw` that comes with the package shares that, and an `nw` from
anywhere else does not.

### Changing the vault

`nw add` creates an item, `nw edit` changes one, and `nw rm` moves one to the trash.

- **`nw add` makes a login unless told otherwise.** `--type` says `card`, `identity`, `note`
  or `ssh-key`. A card and an identity are made of named parts, given with `--set`, as in
  `--set first-name=Ada`; `nw add --help` lists the names, and `nw edit` takes the same
  `--set`, and `--unset` to clear one. A note is its notes, from `--notes` or, with
  `--notes-stdin`, from standard input. An SSH key item gets a new Ed25519 key, or with
  `--private-key-stdin` one you already have: Ed25519 or RSA, in OpenSSH's own format,
  without a passphrase.

- **An edit changes only what you name.** The item is fetched fresh from the server, the
  values you asked to change are replaced, and everything else is sent back exactly as it was
  received, including parts this program has no notion of. Passkeys and anything a newer
  client added are therefore not lost.
- **A changed password goes into the item's history**, as it does in Bitwarden's own clients.
- **Passwords are never arguments.** They are read from standard input or generated, because
  arguments are visible to other programs and end up in shell history. The same goes for a
  private key, and a card's number can be read that way too, with `--number-stdin`.
- **Nothing else that is secret has to be one.** `--values-stdin` reads a `NAME=VALUE` to a
  line from standard input: `password`, `totp` for the authenticator key, any part that
  `--set` takes, such as a card's `code`, and `field:NAME` or `hidden-field:NAME` for a
  custom field. A username, an address and the like are arguments as before.

  ```sh
  printf 'password=%s\ntotp=%s\nhidden-field:PIN=%s\n' "$PW" "$KEY" "$PIN" |
    nw add Bank --username me --values-stdin
  ```
- **`nw` does not ask for the master password again.** An item can be marked, with
  `--ask-again` or in an app, so that apps ask for the master password once more before they
  show its secrets, edit it, take a file off it, move it to the trash or delete it. `nw` is
  for scripts: it
  hands the value over, and `nw rm` removes what it is told to. What protects the item
  there is that the vault locks.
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

### Sends

A Send is a text or a file shared by a link, with someone who needs no account to open it.

```sh
nw send text "Wifi for guests" "the password is hunter2"   # prints the link
pbpaste | nw send text "From the clipboard" --days 1 --max-opens 1
nw send file ~/Documents/contract.pdf --password            # asks for a password to set
nw send list
nw send show "Wifi for guests"            # what it carries and how often it was opened
nw send link "Wifi for guests"            # the link again
nw send edit "Wifi for guests" --disable
nw send password "Wifi for guests" --remove
nw send rm "Wifi for guests"
```

- **The link is the key.** What is shared is encrypted on this machine, with a key made from
  a secret that is at the end of the link, after the `#`, and that the server is never given.
  Whoever has the link can open the Send, so the link is as much of a secret as what it leads
  to. `nw send text` and `nw send file` print the link and nothing else.
- **A Send does not last.** The server deletes it after a week, or after `--days`, which can
  be 31 at the most. It can stop being handed out sooner: after `--expire-days`, after it has
  been opened `--max-opens` times, or when you switch it off with `nw send edit --disable`.
- **A password is one more lock, and the server keeps it.** With one, the server asks for it
  before it hands the Send over; the encryption is the same either way. The password is asked
  for on the terminal, or read from standard input with `--password-stdin`, and is never an
  argument. The text can be an argument, with the caution that goes for any other value: leave
  it out and it is read from standard input.
- **A password is taken off before another is set.** `nw send password` refuses a Send that
  already has one, because Bitwarden's service would keep the old password and say nothing.
  `--remove` first, then set the new one, and in between the link alone opens the Send.
- **An edit changes only what you name**, as with items, and the Send keeps its link. What a
  Send carries can be reworded if it is text. A file stays the file it is.
- **A file is read and encrypted in memory**, so it can be 500 MB at the most, which is also
  what Bitwarden's service takes. That service lets only paying accounts send files, and says
  so when asked.

What it does not do: open a Send that someone else made, which is what the link and a browser
are for; and restrict a Send to email addresses, which Bitwarden's service offers to paying
accounts. A Send restricted that way is listed, and a change to it sends the restriction back
as it came. On an account that uses Bitwarden's newer encryption, Sends are read, links
included, and can be deleted, and are not made or changed.

How far this has been checked. Against Vaultwarden, with the tests playing whoever was given
the link: text and files arrive as they were sent, byte for byte, and passwords, limits,
expiry and switching off are enforced. With the official client in both directions: `bw`
opens what `nw` sends, with and without a password, and makes the same link for it, and `nw`
reads and changes what `bw` sends. One thing `bw` would not do there is fetch a file, because
the test server hands out a plain-HTTP address for it, so files are fetched by the tests
themselves. The Sends in Bitwarden's test vectors are read, the one on the newer encryption
included, and the key and the password proof are compared with Bitwarden's implementation.
None of it has been tried against Bitwarden's hosted service. Uploading a file there goes to
a storage service rather than to the server, and that request is written from Bitwarden's
source and has never run.

### The agent

The vault stays unlocked in a background process, the agent, which `nw` starts on first use and
talks to over a local connection that only your user can reach: a Unix socket, or a named pipe
on Windows. The keys exist only in the agent's
memory: `nw lock`, `nw agent stop`, a reboot, or an hour without use (by default) all discard
them. The hour counts the time the machine is asleep: a vault left open when the lid was
closed is not still open the next morning. And it is looked at whenever the vault is come
to, not only by a timer, so whatever is first asked of a vault that has outstayed its time
finds it locked. A GUI app hosts the same agent itself, so the app
and the command line share one unlocked vault: unlock in either and both are unlocked. An app
also locks the vault when the machine goes to sleep, when its screen is locked and when
another user is switched to, unless that is turned off (`lock_when_away`), so that the
machine's own lock is never all that stands in front of an open vault. The agent that `nw`
starts cannot tell those things, and goes by the time.

`nw agent stop` stops the agent. One of another version of nativewarden, which may not
understand being asked, is stopped by ending its process, and only if it is this program
started as the agent: an app that hosts the agent is never ended that way, and the command
says to quit or update that app instead.

### Staying up to date

The copy of the vault on this machine is fetched again when it is older than an hour (or
whatever `sync_interval_secs` says), when you ask with `nw sync` or the app's Sync Vault,
and after every change made here.

Beyond that, the server says when something was changed elsewhere. Whatever holds the vault,
the app or the agent `nw` started, keeps a connection open to the server, over which the
server announces that an item, a folder or a Send was made, changed or removed, and by which
device. When it was another device, the vault is fetched again, a moment after the
announcements stop coming. That is all that is done with an announcement: it names what
changed and is not taken as saying how, so a full fetch is the one way the vault here gets up
to date, timer or not. It happens while the vault is locked as well, to the copy on disk.

The connection is a convenience and never the only way. If it cannot be made it is tried
again at longer and longer intervals, and the timer runs regardless. One on which the server
has said nothing for over a minute is taken for dead and made again. It does not go through
a proxy. Against Vaultwarden it is tested from two profiles, one changing and the other
hearing of it; against Bitwarden's hosted service, where the announcements come from a host
of their own, it has not been run.

### The SSH agent

`ssh` and `git` can use the SSH keys that are in the vault, without the keys leaving it.
Whatever holds the unlocked vault, the app or the agent `nw` started, also answers to `ssh` as
an SSH agent: it is given the list of public keys and, each time it asks and is allowed, one
signature.

It is off until you turn it on: in the app's Settings, or with `nw ssh-agent on`. Either
takes effect at once, and both say where the agent listens and print the lines that point
`ssh` there. Turning it on or off, and changing when it asks, are changes to the settings,
which take the vault being open: `nw` asks for the master password first if it is locked,
and says so if nobody is logged in. `nw ssh-agent` by itself only says how things stand,
and needs nothing:

```sh
nw ssh-agent                   # whether it is on, when it asks, where it listens, and how to use it
nw ssh-agent on --ask never    # on, and never asking; see below for when that is the one to use
nw ssh-agent off
```

`ssh` finds an agent through `SSH_AUTH_SOCK`, or through `IdentityAgent` in `~/.ssh/config`,
which also reaches programs that are not started from a shell:

```
Host *
    IdentityAgent "/Users/you/Library/Application Support/nativewarden/ssh-agent.sock"
```

**It lists and it signs, and that is all.** Keys are added, changed and removed as items in
the vault, in the app or with `nw add --type ssh-key` and `nw rm`. Everything `ssh-add` can ask
of an agent except the list is refused, on purpose and for good: `ssh` can be set to hand
every key it uses to the agent, and people clear an agent out of habit, and neither should
put a private key on a server or take an item out of a vault.

**Before a key is used, you are asked**, unless you say otherwise. There are three settings:
every time, which is how it starts out; the first time for each key after the vault was
unlocked; and never. An item that asks for the master password again is asked about every
time, whatever the setting. So is a request that reaches this machine over a connection that
forwards the agent, from another machine: the settings are about this machine's programs,
and a yes to such a request is remembered for nothing.

- The app does the asking. It comes forward and says which key is wanted, what for as far as
  the request gives that away (logging in to a server as whom, signing a commit for git, or
  signing something else), and which program asked and which one started it. The program's
  name is what the system calls it, which is a hint and no proof: a program can be called
  anything.
- Where Touch ID or an Apple Watch unlocks the vault, the proof is the answer: giving it is
  the yes and calling it off is the no. The sentence the system shows with it says who asks
  and what for as well as which key. Otherwise, or if that fails, there are two buttons, and
  Return presses the one that says no: the question comes up over whatever was being typed.
- A request from another machine is always put in words, with a warning, and never answered
  by a fingerprint: the system's prompt has no room to say where it comes from. Unlocking
  the vault with a fingerprint while such a request waits opens the vault and no more.
- No more than eight requests wait at once. A further one is refused.
- With only the command line running there is nothing to ask with. Anything but `--ask never`
  then refuses every request, and `nw ssh-agent` says so. With `never`, a key is used
  whenever something asks while the vault is unlocked, by any program that runs as you.
- A request waits two minutes for an answer, and goes away sooner if the program that made
  it gives up.

**While the vault is locked the keys are still listed**, and nothing is signed. `ssh` asks
which keys there are before it asks for anything, so this is what lets it get as far as
asking. The app then says what is waiting and for what, and unlocking lets it go on: to the
question, if one is due, or straight through with a fingerprint, which is taken for both.
The list is the public halves, kept in memory only, so until the vault has been unlocked once
since the app or the agent started there is nothing to list.

**With more than a few keys, tell `ssh` which one to use.** It offers a server every key the
agent lists, one after another, and a server gives up after a few. An SSH key item in the app
has two buttons for this: one saves the public half to a file, and one copies the lines for
`~/.ssh/config` that name that file, so that `ssh` asks the agent for that key and no other:

```
Host example.com
    IdentityAgent "/Users/you/Library/Application Support/nativewarden/ssh-agent.sock"
    IdentityFile ~/.ssh/deploy-key.pub
    IdentitiesOnly yes
```

Ed25519 and RSA keys sign. RSA signs with SHA-256 or SHA-512, as asked; the original
`ssh-rsa`, with SHA-1, is refused. Signing commits for git and forwarding the agent with
`ssh -A` go through the same two requests and need nothing of their own.

On Windows the agent listens on two named pipes: one of its own, which `nw ssh-agent` names,
and the one Windows' own `ssh` looks under when it is told nothing, if no other program has
it. The system's "OpenSSH Authentication Agent" service has it while that is running, so
that service does not have to be turned off, and where it is off, as it is unless someone
turned it on, `ssh` needs no setting up.

What has been tried, and what has not: on macOS, OpenSSH's own programs against the real
thing. `ssh-add` lists the keys, `ssh-keygen` has the agent sign and verifies the result,
and `ssh` logs in to an `sshd` on the same machine with an Ed25519 and an RSA key from the
vault. The automatic checks run the same on Linux, and log in where that machine's `sshd`
lets its user in with a key at all. On Windows 11 it was tried by hand with the OpenSSH that
comes with Windows, in a virtual machine and with everything run as the system account, which
is how such a machine is driven, and not yet as an ordinary user: `ssh-add` lists the key and
`ssh` logs in to
another machine, once told nothing, by the pipe `ssh` looks under by itself, and once with
the lines `nw ssh-agent` prints, by the agent's own pipe, written with forward slashes as
they are there; `ssh-keygen` signs through the agent and verifies; and with the vault locked
the key is listed and the login refused. The automatic checks on Windows speak the protocol
over the pipe themselves and do not use `ssh`. A request over
a forwarded connection has not been tried with a real one. The app's question is answered
in tests by Touch ID's stand-in and through the code behind its buttons, and has been seen
to work on a screen by the person it was written for.

### Files

Everything is kept in one directory: `~/Library/Application Support/nativewarden` on macOS,
`~/.local/share/nativewarden` on Linux (the socket goes in `$XDG_RUNTIME_DIR` when that is
set), and `%LOCALAPPDATA%\nativewarden` on Windows. `NW_DATA_DIR` overrides it.

- `account.json` holds the session tokens and your keys, still wrapped with the master key.
- `vault.json` is the last copy of the vault, still encrypted exactly as the server sent it.
- `settings.json` is optional. `lock_timeout_secs` (default 3600, 0 for never),
  `lock_when_away` (default true; whether an app locks the vault when the machine sleeps,
  its screen is locked or another user is switched to), `sync_interval_secs` (default 3600, 0 for only on `nw sync`), `clear_clipboard_secs`
  (default 90, 0 for never; how long a secret copied in an app stays on the clipboard) and
  `website_icons` (default true; see below) are the settings so far, with `ssh_agent`
  (default false) and `ssh_agent_ask` (`always`, which is the default, `until_locked` or
  `never`) for [the SSH agent](#the-ssh-agent). `generator` says what a password an app
  generates is made of: `length`, `lowercase`, `uppercase`, `digits`, `symbols` and
  `avoid_ambiguous`. `status_icon` (default true) is whether an app keeps an icon in the menu
  bar or the tray, to be found by while it has no window open. `autotype` (default false)
  is whether an app types a login into another program's window when its shortcut is
  pressed there, and `autotype_shortcut` (default `ctrl+alt+b`) is that shortcut: see
  [typing a login into another program](#typing-a-login-into-another-program). An app
  changes them in its
  Settings window, at once and in this file, and `nw settings set` changes any of them the
  same way, by the names they have here, with a dot for one inside another:
  `nw settings set generator.length 24`.

  **A setting is changed only while the vault is open**, by an app or by `nw`. When the
  vault locks, how long a copied secret stays, whether `ssh` is given a signature without
  being asked and what a generated password is made of are for the vault's owner to say,
  and only whoever has opened the vault has shown to be that. So nothing is changed while
  it is locked, and nothing with nobody logged in either: whoever logs in next would find
  it made. An app has its settings there to be opened while the vault is open and at no
  other time, and `nw` asks for the master password before it shows or changes one. So
  with turning off unlocking with the device.

  **The file is signed, and is not to be edited.** It is there to be read by anyone, and
  carries a `signature` that takes the vault's key to make, over what the file says and
  not how it is laid out. When the vault is unlocked the file is held against it. A file
  that does not carry it, because something else wrote the file or wrote into it, is not
  what the settings are: it is removed, every setting is back to its default, and you are
  told so, by the app in a dialog and by `nw` on standard error. Nothing of a changed
  file is kept, since there is no telling the part that was changed from the rest. Until
  the vault has been unlocked there is no key to hold the file against, and three settings
  are taken from it on trust because something has to go by them that soon: whether an app
  keeps its icon; whether the SSH agent listens, which has no keys to list by then; and
  whether the app listens for the shortcut that types a login, which types nothing until
  the vault has been unlocked, and that is when the file is checked.
  Everything else is as it starts out until the file has been checked. Logging out
  removes the file with the rest of the account's data.

  What this does not do: a file that has been deleted is no file, so deleting it puts the
  settings back to their defaults without a word. A copy of the file from an earlier day
  is as genuine as it was then, so putting one back brings back the settings of that day,
  which were yours. And nothing kept on your machine is safe from a program that runs as
  you and waits for you to open the vault.
- `icons/` is where an app keeps the icons of websites, so that each is fetched once a month
  and not once a launch. It is encrypted with a key derived from your user key, and each file
  in it is named by a keyed hash of its site, so without the master password it says no more
  than how many icons there are. Logging out removes it.
- `device-unlock.json` is only there once an app has been told to unlock with the device,
  which on a Mac is Touch ID or an Apple Watch. It holds your user key, wrapped with a key
  that is made from a secret only that device can produce, and what the device needs to
  produce it again. Turning that off, or logging out, removes it.

The master password is never stored, and without it nothing on disk can be decrypted, with
the one exception you can make yourself:
[unlocking with Touch ID or an Apple Watch](#touch-id-and-apple-watch) lets this Mac's Secure
Enclave, after a fingerprint or a press on the watch, stand in for it.

An app shows the icon of the website a login is for. The icons come from the server's icon
service, as they do in Bitwarden's own apps: for bitwarden.com that is `icons.bitwarden.net`,
and for a server of your own it is that server. Asking tells that service which sites your
vault has logins for, by host name and nothing else. `"website_icons": false` switches it
off, and then nothing is asked. Nothing is ever asked about an address that is plainly not on
the public internet: an IP address, a name without a dot, a name under `.local`, a hidden
service under `.onion` or `.i2p`, and the like.
The command line never fetches icons.

## The macOS app

Open `macos/NativeWarden.xcodeproj` in Xcode and run it. Besides Xcode it needs Rust, because
building the app builds the core: the first build takes a minute or two for that reason, and
later ones only as long as what changed. It is built and tested with Xcode 26 and 27. It is
built for macOS 12 and later, but has only ever been run on macOS 26 and 27.

What it does:

- **Logging in**, to Bitwarden's service or a server of your own, with a two-step code from an
  authenticator app, by email or from a YubiKey when the account asks for one, and with the
  code a server emails to verify a new device. A server whose address is plain HTTP is logged
  in to only with a box ticked that says so. A login that waits for its code is forgotten
  after ten minutes, master password and all.
- **Unlocking and locking**, and logging out. The vault locks by itself after a while without
  use, and when the Mac goes to sleep, its screen is locked or another user is switched to.
- **A sidebar of places to look in**: everything, the favourites, each kind of item, each
  folder and what is in none, each collection of an organisation, the Sends, and the trash,
  each with how many items it has.
  Folders are made, renamed and deleted there. The list beside it is searched as you type, by
  name, username and address.
- **One item**, with its fields in groups. Passwords and other secrets show as dots until you
  ask to see one; a password that is shown has its digits and its punctuation in colours of
  their own. A click on a field copies it. A copied secret is marked so that clipboard
  managers leave it alone, is kept to this Mac and not handed to your other devices, and is
  taken off the clipboard again after a minute and a half if it is still there. Verification codes are shown live with the time each has left. The
  passwords an item had before are listed with when each was replaced.
- **Attached files** are listed and saved, added with the paperclip button or by dropping a
  file on the item, and removed, which asks first. A file is encrypted on this Mac before
  any of it leaves.
- **Asking again.** An item can ask for the master password once more before anything
  concealed in it is shown, copied or edited. The app asks the first time that is wanted,
  and again after another item has been looked at.
- **Making and editing items of every kind**: logins, cards, identities, secure notes and SSH
  keys, with notes, a folder, whether it is a favourite, and custom fields that are text,
  concealed text, a checkbox, or a stand-in for one of the item's own fields. A password can be
  generated, the way the Password Generator says. Each address of a login says how it is
  matched. An SSH key item starts with a new
  Ed25519 key, which can be made again or replaced with one you already have, from the
  clipboard: Ed25519 or RSA, in OpenSSH's own format, without a passphrase. Nothing is sent
  until you save, and closing an editor with changes in it asks first.
- **The trash**: an item is moved there, taken back out, or deleted for good from there, which
  asks first.
- **Sends**: some text or a file, shared by a link. The link is copied with one click, and is
  a secret until then. A Send can be given a password, a limit on how often it is opened, and
  a time after which it stops working; it is deleted after a time you choose, a week unless
  you say otherwise. See [Sends](#sends) for what is and is not supported.
- **Touch ID and Apple Watch**: once turned on in Settings, a locked vault is opened with a
  fingerprint, or by pressing the side button of your watch twice, and the master password
  goes on working beside them. See [Touch ID and Apple Watch](#touch-id-and-apple-watch).
- **The SSH agent**: `ssh` and `git` use the vault's SSH keys, and the app asks you before
  one is used. See [the SSH agent](#the-ssh-agent).
- **A password generator**, in a window of its own (File, Password Generator): it shows a
  password, makes another on request, and copies it. What a password is made of is chosen
  under it: how long, which of upper-case letters, lower-case letters, digits and symbols,
  and whether to leave out the characters that are taken for one another. The same choices,
  and only they, come up next to the password field of an item's editor, whose own button
  generates a password by them.
- **AutoFill**: Safari and Mac apps offer the vault's logins under the field that asks for
  one, and take the verification code the same way where the system can. It needs a copy of
  the app that was signed for it. See [AutoFill](#autofill).
- **In the menu bar when its window is closed.** Closing the window does not quit the app,
  which still holds the vault for `nw` and for `ssh`: it leaves the Dock and stays as an icon
  in the menu bar. A click on the icon brings the window back, and the Dock's icon with it. A
  right click has a short menu, with Quit NativeWarden in it, which ends the app as the
  command of that name in the app's own menu does. The icon can be turned off in Settings,
  and then the app stays in the Dock.
- **Opening at login**, if you turn it on in Settings (macOS 13 or later). Opened that way,
  with the icon in the menu bar, the app starts there without a window.
- **Typing a login into another app**, one field at a time, if you turn it on in Settings:
  see [typing a login into another program](#typing-a-login-into-another-program). It is
  for apps that the system's AutoFill does not reach. It takes the Accessibility
  permission. Its tests stand in for the system, and it has been tried by hand on a Mac:
  see [what is missing](#what-is-missing).
- **What is changed elsewhere arrives by itself.** The server says when another device has
  changed the vault, and the app fetches it again, a moment later. See
  [staying up to date](#staying-up-to-date).
- **Settings**, in a window with three pages: General (the menu bar, opening at login,
  icons, how often the vault is fetched), Security (how long until the
  vault locks, whether it locks when the Mac is left, how long a copied secret stays on the
  clipboard, Touch ID and Apple Watch), and SSH Agent. The window is there to be opened
  while the vault is open, and goes when the vault is locked or logged out of: no setting
  is changed at any other time. The generator's window stays, and makes passwords, with
  what a password is made of greyed in it. If the settings file was changed by something
  other than the app, which is found out when the vault is unlocked, every setting is
  reset and the app says so in a sheet: see [files](#files).
- **One vault with `nw`.** While the app runs it answers the command line, so unlocking in
  either unlocks both, and locking in either locks both.

What it does not do yet is under [what is missing](#what-is-missing).

The app is AppKit, written in Swift, with its interface made in code. It holds no logic: it
draws what the core's snapshot says and passes on what the user does. That goes for editing
too. The item being edited is kept in the core, which says what fields it has, whether
anything has changed and whether it can be saved; the app puts a control on each field. What
the app adds is what only a shell can know: the words for things, where the windows are, the
clipboard.

A build is signed with an Apple Development certificate if the Mac that builds it has one, and
ad hoc, "to run locally", if it has none. Nothing has to be set up for either: before each
build `macos/detect-signing.sh` looks in the keychain, and Xcode reads what it found. The team
is read from the certificate, so the repository names none, and what was found is kept in
files that git ignores. A Mac with certificates from more than one team has to be told which
to use, in `macos/Signing.local.xcconfig`, which is ignored as well:

```
DEVELOPMENT_TEAM = ABCDE12345
```

A build machine says the same in the environment, as `NW_SIGNING_TEAM`. Run by hand, the script
says what it decided and why. `macos/Signing.xcconfig` has the details.

Not there yet: a first release to download. The workflow that signs and notarises one is
there, and no version has been tagged yet.

Not yet tried on a real screen: the icon in the menu bar, leaving the Dock and coming back to
it, and opening at login. Their tests go as far as the menu, the settings and the rule that
says when the app belongs in the Dock, without putting anything in the menu bar, moving the
app in or out of the Dock, or adding to what the Mac opens at login, since doing any of those
to the machine the tests run on would be doing it to whoever sits at it. An account on
Bitwarden's newer encryption
is read and not changed, here as in `nw`. The app is not sandboxed, because it shares its
files and its socket with `nw`.

### AutoFill

The system's own AutoFill can take its logins from NativeWarden: in Safari and in Mac apps, a
field that asks for a username or a password offers the logins the vault has for that site,
under the field, and choosing one fills it in. From the system's list of passwords, "NativeWarden…"
brings up all the logins there are for the page, with a search of the whole vault for the one
that was not among them.

- **Which logins are offered** is each login's own to say, by how its addresses are matched:
  by domain unless it says otherwise, which is what Bitwarden's clients do, so a login is
  offered in the same places here as there. `nw list --for ADDRESS` says which they are for
  an address.
- **Verification codes.** On macOS 15 and later the system asks for the code itself where a
  site's page says it wants one, and is given it. Many pages do not say, and older systems
  have no place for codes from an app like this one. So whenever a login that has a code is
  filled in for its name and password, the app offers the code afterwards, in a small
  panel where it can be typed or copied: see
  [the code, once a login was filled in](#the-code-once-a-login-was-filled-in). It is the
  app that shows it, on the extension's word of what it filled the login in for: the
  extension is gone by then, and never touches the clipboard. Where the system does ask
  for the code and is given it, the panel goes.
- **A locked vault** is unlocked right where the login is asked for: with the master
  password, or with Touch ID or Apple Watch where the vault is set up for them. It is the app
  that asks the device, on the extension's word, and that holds what comes of it, so the
  system's prompt is NativeWarden's. That unlocks the app and `nw` too: there is one vault,
  and a vault that is unlocked somewhere else meanwhile, in the app's window for one, is
  noticed there and not asked about any longer. A login that asks for the master password
  again asks for that, and the device will not do.
- **NativeWarden has to be running**, since it is the app that holds the vault: what the
  system talks to is a small extension inside the app, which the system keeps in a sandbox,
  with no vault and no keys of its own. It asks the app, over a socket in the one directory
  the two share, and that socket answers nothing but what filling in takes. If the app is not
  running the extension says so and offers to start it. It then starts without a window, so
  that the one place that asks for the vault to be unlocked is where the login was asked for.
  Opening the app at login keeps it there.
- **The two talk to each other and to nothing else.** Anything you run could reach that
  socket, or could have got to the place first and be answering there, and what is typed into
  the extension includes the master password. So before a word is said, each end asks the
  system whose code the process at the other end is running, and goes on only if Apple
  vouches that it was signed by the same developer as itself, and as the other half of
  NativeWarden: the app answers its extension and the extension asks its app, and no other
  program of that developer's is taken for either. The app takes the place over
  when it starts, whatever was there. If something else does answer, the extension says so,
  sends it nothing, and offers to open the app. Only on that socket, where it knows who asks,
  does the app put up its Touch ID prompt on another process's word.
- **What the system is told** so that it can suggest logins by itself: for each login with a
  username and a password, the site it belongs to and the username, and nothing else. The
  list is kept up while the vault is open, left as it is while it is locked, and emptied when
  you log out.
- **Turning it on** is done in System Settings, under General, AutoFill & Passwords. The
  app's own Settings say whether it is on and lead there.

Where it does not reach: Firefox does not use the system's AutoFill, and as far as could be
found neither do Chrome and its relatives, for passwords. Passkeys are not provided yet: the
vault's are kept as they are and not read.

#### Building with AutoFill

The system only loads the extension from an app that was signed for it. Apple's AutoFill
capability is one that a provisioning profile has to grant, to the app and to the extension
each, and a profile names a team, so none can be kept in this repository. As it stands here
the extension is built, to show that it still builds, and left out of the app, which then
says in its Settings that it was built without AutoFill.

What it takes is an Apple Developer account, and in it, under Certificates, Identifiers &
Profiles, two App IDs and a profile for each. The Account Holder or an Admin can make them.

**The two App IDs.** For each of `app.nativewarden` and `app.nativewarden.autofill`:

1. Click Identifiers in the sidebar, then the add button (+).
2. Select App IDs and continue, and continue again with the type App.
3. Enter a description, select Explicit App ID, and enter the bundle ID exactly as above.
4. Under Capabilities, check **AutoFill Credential Provider**. Check **App Groups** as well:
   the app and its extension share a directory, and no group has to be made or assigned for
   it, since theirs is named after the team.
5. Continue, then Register.

An App ID that exists already is given the capabilities by selecting it there and clicking
Edit. Profiles made before that stop being valid and have to be made again.

**The two profiles**, one for each App ID. Click Profiles in the sidebar, then the add
button (+), and choose the kind:

- **Developer ID**, under Distribution, for a copy to hand out, which is also what a build
  machine makes. It asks for the App ID and for the Developer ID Application certificate.
- **Mac App Development**, under Development, to run the app from Xcode on your own Mac. It
  asks for the App ID, a development certificate, and the Macs it is for, which have to be
  registered under Devices first: an Apple silicon Mac by its Provisioning UDID, which System
  Information shows under Hardware.

Give each a name, generate it and download it.

**On a build machine**, the signed builds have AutoFill once the repository has two more
secrets, each the contents of one of the Developer ID profiles in base64:

```
base64 -i the-app-profile.provisionprofile | gh secret set PROVISIONING_PROFILE_APP
base64 -i the-extension-profile.provisionprofile | gh secret set PROVISIONING_PROFILE_AUTOFILL
```

The first is the profile for `app.nativewarden`, the second the one for
`app.nativewarden.autofill`. A release, and "Build on push" when it is run by hand, then
build with AutoFill, and say so. Before a profile is used the build checks that it is for
the right App ID and the right team, grants the capability, is of the Developer ID kind and
has not expired, and says which of these is wrong. Afterwards it checks that the extension
is in the app and that both were signed for AutoFill. With neither secret set, a signed
build is made as before, without AutoFill. A build on a push is never signed and never has
it.

**On your own Mac**, open the two development profiles, which installs them, and say in
`macos/Signing.local.xcconfig`, which is never committed:

```
NW_AUTOFILL = YES
NW_APP_PROFILE = the name of the profile for app.nativewarden
NW_AUTOFILL_PROFILE = the name of the profile for app.nativewarden.autofill
```

together with the team, as `DEVELOPMENT_TEAM`, if it is not found by itself. Then build and
run the app from Xcode.

Either way, turn NativeWarden on in System Settings, under General, AutoFill & Passwords.
`codesign -d --entitlements - NativeWarden.app` should list
`com.apple.developer.authentication-services.autofill-credential-provider` and an app group
that begins with the team's identifier, and so should the extension inside it, at
`Contents/PlugIns/NativeWardenAutoFill.appex`, together with the sandbox.

A copy signed this way on the build machine has been tried on a Mac with macOS 27: it is
listed under AutoFill & Passwords, its logins are offered under the field in Safari, and the
extension reaches the app. What the tests cover they cover with a test in the system's place.

### Touch ID and Apple Watch

Two switches in Settings, each turned on with the vault open: a fingerprint unlocks the
vault from then on, or an Apple Watch does, or either. The master password always does, and
is what everything falls back to.

The Mac's own password is not offered as a third, and will not be. It is often short and
sometimes shared, and it would be all that stood between whoever knows it and the vault.

How it works: the app has the Secure Enclave make a key that can only be used after a
fingerprint has been recognised, or a watch has approved, and that never leaves the enclave.
That key and a second, ordinary one agree on a secret, in the way two parties to a key
exchange do. When a switch is turned on, the secret is worked out from the ordinary key's
side, the core wraps your user key with a key derived from it, and the ordinary key's private
half is thrown away. After that the only way to the secret is from the enclave's side, with a
finger on the sensor or a press on the watch. On disk are the wrapped user key, the enclave's
key in a form only this Mac's enclave can use, and the ordinary key's public half. None of it
opens anything on another machine, or on this one without the proof.

There is one key, whose rule is "a fingerprint", "a watch" or "either", so changing what is
turned on makes a new key and throws the old one away. That takes the open vault and the
master password, which is asked for in a sheet: it decides who can open the vault from then
on, and an open vault is not proof of who is sitting at it. Turning the last one off takes
neither.

What follows from that:

- **A fingerprint is tied to the fingerprints there were.** Add or remove one and it stops
  working, so that a fingerprint enrolled by somebody who knows the Mac's password does not
  open the vault. Unlock with the master password and turn Touch ID on again.
- **A watch is not tied in that way.** The key answers to whichever Apple Watch macOS lets
  approve for this Mac: one that is unlocked, on your wrist, signed in to your Apple Account,
  and allowed to in System Settings. There is no saying "this watch and no other". That is
  looser than a fingerprint, which is why it is a switch of its own and off until you turn it
  on, and much tighter than the Mac's password.
- **It is tied to the account's keys.** If they change, as when the master password's
  encryption key is rotated, what was kept is thrown away and the master password is asked
  for.
- **`nw` does not use it.** `nw unlock` asks for the master password. A vault unlocked in the
  app is unlocked for `nw` too, as always.
- **What is kept is good for this Mac's enclave, whoever asks it.** The enclave's key is kept
  in `device-unlock.json` in a form that only this Mac's Secure Enclave can use, and that is
  the whole of its tie to anything: the key belongs to no app. A program that runs as you
  can read that file and ask the enclave itself. What it cannot do is give the proof. It
  would have to get your finger or your watch, asked for under its own name and not
  NativeWarden's. A prompt for a fingerprint that you did not ask for is one to call off.
  Keeping the key where only NativeWarden can reach it would take a signed build with a
  provisioning profile, which is what this way of doing it avoids.
- **An item that asks for the master password again** still asks for the master password.
- It needs nothing from Apple beyond what an ordinary build has: no entitlement and no
  provisioning profile.
- It needs a Mac with a Secure Enclave, which every Mac with Apple silicon has and the
  later Intel Macs do. An Apple Watch does not make up for a Mac without one, since the
  enclave is what keeps the key.

When you are asked: when the app is opened on a locked vault, when you come back to the app
and find it locked, and when you press the button. If you call it off, or it fails, it does
not ask again by itself. The button stays where it is while what you set up cannot be used,
as when the watch is not on your wrist, and pressing it says why.

The split is the usual one. The core does not know what Touch ID or a watch is: it is given a
secret and something to keep, and decides what is stored, what it is bound to and when it
stops being good. The app knows nothing of vaults: it comes by the secret. The Windows app
brings Windows Hello to the same few functions, and a Linux app would bring a hardware key.
When the device is asked without the button being pressed is the core's to say as well: an
app tells it that someone has come to the app, and asks if the core then says to.

**Not tried with a finger or a watch yet.** The Mac this was written on had no usable sensor
and no watch in reach, so the moment of the proof itself is the one part that has not been
run. Everything around it has: the tests use keys in the real Secure Enclave, one that is
the same but for asking and one for a watch that is made and never used, and a stand-in for
the sensor and the watch.

## Typing a login into another program

For a program that nothing fills in for: a remote desktop, a VPN client, a launcher, a
terminal, an app with a login form of its own make. Both apps do it, if it is turned on in
their settings, which it is not at first.

Put the cursor in the program's window and press the shortcut, Ctrl+Alt+B unless you choose
another (on a Mac, Control-Option-B). A small panel comes up beside the window and lists
what the login for that window has: its user name, its password, its one-time code, the
fields of its own. Each has a **Type** button, which types that one thing where your
cursor is, as you would have typed it. The panel comes up next to the window, to its right
where there is room. The panel never takes the keyboard: the cursor
stays in the field you put it in, and going on to the next field, with Tab or the mouse,
is yours to do. The panel stays until you close it.

It is used from the keyboard as well, without the keyboard ever leaving the window you
type into. Each of the first nine things it lists is typed by the keys you hold for the
shortcut with its number: with Ctrl+Alt+B as the shortcut, Ctrl+Alt+1 types the first,
which is the user name, and Ctrl+Alt+2 the second. Each row has those keys written out
beside its button, as a menu writes the keys of a command: Ctrl+Alt+1 on Windows, ⌃⌥1 on
a Mac. They are listened for only while the panel is there. The shortcut itself, pressed
again in the same window, puts the panel away.

The panel does not say how it is used. That is said in the settings, where typing logins
is turned on, and a panel that is looked at many times a day is not the place to read it
again. What it does say is what to do while another window is in front, when its buttons
are greyed: to click into the window it types into.

An earlier way typed the user name, the Tab key and the password in one go. What Tab does
is every program's own business, and it went wrong often enough to be given up.

What types knows nothing of forms. It sees which window is in front, by its title and its
program. So the rules are careful, and they are the core's, the same for both apps:

- **Which logins are for a window** is Bitwarden's own rule, so that a login set up in
  Bitwarden's desktop app is offered for the same windows: a login is for a window if one
  of its addresses begins with `apptitle://` and the rest of that address is in the
  window's title, whatever the case of either. `apptitle://Remote Desktop` is for a window
  titled "Remote Desktop Connection". Add such an address to a login in its editor, among
  its website addresses. On a Mac, where a window is not titled after its app, the app's
  name counts as part of the title.
- **The login is listed at once** only when it is the one login for the window, and the
  window is not a web browser's.
- **Otherwise you are asked which login you mean**, in a small window with a box to look
  for any login in the vault: when there are several logins for the window, or none, and
  always for a web browser. A browser's window is titled by the page it shows, and a page
  calls itself what it likes: which site a page is from is something a browser's own
  extension knows, and this does not.
- **The login you choose can be remembered for the window**, so that you are not asked
  again: tick the box under the list. The app then adds an `apptitle://` address to the
  login, as if you had added it in the editor, and Bitwarden's desktop app goes by it
  too. The words in it are offered and yours to change: a window is mostly titled by
  what it shows and then its program, as in "notes.txt - Notepad", and what is offered is
  the last part, which stays the same. Whatever you make of them has to be in the
  window's title, or it would not be this window that is remembered. The panel says
  whether it was remembered, and why not if it was not, as when the server was not
  reached: the login is there to be typed all the same. Nothing is remembered for a
  browser's window, and it is not offered for an account whose vault this client reads
  and does not change.
- **Nothing secret is shown.** The panel shows a user name and a field that is not a
  hidden one. A password, a code and a hidden field are dots. A code is the one for the
  moment it is typed.
- **A login that asks for the master password** is listed once that has been given. **A
  locked vault** is unlocked first: the app comes forward at its lock screen and says what
  is waiting.
- **It types into the window the shortcut was pressed in, and no other.** The buttons are
  for use while that window is the one in front, and nothing is typed when another is.
  The panel goes when that window closes, when the vault is locked, and when nothing has
  been done with it for two minutes.

What it cannot do: tell a login form from any other place text goes. What you have it
type is typed wherever your cursor is.

On a Mac, typing into other apps and reading the titles of their windows takes the
Accessibility permission, which macOS has you give in System Settings under Privacy &
Security. The app asks for it when you turn this on, and its settings say whether it has
it.

A shortcut is written with a letter or a digit, and on a Mac it is pressed where the
keyboard has that letter or digit, as the keyboard is laid out: on a French keyboard the
A of a shortcut is the key that types a there, where an American keyboard has its Q, and
a digit is the key that has it, which types it with Shift. A layout that has no Latin
letters goes by the one the system falls back on for them. When another layout is chosen,
the shortcuts are listened for where their keys are then.

What is typed while Control, Option, Shift or Command is held could be taken for a command
by the app it is typed into, and a row's keys are pressed with some of them held. So on a
Mac nothing is typed until they have been let go of, and nothing at all if they are still
held three seconds later. On Windows the app lets go of them for the typing itself.

### The code, once a login was filled in

A website asks for the name and the password on one page, and for the authenticator's
code on the next as often as not. What filled the login in is gone by then. So where a
login that has a code was filled in and nothing took the code, the app shows the code
itself, in a small panel that floats beside the fields the login went into:

- after [the browser extension](#the-browser-extension) filled the login in at a page
  that has no field the page says is for a code, and
- on a Mac, after [AutoFill](#autofill) filled it in, which the system asks for the name
  and the password alone.

The panel says whose code it is and shows the code, in two halves, with a ring for the
time it has left, and the next code when that one has run out. It has two buttons.
**Copy** puts the code on the clipboard, as every secret the app copies is put there.
**Type** types it where your cursor is, in whichever program is in front, as you would
have typed it. Like the panel a login is typed from, this one never takes the keyboard,
so each button also has keys, written out beside it: the keys you hold for the typing
shortcut, with V to type the code and C to copy it. With Ctrl+Alt+B as the shortcut that
is Ctrl+Alt+V and Ctrl+Alt+C, and on a Mac ⌃⌥V and ⌃⌥C. They are listened for only while
the panel is there.

The panel comes up next to the fields: to their right where there is room, level with
the top of them, and else to their left, below them or above, and never over them, since
what you do next is in them or under them. The browser extension says where on the
screen the fields are that it filled in. AutoFill on a Mac is not told that by the
system, so there the app asks the system where the keyboard is, which is the field that
was filled in, if it has the system's leave to ask: the same leave that typing into
other apps takes. Where neither is known, the panel comes up where the pointer is. It is
yours to drag from wherever it comes up.

Either is the end of it: the panel goes once the code was typed or copied, and its close
button puts it away with nothing done. It also goes by itself: after two minutes, when
the vault is locked, when another login's code takes its place, when a login is typed
into another program, since the two panels are never up together, and when the code went
where it was asked for after all, as when the extension is called at the page that has
the field for it.

**Type** is there only where typing logins is turned on in the settings, and on a Mac it
needs the system's leave to type into other apps, which those settings ask for: without
it the button shows where that leave is given. **Copy** is always there.

When a code is offered, for how long, and which keys do what are the core's rules, the
same for both apps. The code is the app's to show: neither the extension nor AutoFill is
handed anything for this, each only says what it filled a login in for. With only the
command line holding the vault there is nobody to show a code, and none is offered.

## The Windows app

It has been started, and reads and changes a vault. It logs in, with the second step where
an account has one, locks, unlocks and logs out. An open vault has its places down the side,
by kind and by folder and with how many items each has; the items of the place that is
chosen; and the item that is selected, with its fields in groups, its files, the passwords
it had before, and the collections it is in. A field that is concealed is shown when asked
for, a code from an authenticator is shown as it changes with the time it has left, a field
is copied with a button beside it, and an address of a website is opened in the browser. A
login is shown with the icon of its website, in the list and beside the item, unless the
settings turn that off: the core fetches the icons and keeps them.

An item of any kind is made and edited in a form the core describes: its fields in groups,
each with the control the core says it is edited with, addresses and fields of the user's
own added and taken away, a password or an SSH key made on the spot, a folder to file it
in, and whether it is a favourite and asks for the master password again. Nothing changes
until it is saved. An item is marked as a favourite, moved to the trash and taken out
again, and deleted for good; a file is attached to it, saved from it and taken off it.
A folder is made, given another name and deleted, from the list of what can be made and
from a button that is there while a folder is looked in. A text or a file is shared by Send,
in the same editor; its link is copied, its password taken off, and it is deleted.

It is an SSH agent, if the settings say so: it lets `ssh` and `git` use the keys in the vault,
on the pipes the core listens on. When a program wants to sign with a key, the app comes
forward and asks, in the system's dialog, who is asking and what for, with no as the answer
Return gives. It comes in front of whatever is in front, which is the terminal `ssh` was
run in more often than not. While the vault is locked the lock screen says what is waiting
and what unlocking will come to. The settings show where the agent listens and copy the lines that
point `ssh` at it. The page of an SSH key item has the two buttons that make `ssh` use that
key for one server: one saves the key's public half to a file, in a dialog that begins in
the folder `ssh` keeps its files in, and one copies the lines for `~/.ssh/config` that name
the file. Whether to ask, how, what the lines are and which folder they look in, the core
says.

It is one app however often it is started: a second start brings the first one's window
forward. Unless the settings say otherwise it keeps an icon in the notification area, and
then closing its window does not end it. It goes on holding the vault for `nw` and for
`ssh`, and is found again by the icon, whose menu opens it, locks the vault and quits. Its
window comes back by itself when a program wants to use a key and has to be answered.
Started with `--quit`, it tells the copy that is running to end.

It types a login into another program's window, one field at a time, if you turn that on
in the settings: see [typing a login into another program](#typing-a-login-into-another-program).
The shortcut is Ctrl+Alt+B until you choose another, by pressing it on the button for it in
the settings. If Windows will not give the app the shortcut, because another program has
it, the settings say so. The panel that lists what a login has is a window that Windows is
told never to make the one in front: clicking in it leaves the cursor where it was.
What it cannot do: type into a window of a program that runs as administrator, which
Windows keeps other programs' keys from, and the app says so.

Each character is typed as itself and not as a key, so that it arrives as that character
whatever the keyboard's layout is and whatever method of typing a language is turned on.
A program that has not taken one such character in when the next arrives can take the
later one for both: the Notepad of Windows 11 made `test@example.cmm` of an address typed
all at once. So the next character waits for the one before to have been taken in. The
field that is typed into says when that is, through UI Automation, as it says it to a
screen reader: that its text has changed. Only that something changed is listened for,
never what to. A field that does not say, as a field for a password often does not, is
typed into by the clock, a character every 45 ms.

A shortcut with Alt in it could hand the other program's menu the keyboard. Windows gives
a shortcut's last key to the app and not to the program in front, which is left having seen
Alt go down and, when the hand lets go, come up with nothing between: and Alt by itself is
what puts the keyboard in a window's menu bar. What was typed next then went to the menu,
where every letter is a command. The Notepad of Windows 11 does this even while Ctrl is
held, when Alt is let go of first, and it made `mple.com` of an address: the first eight
characters were taken by its menus. So the moment a shortcut is heard, while its keys are
still held, the app has the program in front see a key between the two: one that is no
key, which no keyboard has and no program does anything at, with Ctrl lifted for that
instant so that it counts. The same is done for the keys of a row. And where a menu has the
keyboard all the same, as when Alt was pressed by itself, nothing is typed: the app asks
what has the keyboard, and does not type into a menu.

It starts with Windows, if you turn that on in the settings: Windows then starts it when
you sign in. The app asks for that the way a program that is not installed as a package
does, by entering itself among the programs Windows runs for you at sign-in. So it is in
Windows' own list, in Settings under Apps and Startup and in Task Manager, and can be
turned off there as well. What you turn off there is yours to turn on again there: the
app's settings then say that Windows has it turned off, with a button that opens the place,
and the app does not undo it. Started by Windows, the app starts in the notification area
and shows no window, if it keeps its icon there. Without the icon its window is there,
since there would be no other way to it. Whether it starts without a window is the core's
to say, of an app that something other than its user started, as it says it to the macOS
app. The entry names the app by where it is, so a copy that has been moved is no longer
started, and its settings show the switch turned off.

The app as a package does not enter itself anywhere: what a package writes there, Windows
keeps apart where nothing reads it. A package says in its manifest that it can be started,
and asks Windows, which keeps the answer and shows it in the same list. For whoever uses
the app it is the same switch, with the same no of theirs in Windows' settings that the app
does not undo.

### How the Windows app is handed out

Three ways, made from the same sources by `windows/package.ps1`, each with `nw`, the command
line, inside it:

- **A zip** of the app's folder, which runs where it is unpacked.
- **An installer**, made with [Inno Setup](https://jrsoftware.org/isinfo.php). It sets the
  app up for the user who runs it, in that user's own folder for programs, puts it on the
  Start menu, and asks for no rights the user does not have. Set up again over a copy that
  is running, it first tells that copy to end, the way anything tells it. It adds the
  folder `nw` is in to the PATH of that user's command lines, unless told not to, and only
  that folder: the app's own has what is the app's business alone. Taking the app away
  takes away what it had Windows start at sign-in, if that was this copy, and takes the
  folder off the PATH. What the app keeps is left: the account that is logged in and the
  settings are the user's, and logging out in the app is what removes them.
- **A package**, which is what the Microsoft Store takes. The Store signs what it hands out,
  so the package is built unsigned, and under the name the Store gave the app and the
  publisher it knows, where `package.ps1` is told them. Without them it is a package for
  trying, which the Store would not take. It starts `nw` by its name, as part of the
  package. Its version is the app's three numbers and a 0: see [the version](#the-version).

The same script makes a fourth thing, which is not the app: **`nw` by itself**, in a zip.

All three are the same app. What differs is what Windows does for a package, and the app
asks Windows at run time whether it is one:

- **Where its files are.** A program keeps them in `%LOCALAPPDATA%\nativewarden`, which
  `nw` shares. A package keeps them in the folder Windows makes for it and takes away with
  it, `%LOCALAPPDATA%\Packages\<the package>\LocalState`. It could not keep them where a
  program does: Windows quietly keeps apart what a package writes elsewhere under that
  folder, while a folder that was there already is read where it is, and one account's
  files would be in two places. The core says where, for an app and for `nw` alike.
- **Starting with Windows**, as above.
- **Visual C++'s runtime**, which the program does not start without. A folder has it beside
  the program. A package says that it needs it, and the Store installs it with the app.
  `nw` has it inside itself, and needs none: a command line is one file, put wherever its
  user keeps such things.

`windows/tests/Packaging.ps1` tries the installer and the package for real: it sets the app
up, holds the copy that was set up to the app's own tests that need no server, runs the `nw`
that came with it, looks that command lines are told where it is, and takes it all away
again; and then the same with the package, which it signs for the purpose with a
certificate it makes, has the machine trust for as long, and throws away. `nw` by itself it
unpacks and runs. It does nothing on a machine where the app is installed already.

The settings are a page of the navigation pane, where Windows apps have them: when the vault
locks, how long a copied secret stays on the clipboard, how often the vault is fetched
again, whether the icons of websites are shown, what a generated password is made of, with an
example of one, and the SSH agent. Which settings
there are, what kind of thing each is and which values to offer for it are the core's to
say, and a change is made and kept by the core at once. The page is part of the open
vault, and is not there while the vault is locked or nobody is logged in: no setting is
changed then. If the settings file was changed by something other than the app, which is
found out when the vault is unlocked, every setting is reset and the app says so in a
dialog: see [files](#files).

A secret that was copied is kept out of the clipboard's history, and taken off the clipboard
again after the time the settings give it, or when the app is closed before that, if nothing
else has been copied since. The search is in the title bar, with the account and what is
done with it: syncing, locking and logging out. One line under the places says what the app
is busy with or when the vault was last fetched, and what went wrong is said in a bar above
the list. The vault is locked when the PC goes to sleep, its screen is locked or the session
is switched away from, if the settings say so.

An item that asks for the master password again asks before it gives up anything it
conceals, and before it is thrown away. What cannot be taken back is asked about first:
when to ask either is the core's to say, and the app only puts the question.

The vault is unlocked with Windows Hello, by a face, a fingerprint or a PIN, if that is
turned on in the settings, which takes the master password. The lock screen then has a
button for it, and whoever opens the app or comes back to it and finds it locked is asked
without pressing the button, once: when that is, the core says. A program that wants to use
an SSH key is answered with Hello too, where the core says Hello's word will do. With the
vault open, Hello's own prompt says which key and what for, and comes up over the program
that asked: the app's window stays where it is, and whoever answered is back in their
terminal. Locked, the lock screen says it, and opening the vault with Hello is the yes.
Turning it off asks for nothing, and removes the key Hello kept.

Hello is asked in the two ways it has. A key that Hello keeps, and lets be used only once
it has seen its owner, signs the same bytes to the same signature every time: that
signature is the secret the core keeps the vault's key under, made again each time and
kept nowhere. And for a yes to a program, with the vault already open, Hello is simply
asked whether its owner agrees to what its prompt says. Whatever runs as you on the PC can
ask Hello for the same signature, and Hello will ask you: say yes to a prompt of Hello's
only when you were the one who asked for it.

Windows does not let a program put a window in front while someone is working in another
one: all it lets it do is have a button on the taskbar flash. That is the case every time
`ssh` in a terminal wants a key, and it holds for Hello's prompt as well, which is another
program's window and is left behind even where the app itself is in front. So the app
fetches what has to be seen. It does it the way other programs do: it hands the system an
input that is nothing, a movement of the mouse by no distance, after which Windows takes it
for the program that was last used and lets it put a window in front. Nothing is moved,
pressed or typed. A prompt that was asked for at the app is fetched from behind the app
only; one that answers a program somewhere else is put in front of whatever is in front.

What it does not do yet is under [what is missing](#what-is-missing).

It is designed from what Windows apps are, not from the macOS app: the window's own title
bar in the window's material, with the search in the middle of it; a navigation pane; fields
on cards, as the rows of a settings page are; forms of the system's controls with their
labels above them; what went wrong in an information bar where it happened; questions in the
system's dialogs; and the system's light and dark. Its words are in a resource file, one for
each language.

- **C++/WinRT and WinUI 3**, from the Windows App SDK, with the interface written in XAML. It
  is an ordinary program in a folder with the Windows App SDK beside it, and Visual C++'s
  runtime, so nothing has to be installed for it to run. The same sources are also built as
  a package, which is how the Microsoft Store has an app: see
  [how it is handed out](#how-the-windows-app-is-handed-out).
- **The core is linked in** as a static library, as in the macOS app. MSBuild runs
  `windows/build-core.ps1` before it compiles, which runs cargo for the platform and
  configuration being built. The compiler says which system libraries the core needs, and
  the build stops if the project does not link one of them.
- **It is built for ARM64 and x64.** It is developed on ARM64, and GitHub builds it for
  both, each on a runner of its kind, and keeps what it built with the run: a zip, an
  installer and a package. None is signed, so Windows asks before it runs one that was
  downloaded.

To build it, install Visual Studio 2026 with the workloads "Desktop development with C++" and
"WinUI application development", and in the second its optional C++ parts ("C++ WinUI app
development tools" and the Universal Windows Platform tools for C++). Building for ARM64 also
takes "C++ Clang tools for Windows": see [building and testing](#building-and-testing). Then
open `windows/NativeWarden.slnx`, or from a command prompt:

```
cd windows
msbuild NativeWarden.slnx -t:Restore -p:RestorePackagesConfig=true
msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=x64
.\tests\Offline.ps1 -Platform x64
.\package.ps1 -Platform x64                       # the zip, the installer, the package and nw by itself, into .\dist
.\tests\Packaging.ps1 -Platform x64 -Dist dist    # installs each, tries it, and takes it away
```

The installer takes Inno Setup 6, and `-Make Zip, Package, Cli` leaves it out. The version
is the core's: see [the version](#the-version).

The last line runs the app's tests that need no server. The tests start what was built, on a
profile of its own, and read and use its window through UI Automation, the way a screen
reader does: nothing is typed or clicked with the real keyboard and mouse. They need a
desktop to show a window on. The rest of the tests have one exception to that: to see that
the app comes in front of a program someone is working in, they make a window of their own
and click into it with the real mouse. They log in through the screen to an account
with two-step login, go through the vault and what is done with an item, the item that asks
for the master password among them, and then lock, unlock and log out. They copy to the
clipboard of whoever runs them, and replace what is on it; they attach a file and save one
through the system's own dialogs; and they write their files to the temporary folder. They
need the test server of
[building and testing](#building-and-testing), started on a machine that has Docker with
`NW_TEST_BIND` set to an address this one can reach:

```
$env:NW_TEST_SERVER = 'http://192.168.64.1:8181'
.\live-tests.ps1 -Platform ARM64
```

Windows Hello wants the face, the finger or the PIN of whoever is signed in, which a test
cannot give. So its tests, `tests\Hello.ps1`, run against a second build of the app, in
which Hello can be stood in for by a folder that says what Hello is to answer and is told
what Hello was asked. `live-tests.ps1` runs them where there is such a build, and says so
where there is none:

```
msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=ARM64 -p:NwStandIns=true
```

It is built beside the app, in `Release-standins`, and is not the app that is handed out:
that one has no stand-in in it. Everything but Hello itself is the same in both, so what
these tests show is when Hello is asked and what its answer comes to. That Windows' own
Hello is asked rightly is tried by hand.

Typing a login into another program is tested by `tests\Typing.ps1`, which `live-tests.ps1`
runs as well. It makes a window of its own to be the other program, presses the shortcut
and the keys of the panel's rows for real, clicks into fields and on the panel's buttons
for real, has a login remembered for a window and asks for it there again, and reads what
the app typed. So while it runs it has the keyboard and the mouse of the machine it runs on.

The browser extension is tested in a browser by `tests\Browser.ps1`, which is run by
itself and needs an account on the test server as the others do. It starts Edge, which
every Windows has, without a window and on a profile of its own with the extension in it,
serves a page with a login form, and has the extension called there. What it shows is the
whole way: Edge starts `nw`, `nw` asks the agent, and what the core gives is in the page's
fields. A test cannot open an extension's popup, so the same page is opened in a tab and
told which tab to act on, and the copy of the extension that is made for testing is let
into this machine's own pages without being called there. Edge finds `nw` by a key in the
registry that is the same for every profile of Edge: the test points it at its own `nw`
and puts it back as it was. It goes through the list of logins with the keys of the
keyboard as well. Run with `-BrowserArguments --disable-blink-features=Focusgroup`, Edge
does not make the list a menu by itself, and the popup's own way of doing that is what is
tried: the way a browser takes that knows no such thing, as Firefox does not.

Starting with Windows is tested in that second build too, by `tests\Startup.ps1`: a test
that entered the app where Windows looks would have it started on the machine it ran on,
the next time someone signed in. In that build the app keeps its entry, and what Windows'
settings say of it, under a key of the registry that the test names. That the app starts
without a window when it is started as Windows starts it is in the tests that need no
server.

With `NW_RENDER_DIR` set to a directory, each of them saves a picture of every screen it
visits. Like `nw`, the app keeps its files in `%LOCALAPPDATA%\nativewarden` unless
`NW_DATA_DIR` names another directory.

## The browser extension

Chrome, Chromium, Edge and the browsers made from them, and Firefox, have an extension for
this app. It is in `browser/`. Safari has none and needs none: there the system's
[AutoFill](#autofill) fills in.

The extension does nothing by itself. It has no vault, no keys, no login of its own, and
nothing is kept in it. It needs the app on the same machine, and is one more thing that
shows what the core says: it tells the app which page it was called at, lists the logins
the app says are for that page, and puts the one you choose into the page.

**Using it.** Call it at a page that asks you to log in, by its button in the browser's
toolbar or by its shortcut, Alt+Shift+L unless something else has those keys (on a Mac,
Command-Shift-L). It lists the logins for the page, by name and username, with
the first of them under the keyboard. Choose one and it is filled in, the popup goes, and
the cursor is left in the password's field. Where the vault is locked, or the app is not
running, it says so and offers to open the app, which is where a vault is unlocked.

Where the page has exactly one login, it is filled in at once, without being listed:
called at such a page, the extension is done before there is anything to choose. That may
be the wrong login, as where the right one is saved for another address. So called at the
same page again, by its button or its keys, the extension lists what there is, with the
field for looking through the vault, and what is chosen then takes the place of what was
filled in. Whether logins are filled in at once is a setting of the app's, beside the one
that has the extension answered, and is on as the settings start out. The extension's
own page of settings says how it stands.

A login that is not among those for the page is looked for by name, in the field above
the list, through the whole vault. One that is found and is saved for another site is not
filled in at once: the extension says that it is not saved for this site and asks, with
the button that leaves things as they are under the keyboard. That question is what
stands between a page that only looks like another and the other's password, so it is
asked every time.

The extension has a page of settings, among the browser's own for its extensions. It says
which keys call the extension, or that none do, as where the browser has those keys for
something of its own, and it leads to the browser's page where they are changed: a
browser keeps its extensions' shortcuts itself. It says whether logins are filled in at
once, which is changed in the app. And it has the switch for the button in the page.

**A button in the page**, for whoever wants one: it is off until it is turned on, on the
extension's page of settings. With it, a small NativeWarden button shows at the end of a
field for a username or a password while you are in it and it is empty. Pressing it calls
the extension as its button in the toolbar does, and that is all it is: one more way to
call it. The list is still the browser's own popup, which no page can draw over or press,
and opened from inside a page it always has a login chosen, even where the page has only
one: a page can have something pressed that was not meant to be, and nothing that starts
inside a page fills anything in by itself. Once you type into the field the button goes,
so that it is never over what you type.

For the button to be in pages at all, the browser has to let the extension into every
page you open. It asks you when you turn the switch on, in its own words, which are
about reading and changing what is on every website: that is what a browser calls being
in a page. What the extension does there is said under what it asks of the browser,
below. Turning the switch off takes the button out of the pages it is in and gives that
leave back. It needs Chrome or Edge 127, or Firefox 149, or later: before those a browser
opens an extension's popup only for its own button.

**It is turned on in the app**, under Settings, and is off until then. Turned on, the app
tells the browsers on the machine where it is, and answers the extension. Turned off, it
takes that back and answers nothing. `nw browser` says how it stands and which browsers
were told, and `nw browser on` and `nw browser off` do the same from the command line.

**What it is given, and what not.** These are the core's rules, and the core holds to
them whatever the extension asks:

- It is told of the logins for the page it is on, by the same rules as anything else
  that fills logins in: see [AutoFill](#autofill). Of others it is told only what was
  looked for by name, a short list at a time, each said to be for the page or not, and
  nothing secret of any. It cannot list the vault.
- It is given a login at a page the login is for. One that is for another site is given
  only where the extension says that the person was shown so and chose it all the same:
  without that, a login named at a page it is not for is not found. The page it names
  when it asks is the page the browser says it is on at that moment.
- A login that asks for the master password again is listed and not given. The master
  password is never typed into a browser.
- Nothing is filled in without your calling the extension at the page. Where one login
  is filled in at once, it is the only one for the page, never one that was looked for
  or that is for another site, and whether that is done at all is the core's to say: the
  extension is told which login it is, and decides nothing.
- A login is filled in at once only where the extension says that it was the browser's
  own button or keys that called it, which a page cannot press. Called by the button in
  a page, or by an extension that does not say what called it, the core names no login
  to fill in at once, and one is chosen.
- Which field of the page gets what is the core's to say as well. The extension says what
  the page has to type into, and is told which field is for the username, which for the
  password, and which for a code. A field the page says is for a new password is never
  given the old one, and a one-time code goes only into a field the page says is for one.
  Where a login has a code and the page no such field, the app offers the code itself
  afterwards, to be typed or copied where the site asks for it next: see
  [the code, once a login was filled in](#the-code-once-a-login-was-filled-in).

**What it asks of the browser** is to act on the tab it is called at, when it is called
(`activeTab` and `scripting`), and to talk to the app (`nativeMessaging`). It does not ask
to read every page, and runs nothing in a page until it is called there. What it has
behind its pages is not kept running: the browser starts it when the button in a page is
pressed, and ends it afterwards. A browser that is not asked to fill anything in is not
slowed by it at all.

With the button in the page turned on, one thing is different, which is why it is yours
to turn on. The browser then lets the extension into the pages of every website, and
puts one small script into each: into the page itself, and not into the frames in it.
That script listens for where the keyboard goes. Of the one field the keyboard is in, it
looks at what kind of field it is, what the page says belongs in it, and whether it is
empty, and while its button is shown it follows where that field is. It reads nothing
else of a page, watches nothing for change, keeps nothing, and tells nobody what it
sees: all it ever says is that its button was pressed, and it takes only a press of your
own for one, not one that a page's script makes up. Which field gets which part of a
login is still the core's to say, once a login is chosen. Where the button shows is a
rougher thing, decided in the extension, because asking the app would start `nw` for
every field you go into: a field for a password, unless the page says it is for a new
one, and a field for words beside one. A page can tell that the button is there, and so
that you have the extension.

### How it reaches the app

A browser gives its extension one way to reach a program on the machine. The extension
names a program by a name the browser was told, here `app.nativewarden`. The browser
starts that program, hands it what the extension says on its standard input, and gives
the extension what the program answers on its standard output.

The program is `nw`, the command line that comes with the app. Started by a browser, it
is not a command line: it answers the extension's four questions and nothing else, which
logins there are for a page, what goes into the page for the one that was chosen, to
bring the app forward, and how things stand, for the extension's page of settings. It asks whoever holds the vault as it does for any command, and
starts nothing: with no app running, it says so. It answers only this app's extension,
which a browser names when it starts the program.

A browser starts only a program it has been told of, in a small file that names the
program and the extension that may have it started. On a Mac and on Linux each browser
looks for that file in a folder among what it keeps for its user. On Windows it looks in
the registry for where the file is. Whoever holds the vault writes these for the browsers
that are there, for as long as the setting is on: Chrome, Chromium, Edge, Brave, Vivaldi
and Firefox. A browser that comes later, installed or first run after the setting was
turned on, is told without anything being done for it: whoever holds the vault looks for
browsers again whenever something about the vault changes, and once a minute besides.
Until then the extension says that the browser cannot find the app, and that it will
within a minute. For one that is not among them, `nw browser manifest` prints the file, and
`nw browser manifest --firefox` the one Firefox takes.

Only the files a browser's `nw` would find are told of: a test's own profile, or one that
`NW_DATA_DIR` names, tells no browser anything.

The extension and `nw` speak a few messages with a number of their own, which is neither
the version nor the agent's. The extension comes from a browser's store and the app from
elsewhere, so the two are seldom of one version. Where one of them speaks messages the
other does not know, the extension says which of the two to update.

### Making it

```sh
cd browser
npm ci                # once: the TypeScript compiler, and what it knows of a browser and of Node
npm run build         # makes dist/chromium and dist/firefox, and a zip of each
npm run check         # holds what that makes to what has to be so of it, without a browser
```

It is written in TypeScript, in `browser/src`, and takes Node 22.18 or later, which runs
the two scripts that make and check it as they are. The compiler is TypeScript 7, and it
and the two sets of types are all that is brought in, each by the exact version that
`package-lock.json` names: nothing of them is in the extension. The compiler turns each
source into one script that a browser runs, readable as it was written, with nothing put
together or made small. One thing is put into one of them afterwards, which is the
picture on the button in a page: the extension's icon, written out as text, so that a
page is shown it without anything being fetched and without the extension's files being
open to pages. A browser's store that wants the sources of what it is handed can be
given this folder and those three lines.

Each folder is the extension as that kind of browser loads it: in Chrome or Edge, under
Extensions, with Developer mode on, by **Load unpacked**; in Firefox, as a temporary
add-on from `about:debugging`. The sources are the same for both. What differs is the
manifest, which the script writes, with [the version](#the-version) the core has and the
icons that [`icons/generate.py`](#the-icon) made.

What the extension and `nw` say to each other is written twice, in `browser/src/messages.ts`
and in `cli/src/browser.rs`. The check holds the first to the second: the name, the number
of the messages, and the words for how things stand.

The list of logins is a menu, gone through with the arrow keys, Home and End. A browser
that knows a menu in a page makes it one by itself. For one that does not, Firefox among
them, the popup does it.

The app answers the extension by its id. A copy loaded from `browser/dist/chromium` has
the id that the key in its manifest gives it, and Firefox's has the id its manifest says.
A copy from a browser's store has the id the store gives it, which has to be added to the
ones the core lets ask (`nw_core::browser`) when there is one.

### The stores

Neither the Mac App Store nor the Microsoft Store lets an app do what this takes without
being asked, and nothing here has been tried in a copy from either.

- **The Mac App Store** has an app run in a sandbox, where it may write only into its own
  folders. The browsers' folders are not among them, so telling a browser takes an
  exception for each folder, which Apple reviews. `nw` would have to be sandboxed as well,
  and reach the app through the folder the two share.
- **The Microsoft Store** has an app run as a package, and what a package writes into the
  registry Windows keeps apart, where no browser sees it. Writing the keys for everyone to
  see takes a capability that Microsoft has to allow. Until then a copy of the app that is
  a package tells no browser anything, and says so in its settings. A browser starts a
  packaged program by its alias, which the package already has for `nw`.

Bitwarden's own app does both, which is how it is known that they can be done.

## Layout

```
core/                 the Rust workspace (run cargo from here)
  include/            nativewarden.h, the generated C header, committed
  crates/
    nw-core/          all logic: protocol, vault, sync, storage, session state, and
                      what an app shows
    nw-crypto/        Bitwarden's encryption: keys, and what is encrypted with them
    nw-agent/         the local agent and its wire protocol
    nw-ffi/           the C ABI; builds the static library the GUI shells link
    nw-testkit/       test support: creates accounts and items on a test server
  reference/          Bitwarden's own implementation, as a program the tests compare with
macos/                Swift + AppKit: an Xcode project, and a script that builds the core
windows/              C++/WinRT + WinUI 3: a Visual Studio solution, and a script that builds the core
linux/                Vala + GTK4 (not started)
cli/                  the `nw` command, a member of the core/ workspace
browser/              the extension for Chrome, Firefox and their relatives, and what makes it
icons/                the app's icon: one drawing, and every platform's icon made from it
```

There is deliberately no `Cargo.toml` at the root. Each shell is a plain project in its own
toolchain, and the only thing it takes from `core/` is a static library and a header.

## The icon

The app's icon is one drawing, `icons/source.svg`, and it is the only thing of the icon that
is edited by hand. `icons/generate.py` makes every platform's icon from it, and what it
makes is committed beside it, so that building an app needs nothing but the repository:

```sh
python3 icons/generate.py     # needs rsvg-convert, which comes with librsvg
```

What differs between platforms is how the drawing is framed, never the drawing:

- **macOS** has an icon's tile take 824 of a canvas of 1024, with room around it, which is
  how an icon comes to sit level with the ones beside it in the Dock. The drawing is fitted
  to that, in an asset catalog, `icons/macos/Assets.xcassets`, which the Xcode project takes
  from where it is.
- **Windows** shows an icon as small as 16 dots across and gives it no room of its own, so
  the tile fills the canvas. `icons/windows/NativeWarden.ico` has every size Windows asks
  for, and the program carries it: Windows shows it for the program, the app's window says
  that it is its icon too, its title bar draws it before the app's name, and it is the icon
  in the notification area.
- **Linux** gets the drawing as it is, at the sizes an icon theme has and as the drawing
  itself, laid out as a theme lays them out under `icons/linux/hicolor`, by the app's id.
  Nothing uses them yet.
- **A browser** shows its extension's icon small, in its toolbar, with no room of its own,
  so there the tile fills the canvas too. They are in `icons/browser`, and the largest of
  them is the one a browser's store shows, which wants the picture to take three quarters
  of it. `browser/build.ts` puts them into the extension.

After changing the drawing, run the script and commit what it changed. Nothing checks the
icons against the drawing by itself: another version of librsvg may round a dot otherwise.

## How the pieces fit

- **The core owns the logic**, including presentation state such as which screen is showing, the
  filtered item list and form validation. A shell renders state and sends commands. That goes
  further than it may sound. The core says what each field of an item is, whether a click
  copies it and what a browser may open for it; which heading a field goes under and what it
  is edited with; which commands can be done just now and which an item has at all; how
  the login form stands, down to whether a server's address is one to warn about and which
  method a code is to come from; when to
  ask for the master password again, and whether the last answer was wrong; how a request to
  use an SSH key is to be put, by a fingerprint or in words, and what the answer comes to;
  what the one status line shows; and the small tables, such as the kinds of item there are
  and what the number of each setting stands for. A shell has the words, the pictures and the
  layout, and no rule of its own to get wrong or to get differently from the next shell.
- **The shells own platform mechanism**: Keychain, Touch ID, Windows Hello, Secret Service, the
  clipboard. The core keeps the policy, such as what is stored, when to prompt and when to lock.
- **The GUI shells link the core statically** through the C ABI in `nw-ffi`.
- **The CLI is the fourth shell.** `nw` is a thin client of the agent; asking for the master
  password on a terminal is its platform mechanism.
- **Everything is written here, the cryptography included.** `nw-crypto` implements
  Bitwarden's encryption on the RustCrypto libraries, the same ones Bitwarden's own Rust code
  is built on: it contains no cipher, only the rules for which key encrypts what and how the
  result is written down. See [the cryptography](#the-cryptography).

## The C library

`cargo build -p nw-ffi --release` produces `core/target/release/libnativewarden.a`
(`nativewarden.lib` on Windows). Together with `core/include/nativewarden.h` that is everything
a GUI shell takes from this repository. The header documents every function; this is the shape
of it.

```c
static void on_change(void *context) {      /* on the main thread, thanks to dispatch */
  MyApp *my = context;
  NwSnapshot *snapshot = nw_app_snapshot(my->core);
  if (nw_snapshot_screen(snapshot) == NW_SCREEN_UNLOCKED) {
    for (size_t i = 0; i < nw_snapshot_item_count(snapshot); i++) {
      show_row(my, nw_snapshot_item_id(snapshot, i), nw_snapshot_item_name(snapshot, i));
    }
  }
  nw_snapshot_free(snapshot);
}

static void dispatch(void *context, void (*function)(void *), void *argument) {
  /* The toolkit's "run this on the main thread, later": dispatch_async_f, g_idle_add,
     DispatcherQueue.TryEnqueue. */
}

NwAppOptions options = {0};
options.host_agent = true;                  /* answer the `nw` command line as well */
options.on_change = on_change;
options.dispatch = dispatch;
options.context = my;
my->core = nw_app_new(&options, &error);

nw_app_unlock(my->core, password);          /* returns at once; on_change follows */
```

- **Commands never block.** `nw_app_login`, `nw_app_unlock`, `nw_app_sync` and the rest return
  at once. What they lead to arrives as a change to the state, including a failure, which is a
  problem code and a sentence in the snapshot.
- **State is read from snapshots.** A snapshot is an immutable picture of everything a shell
  draws: which screen, what the app is busy with, the filtered list, the selected item. Its
  strings live until the snapshot is freed, and it can be read from any thread.
- **Changes are announced, not delivered.** `on_change` says only that something is different;
  the shell takes a new snapshot. Revision numbers for the list and for the detail say which
  part to redraw.
- **Snapshots hold no secrets.** A password in a snapshot has no value. `nw_app_reveal` returns
  one when the user asks to see or copy it, and `nw_app_totp` the current authenticator code.
- **An item is edited in the core.** `nw_app_edit_selected` or `nw_app_new_item` opens an
  editor, and the snapshot says that one is open, whether what is in it has changed, and
  whether it can be saved. What is in it is the draft, which holds the item's secrets and so
  is not in the snapshot: `nw_app_draft` returns a copy to build controls from. A shell passes
  on what is typed with `nw_app_draft_set_value` and the like, asks for rows to be added and
  removed, and calls `nw_app_save`. It builds its controls again only when the snapshot's
  draft revision has gone up, which typing does not cause. The draft says what each control
  is to be, with `nw_draft_field_control`: a line of text, a secret, several lines, one of a
  few choices, a yes or a no, a file, or something that is only shown. It also says which
  groups the fields are edited in, in order, under which heading, and where more can be
  added, and whether what is edited has a folder, can be a favourite and can ask for the
  master password again, which a Send cannot.
- **What can be done is the core's to say.** `nw_snapshot_can` says for each command whether
  it can be done just now, which is what greys a menu item, and `nw_snapshot_offers` whether
  what is selected has it to do at all, which is what its buttons are made from.
- **The places to look in are the core's.** A snapshot lists them, for a sidebar: everything,
  the favourites, each kind of item, each folder, the Sends, the trash, each with a count.
  A shell gives them names and pictures and says which was chosen.
- **A Send is listed, shown and edited through the same functions as an item.** It says what
  it is by its kind, and its fields have roles of their own. Its link is a concealed field:
  `nw_app_reveal` makes it.
- **The login form is the core's.** Where the login goes is told to the core as it is
  typed (`nw_app_set_login_server`), and the snapshot answers whether to warn that the login
  would cross the network unencrypted and whether the user has said that this is meant. That
  yes is for one address and one login, and it is the core that takes it back. For the
  second step the snapshot says which method the code is to come from, whether there are
  methods to choose between, whether a code can be had by email, and whether one can be
  entered at all; `nw_app_answer_code` answers whichever step the login is waiting at. A
  shell passes on what is typed and chosen, and keeps none of these rules.
- **An item can ask for the master password again**, and it is the core that does the
  asking. Before a shell shows, copies or saves anything of an item, and before it edits
  the item, takes a file off it, moves it to the trash or deletes it, it tells the core what
  is wanted with `nw_app_ready_for`, whatever the thing is, and does it if the answer is
  yes. Where the answer is no, the core remembers what was wanted, and the snapshot says
  that the password is being asked for, for which item, whether the last answer was wrong
  and whether one is being checked. The shell shows the question and passes on the answer.
  Once the password has been given, `nw_app_take_granted` hands back what was wanted, for
  the shell to do; if the question is declined or the item is left, it is forgotten. A
  shell keeps nothing of what is pending. Until the password has been given the library
  hands out nothing concealed of that item and throws none of it away, so a shell cannot
  forget to ask. The password is given for the item while it is being looked at: one that
  went into the trash asks again there before it is deleted. Taking it back out of the
  trash is not asked about.
- **What cannot be taken back is asked about first, and it is the core that asks.** Logging
  out, deleting an item, a Send or a folder, taking a file off an item, and closing an
  editor with changes in it do not happen when their command is called: the command puts a
  question into the snapshot, `nw_snapshot_confirm`, with the name of what it is about. A
  shell asks the user, in its own words, and `nw_app_answer_confirm` is what does the
  thing. A shell that never asks cannot lose anything, and no shell decides when to ask.
  The question goes away by itself when what it was about does, and the shell then takes
  it off the screen. What cannot be done anyway is not asked about: the command says why.
- **A request to use an SSH key is put the way the core says.** `nw_snapshot_ssh_question`
  is none, the device, or words. A shell that had the device vouch for the user says how it
  went with `nw_app_device_answered`, and the core does what that means: a proof opens a
  locked vault and is the yes where a proof will do, calling it off is the no, and where no
  proof came the question is put in words.
- **When the device is asked to open the vault unprompted is the core's to say.** A shell
  says that the user has come to the app, with `nw_app_note_present`, and asks the device
  when `nw_snapshot_asks_device` says to: for a locked vault that the device can open, once
  each time it is locked, and not for locking it. The answer goes to
  `nw_app_device_answered` like any other.
- **A login's code is offered by the core and shown by the shell.** What fills a login in
  says what it filled it in for, as `nw_filler_credential` is told and as the browser
  extension's fields say. Where that leaves a code with nowhere to go, the snapshot has
  an offer, `nw_snapshot_code_offer`, and the shell shows the code, which it asks for
  with `nw_app_offered_code`, in something that floats and takes no keyboard. It takes
  the code to type it or to copy it with `nw_app_take_code`, which ends the offer, puts
  it away with `nw_app_dismiss_code`, and listens for the keys `nw_app_code_shortcut`
  says while it is shown. How long an offer stands and what ends it are the core's.
- **Settings are numbers the library offers values for.** `nw_app_setting` and
  `nw_app_setting_choice` say what each is and what to offer; `nw_app_set_setting` changes
  one at once and writes it down. Only while the vault is open: locked, or with nobody
  logged in, the change is refused, and so is `nw_app_disable_device_unlock` on a locked
  vault. `NW_COMMAND_CHANGE_SETTINGS` says beforehand whether one can be changed, which is
  what a shell has its settings there by.
- **Typing a login into another program is the shell's to do and the library's to
  decide.** A shell has the shortcut, finds which window was in front, and says so with
  `nw_app_type_into`. From then on the snapshot says where the request has got to
  (`nw_snapshot_typing_stage`): the vault is to be unlocked, the user is to say which
  login they mean, the master password is to be given, the login is there to be typed, or
  nothing typed would reach the window. At the stage that has the login, the snapshot
  lists what it has to type (`nw_snapshot_typing_field_count` and its companions, with
  nothing secret among them), and a shell lists that in something that does not take the
  keyboard from the window being typed into. For the one the user points at, it takes
  what to type with `nw_app_take_typing`, and types it where the cursor is. Which logins
  are for a window, when the user is asked, what a login has to type and which keys make
  a shortcut (`nw_app_typing_shortcut`, `nw_app_set_typing_shortcut`) are rules of the
  library's. So is what the keyboard does while the login is listed: the library says
  which keys type which of the things listed (`nw_app_typing_field_shortcut`), a shell
  listens for them while it lists them, and `nw_app_type_into` for the window whose login
  is listed already ends the request, which is how the shortcut puts the list away. And
  so is remembering a login for a window: the snapshot says whether that is offered and
  by which words (`nw_snapshot_typing_remember`), a shell passes the words on with the
  choice (`nw_app_typing_choose`), and the library makes the address of them, refuses
  words the window's title does not have, adds the address to the login as any change to
  an item is made, and says in the snapshot how that went
  (`nw_snapshot_typing_remembered`, `nw_snapshot_typing_remember_problem`).
- **Whether the app starts without a window is the library's to say.** What started the
  app only a shell knows: its user, or the system as the user logged in, or a part of the
  app that runs elsewhere. A shell says which, once, as it starts, and
  `nw_app_starts_quietly` answers whether it keeps its window to itself: it does when
  nobody asked for it and it keeps an icon to be found by.
- **What the user is to be told is in the snapshot until they have been.**
  `nw_snapshot_notice` says that the settings were reset because their file was not as the
  library wrote it, which it finds out by the file's signature when the vault is unlocked.
  A shell says so in its own words and then calls `nw_app_dismiss_notice`. The number that
  has a shell read its settings again goes up when they are reset, as for any other change.
- **Icons are handed over as files.** `nw_app_icon` returns the bytes of an image for a host
  a snapshot named, or null if there is none yet, and never waits: when one arrives, a
  revision number in the snapshot goes up and the shell asks again.
- **After `nw_app_free` returns, the shell is not called again**, so it can let go of what
  `context` points to.
- **Nothing crashes on bad input.** A null pointer, an index past the end or text that is not
  UTF-8 gets a null or zero answer.

The library covers everything the macOS app does, and nothing in it is particular to the Mac:
logging in, with two-step and new-device codes, unlocking, the places and the searchable list,
an item's detail, its attached files and its earlier passwords, making and editing items of
every kind, attaching files and removing them, folders, collections, the trash, Sends, icons,
settings, generating passwords, unlocking with a secret that the device keeps, hosting the
agent, and being the face of the
SSH agent: the request that waits for the user, the answer, and the lines that set `ssh` up.

A program that links the static library must also link a few system libraries, which differ by
platform and are listed by:

```sh
cd core
cargo rustc -p nw-ffi --release -- --print native-static-libs
```

## The cryptography

A password manager's cryptography is the part that must not be wrong, so this is what was
done, and what was not.

`nw-crypto` does not implement a cipher. AES, HMAC, PBKDF2, Argon2, HKDF, RSA, AES-GCM and
XChaCha20-Poly1305 come from the [RustCrypto](https://github.com/RustCrypto) libraries. What
it implements is Bitwarden's scheme on top of them, of which there are two.

The **classic encryption**, which most accounts use: the master key derived from the master
password, the user key it unwraps, values encrypted with AES-256-CBC and authenticated with
HMAC-SHA256, and keys handed between accounts with RSA. This is read and written. It was
written from the formats as Bitwarden documents them and as [rbw](https://github.com/doy/rbw)
implements them.

The **newer encryption**, which Bitwarden is moving accounts to: keys and values wrapped in
[COSE](https://www.rfc-editor.org/rfc/rfc9052) objects that say which key and cipher made
them and what they hold, encrypted with XChaCha20-Poly1305 or
[XAES-256-GCM](https://c2sp.org/XAES-256-GCM), and the contents of a vault item sealed as one
document instead of field by field. This is **read and not written**: such an account can be
logged in to, searched and read from, and nothing can be added to it or edited in it.
Signatures, which these accounts also carry, are not checked; reading a vault does not need
them.

Two things about the newer encryption are different in kind from the rest, and are said here
rather than left to be found:

- It was not written from an independent description, as the classic part was. Its layout,
  down to the numbers of the fields and the order of the checks, was learned from Bitwarden's
  own implementation and its test vectors, and then written anew here: a CBOR and COSE reader
  of this project's own, in place of the libraries Bitwarden's is built on, and none of its
  code.
- One construction is put together here that a library could have supplied. XAES-256-GCM is
  AES-256-GCM under a key derived for each value; no finished library for it has been
  released, and it is a dozen lines over AES, which give the answers worked out in its
  specification.

Where there was a choice, it takes the stricter one:

- A value is authenticated before anything else is done with it, and a value with no
  authentication code is not read at all. That includes the two obsolete formats that never
  had one: reading them would let whoever stores a vault swap an authenticated value for one
  that is not.
- A value of the newer encryption is taken for what it says it is: it is only tried with the
  key it names, a key is only taken out of a value that says it holds one, and what was
  sealed as one thing does not open as another. In five places this refuses what Bitwarden's
  own implementation would read and no client writes, such as padding that only looks right
  from the end; a test keeps the list.
- A server names the key derivation settings before a client has proved anything to it, so
  settings too weak to be safe are refused, and so are settings that ask for more work than
  any server hands out, which would keep the machine busy for as long as a server liked.
- Keys are wiped from memory when they are no longer needed, and so is what the ciphers and
  the key derivation worked with. They are not locked into memory, so one could still reach
  swap. A process that holds them leaves no core file when it crashes. On Linux, where a
  crash is as a rule handed to a program that collects them, the process is also marked as
  not to be dumped, so that nothing is handed over; the same mark keeps other processes of
  the same user from attaching to it as a debugger does.

The server is not trusted with more than it has to be, which is the ciphertext and who may
have it. Where it could have had more, it is held to this:

- **What an edit adds is encrypted under the keys the item was read with.** An edit fetches
  the item fresh, and a fresh copy says which organisation's key, or which key of its own,
  it is kept under. A key for an organisation is whatever was encrypted to the account's
  public key, which a server holds, so a copy that named an organisation of the server's own
  making would have had the new values written for the server to read. An edit is made only
  to a copy that says the same about its keys as the one that was read and shown; a Send
  likewise. An id that two entries lay claim to is nobody's: neither is shown or edited, so
  there is never one copy to look at and another to be compared with.
- **An address is read only with its checksum.** Each field of an item is encrypted on its
  own, with nothing in it that says which field it is, so a server could put a password
  where an address belongs, to be shown in the clear. Bitwarden's clients keep an encrypted
  hash beside each address for that reason. In an item with a key of its own, an address
  without the hash, or with another's, is dropped; an older item has none and is taken as it
  is. An item made here is given a key of its own, so that it is held to this, wherever the
  server says it is of a version that keeps such a key (2024.2 or later, which Vaultwarden
  says too); a server that does not say is sent the item as an older one.
- **The settings file is signed with a key of the vault's.** The settings are not secret
  and are kept in the open, but who may change them is whoever has opened the vault. So
  the file carries an HMAC-SHA256 code under a key derived from the user key with HKDF,
  for this purpose alone, over what the file says with every name in order. It is held
  against the file when the vault is unlocked, and a file that fails is not used at all.
  The key is the account's, so another account's file fails as well.
- **The master password is checked against the open vault.** Where an item asks for it
  again, or a way to unlock with the device is set up, the password has to open the very key
  the vault is open with, and not just whatever key the server last sent wrapped.
- **Answers have a size, and addresses are not followed.** An answer from the API is read up
  to 256 MB and what the server announces up to 256 KB. A server that answers "ask over
  there" is not followed, so a login is never posted anywhere but where it was sent; only a
  file is fetched from wherever the server says it is kept, by a client that says nothing
  about who is asking, and never in the clear when the server itself is reached over an
  encrypted connection.

Some of what a server says in the clear decides things all the same, and is taken on trust,
as it is by Bitwarden's clients: which domains count as one another when a login is looked
for, how each address is matched, and whether an item asks for the master password again. A
server that lied about those could have a login offered on another site, or a question not
asked. It could not read anything by it.

What is wiped, and what is not. The text of a secret that leaves the core is written over
when it is let go of: a field that was revealed, a generated password, a code, the draft of
an item in the editor, the login the AutoFill extension is handed, the master password on its
way to the key it is made into, and each line that crosses the socket between the command
line or the extension and whatever holds the vault, at both ends of it and in what it was
read into. What is not: the fields of the items
while the vault is open, which are ordinary strings and are let go of as the vault locks
without being written over, and whatever copy a shell makes to put a secret into a text
field, which is the system's to keep.

It has not been audited. Until this crate, the project used Bitwarden's own implementation,
which is part of software that Bitwarden has audited by outside firms and that far more people
have read. That assurance is what was given up for a library whose licence is the project's
to choose. What stands in for it is the testing described under
[what is missing](#what-is-missing), and the code being short enough to read.

## The version

There is one, and it is written in one place: `core/Cargo.toml`, as the version of the
workspace's packages. The core is built with it, and so is `nw`. Nothing else has a version
of its own: the macOS app, the Windows app, their installer and package, `nw` by itself and
a release all take it from there, and the Linux app will. To bring out another version,
that one line is changed, and a release is tagged with what it says.

`core/version.sh` says it to a script, and `windows/version.ps1` reads the same line for
the scripts there. The Mac's project is told it before each build, by `macos/write-version.sh`,
and the Windows program's resources by `windows/write-version.ps1`. The apps ask the core
which version it is where they say so, and a test on each system holds what was built to
what the core says.

A version is three numbers and nothing more: `1.2.0`. There are no pre-releases. What is
not ready is given no version of its own and no tag, and the only tags that say a version
are those of releases, as `v1.2.0`. `core/version.sh` refuses anything else that is written
there. So everything that counts a version in numbers says exactly what the core says:

- **A Mac app's bundle** and **a Windows program** have the three numbers.
- **A Windows package** has four: the three, and a 0, so that `1.2.0` is 1.2.0.0. The
  Microsoft Store keeps the fourth number for itself and refuses a package whose fourth is
  not 0.
- **The browser extension** has the three numbers, which `browser/build.ts` reads from
  the same line. A browser of the Chromium family takes no version that is all zeros, so
  while the version is 0.0.0 the extension is numbered 0.0.0.1 there, and says by name
  that it is 0.0.0.

**The version is `0.0.0` for now**, which is to say that there is no first version yet. It
becomes `1.0.0` when the apps are ready to be brought out. Until then no package can be
handed to the Store, which takes none whose version begins with 0.

The parts of this also have numbers of another kind, by which one tells whether another
speaks as it does: the agent and what asks it, and the browser extension and `nw`. Those
are not versions, and until there is a first version they all stay at 1, whatever changes
in what is said: nothing from before is anywhere to be told apart. After that each goes
up when what it counts changes in a way an older copy would misread.

## Building and testing

```sh
cd core
cargo build        # everything Rust, including the CLI at target/debug/nw
cargo test         # needs no server; also fails if the committed C header is stale
```

The macOS app has tests of its own, which run inside the app and drive its real window
without putting it on screen:

```sh
xcodebuild test -project macos/NativeWarden.xcodeproj -scheme NativeWarden -destination 'platform=macOS'
macos/live-tests.sh     # the same, plus the whole slice against the test server started above
```

Set `NW_RENDER_DIR` to a directory for the second and it saves a picture of every screen it
visits. The first needs no server, and still covers the item list, an item and the editor: it
puts one of Bitwarden's test vaults on disk, as a login and a sync would have left it, and
unlocks that.

The tests include a small shell written in C and another in C++
(`core/crates/nw-ffi/tests/c`). Both are compiled against the committed header with warnings
as errors, linked with the static library, and run. That takes the platform's C compiler, which
building the core needs anyway; the C++ one is skipped on a machine with no C++ compiler.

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

On GitHub there are five workflows, and four more that those call to build what is handed
out: the Mac app, the Windows app, `nw` for Linux, and the browser extension.

- **A pull request is checked**: the formatter, the linter and the tests on Linux, macOS and
  Windows, the server-backed tests on Linux, the macOS app's own tests that need no server,
  and the Windows app built for x64 with its tests that need no server.
- **A pull request's author has agreed** to the [Contributor License Agreement](CLA.md):
  the box for it in the pull request's description is ticked. The maintainer's own pull
  requests are let by. See [contributing](#contributing).
- **A push to `master`** is checked the same way, and the apps are built as they would be
  handed out. The macOS app: optimised, for both kinds of Mac, in a disk image, which is
  kept with the run. It is signed ad hoc. Started by hand, the same workflow signs and
  notarises instead, which is how to try that without releasing anything. The Windows app:
  for x64 and for ARM64, each on a runner of its kind, as a zip, an installer and a package,
  each of which is then tried on that runner, and all of which are kept with the run. And
  `nw` by itself, for every system it is handed out for: the Mac's taken out of the Mac app
  as it was signed there, the Windows ones built with the Windows app, and the ones for
  Linux built and run on runners of their own. And the browser extension, as a zip for
  each kind of browser, held to what `browser/check.ts` says has to be so of it. No
  browser is started there.
- **A tag such as `v1.2.0`** makes a release: the checks again, the apps built from nothing
  but the sources, the Mac's signed with a Developer ID certificate and notarised by Apple,
  and the Mac's disk image, the Windows zips and installers, `nw` by itself for each
  system and the browser extension for each kind of browser published as a GitHub release,
  each held first against the digest its build gave for it. The tag has to
  say the version that `core/Cargo.toml` says, which is the one `nw --version` and the apps
  report, and a tag with anything after its three numbers starts nothing: there are no
  pre-releases. The package for the Store is not published there: it is left with the run, to be
  handed to the Store, and is made under the Store's name for the app only where three
  secrets say what that is: `STORE_PACKAGE_NAME`, `STORE_PUBLISHER` and
  `STORE_PUBLISHER_DISPLAY_NAME`, from the app's page in Partner Center under "Product
  identity". They say whose developer account the app is published from, and the
  repository names none of them.
- **The dependencies are looked up** in the RustSec advisory database, when the lock file
  changes and every Monday. A known vulnerability fails that run. It stands in the way of
  nothing else: it is a notice to look.

A build that is signed is put together so that as little as possible is near the certificate.
The core is built first, which is where everything that is not this project's or Apple's
runs: cargo fetches the dependencies and runs their build scripts. Only then is the
certificate put on the machine, and the build that signs is told that the core is there
already and runs no cargo. The secrets are handed only to a build that signs, never to the
one a push makes. The release publishes the disk image only after holding it against the
digest the build said it has. The actions are named by the commit they are, and the tools
the tests install by their version.

Signing and notarising take six secrets in the repository's settings, and nothing in the
repository itself: `APPLE_TEAM_ID`, `DEVELOPER_ID_CERTIFICATE_P12` (the certificate and its key,
in base64), `DEVELOPER_ID_CERTIFICATE_PASSWORD`, and an App Store Connect API key for the
notary service as `APPLE_API_KEY`, `APPLE_API_KEY_ID` and `APPLE_API_ISSUER_ID`.

To try the CLI by hand, `cargo run -p nw-testkit --example seed` creates an account with a few
sample items on that server and prints its email and master password.

The offline tests include Bitwarden's own cryptographic test vectors
(`core/crates/nw-core/tests/vectors/bitwarden`), so decryption is checked against an
implementation other than this one. A further set of tests holds `nw-crypto` directly against
Bitwarden's implementation, each reading what the other wrote. It builds that implementation
first, which needs the network and a few minutes, so it is run only when asked for:

```sh
cargo test -p nw-crypto -- --ignored
```

After changing the C ABI in `nw-ffi`, regenerate the header and commit it:

```sh
NW_UPDATE_HEADER=1 cargo test -p nw-ffi
```

## What is missing

- **Of handing things out:** no release has been tagged, so nothing has been published, and
  the part of the workflow that publishes has not run. What a release is made of has been
  built and tried by the workflows that a push runs, with these gaps. The Mac's `nw` is
  signed with the Developer ID as the app is, with the hardened runtime and a time stamp,
  and notarised with the app: a signed build checks for that, and one has been made that
  shows it. A Mac that has not seen the `nw` that is handed out by itself has to ask Apple
  about it, since one program cannot carry the notary's word with it as a disk image does.
  `nw` for Linux is built against musl and run where it was built, where it says its
  version and answers with nobody logged in: the tests of the command line run against the
  build for the usual C library and not this one. Nothing for Windows is signed, as said
  below. And there is no way yet to put `nw` on the PATH from inside the Mac app: it is
  linked by hand.
- **Of AutoFill:** passkeys. A copy of the app has it only if it was signed with the
  provisioning profiles for it. See [AutoFill](#autofill). Browsers that do not use the
  system's AutoFill have the extension.
- **Of the browser extension:** it is in no browser's store, so it is loaded by hand, and
  the ids the app answers are those of a copy loaded so. A test tries it in one browser:
  Edge on Windows on ARM64, by `windows/tests/Browser.ps1`, against Vaultwarden. By hand
  it was tried in Chromium and Firefox on a Mac and in Edge and Firefox on Windows, where
  it lists logins and fills them in. No test of it runs in Firefox or on a Mac: what a
  test shows there is `nw` as the program a browser starts, and the files a browser is
  told with. Chrome itself, Brave, Vivaldi and every browser on Linux were not tried, and
  where Brave and Vivaldi look is taken from what other programs do. Nothing in it
  talks to a server, so there is nothing of it to try against Bitwarden's own. It fills in
  the page itself and not a frame inside it, nor a field inside a part of the page that
  is closed off from the rest, as some sites build their forms. It does not offer to save
  a login, has no passkeys, cards or identities, and lists nothing inside a page: the
  button it can show in a page's fields only calls it, and shows in the page itself and
  not in a frame inside it. That button was tried by the test in Edge, shown, pressed and
  turned off again, with the copy of the extension that is made for testing, which is
  let into the test's own pages from the start. So the browser's question about every
  website was never asked or answered there, and neither that nor the button was tried
  in Firefox, or by hand in any browser. The keys it asks for are ones that
  Chrome, Edge and Firefox do not list as their own. Another extension may have them, and
  an extension of the Chromium family cannot give itself others: they are chosen on the
  browser's own page, which the extension's settings lead to. Of what is looked for by
  name, the first fifty are listed. A
  locked vault is unlocked in the app and not from the browser: anything on the machine
  can start `nw` and say it is a browser, and a question put to you in the app's name is
  not for anything to raise. A login that asks for the master password again is not
  filled in at all. A copy of the app from the Mac App Store or the Microsoft Store could
  not tell browsers where it is, and neither exists: see [the stores](#the-stores). The
  app's settings turn it on and do not say which browsers were told, which `nw browser`
  does. That a browser which comes later is told when something about the vault changes
  is tried by a test, and that it is told by the clock is not. That `nw` brings the app
  forward when the extension asks was tried on Windows, and not on a Mac.
- **Of the SSH agent:** ECDSA keys and keys with a passphrase, which a vault does not take
  here either; choosing which keys are offered, short of `IdentityFile`; and listing keys
  before the vault has been unlocked once. Managing keys with `ssh-add` is not missing: see
  [the SSH agent](#the-ssh-agent).
- **The Windows and Linux apps.** The macOS app reads and changes a vault; see
  [the macOS app](#the-macos-app) for what it lacks, and for Touch ID and Apple Watch,
  which it has. The Windows app shows a vault, makes, edits and deletes items of every
  kind, folders and Sends, has its settings, is an SSH agent and keeps an icon in the
  notification area, is unlocked with Windows Hello, starts with Windows if it is set
  to, and types a login into another program's window. For what that lacks on both
  systems, see the next point. On Windows, what it says of a program that runs as
  administrator could not be tried: the machine it was tested on runs every program with
  those rights, so that nothing there is out of the app's reach. Nothing
  that is handed out is signed: Windows asks before it runs an installer it does not know,
  and a package installs only from the Store, which signs it, or where a machine has been
  made to trust whoever signed it. The app is not in the Store, and has no name there yet.
  Nor has it a first version: it is 0.0.0, and the Store takes no package whose version
  begins with 0, as [the version](#the-version) says. That
  Windows starts the package at sign-in, and with the word that tells the app so, has not
  been tried: it takes signing out of the machine and in again. The installer has been
  compiled and tried on GitHub's runners only, of both kinds, by the test that sets the app
  up and takes it away: nobody has yet gone through it by hand, with its pages on the
  screen. The package was tried the same way there, and in the virtual machine the app is
  developed in, where starting with Windows was gone through in it as well. No release has
  been tagged, so the part of the release that publishes the Windows files has not run. The
  icon in the
  notification area was looked at by hand, and its menu was not tried; locking when the PC
  is left was tried by telling the app what the system tells it, not by locking the screen
  of the machine it was tested on. Windows Hello's tests answer for Hello with a stand-in.
  With Windows' own Hello and a real PIN, turning it on, the button on the lock screen,
  being asked on coming back to the app, and saying yes to `ssh` in a terminal were gone
  through by hand, and work. Not tried at all: a face or a finger, and a Windows older than
  Windows 11 24H2, where the prompt is asked for in another way. Starting with Windows was
  tested as far as the entry the app makes, what it says when the entry is turned off in
  Windows' settings, and the start without a window. Signing out of Windows and in again,
  to see Windows start it, has not been tried. How Windows writes down that an entry was
  turned off is not documented by Microsoft, and was read off Windows 11 as its settings
  wrote it. Its tests run against Vaultwarden only. Against Bitwarden's own server it was
  tried by hand, by the maintainer: it connects and logs in, and which of the other flows
  were gone through is not written down. The Linux app has not been started.
- **Of the code that is offered once a login was filled in:** on Windows the panel is
  tried for real by `windows/tests/Typing.ps1`, on ARM64: a login is filled in as a
  browser's extension has it filled in, and the code is typed and copied, by the buttons
  and by their keys. The browser there is the test, asking through `nw` as an extension
  does, and not a browser with the extension in it. On a Mac the panel is tried by the
  app's tests with the system stood in for, so no shortcut was listened for and nothing
  typed for real, and it was not tried by hand, nor with Safari filling a login in. The panel is put beside the fields the login went into, and not where the
  field for the code will be, which nobody knows before the next page is there. Where
  the fields are on the screen is the extension's reckoning from what a page can see of
  its window. It was held against where Edge really has a page, on Windows with the
  screen not enlarged, and was exact there; it was not checked in Chrome or Firefox, on
  a Mac, or on a screen that enlarges. It is off by whatever a browser has open beside
  or under the page, such as its tools for developers, and on Windows the fields are
  taken not to be known where the screens enlarge by different amounts. That the system
  says where the keyboard is after AutoFill was not tried with Safari: the test stands
  in for the system. The extension gives a code only to a field that says it is for one, which
  many pages' fields do not say: that is what the panel is for, and the extension does
  not look for such a field by its name. A code is offered for two minutes. On macOS 14
  the code is no longer put on the clipboard by itself when a login is filled in: it is
  offered, and copied when you say. Nothing of this talks to a server, so there is
  nothing of it to try against Bitwarden's own.
- **Typing a login into another program** is typing, not filling in. It does not know
  which website a browser shows: [the browser extension](#the-browser-extension) does. It
  goes by the address Bitwarden's desktop app goes by today, `apptitle://`, and does not
  read the one Bitwarden is working on, which names a program by its file: that one is not
  released. A login that is remembered for a window is remembered by words of the
  window's title, so a program whose windows have nothing in common in their titles is
  remembered one window at a time. The panel never has the keyboard, which is the point
  of it: its rows are typed from the keyboard by the shortcut's keys with their numbers,
  for the first nine of them, and what is beyond the ninth, and the button that closes it,
  are for the pointer. Where another program has the keys of a row already, that row has
  no number and is for the pointer too. On Windows a press sent to one of the panel's
  buttons by an assistive program, and not by the pointer, was seen to type nothing. On
  Windows, a field that does not say when it has
  taken a character in is typed into by the clock, and a program that is slower than the
  clock allows, in a field of that kind, could still take one character for another:
  none was found that does, and Notepad, which did it in its text, says when. That a
  shortcut with Alt in it leaves the keyboard in the text, and not in a menu, was tried in
  Notepad and in no other program; one that takes the keyboard to its menu some other way
  is not typed into while it has it there, if it says what has the keyboard as Notepad
  does. **On a Mac
  its tests stand in for the system**, because they may not press keys on the machine they
  run on or ask for its permissions. The maintainer has tried it by hand on a Mac, with a
  signed build, and it works there: the shortcut, the panel beside the window, the typing.
  Which apps it was tried with is not written down, and what Secure Input makes of it is
  not known. The maintainer has tried what came after that trial by hand as well, on
  both systems, and it works: remembering a login for a window, the panel as it is now,
  and the keys of its rows. What exactly was gone through is not written down. Nothing
  says that a keyboard that is not laid out as an American one was among it, in the
  settings or when the layout is changed, and what a digit that is still held after the
  other keys does in the app that is typed into is not known: those have been run on a
  Mac only by the tests. Remembering a login for a window is tested against Vaultwarden, from the
  core and from both apps. Against Bitwarden's own server it was tried with `nw`, which
  makes the same change, and not with either app.
- **Accounts that use Bitwarden's newer encryption are read, not written.** Everything that
  reads works for them. `nw add` and `nw edit` say that this is not supported yet, because it
  would mean writing the older format into a vault that has left it. Moving an item to the
  trash and back encrypts nothing, and is not held back. Reading such an account has been
  checked against Bitwarden's test vectors and its implementation, and never against a real
  account of that kind: there was none to try.
- **An account whose key is still in the oldest format**, the one without authentication,
  cannot be opened, and logging in to one says so. Bitwarden's own apps ask to have such a
  key updated in the web vault.
- **Organisations are read, not written to.** An item an organisation owns is shown, with
  the collections it is in, and can be edited. An item cannot be made in an organisation or
  moved into one, and collections cannot be changed.
- **`nw` has no command for folders**, which the app makes, renames and deletes.
- **How an address is matched is each login's to say, and one thing is the same for all.** A
  login saved for `https://` is offered on the same site over `http://` too, as Bitwarden's
  clients do it, and by domain or by host the port is not looked at. Stricter than
  Bitwarden's rules: an address that is not a website's, such as the `androidapp://` ones its
  mobile apps save, is never matched as one, and matched by its beginning an address has to
  be at the same host as well.
- **Attachments on Bitwarden's hosted service have not been tried.** There a file goes to a
  storage service and not to the server, by the same request a Send's file makes, and neither
  has run against it. Against Vaultwarden, attaching, saving and removing are tested, and the
  official client downloads what this one attaches.
- **Accounts without a master password**: single sign-on with trusted devices, and key connector.
- **Two-step login by passkey, security key or Duo.** Authenticator apps and email codes work
  and are tested. YubiKey one-time passwords are implemented but have not been tried.
- **Passphrases and usernames** from the generator, which makes passwords only.
- **Live updates through a proxy.** The connection the server announces changes over is made
  directly; where a proxy is needed, the vault is fetched on its timer as before.

How far each part has been checked:

- Everything is tested against Vaultwarden, on macOS, Linux and Windows.
- Reading is also checked against Bitwarden's own test vectors.
- The cryptography is checked three ways: against answers worked out with Python and OpenSSL,
  against Bitwarden's own implementation in both directions, and by trying to break it with
  altered, truncated and relabelled values.
- The newer encryption is only read, so there the comparison with Bitwarden's implementation
  runs one way: what it writes, this client reads, for every kind of key under every other
  and for sealed items. The other way round it is the tests' own writer that Bitwarden's
  implementation reads, so that the many values written to be refused are known to be real
  ones with one thing wrong. Altered values are put to both, and neither reads one the
  other refuses.
- Writing is cross-checked with Bitwarden's official command-line client, `bw`: it reads what
  this client creates and edits, and this client reads, downloads from and edits what `bw`
  creates, including items that have a key of their own.
- Against Bitwarden's hosted service, with a test account: logging in, syncing, reading,
  creating, editing, trashing, restoring and deleting all work, and this client and the
  official one read and edit each other's items there too. That was done by hand rather than
  by the test suite, which needs to create accounts and cannot do so on the hosted service.

On Windows, building for ARM64 needs clang as well as the usual MSVC tools, because one of the
cryptography libraries assembles its ARM64 code with it. The Visual Studio installer offers it
as "C++ Clang tools for Windows". There, too, cargo has to be run from `core/` or below, where
`core/.cargo/config.toml` applies: without it the static library asks for an import library
that only cargo knows how to find, and a program that links it does not build.

## License

Copyright (C) 2026 the nativewarden contributors

This program is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
[GNU General Public License](LICENSE) for more details.

### Contributing

Contributions are welcome, and [AGENTS.md](AGENTS.md) says what a change is held against.

nativewarden is to be had for free from its releases, and is meant to be sold in the Mac App
Store and the Microsoft Store as well, for those who want to support it: the same program
either way. A store hands a program out under terms of its own, which the GPL does not let
anyone add to a program that is under it, so what is in a store's build has to be there by
the leave of everyone who wrote it. That is what the [Contributor License Agreement](CLA.md)
is for, and all it is for: you keep your copyright, your contribution is under the GPL like
everything else, and you allow it to go into the stores as part of nativewarden. A pull
request has a box to tick that says so.

Nothing that is built for users contains anyone else's copyleft code: the library and `nw` are
this project's own code on libraries under permissive licences, and a test fails if that stops
being so. Two things in the repository are Bitwarden's, and neither is shipped. The test vectors
under `core/crates/nw-core/tests/vectors/bitwarden` are theirs; see the note there. And the
program in `core/reference`, which exists for the tests to compare with, links Bitwarden's
[`bitwarden-crypto`](https://crates.io/crates/bitwarden-crypto), taken under version 3 of the
GPL.
