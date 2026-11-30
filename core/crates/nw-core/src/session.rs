//! The core's state machine: logged out, locked, unlocked.
//!
//! [`Core`] is the whole API a shell needs. It owns the account, the cached vault and, while
//! unlocked, the keys. Shells never see a key or an encrypted value.

mod attachments;
mod autofill;
mod sends;
mod ssh;

pub use attachments::MAX_ATTACHMENT_BYTES;
pub use ssh::{SshAgentStatus, SshIdentity, SshPeer, SshRequest};

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    api::{Api, Authorized, Call, Device, ServerUrls},
    autofill::Equivalents,
    crypto::{KdfParams, KeyRing, LocalKey, MasterKey},
    error::{Error, Result},
    model::{
        self, Cipher, CollectionView, Directory, FieldSelector, FillFacts, Item, ItemQuery,
        ItemSummary, SyncData, TwoFactorAnswer,
    },
    paths::Paths,
    store::{self, Account, DeviceUnlock, Settings, VaultCache, iso_timestamp, unix_now},
    write::{self, Change, NewItem, NewLogin},
};

/// Which of its three states the core is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    /// No account is logged in on this machine.
    LoggedOut,
    /// An account is logged in but its keys are not in memory.
    Locked,
    /// The keys are in memory and items can be read.
    Unlocked,
}

/// A snapshot of the core for a shell to show.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The current state.
    pub state: VaultState,
    /// The server the account lives on.
    pub server: Option<String>,
    /// The account's email address.
    pub email: Option<String>,
    /// When the vault was last downloaded, in seconds since the epoch.
    pub last_sync: Option<u64>,
    /// How many items are readable, not counting the trash. Only known while unlocked.
    pub items: Option<usize>,
    /// How many items the server sent that this client could not read or decrypt.
    pub unreadable_items: usize,
    /// How long until the vault locks itself if it is not used. Absent when it is not unlocked
    /// or never locks.
    pub locks_in_secs: Option<u64>,
    /// Whether the vault can be unlocked with this device instead of the master password:
    /// with Touch ID, for one. That is set up from an app.
    #[serde(default)]
    pub device_unlock: bool,
}

/// Where an attachment was saved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAttachment {
    /// The attachment's file name in the vault.
    pub file_name: String,
    /// The file it was written to.
    pub path: String,
    /// How many bytes were written.
    pub bytes: u64,
}

/// What a shell collects from the user to log in.
#[derive(Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    /// The server's address as the user typed it.
    pub server: String,
    /// The account's email address.
    pub email: String,
    /// The master password, in a string that writes itself over when it is let go of.
    pub password: Zeroizing<String>,
    /// Whether the user has said that logging in over plain HTTP is meant. Without it, a
    /// login to a server whose address is plain HTTP, and is not this machine, is refused.
    #[serde(default)]
    pub allow_unencrypted: bool,
    /// The answer to a two-step login challenge, on the second attempt.
    pub two_factor: Option<TwoFactorAnswer>,
    /// The code the server emailed to verify a new device, on the second attempt.
    pub device_verification_code: Option<String>,
}

/// The core. One per process, shared by everything in it.
pub struct Core {
    paths: Paths,
    settings: Mutex<Settings>,
    device_id: String,
    state: Mutex<State>,
    /// Held by anything that talks to the server, so that two requests never refresh the same
    /// token or write the same file at once.
    network: tokio::sync::Mutex<()>,
    /// Counts changes to the state, for whoever is watching. See [`Core::subscribe`].
    changes: tokio::sync::watch::Sender<u64>,
}

/// When the vault was last used, by two clocks.
///
/// The one that only ever goes forward stops while the machine sleeps, on macOS and on Linux:
/// by it alone, a vault left open when a lid was closed would still be open, with nearly all
/// of its time left, whenever the lid is opened again. The clock on the wall goes on through
/// sleep, but can be set, forward or back. So the vault has gone unused for the longer of
/// what the two say: setting the clock back buys no time, and setting it forward only locks
/// the vault early.
#[derive(Clone, Copy)]
struct LastUse {
    awake: Instant,
    wall: SystemTime,
}

impl LastUse {
    fn now() -> Self {
        Self {
            awake: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// How long ago that was.
    fn idle(&self) -> Duration {
        let on_the_wall = self.wall.elapsed().unwrap_or(Duration::ZERO);
        self.awake.elapsed().max(on_the_wall)
    }
}

struct State {
    account: Option<Account>,
    vault: Option<Vault>,
    unlocked: Option<Unlocked>,
    last_used: LastUse,
    /// What was kept for unlocking the account's vault with this device, if that is set up.
    device_unlock: Option<DeviceUnlock>,
    /// What the SSH agent goes by: the keys it lists, and what is waiting for the user.
    ssh: ssh::SshState,
    /// Whether whoever holds this core can have the device prove that its owner is there.
    /// See [`Core::set_asks_device`].
    asks_device: bool,
    /// How often it was asked that the vault be unlocked with the device. See
    /// [`Core::ask_device_unlock`].
    device_unlock_asked: u64,
    /// Whether whoever holds this core has a clipboard to put things on. See
    /// [`Core::set_copies`].
    copies: bool,
    /// What is waiting to be put on the clipboard, and how often something was. See
    /// [`Core::hand_to_clipboard`].
    for_clipboard: Option<Zeroizing<String>>,
    clipboard_asked: u64,
}

impl State {
    /// Notes that the vault was used just now, which is what the automatic lock counts from.
    fn used(&mut self) {
        self.last_used = LastUse::now();
    }
}

/// The downloaded vault, parsed but still encrypted.
struct Vault {
    synced_at: u64,
    data: SyncData,
    ciphers: Vec<Cipher>,
    /// Items the server sent in a shape this client could not parse.
    unparsed: usize,
}

impl Vault {
    fn parse(cache: &VaultCache) -> Result<Self> {
        let mut data: SyncData = serde_json::from_value(cache.data.clone()).map_err(|error| {
            Error::Server(format!("the vault the server sent cannot be read: {error}"))
        })?;
        let raw = std::mem::take(&mut data.ciphers);
        let total = raw.len();
        let ciphers: Vec<Cipher> = raw
            .into_iter()
            .filter_map(|cipher| serde_json::from_value(cipher).ok())
            .collect();
        Ok(Self {
            synced_at: cache.synced_at,
            unparsed: total - ciphers.len(),
            data,
            ciphers,
        })
    }
}

/// What exists only while the vault is unlocked.
struct Unlocked {
    keys: KeyRing,
    directory: Directory,
    /// One entry per decryptable item, sorted by name.
    summaries: Vec<ItemSummary>,
    /// For each summary, the index of its cipher in the vault.
    sources: Vec<usize>,
    /// For each summary that is a login's, what decides where it is offered to be filled in.
    fills: Vec<Option<FillFacts>>,
    /// The domains that count as one another when a login is looked for.
    equivalents: Equivalents,
    undecryptable: usize,
}

impl Unlocked {
    /// Adds the keys the vault needs to `keys` and decrypts the outline of every item.
    ///
    /// A key or an item that cannot be decrypted is counted, not fatal: one damaged item or one
    /// organisation with an unusual key must not make the rest of the vault unreadable.
    fn build(keys: KeyRing, vault: Option<&Vault>, protected_private_key: Option<&str>) -> Self {
        let mut unlocked = Unlocked {
            keys,
            directory: Directory::default(),
            summaries: Vec::new(),
            sources: Vec::new(),
            fills: Vec::new(),
            equivalents: Equivalents::default(),
            undecryptable: 0,
        };
        let Some(vault) = vault else {
            return unlocked;
        };
        unlocked.equivalents = Equivalents::from_sync(vault.data.domains.as_ref());

        if let Some(private_key) = protected_private_key {
            let _ = unlocked.keys.add_private_key(private_key);
        }
        for organization in &vault.data.profile.organizations {
            let (Ok(id), Some(key)) = (Uuid::parse_str(&organization.id), &organization.key) else {
                continue;
            };
            if !unlocked.keys.has_organization_key(id) {
                let _ = unlocked.keys.add_organization_key(id, key);
            }
        }
        unlocked.directory = Directory::build(&vault.data, &unlocked.keys);

        let mut entries: Vec<(ItemSummary, usize, Option<FillFacts>)> =
            Vec::with_capacity(vault.ciphers.len());
        for (index, cipher) in vault.ciphers.iter().enumerate() {
            match cipher.outline(&unlocked.keys, &unlocked.directory) {
                Ok((summary, facts)) => entries.push((summary, index, facts)),
                Err(_) => unlocked.undecryptable += 1,
            }
        }
        entries.sort_by_cached_key(|(summary, _, _)| {
            (summary.name.to_lowercase(), summary.id.clone())
        });
        for (summary, source, facts) in entries {
            unlocked.summaries.push(summary);
            unlocked.sources.push(source);
            unlocked.fills.push(facts);
        }
        unlocked
    }
}

impl Core {
    /// Opens the core on the state stored under `paths`. Nothing is unlocked by this.
    pub fn open(paths: Paths) -> Result<Self> {
        let settings = store::load_settings(&paths)?;
        let device_id = store::device_id(&paths)?;
        let account = store::load_account(&paths)?;
        // The vault file is a cache. If it cannot be read, the next sync replaces it.
        let vault = match &account {
            Some(_) => store::load_vault(&paths)
                .ok()
                .flatten()
                .and_then(|cache| Vault::parse(&cache).ok()),
            None => None,
        };
        // Kept for the account that is logged in, and for no other.
        let device_unlock = account
            .as_ref()
            .and_then(|_| store::load_device_unlock(&paths));
        Ok(Self {
            paths,
            settings: Mutex::new(settings),
            device_id,
            state: Mutex::new(State {
                device_unlock,
                account,
                vault,
                unlocked: None,
                last_used: LastUse::now(),
                ssh: ssh::SshState::default(),
                asks_device: false,
                device_unlock_asked: 0,
                copies: false,
                for_clipboard: None,
                clipboard_asked: 0,
            }),
            network: tokio::sync::Mutex::new(()),
            changes: tokio::sync::watch::Sender::new(0),
        })
    }

    /// A receiver that is notified whenever the core's state changes: a login, an unlock or
    /// lock, a logout, or a fresh copy of the vault.
    ///
    /// One core can be driven from several places at once: a graphical shell, the agent
    /// answering the command line, the timer that locks an unused vault. This is how each
    /// learns what the others did. The value itself is only a counter.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn announce_change(&self) {
        self.changes.send_modify(|count| *count += 1);
    }

    /// The directories this core was opened on.
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// The settings as they stand: read from `settings.json` when the core was opened, and
    /// changed since by [`Core::set_settings`].
    pub fn settings(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Changes the settings, for this core at once and for the next one by writing them to
    /// `settings.json`. Another process that has the same directory open, such as an agent
    /// the command line started, goes on with what it read until it is started again.
    pub fn set_settings(&self, settings: Settings) -> Result<()> {
        store::save_settings(&self.paths, &settings)?;
        *self
            .settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
        // When the vault locks and when it is next fetched may both have changed.
        self.announce_change();
        Ok(())
    }

    /// Checks that `password` is the account's master password, without changing anything.
    /// For an item that asks for it again before its secrets are shown. It takes as long as
    /// unlocking does, for the same reason.
    pub async fn verify_password(&self, password: &str) -> Result<()> {
        let account = self.account()?;
        self.state().unlocked()?;
        let master_key = derive(password, account.email.clone(), account.kdf).await?;
        let opened = KeyRing::unlock(&master_key, &account.protected_user_key)?;
        // The key that is kept under the password comes from the server, which sends it
        // again with every sync, and a server can wrap any key under any password. So it is
        // not enough that the password opens something: it has to open the key the vault is
        // open with.
        if self.state().unlocked()?.keys.has_user_key_of(&opened) {
            Ok(())
        } else {
            Err(Error::WrongPassword)
        }
    }

    /// The account's collections, sorted by name, without counting as use of the vault.
    pub fn peek_collections(&self) -> Result<Vec<CollectionView>> {
        let state = self.state();
        let mut collections: Vec<CollectionView> = state
            .unlocked()?
            .directory
            .collections
            .values()
            .cloned()
            .collect();
        collections.sort_by_cached_key(|collection| {
            (
                collection.name.to_lowercase(),
                collection.name.clone(),
                collection.id.clone(),
            )
        });
        Ok(collections)
    }

    /// A snapshot of the current state.
    pub fn status(&self) -> Status {
        let state = self.state();
        let unparsed = state.vault.as_ref().map_or(0, |vault| vault.unparsed);
        Status {
            state: match (&state.account, &state.unlocked) {
                (None, _) => VaultState::LoggedOut,
                (Some(_), None) => VaultState::Locked,
                (Some(_), Some(_)) => VaultState::Unlocked,
            },
            server: state
                .account
                .as_ref()
                .map(|account| account.server.base.clone()),
            email: state.account.as_ref().map(|account| account.email.clone()),
            last_sync: state.vault.as_ref().map(|vault| vault.synced_at),
            items: state.unlocked.as_ref().map(|unlocked| {
                unlocked
                    .summaries
                    .iter()
                    .filter(|item| !item.trashed)
                    .count()
            }),
            unreadable_items: unparsed
                + state
                    .unlocked
                    .as_ref()
                    .map_or(0, |unlocked| unlocked.undecryptable),
            locks_in_secs: self.locks_in_with(&state).map(|left| left.as_secs()),
            device_unlock: state.account.is_some() && state.device_unlock.is_some(),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Unlocking with the device
    // -----------------------------------------------------------------------------------------

    /// Sets the vault up to be unlocked with this device instead of the master password.
    ///
    /// `secret` is something only the device can produce, and only once its owner has
    /// proved to be there: on a Mac, what a key in the Secure Enclave agrees on after Touch
    /// ID. The user key is wrapped under a key made from it and kept on disk; the secret
    /// itself is not kept anywhere. `handle` is whatever the platform needs in order to
    /// have the same secret made again, which is kept as it is and handed back by
    /// [`Core::device_unlock_handle`]. The vault has to be unlocked, since it is the user
    /// key that is being put away.
    ///
    /// What is kept is useless without the device and its owner. It is removed when the
    /// account is logged out, and when it turns out no longer to open the vault.
    ///
    /// It takes the master password, although the vault is open. This decides who can open
    /// the vault from now on, and an open vault is not proof of who is sitting at it:
    /// someone who came upon one, and knows enough to add a fingerprint of their own to the
    /// machine, would otherwise make themselves a way in that outlasts the moment.
    pub async fn enable_device_unlock(
        &self,
        secret: &[u8],
        handle: &[u8],
        password: &str,
    ) -> Result<()> {
        self.verify_password(password).await?;
        let mut state = self.state();
        let account = state.account.as_ref().ok_or(Error::NotLoggedIn)?;
        let wrapped_user_key = state
            .unlocked()?
            .keys
            .wrap_for_device(secret, &device_binding(account))?;
        let device_unlock = DeviceUnlock {
            handle: data_encoding::BASE64.encode(handle),
            wrapped_user_key,
        };
        store::save_device_unlock(&self.paths, &device_unlock)?;
        state.device_unlock = Some(device_unlock);
        drop(state);
        self.announce_change();
        Ok(())
    }

    /// Stops the vault from being unlocked with this device, and removes what was kept
    /// for it.
    pub fn disable_device_unlock(&self) -> Result<()> {
        self.state().device_unlock = None;
        self.announce_change();
        store::remove_device_unlock(&self.paths)
    }

    /// What the platform gave to be kept when unlocking with this device was set up, or
    /// `None` if it is not set up.
    pub fn device_unlock_handle(&self) -> Option<Vec<u8>> {
        let state = self.state();
        state.account.as_ref()?;
        let handle = &state.device_unlock.as_ref()?.handle;
        data_encoding::BASE64.decode(handle.as_bytes()).ok()
    }

    /// Says whether whoever holds this core can have the device prove that its owner is
    /// there, and so unlock the vault when that is asked for: see
    /// [`Core::ask_device_unlock`]. An app can. The command line's agent has no face to do
    /// it with, and says nothing, which is no.
    pub fn set_asks_device(&self, asks: bool) {
        self.state().asks_device = asks;
    }

    /// How often it was asked that the vault be unlocked with the device. A shell that can
    /// do that watches this go up.
    pub fn device_unlock_asked(&self) -> u64 {
        self.state().device_unlock_asked
    }

    /// Says whether whoever holds this core has a clipboard, and puts on it what it is
    /// handed: see [`Core::hand_to_clipboard`]. An app has. The command line's agent has
    /// not, and says nothing, which is no.
    pub fn set_copies(&self, copies: bool) {
        self.state().copies = copies;
    }

    /// Hands a secret to whoever holds the vault, to be put on the clipboard as that puts
    /// its own secrets there: marked as one, taken off again after a while, and kept to
    /// this machine. This is for something that has no business with the clipboard itself:
    /// what fills logins in, which hands over the code that goes with a password so that
    /// it can be pasted where the system has not asked for it.
    ///
    /// Returns whether anyone is there to take it. The one waiting is the last that was
    /// handed over, and a vault that is locked hands none on.
    pub fn hand_to_clipboard(&self, secret: &str) -> bool {
        {
            let mut state = self.state();
            if !state.copies || state.unlocked.is_none() {
                return false;
            }
            state.for_clipboard = Some(Zeroizing::new(secret.to_owned()));
            state.clipboard_asked += 1;
        }
        self.announce_change();
        true
    }

    /// How often something was handed over for the clipboard. A shell that has one watches
    /// this go up, and takes what there is with [`Core::take_for_clipboard`].
    pub fn clipboard_asked(&self) -> u64 {
        self.state().clipboard_asked
    }

    /// What is waiting to be put on the clipboard, which is then no longer kept here.
    pub fn take_for_clipboard(&self) -> Option<Zeroizing<String>> {
        self.state().for_clipboard.take()
    }

    /// Asks whoever holds the vault to unlock it with the device: with a fingerprint, for
    /// one. This is for something that has no way of doing that itself and no business
    /// holding what the device gives: whatever fills logins in, which is a client of the
    /// app that holds the vault.
    ///
    /// The asking is all this does, and it returns at once. Whether anything came of it is
    /// seen in the state: the owner may not be there, or may say no. A vault that is open
    /// already is not asked about. Where unlocking with the device is not set up, or
    /// nobody here could do it, that is said: [`Error::Unsupported`].
    pub fn ask_device_unlock(&self) -> Result<Status> {
        {
            let mut state = self.state();
            if state.account.is_none() {
                return Err(Error::NotLoggedIn);
            }
            if state.unlocked.is_none() {
                if state.device_unlock.is_none() {
                    return Err(Error::Unsupported(
                        "unlocking with this device has not been set up".into(),
                    ));
                }
                if !state.asks_device {
                    return Err(Error::Unsupported(
                        "nothing here can ask the device to unlock the vault".into(),
                    ));
                }
                state.device_unlock_asked += 1;
            }
        }
        self.announce_change();
        Ok(self.status())
    }

    /// Unlocks the vault with the secret the device has produced again.
    ///
    /// A secret that is not the one the user key was kept under opens nothing. If the key
    /// that comes out is no longer the account's, because the account's keys were changed
    /// from somewhere else, what was kept is removed and the master password is the way in.
    pub fn unlock_with_device(&self, secret: &[u8]) -> Result<Status> {
        let stale = {
            let mut state = self.state();
            let account = state.account.clone().ok_or(Error::NotLoggedIn)?;
            let kept = state.device_unlock.clone().ok_or_else(|| {
                Error::InvalidInput("unlocking with this device has not been set up".into())
            })?;
            let keys = KeyRing::unlock_with_device(
                secret,
                &device_binding(&account),
                &kept.wrapped_user_key,
            )?;
            // The key that was kept is the account's key only if it still opens what the
            // account's key opens.
            let still_fits = account
                .protected_private_key
                .as_deref()
                .is_none_or(|private_key| keys.add_private_key(private_key).is_ok());
            if still_fits {
                let unlocked = Unlocked::build(
                    keys,
                    state.vault.as_ref(),
                    account.protected_private_key.as_deref(),
                );
                state.unlocked = Some(unlocked);
                state.used();
                state.ssh.unlocked();
            }
            !still_fits
        };
        if stale {
            self.disable_device_unlock()?;
            return Err(Error::InvalidInput(
                "the account's keys have changed since this device was set up to unlock it; \
                 unlock with the master password and set it up again"
                    .into(),
            ));
        }
        self.announce_change();
        Ok(self.status())
    }

    /// Logs in, downloads the vault and leaves it unlocked.
    ///
    /// Fails with [`Error::TwoFactorRequired`] or [`Error::DeviceVerificationRequired`] when the
    /// server wants a code; the shell asks the user and calls this again with the code filled in.
    /// Logging in replaces any account that was logged in before.
    pub async fn login(&self, request: LoginRequest) -> Result<Status> {
        let _network = self.network.lock().await;
        let urls = ServerUrls::from_base(&request.server)?;
        // Over plain HTTP the hash of the master password, and then the tokens that stand
        // for the account, cross the network for anyone on the way to read. That is not
        // done because an address was typed without its `s`: it takes saying so.
        if urls.is_unencrypted() && !request.allow_unencrypted {
            return Err(Error::InvalidInput(
                "this server's address is plain HTTP, so the login would cross the network \
                 unencrypted; use an https address, or say that plain HTTP is meant"
                    .into(),
            ));
        }
        let email = normalize_email(&request.email)?;
        let api = self.api(urls.clone())?;

        let kdf = api.prelogin(&email).await?;
        let master_key = derive(&request.password, email.clone(), kdf.clone()).await?;
        let hash = master_key.server_hash(&request.password);
        let token = api
            .login(
                &email,
                &hash,
                request.two_factor.as_ref(),
                request.device_verification_code.as_deref(),
            )
            .await?;

        let protected_user_key = token.protected_user_key.ok_or_else(|| {
            Error::Unsupported(
                "this account has no master-password key; accounts that sign in only through \
                 single sign-on or a key connector cannot be used yet"
                    .into(),
            )
        })?;
        let keys =
            KeyRing::unlock(&master_key, &protected_user_key).map_err(|error| match error {
                // The server has just accepted this password, so it is not the password
                // that is wrong.
                Error::WrongPassword => Error::Crypto(
                    "the server accepted the password but its key does not open".into(),
                ),
                other => other,
            })?;
        let account = Account {
            server: urls,
            email,
            kdf: token.kdf.unwrap_or(kdf),
            protected_user_key,
            protected_private_key: token.protected_private_key,
            refresh_token: token.refresh_token,
            access_token: token.access_token,
            access_token_expires_at: expiry(token.expires_in),
        };

        store::remove_account(&self.paths)?;
        store::save_account(&self.paths, &account)?;
        {
            let mut state = self.state();
            state.unlocked = Some(Unlocked::build(keys, None, None));
            state.vault = None;
            state.account = Some(account);
            state.used();
            // Whatever was kept for unlocking with this device was for the account before.
            state.device_unlock = None;
            // And so were the SSH keys the agent listed.
            state.ssh.logged_out();
        }
        self.announce_change();
        self.sync_with(&api).await?;
        Ok(self.status())
    }

    /// Asks the server to email a two-step login code. A shell calls this once the user has
    /// chosen email as the method; servers do not send the code on their own to current
    /// clients. The password is needed because the server checks it first.
    pub async fn request_email_code(
        &self,
        server: &str,
        email: &str,
        password: &str,
    ) -> Result<()> {
        let _network = self.network.lock().await;
        let email = normalize_email(email)?;
        let api = self.api(ServerUrls::from_base(server)?)?;
        let kdf = api.prelogin(&email).await?;
        let master_key = derive(password, email.clone(), kdf).await?;
        api.send_email_code(&email, &master_key.server_hash(password))
            .await
    }

    /// Unlocks the vault with the master password. This works offline.
    pub async fn unlock(&self, password: &str) -> Result<Status> {
        let account = self.account()?;
        let master_key = derive(password, account.email.clone(), account.kdf).await?;
        let keys = KeyRing::unlock(&master_key, &account.protected_user_key)?;

        let mut state = self.state();
        // The account can have changed while the key was being derived.
        let current = state.account.as_ref().ok_or(Error::NotLoggedIn)?;
        if current.protected_user_key != account.protected_user_key {
            return Err(Error::WrongPassword);
        }
        let unlocked = Unlocked::build(
            keys,
            state.vault.as_ref(),
            current.protected_private_key.as_deref(),
        );
        state.unlocked = Some(unlocked);
        state.used();
        state.ssh.unlocked();
        drop(state);
        self.announce_change();
        Ok(self.status())
    }

    /// Forgets the keys. The account stays logged in.
    pub fn lock(&self) {
        let mut state = self.state();
        self.forget_keys(&mut state);
        drop(state);
        self.announce_change();
    }

    /// Notes that the machine has been left: it is going to sleep, its screen was locked, or
    /// the person's session was switched away from. Whoever hosts the core and can tell says
    /// so here. An open vault is locked, unless the settings say to leave it: from here on
    /// what stands in front of it would be the machine's own lock and nothing else. Returns
    /// whether it locked.
    pub fn note_away(&self) -> bool {
        if !self.settings().lock_when_away {
            return false;
        }
        let mut state = self.state();
        if state.unlocked.is_none() {
            return false;
        }
        self.forget_keys(&mut state);
        drop(state);
        self.announce_change();
        true
    }

    /// Locks the vault that `state` is the state of. The SSH agent goes on listing the keys
    /// the vault had, so they are looked up a last time; what it was allowed to do without
    /// asking, it is allowed no longer.
    fn forget_keys(&self, state: &mut State) {
        if state.unlocked.is_some() && self.settings().ssh_agent {
            ssh::refresh_identities(state);
        }
        state.ssh.locking();
        state.unlocked = None;
        // What nobody came for is not kept past the vault being open.
        state.for_clipboard = None;
    }

    /// Logs out and removes the account's data from this machine.
    pub fn logout(&self) -> Result<()> {
        let mut state = self.state();
        state.unlocked = None;
        state.vault = None;
        state.account = None;
        state.device_unlock = None;
        state.for_clipboard = None;
        state.ssh.logged_out();
        drop(state);
        self.announce_change();
        store::remove_account(&self.paths)
    }

    /// Downloads the vault again. This does not need the vault to be unlocked.
    pub async fn sync(&self) -> Result<Status> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        self.sync_with(&api).await?;
        Ok(self.status())
    }

    /// Downloads the vault again if the local copy is due a refresh, and says whether it did.
    ///
    /// The check is made once nothing else is talking to the server, so a refresh that someone
    /// else just completed, such as the one a login ends with, is not repeated.
    pub async fn sync_if_due(&self) -> Result<bool> {
        let _network = self.network.lock().await;
        if !self.sync_is_due() {
            return Ok(false);
        }
        let api = self.api(self.account()?.server)?;
        self.sync_with(&api).await?;
        Ok(true)
    }

    /// Whether the local copy of the vault is old enough that it should be refreshed.
    pub fn sync_is_due(&self) -> bool {
        let interval = self.settings().sync_interval_secs;
        let state = self.state();
        if state.account.is_none() || interval == 0 {
            return false;
        }
        state
            .vault
            .as_ref()
            .is_none_or(|vault| unix_now().saturating_sub(vault.synced_at) >= interval)
    }

    /// How long until the local copy of the vault is due a refresh. Zero when it is due now,
    /// `None` when nobody is logged in or refreshing is switched off.
    pub fn sync_due_in(&self) -> Option<Duration> {
        let interval = self.settings().sync_interval_secs;
        let state = self.state();
        if state.account.is_none() || interval == 0 {
            return None;
        }
        let age = state
            .vault
            .as_ref()
            .map_or(interval, |vault| unix_now().saturating_sub(vault.synced_at));
        Some(Duration::from_secs(interval.saturating_sub(age)))
    }

    /// Notes that the person is actively using the vault, which postpones the automatic lock.
    pub fn note_use(&self) {
        self.state().used();
    }

    /// The outline of every readable item, like [`Core::list`], but without counting as use of
    /// the vault. For a shell that redraws its list because something changed in the
    /// background, which must not keep an unattended vault unlocked.
    pub fn peek_list(&self) -> Result<Vec<ItemSummary>> {
        Ok(self.state().unlocked()?.summaries.clone())
    }

    /// The decrypted item with this id, without counting as use of the vault.
    pub fn peek_item(&self, id: &str) -> Result<Item> {
        self.with_cipher(id, |cipher, unlocked| {
            cipher.item(&unlocked.keys, &unlocked.directory)
        })
    }

    /// The names of the account's folders, in alphabetical order, without counting as use of
    /// the vault.
    pub fn peek_folders(&self) -> Result<Vec<String>> {
        let state = self.state();
        let mut names: Vec<String> = state
            .unlocked()?
            .directory
            .folders
            .values()
            .cloned()
            .collect();
        names.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()).then(a.cmp(b)));
        names.dedup();
        Ok(names)
    }

    /// A key for something kept on this machine for the account whose vault is open. See
    /// [`KeyRing::local_key`].
    pub(crate) fn local_key(&self, purpose: &str) -> Result<LocalKey> {
        self.state().unlocked()?.keys.local_key(purpose)
    }

    /// Whether the vault that is open is one this client changes. It is not for an account on
    /// Bitwarden's newer encryption, which is read and not written, and the error says so.
    /// A shell asks in order not to offer what would only be refused.
    pub fn check_writable(&self) -> Result<()> {
        self.state().unlocked()?.keys.check_writable()
    }

    /// The outline of every readable item, sorted by name. Includes the trash.
    pub fn list(&self) -> Result<Vec<ItemSummary>> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        Ok(unlocked.summaries.clone())
    }

    /// The outline of the items someone asked to see listed, sorted by name: those that
    /// are not in the trash, or with `trash` those that are as well. With `address`, only
    /// the logins that would be offered to fill in at that address, by the rules filling
    /// in goes by.
    pub fn list_matching(&self, trash: bool, address: Option<&str>) -> Result<Vec<ItemSummary>> {
        let offered = match address {
            Some(address) => {
                Some(self.fill_candidates(&[crate::FillTarget::Url(address.to_owned())], "")?)
            }
            None => None,
        };
        Ok(self
            .list()?
            .into_iter()
            .filter(|item| trash || !item.trashed)
            .filter(|item| {
                offered
                    .as_ref()
                    .is_none_or(|offered| offered.iter().any(|login| login.id == item.id))
            })
            .collect())
    }

    /// Finds one item and decrypts it. See [`ItemQuery`] for how the match is made.
    pub fn get(&self, query: &ItemQuery) -> Result<Item> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        let index = model::resolve(query, &unlocked.summaries)?;
        let vault = state.vault.as_ref().ok_or(Error::Locked)?;
        vault.ciphers[unlocked.sources[index]].item(&unlocked.keys, &unlocked.directory)
    }

    /// Finds one item and returns a single value from it.
    ///
    /// A shell that wants one secret should ask for exactly that, so the rest of the item never
    /// leaves the core. Authenticator codes are computed for the current time.
    pub fn get_field(&self, query: &ItemQuery, field: &FieldSelector) -> Result<String> {
        self.get(query)?.field(field, unix_now())
    }

    /// Creates a login in the user's own vault and returns its outline.
    pub async fn create_login(&self, new: NewLogin) -> Result<ItemSummary> {
        self.create_item(new.into()).await
    }

    /// Creates an item in the user's own vault and returns its outline.
    ///
    /// Like every change, this needs the vault unlocked and the server reachable, and it ends
    /// by downloading the vault again so that the local copy is what the server now has.
    pub async fn create_item(&self, new: NewItem) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let request = {
            let state = self.state();
            let (unlocked, user_id) = state.writable()?;
            let folder_id = match &new.folder {
                Some(name) => Some(unlocked.directory.folder_id(name)?),
                None => None,
            };
            let crypto = unlocked.keys.for_item(None, None)?;
            write::new_item(&new, &crypto, folder_id.as_deref(), user_id)?
        };
        let created = self.authorized(&api, Call::CreateItem(&request)).await?;
        self.sync_with(&api).await?;
        self.summary_of(
            created
                .get("id")
                .and_then(|id| id.as_str())
                .unwrap_or_default(),
        )
    }

    /// Makes a folder. Its name has to be one no other folder has, because folders are
    /// chosen by name here.
    pub async fn create_folder(&self, name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let request = self.folder_request(name, None)?;
        self.authorized(&api, Call::CreateFolder(&request)).await?;
        self.sync_with(&api).await
    }

    /// Gives the folder called `name` another name.
    pub async fn rename_folder(&self, name: &str, new_name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.state().unlocked()?.directory.folder_id(name)?;
        let request = self.folder_request(new_name, Some(name))?;
        self.authorized(&api, Call::UpdateFolder(&id, &request))
            .await?;
        self.sync_with(&api).await
    }

    /// Deletes the folder called `name`. What was in it stays in the vault, in no folder.
    pub async fn delete_folder(&self, name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = {
            let state = self.state();
            let (unlocked, _) = state.writable()?;
            unlocked.directory.folder_id(name)?
        };
        self.authorized(&api, Call::DeleteFolder(&id)).await?;
        self.sync_with(&api).await
    }

    /// The request that names a folder. `replacing` is the name the folder has now, which is
    /// the one name that is not in the way.
    fn folder_request(&self, name: &str, replacing: Option<&str>) -> Result<serde_json::Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::InvalidInput("a folder needs a name".into()));
        }
        let state = self.state();
        let (unlocked, _) = state.writable()?;
        let taken = unlocked
            .directory
            .folders
            .values()
            .any(|existing| existing == name && Some(existing.as_str()) != replacing);
        if taken {
            return Err(Error::InvalidInput(format!(
                "there is already a folder named \"{name}\""
            )));
        }
        let crypto = unlocked.keys.for_item(None, None)?;
        Ok(serde_json::json!({ "name": crypto.encrypt(name)? }))
    }

    /// Changes an item and returns its outline afterwards.
    ///
    /// The item is fetched fresh from the server first, so the change is made to its current
    /// contents, and the server is told which revision that was, so that it refuses the update
    /// if someone else changed the item in between. Everything about the item that is not being
    /// changed is sent back exactly as it was received.
    pub async fn edit(&self, query: &ItemQuery, changes: Vec<Change>) -> Result<ItemSummary> {
        if changes.is_empty() {
            return Err(Error::InvalidInput("nothing to change".into()));
        }
        // Whether this account's vault is one this client changes at all is known without
        // asking the server anything.
        self.state().unlocked()?.keys.check_writable()?;
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let id = id.as_str();
        let current = self.authorized(&api, Call::Item(id)).await?;

        let request = {
            let state = self.state();
            let (unlocked, user_id) = state.writable()?;
            let cipher: Cipher = serde_json::from_value(current.clone()).map_err(|error| {
                Error::Server(format!("the item the server sent cannot be read: {error}"))
            })?;
            if cipher.is_sealed() {
                return Err(Error::Unsupported(
                    "changing an item stored in the newer sealed format".into(),
                ));
            }
            // What is written is encrypted under the keys the fresh copy names, so they
            // have to be the ones the item was read with. See `Cipher::check_same_keys`.
            state
                .vault
                .as_ref()
                .and_then(|vault| vault.ciphers.iter().find(|synced| synced.id == id))
                .ok_or_else(|| Error::NotFound(id.to_owned()))?
                .check_same_keys(&cipher)?;
            let crypto = cipher.crypto(&unlocked.keys)?;
            let folder_id = |name: &str| unlocked.directory.folder_id(name);
            let now = iso_timestamp(unix_now());
            write::edited(current, &changes, &crypto, &folder_id, user_id, &now)?
        };
        self.authorized(&api, Call::UpdateItem(id, &request))
            .await?;
        self.sync_with(&api).await?;
        self.summary_of(id)
    }

    /// Moves an item to the trash.
    pub async fn trash(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let id = id.as_str();
        self.authorized(&api, Call::TrashItem(id)).await?;
        self.sync_with(&api).await?;
        self.summary_of(id)
    }

    /// Takes an item back out of the trash. The query has to ask for the trash.
    pub async fn restore(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let id = id.as_str();
        self.authorized(&api, Call::RestoreItem(id)).await?;
        self.sync_with(&api).await?;
        self.summary_of(id)
    }

    /// Deletes an item for good, whether or not it is in the trash, and returns the outline it
    /// had.
    pub async fn delete(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let summary = self.summary_of(&id)?;
        let id = id.as_str();
        self.authorized(&api, Call::DeleteItem(id)).await?;
        self.sync_with(&api).await?;
        Ok(summary)
    }

    /// Downloads one of an item's attachments, decrypts it and writes it to disk.
    ///
    /// `which` is the attachment's file name or id. If `destination` is a directory, the file
    /// goes into it under the attachment's own name, reduced to its last component so that a
    /// name such as `../x` cannot place it anywhere else. An existing file is only replaced
    /// when `overwrite` is set. The file is created readable by the user alone.
    pub async fn save_attachment(
        &self,
        query: &ItemQuery,
        which: &str,
        destination: &Path,
        overwrite: bool,
    ) -> Result<SavedAttachment> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let item_id = self.id_of(query)?;
        let attachment_id = self.with_cipher(&item_id, |cipher, unlocked| {
            Ok(cipher.attachment(which, &unlocked.keys)?.1.id)
        })?;

        let location = self
            .authorized(&api, Call::Attachment(&item_id, &attachment_id))
            .await?;
        let url = location
            .get("url")
            .and_then(|url| url.as_str())
            .ok_or_else(|| {
                Error::Server("the server did not say where the attachment is".into())
            })?;
        // The file as it is kept is a little longer than the file: a key's worth of
        // padding and what authenticates it.
        let most = attachments::MAX_ATTACHMENT_BYTES + 1024 * 1024;
        let encrypted = api.download(url, most).await?;

        let (file_name, contents) = self.with_cipher(&item_id, |cipher, unlocked| {
            let keys = &unlocked.keys;
            let (attachment, view) = cipher.attachment(&attachment_id, keys)?;
            let contents = cipher
                .crypto(keys)?
                .decrypt_file(attachment.key.as_deref(), &encrypted)?;
            Ok((view.file_name, contents))
        })?;

        let path = if destination.is_dir() {
            file_in(destination, &file_name, cfg!(windows)).ok_or_else(|| {
                Error::InvalidInput(format!(
                    "the attachment's name, \"{file_name}\", cannot be used as a file name; \
                     name the file to save it to"
                ))
            })?
        } else {
            destination.to_owned()
        };
        let mut options = fs::OpenOptions::new();
        options.write(true);
        if overwrite {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => {
                Error::InvalidInput(format!("{} already exists", path.display()))
            }
            _ => Error::Storage(format!("cannot write {}: {error}", path.display())),
        })?;
        file.write_all(&contents)
            .and_then(|()| file.sync_all())
            .map_err(|error| Error::Storage(format!("cannot write {}: {error}", path.display())))?;
        Ok(SavedAttachment {
            file_name,
            path: path.display().to_string(),
            bytes: contents.len() as u64,
        })
    }

    /// Runs `action` on the encrypted item with this id, with the vault unlocked.
    fn with_cipher<T>(
        &self,
        id: &str,
        action: impl FnOnce(&Cipher, &Unlocked) -> Result<T>,
    ) -> Result<T> {
        let state = self.state();
        let unlocked = state.unlocked()?;
        let cipher = state
            .vault
            .as_ref()
            .and_then(|vault| vault.ciphers.iter().find(|cipher| cipher.id == id))
            .ok_or_else(|| Error::NotFound(id.to_owned()))?;
        action(cipher, unlocked)
    }

    /// The id of the one item a query refers to.
    fn id_of(&self, query: &ItemQuery) -> Result<String> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        let index = model::resolve(query, &unlocked.summaries)?;
        Ok(unlocked.summaries[index].id.clone())
    }

    /// The outline of the item with this id, as the local copy has it now.
    fn summary_of(&self, id: &str) -> Result<ItemSummary> {
        let state = self.state();
        state
            .unlocked()?
            .summaries
            .iter()
            .find(|summary| summary.id == id)
            .cloned()
            .ok_or_else(|| Error::NotFound(id.to_owned()))
    }

    /// How long until the vault locks itself, if it is unlocked and set to lock.
    pub fn locks_in(&self) -> Option<Duration> {
        self.locks_in_with(&self.state())
    }

    /// Locks the vault if it has gone unused for longer than the lock timeout. Returns whether
    /// it did. The host calls this from a timer; the decision is the core's.
    pub fn lock_if_idle(&self) -> bool {
        let mut state = self.state();
        if self.locks_in_with(&state) == Some(Duration::ZERO) {
            self.forget_keys(&mut state);
            drop(state);
            self.announce_change();
            return true;
        }
        false
    }

    fn locks_in_with(&self, state: &State) -> Option<Duration> {
        state.unlocked.as_ref()?;
        let timeout = match self.settings().lock_timeout_secs {
            0 => return None,
            seconds => Duration::from_secs(seconds),
        };
        Some(timeout.saturating_sub(state.last_used.idle()))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // The state holds no invariant that a panic elsewhere could break half-way.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn account(&self) -> Result<Account> {
        self.state().account.clone().ok_or(Error::NotLoggedIn)
    }

    fn api(&self, urls: ServerUrls) -> Result<Api> {
        Api::new(urls, Device::new(self.device_id.clone()))
    }

    /// Returns an access token the server should accept, refreshing it if it has expired.
    async fn access_token(&self, api: &Api, force_refresh: bool) -> Result<String> {
        let account = self.account()?;
        if !force_refresh && account.access_token_expires_at > unix_now() {
            return Ok(account.access_token);
        }
        let Some(refresh_token) = account.refresh_token else {
            return Err(self.end_session());
        };
        let token = match api.refresh(&refresh_token).await {
            Ok(token) => token,
            Err(Error::SessionExpired) => return Err(self.end_session()),
            Err(error) => return Err(error),
        };

        let mut state = self.state();
        let account = state.account.as_mut().ok_or(Error::NotLoggedIn)?;
        account.access_token = token.access_token.clone();
        account.access_token_expires_at = expiry(token.expires_in);
        if token.refresh_token.is_some() {
            account.refresh_token = token.refresh_token;
        }
        store::save_account(&self.paths, account)?;
        Ok(token.access_token)
    }

    /// Where to listen for the server saying that something changed, with a token that is
    /// good now. See the `push` module.
    pub(crate) async fn push_target(&self) -> Result<crate::push::Target> {
        let _network = self.network.lock().await;
        let account = self.account()?;
        let api = self.api(account.server.clone())?;
        let token = self.access_token(&api, false).await?;
        Ok(crate::push::Target {
            url: crate::push::hub_url(&account.server.base, &token)?,
            device: self.device_id.clone(),
            account: device_binding(&account),
        })
    }

    /// Which account is logged in, in a form that tells it from every other, or `None`.
    pub(crate) fn push_account(&self) -> Option<String> {
        self.state().account.as_ref().map(device_binding)
    }

    /// Makes a request that needs the access token. If the server refuses the token, it is
    /// refreshed and the request is made once more; a second refusal ends the session.
    async fn authorized(&self, api: &Api, call: Call<'_>) -> Result<serde_json::Value> {
        let token = self.access_token(api, false).await?;
        if let Authorized::Data(data) = api.call(&token, &call).await? {
            return Ok(data);
        }
        let token = self.access_token(api, true).await?;
        match api.call(&token, &call).await? {
            Authorized::Data(data) => Ok(data),
            Authorized::Unauthorized => Err(self.end_session()),
        }
    }

    /// The server no longer accepts our session. Official clients log out and discard their
    /// local copy when this happens, and so do we: the user may have ended the session on
    /// purpose, for example after losing a device.
    fn end_session(&self) -> Error {
        let _ = self.logout();
        Error::SessionExpired
    }

    async fn sync_with(&self, api: &Api) -> Result<()> {
        let owner = self.account()?;
        let data = self.authorized(api, Call::Sync).await?;

        let cache = VaultCache {
            synced_at: unix_now(),
            data,
        };
        // Parse before saving, so that a reply we cannot read never replaces a copy we can.
        let vault = Vault::parse(&cache)?;

        let mut state = self.state();
        let state = &mut *state;
        // The user can have logged out, or logged in as someone else, while the request was in
        // flight. The check and the write happen under the lock that logging out holds, so a
        // vault is never written back for an account that is no longer logged in.
        let account = state
            .account
            .as_mut()
            .filter(|account| account.email == owner.email && account.server == owner.server)
            .ok_or(Error::NotLoggedIn)?;
        store::save_vault(&self.paths, &cache)?;
        let profile = &vault.data.profile;
        let mut changed = false;
        if let Some(key) = profile.key.as_ref().filter(|key| !key.is_empty())
            && *key != account.protected_user_key
        {
            account.protected_user_key = key.clone();
            changed = true;
        }
        if let Some(key) = profile.private_key.as_ref().filter(|key| !key.is_empty())
            && account.protected_private_key.as_ref() != Some(key)
        {
            account.protected_private_key = Some(key.clone());
            changed = true;
        }
        if changed {
            store::save_account(&self.paths, account)?;
        }

        if let Some(unlocked) = state.unlocked.take() {
            state.unlocked = Some(Unlocked::build(
                unlocked.keys,
                Some(&vault),
                account.protected_private_key.as_deref(),
            ));
        }
        state.vault = Some(vault);
        self.announce_change();
        Ok(())
    }
}

impl State {
    /// What a change to the vault needs: the keys, and the id of the user the change is
    /// encrypted for. Changes are only made for accounts whose encryption this client writes.
    fn writable(&self) -> Result<(&Unlocked, &str)> {
        let unlocked = self.unlocked()?;
        unlocked.keys.check_writable()?;
        let user_id = self
            .vault
            .as_ref()
            .and_then(|vault| vault.data.profile.id.as_deref())
            .ok_or_else(|| Error::InvalidInput("the vault has to be synced first".into()))?;
        Ok((unlocked, user_id))
    }

    fn unlocked(&self) -> Result<&Unlocked> {
        match (&self.account, &self.unlocked) {
            (None, _) => Err(Error::NotLoggedIn),
            (Some(_), None) => Err(Error::Locked),
            (Some(_), Some(unlocked)) => Ok(unlocked),
        }
    }
}

/// Whose user key a device's secret is for: the account, on its server. A secret is made
/// into a different key for each, so that what was kept for one account cannot be opened
/// as another's.
fn device_binding(account: &Account) -> String {
    format!("{}\n{}", account.server.base, account.email)
}

/// Runs the KDF on a thread where blocking is allowed; it is meant to take a noticeable time.
/// The copy of the password that goes there is written over when the work is done.
async fn derive(password: &str, email: String, kdf: KdfParams) -> Result<MasterKey> {
    let password = Zeroizing::new(password.to_owned());
    tokio::task::spawn_blocking(move || MasterKey::derive(&password, &email, &kdf))
        .await
        .map_err(|error| Error::Crypto(format!("key derivation did not finish: {error}")))?
}

fn normalize_email(email: &str) -> Result<String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() {
        return Err(Error::InvalidInput("the email address is empty".into()));
    }
    Ok(email)
}

/// Where a file called `name` goes in `directory`, if `name` can be a file's name there.
///
/// The name is whatever the file was attached as, by this account or by anyone who shares
/// the item, so it is data. Only what follows its last slash is used, of either kind, and
/// not if that is nothing or a way of saying "here" or "up". On Windows more is refused,
/// where a name can say more than a name: with a colon it names a drive, which takes it
/// out of the folder that was chosen, or a second stream of a file; some names are devices
/// and not files, whatever follows their dot; and a dot or a space at the end is dropped by
/// the system, so the file would not be the one that was named.
fn file_in(directory: &Path, name: &str, on_windows: bool) -> Option<PathBuf> {
    let name = file_name_in(name, on_windows)?;
    let path = directory.join(name);
    // Whatever a name turned out to mean, the file is in the folder or it is not written.
    (path.parent() == Some(directory)).then_some(path)
}

/// The name to save an attached file under, out of the name it was attached as: see
/// [`file_in`] for what is left out of it and what is refused. `None` if nothing usable
/// is left, and whoever asks then has a name of its own to offer.
pub fn save_name(attached_as: &str) -> Option<&str> {
    file_name_in(attached_as, cfg!(windows))
}

fn file_name_in(name: &str, on_windows: bool) -> Option<&str> {
    let name = name.rsplit(['/', '\\']).next()?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    if on_windows {
        let stem = name
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        let numbered = |prefix: &str| {
            stem.strip_prefix(prefix)
                .is_some_and(|rest| rest.len() == 1 && rest.bytes().all(|it| it.is_ascii_digit()))
        };
        let is_device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || numbered("COM")
            || numbered("LPT");
        if is_device || name.contains(':') || name.ends_with(['.', ' ']) {
            return None;
        }
    }
    Some(name)
}

/// When to stop using an access token: a minute before the server says it expires.
fn expiry(expires_in: u64) -> u64 {
    // How long it is good for is the server's to say, and it could say anything.
    unix_now().saturating_add(expires_in.saturating_sub(60))
}

#[cfg(test)]
mod tests {
    //! Checks against Bitwarden's own test vectors. See `tests/vectors/bitwarden/README.md`.

    use serde_json::{Value, json};

    use super::*;
    use crate::{FieldInput, FieldKind, UriInput, UriMatch};

    const ORGANIZATION: &str =
        include_str!("../tests/vectors/bitwarden/organizations/example-org.json");

    fn kdf(value: &Value) -> KdfParams {
        let number = |value: &Value| u32::try_from(value.as_u64().expect("a number")).unwrap();
        if let Some(pbkdf2) = value.get("pBKDF2") {
            KdfParams::Pbkdf2 {
                iterations: number(&pbkdf2["iterations"]),
            }
        } else {
            let argon2id = &value["argon2id"];
            KdfParams::Argon2id {
                iterations: number(&argon2id["iterations"]),
                memory_mib: number(&argon2id["memory"]),
                parallelism: number(&argon2id["parallelism"]),
            }
        }
    }

    /// Unlocks the account a vector describes and checks that every item in its vault, and in
    /// the organisation it belongs to, decrypts to the plaintext the vector records.
    fn check(vector: &str) {
        let vector: Value = serde_json::from_str(vector).unwrap();
        let organization: Value = serde_json::from_str(ORGANIZATION).unwrap();
        let name = vector["name"].as_str().unwrap();
        let account = &vector["account"];
        let email = account["email"].as_str().unwrap();
        let password = account["password"].as_str().unwrap();
        let unlock = vector["unlockMethods"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|method| method.get("masterPasswordUnlock"))
            .map(|method| &method["master_password_unlock"])
            .expect("a master password unlock method");
        let wrapped_user_key = unlock["masterKeyWrappedUserKey"].as_str().unwrap();
        let state = &account["accountCryptographicState"];
        let private_key = state["V1"]["private_key"]
            .as_str()
            .or_else(|| state["V2"]["private_key"].as_str())
            .expect("a private key");

        // The value sent to the server as the password must be the one Bitwarden computes.
        let master_key = MasterKey::derive(password, email, &kdf(&account["kdf"])).unwrap();
        assert_eq!(
            master_key.server_hash(password),
            vector["masterPasswordAuthenticationHash"].as_str().unwrap(),
            "{name}: master password hash"
        );
        assert!(
            matches!(
                KeyRing::unlock(
                    &MasterKey::derive("not the password", email, &kdf(&account["kdf"])).unwrap(),
                    wrapped_user_key
                ),
                Err(Error::WrongPassword)
            ),
            "{name}: a wrong password must not unlock"
        );
        let keys = KeyRing::unlock(&master_key, wrapped_user_key).unwrap();

        // Assemble what a sync would have returned for this account.
        let mut vectors: Vec<&Value> = vector["vault"]["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .collect();
        let mut organizations = Vec::new();
        if let Some(keys) = account["organizationKeys"].as_object() {
            for (id, key) in keys {
                organizations.push(json!({ "id": id, "name": "Example", "key": key }));
                assert_eq!(id, organization["organizationId"].as_str().unwrap());
                vectors.extend(organization["vault"]["ciphers"].as_array().unwrap());
            }
        }
        let cache = VaultCache {
            synced_at: 0,
            data: json!({
                "profile": { "key": wrapped_user_key, "privateKey": private_key, "organizations": organizations },
                "folders": [],
                "ciphers": vectors.iter().map(|cipher| cipher["encrypted"].clone()).collect::<Vec<_>>(),
            }),
        };
        let vault = Vault::parse(&cache).unwrap();
        assert_eq!(vault.unparsed, 0, "{name}: every item parses");
        let unlocked = Unlocked::build(keys, Some(&vault), Some(private_key));
        assert_eq!(unlocked.undecryptable, 0, "{name}: every item decrypts");
        assert_eq!(unlocked.summaries.len(), vectors.len());

        for (cipher, expected) in vault.ciphers.iter().zip(&vectors) {
            let expected = &expected["decrypted"];
            let item = cipher.item(&unlocked.keys, &unlocked.directory).unwrap();
            let what = format!("{name} / {}", expected["name"]);
            assert_eq!(
                item.name,
                expected["name"].as_str().unwrap(),
                "{what}: name"
            );
            assert_eq!(
                item.notes.as_deref(),
                expected["notes"].as_str(),
                "{what}: notes"
            );
            assert_eq!(item.id, expected["id"].as_str().unwrap(), "{what}: id");
            assert_eq!(
                item.organization.is_some(),
                expected["organizationId"].is_string(),
                "{what}: organisation"
            );
            let login = item.login.as_ref().expect("the vectors only hold logins");
            assert_eq!(
                login.username.as_deref(),
                expected["login"]["username"].as_str(),
                "{what}: username"
            );
            assert_eq!(
                login.password.as_deref(),
                expected["login"]["password"].as_str(),
                "{what}: password"
            );
            assert_eq!(
                login.totp.as_deref(),
                expected["login"]["totp"].as_str(),
                "{what}: totp"
            );
            // Attachment names are encrypted with the item's key, whatever kind of key the
            // attachment itself has.
            let expected_files: Vec<&str> = expected["attachments"]
                .as_array()
                .map(|files| {
                    files
                        .iter()
                        .filter_map(|file| file["fileName"].as_str())
                        .collect()
                })
                .unwrap_or_default();
            let files: Vec<&str> = item
                .attachments
                .iter()
                .map(|file| file.file_name.as_str())
                .collect();
            assert_eq!(files, expected_files, "{what}: attachments");
            // The summary, which is what listings and lookups use, agrees with the full item.
            let summary = cipher.summary(&unlocked.keys, &unlocked.directory).unwrap();
            assert_eq!(summary.name, item.name);
            assert_eq!(summary.username, login.username);
        }
    }

    /// Edits one of a vector's items and returns the request that would be sent, along with the
    /// keys and the item as the "server" described it.
    fn edit(
        item_name: &str,
        tamper: impl Fn(&mut Value),
        changes: &[Change],
    ) -> (KeyRing, Value, Value) {
        let vector: Value = serde_json::from_str(include_str!(
            "../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ))
        .unwrap();
        let account = &vector["account"];
        let password = account["password"].as_str().unwrap();
        let unlock = &vector["unlockMethods"][0]["masterPasswordUnlock"]["master_password_unlock"];
        let master_key = MasterKey::derive(
            password,
            account["email"].as_str().unwrap(),
            &kdf(&account["kdf"]),
        )
        .unwrap();
        let keys = KeyRing::unlock(
            &master_key,
            unlock["masterKeyWrappedUserKey"].as_str().unwrap(),
        )
        .unwrap();

        let mut original = vector["vault"]["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|cipher| cipher["decrypted"]["name"] == item_name)
            .expect("the vector has this item")["encrypted"]
            .clone();
        tamper(&mut original);
        let cipher: Cipher = serde_json::from_value(original.clone()).unwrap();
        let request = {
            let crypto = cipher.crypto(&keys).unwrap();
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                original.clone(),
                changes,
                &crypto,
                &folder,
                "the-user-id",
                "2026-01-02T03:04:05.000Z",
            )
            .unwrap()
        };
        (keys, original, request)
    }

    /// Reads a request back the way a client would read the item it describes.
    fn read_back(keys: &KeyRing, request: &Value) -> Item {
        let mut stored = request.clone();
        stored["id"] = json!("an-id");
        let cipher: Cipher = serde_json::from_value(stored).unwrap();
        cipher.item(keys, &Directory::default()).unwrap()
    }

    #[test]
    fn an_edit_changes_what_it_was_asked_to_and_nothing_else() {
        // Both of the vector's kinds of item: one encrypted with the user key directly, and
        // one with a key of its own.
        for item_name in ["Keyless Login", "Keyed Login"] {
            let tamper = |item: &mut Value| {
                // Things this client has no model for, of the kind a newer client might add.
                item["someFutureThing"] = json!({ "nested": [1, 2, 3] });
                item["login"]["fido2Credentials"] = json!([{ "credentialId": "opaque" }]);
                item["login"]["alsoNew"] = json!("kept");
            };
            let changes = [
                Change::Name("Renamed".into()),
                Change::Password(Some("a new password".into())),
                Change::AddUri("https://example.com/login".into()),
                Change::SetField(FieldInput {
                    name: "PIN".into(),
                    value: "1234".into(),
                    hidden: Some(true),
                    ..FieldInput::default()
                }),
                Change::Folder(Some("Work".into())),
                Change::Favorite(true),
            ];
            let (keys, original, request) = edit(item_name, tamper, &changes);
            let before = read_back(&keys, &original);
            let after = read_back(&keys, &request);

            // What was asked for.
            assert_eq!(after.name, "Renamed");
            let login = after.login.as_ref().unwrap();
            assert_eq!(login.password.as_deref(), Some("a new password"));
            assert_eq!(login.uris, ["https://example.com/login"]);
            assert_eq!(after.fields.len(), 1);
            assert_eq!(after.fields[0].name, "PIN");
            assert_eq!(after.fields[0].value.as_deref(), Some("1234"));
            assert_eq!(after.fields[0].kind, FieldKind::Hidden);
            assert!(after.favorite);
            assert_eq!(request["folderId"], "id-of-Work");

            // What was not: the same plaintext, and the very same ciphertext, as before.
            assert_eq!(
                login.username,
                before.login.as_ref().unwrap().username,
                "{item_name}"
            );
            assert_eq!(after.notes, before.notes);
            assert_eq!(request["login"]["username"], original["login"]["username"]);
            assert_eq!(request["notes"], original["notes"]);
            assert_eq!(request["key"], original["key"]);
            assert_eq!(request["type"], original["type"]);
            assert_eq!(request["someFutureThing"], json!({ "nested": [1, 2, 3] }));
            assert_eq!(
                request["login"]["fido2Credentials"],
                json!([{ "credentialId": "opaque" }])
            );
            assert_eq!(request["login"]["alsoNew"], "kept");

            // The old password went into the history, still as its original ciphertext.
            assert_eq!(
                request["passwordHistory"][0]["password"],
                original["login"]["password"]
            );
            assert_eq!(
                request["passwordHistory"][0]["lastUsedDate"],
                "2026-01-02T03:04:05.000Z"
            );
            assert_eq!(
                request["login"]["passwordRevisionDate"],
                "2026-01-02T03:04:05.000Z"
            );

            // The address carries the checksum other clients insist on: the base64 SHA-256 of
            // the address, encrypted like any other field of the item.
            let checksum = request["login"]["uris"][0]["uriChecksum"]
                .as_str()
                .unwrap()
                .to_owned();
            let cipher: Cipher = serde_json::from_value({
                let mut stored = request.clone();
                stored["id"] = json!("an-id");
                stored
            })
            .unwrap();
            let decrypted = cipher
                .crypto(&keys)
                .unwrap()
                .optional(Some(&checksum))
                .unwrap();
            assert_eq!(
                decrypted.as_deref(),
                Some("pGF1jY9OB4Lfpv5mts3QAjxtaJTVa0hmNkeVwhG3gPA=")
            );

            // And this client insists on it too, where the others do: in an item with a key
            // of its own, an address is one only if its checksum is there and is its own. So
            // a field that was moved to where an address belongs, the password for one, is
            // not shown as an address. An item without a key of its own is older than the
            // checksum, and its addresses are taken as they are.
            let addresses = |stored: &Value| read_back(&keys, stored).login.unwrap().uris;
            let mut moved = request.clone();
            moved["login"]["uris"][0]["uri"] = request["login"]["password"].clone();
            let mut bare = request.clone();
            bare["login"]["uris"][0]
                .as_object_mut()
                .unwrap()
                .remove("uriChecksum");
            let mut garbled = request.clone();
            garbled["login"]["uris"][0]["uriChecksum"] = json!("2.not|a|value");
            if original["key"].is_string() {
                assert!(addresses(&moved).is_empty(), "{item_name}");
                assert!(addresses(&bare).is_empty(), "{item_name}");
                assert!(addresses(&garbled).is_empty(), "{item_name}");
                // The rest of the item is read as before.
                assert_eq!(read_back(&keys, &moved).name, "Renamed");
            } else {
                assert_eq!(addresses(&moved), ["a new password"], "{item_name}");
                assert_eq!(addresses(&bare), ["https://example.com/login"]);
            }

            // The request says which revision it is based on and who encrypted it, and leaves
            // out what the server only reports.
            assert_eq!(request["lastKnownRevisionDate"], original["revisionDate"]);
            assert_eq!(request["encryptedFor"], "the-user-id");
            for name in ["id", "revisionDate", "creationDate", "edit", "viewPassword"] {
                assert!(request.get(name).is_none(), "{name} should not be sent");
            }
        }
    }

    #[test]
    fn the_redundant_copy_of_the_fields_that_bitwarden_sends_does_not_make_an_item_sealed() {
        // Bitwarden's service puts a string of JSON in `data` on every item in the older
        // format. It must neither stop the item from being changed nor be sent back.
        let legacy_copy = |item: &mut Value| {
            item["data"] = json!(r#"{"Name":"2.x|y|z","Username":"2.x|y|z","Uris":null}"#);
        };
        let (keys, original, request) = edit(
            "Keyed Login",
            legacy_copy,
            &[Change::Notes(Some("changed".into()))],
        );
        let cipher: Cipher = serde_json::from_value(original).unwrap();
        assert!(!cipher.is_sealed());
        assert_eq!(read_back(&keys, &request).notes.as_deref(), Some("changed"));
        assert!(request.get("data").is_none());

        // Whereas an item from a newer account really is sealed, and is recognised as such.
        let vector: Value = serde_json::from_str(include_str!(
            "../tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"
        ))
        .unwrap();
        let sealed: Cipher =
            serde_json::from_value(vector["vault"]["ciphers"][0]["encrypted"].clone()).unwrap();
        assert!(sealed.is_sealed());
    }

    #[test]
    fn password_history_keeps_the_newest_five_and_ignores_a_change_to_the_same_password() {
        let unchanged = [Change::Password(Some("keyless-password".into()))];
        let (_, original, request) = edit("Keyless Login", |_| {}, &unchanged);
        assert_eq!(request["login"]["password"], original["login"]["password"]);
        assert!(request["passwordHistory"].is_null());

        let full = |item: &mut Value| {
            item["passwordHistory"] = json!([
                { "password": "older-1", "lastUsedDate": "2025-05-05T00:00:00Z" },
                { "password": "older-2", "lastUsedDate": "2025-04-04T00:00:00Z" },
                { "password": "older-3", "lastUsedDate": "2025-03-03T00:00:00Z" },
                { "password": "older-4", "lastUsedDate": "2025-02-02T00:00:00Z" },
                { "password": "older-5", "lastUsedDate": "2025-01-01T00:00:00Z" },
            ]);
        };
        let (_, original, request) = edit("Keyless Login", full, &[Change::Password(None)]);
        let history = request["passwordHistory"].as_array().unwrap();
        assert_eq!(history.len(), 5);
        assert_eq!(history[0]["password"], original["login"]["password"]);
        assert_eq!(history[1]["password"], "older-1");
        assert_eq!(history[4]["password"], "older-4");
        assert!(
            request["login"]["password"].is_null(),
            "the password was cleared"
        );
    }

    #[test]
    fn fields_and_addresses_are_matched_by_their_decrypted_text() {
        let add = [
            Change::AddUri("https://a.example".into()),
            Change::AddUri("https://b.example".into()),
            Change::AddUri("https://a.example".into()),
            Change::SetField(FieldInput {
                name: "Note".into(),
                value: "one".into(),
                hidden: None,
                ..FieldInput::default()
            }),
            Change::SetField(FieldInput {
                name: "Other".into(),
                value: "x".into(),
                hidden: Some(true),
                ..FieldInput::default()
            }),
            Change::SetField(FieldInput {
                name: "Note".into(),
                value: "two".into(),
                hidden: None,
                ..FieldInput::default()
            }),
            Change::RemoveUri("https://a.example".into()),
            Change::RemoveField("Other".into()),
        ];
        let (keys, _, request) = edit("Keyed Login", |_| {}, &add);
        let item = read_back(&keys, &request);
        assert_eq!(item.login.unwrap().uris, ["https://b.example"]);
        assert_eq!(item.fields.len(), 1);
        assert_eq!(item.fields[0].value.as_deref(), Some("two"));
        assert_eq!(item.fields[0].kind, FieldKind::Text);
    }

    /// What an editor needs: to say what the addresses and the fields are to be, and have
    /// the item end up so, without disturbing what it did not touch.
    #[test]
    fn addresses_and_fields_can_be_set_as_a_whole() {
        let hidden = |name: &str, value: &str, hidden: Option<bool>| FieldInput {
            name: name.into(),
            value: value.into(),
            hidden,
            ..FieldInput::default()
        };
        let (keys, _, mut item) = edit(
            "Keyed Login",
            |_| {},
            &[
                Change::AddUri("https://a.example".into()),
                Change::AddUri("https://b.example".into()),
                Change::SetField(hidden("Note", "one", None)),
                Change::SetField(hidden("PIN", "1234", Some(true))),
            ],
        );
        // The item as a server would hand it back.
        let stored = |item: &Value| {
            let mut stored = item.clone();
            stored["id"] = json!("an-id");
            stored["revisionDate"] = json!("2026-01-01T00:00:00.000Z");
            stored
        };
        let change = |item: &Value, changes: &[Change]| {
            let item = stored(item);
            let cipher: Cipher = serde_json::from_value(item.clone()).unwrap();
            let crypto = cipher.crypto(&keys).unwrap();
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                item,
                changes,
                &crypto,
                &folder,
                "the-user-id",
                "2026-01-02T03:04:05.000Z",
            )
        };

        // Things another client put there: how an address is matched, a checkbox, a link to
        // the item's own username, a field of a kind nobody here has heard of, and a key
        // nobody here has heard of.
        {
            let cipher: Cipher = serde_json::from_value(stored(&item)).unwrap();
            let crypto = cipher.crypto(&keys).unwrap();
            let checkbox = json!({
                "type": 2, "name": crypto.encrypt("Remember me").unwrap(),
                "value": crypto.encrypt("true").unwrap(), "linkedId": null,
            });
            let link = json!({
                "type": 3, "name": crypto.encrypt("Same as").unwrap(),
                "value": null, "linkedId": 100,
            });
            item["login"]["uris"][0]["match"] = json!(3);
            let from_the_future = json!({
                "type": 9, "name": crypto.encrypt("From the future").unwrap(),
                "value": crypto.encrypt("?").unwrap(), "linkedId": null,
            });
            let fields = item["fields"].as_array_mut().unwrap();
            fields[0]["somethingNew"] = json!("kept");
            fields.insert(1, checkbox);
            fields.push(link);
            fields.push(from_the_future);
        }
        let before = item.clone();

        let request = change(
            &item,
            &[
                // The second address first, a new one, the second again, then the first,
                // each matched as it was or, for the new one, as it is said to be.
                Change::Uris(vec![
                    "https://b.example".into(),
                    UriInput {
                        uri: "https://c.example".into(),
                        matching: UriMatch::Never,
                    },
                    "https://b.example".into(),
                    UriInput {
                        uri: "https://a.example".into(),
                        matching: UriMatch::Exact,
                    },
                ]),
                // The concealed field with a new value, the checkbox cleared, a new field,
                // the link pointed at the password, and the first field as it was.
                Change::Fields(vec![
                    hidden("PIN", "4321", None),
                    FieldInput {
                        name: "Remember me".into(),
                        value: "false".into(),
                        kind: Some(FieldKind::Boolean),
                        ..FieldInput::default()
                    },
                    hidden("Extra", "x", Some(true)),
                    FieldInput {
                        name: "Same as".into(),
                        kind: Some(FieldKind::Linked),
                        linked_id: Some(101),
                        ..FieldInput::default()
                    },
                    hidden("Note", "one", None),
                ]),
            ],
        )
        .unwrap();
        let read = read_back(&keys, &request);

        assert_eq!(
            read.login.as_ref().unwrap().uris,
            [
                "https://b.example",
                "https://c.example",
                "https://a.example"
            ]
        );
        assert_eq!(
            read.login.as_ref().unwrap().uri_matches,
            [UriMatch::Default, UriMatch::Never, UriMatch::Exact]
        );
        // The addresses that were there are the same entries, moved: nothing about them
        // was encrypted again.
        let uris = &request["login"]["uris"];
        assert_eq!(uris[0], before["login"]["uris"][1]);
        assert_eq!(uris[2], before["login"]["uris"][0]);
        assert_eq!(uris[2]["match"], 3);
        assert_eq!(uris[1]["match"], 5);

        // An address matched another way is the same entry but for that.
        let rematched = change(
            &item,
            &[Change::Uris(vec![
                UriInput {
                    uri: "https://a.example".into(),
                    matching: UriMatch::Host,
                },
                "https://b.example".into(),
            ])],
        )
        .unwrap();
        let (old, new) = (&before["login"]["uris"], &rematched["login"]["uris"]);
        assert_eq!(new[0]["match"], 1);
        assert_eq!(new[0]["uri"], old[0]["uri"]);
        assert_eq!(new[0]["uriChecksum"], old[0]["uriChecksum"]);
        assert_eq!(new[1], old[1]);
        // And one that goes back to the default says nothing about matching again.
        let defaulted = change(&item, &[Change::Uris(vec!["https://a.example".into()])]).unwrap();
        assert!(defaulted["login"]["uris"][0]["match"].is_null());

        let fields: Vec<(&str, Option<&str>, FieldKind, Option<u32>)> = read
            .fields
            .iter()
            .map(|field| {
                (
                    field.name.as_str(),
                    field.value.as_deref(),
                    field.kind,
                    field.linked_id,
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                // In the order asked for, in the places fields of known kinds were,
                ("PIN", Some("4321"), FieldKind::Hidden, None),
                ("Remember me", Some("false"), FieldKind::Boolean, None),
                ("Extra", Some("x"), FieldKind::Hidden, None),
                ("Same as", None, FieldKind::Linked, Some(101)),
                // the field nobody here has heard of where it was, read as best it can be,
                ("From the future", Some("?"), FieldKind::Text, None),
                // and what there was no place left for, at the end.
                ("Note", Some("one"), FieldKind::Text, None),
            ]
        );
        let (old, new) = (&before["fields"], &request["fields"]);
        assert_eq!(new[4], old[4], "a field of an unknown kind is untouched");
        assert_eq!(new[4]["type"], 9);
        assert_eq!(new[5], old[0], "an unchanged field is sent back as it came");
        assert_eq!(new[5]["somethingNew"], "kept");
        assert_eq!(
            new[0]["name"], old[2]["name"],
            "a changed field is the same field"
        );
        assert_ne!(new[0]["value"], old[2]["value"]);
        // The checkbox and the link are the fields they were, with what was asked changed.
        assert_eq!(new[1]["name"], old[1]["name"]);
        assert_ne!(new[1]["value"], old[1]["value"]);
        assert_eq!(new[3]["name"], old[3]["name"]);
        assert_eq!(new[3]["linkedId"], 101);
        assert!(new[3]["value"].is_null(), "a link has no value of its own");

        // Setting either to nothing empties it, but for what this client does not know.
        let request = change(&item, &[Change::Uris(vec![]), Change::Fields(vec![])]).unwrap();
        let read = read_back(&keys, &request);
        assert!(read.login.unwrap().uris.is_empty());
        let names: Vec<&str> = read
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect();
        assert_eq!(names, ["From the future"]);
        assert_eq!(request["fields"][0]["type"], 9);

        // A field can become one of another kind: text a checkbox, a link text.
        let request = change(
            &item,
            &[Change::Fields(vec![
                FieldInput {
                    name: "Note".into(),
                    value: "true".into(),
                    kind: Some(FieldKind::Boolean),
                    ..FieldInput::default()
                },
                FieldInput {
                    name: "Same as".into(),
                    value: "now text".into(),
                    kind: Some(FieldKind::Text),
                    ..FieldInput::default()
                },
            ])],
        )
        .unwrap();
        let read = read_back(&keys, &request);
        assert_eq!(read.fields[0].kind, FieldKind::Boolean);
        assert_eq!(read.fields[0].value.as_deref(), Some("true"));
        assert_eq!(read.fields[1].kind, FieldKind::Text);
        assert_eq!(read.fields[1].value.as_deref(), Some("now text"));
        assert_eq!(read.fields[1].linked_id, None);

        // A field can be shown where it was concealed, and two fields can share a name.
        let request = change(
            &item,
            &[Change::Fields(vec![
                hidden("PIN", "1234", Some(false)),
                hidden("PIN", "5678", Some(true)),
            ])],
        )
        .unwrap();
        let read = read_back(&keys, &request);
        let pins: Vec<(Option<&str>, FieldKind)> = read
            .fields
            .iter()
            .filter(|field| field.name == "PIN")
            .map(|field| (field.value.as_deref(), field.kind))
            .collect();
        assert_eq!(
            pins,
            [
                (Some("1234"), FieldKind::Text),
                (Some("5678"), FieldKind::Hidden)
            ]
        );

        // What makes no sense is refused, and nothing is sent.
        for nonsense in [
            Change::Uris(vec!["https://a.example".into(), "  ".into()]),
            Change::Fields(vec![hidden("", "a value with no name", None)]),
        ] {
            assert!(matches!(
                change(&item, &[nonsense]),
                Err(Error::InvalidInput(_))
            ));
        }
    }

    #[test]
    fn a_pbkdf2_account_with_keyed_keyless_and_organisation_items() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
    }

    #[test]
    fn an_argon2id_account() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v1-argon2id-password.json"
        ));
    }

    #[test]
    fn a_pbkdf2_account_with_an_old_low_iteration_count() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v1-pbkdf2-min-iterations.json"
        ));
    }

    #[test]
    fn a_newer_format_account_whose_items_are_sealed_blobs() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"
        ));
    }

    #[test]
    fn a_newer_format_argon2id_account_in_an_organisation() {
        check(include_str!(
            "../tests/vectors/bitwarden/users/v2-argon2id-blob.json"
        ));
    }

    /// The keys of the account a vector describes.
    /// An item of each kind is made, read back as what it was made of, and then changed.
    #[test]
    fn an_item_of_every_kind_is_made_and_changed() {
        use crate::{ItemKind, NewItem, Property, SshKeyInput};

        let keys = keys_of(include_str!(
            "../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
        let crypto = keys.for_item(None, None).unwrap();
        let make = |new: &NewItem| write::new_item(new, &crypto, Some("folder-id"), "user");
        let edit = |request: &Value, changes: &[Change]| {
            // What the server would send back for the item: what was sent, and an id.
            let mut stored = request.clone();
            stored["id"] = json!("an-id");
            stored["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                stored,
                changes,
                &crypto,
                &folder,
                "user",
                "2026-01-02T03:04:05.000Z",
            )
        };

        // A card.
        let mut card = NewItem::named(ItemKind::Card, "Visa");
        card.properties = vec![
            (Property::CardholderName, "A. Holder".into()),
            (Property::CardNumber, "4111111111111111".into()),
            (Property::CardExpiryMonth, "7".into()),
        ];
        card.notes = Some("the blue one".into());
        card.favorite = true;
        let request = make(&card).unwrap();
        assert_eq!(request["type"], 3);
        assert_eq!(request["folderId"], "folder-id");
        assert_eq!(request["favorite"], true);
        assert!(request["key"].is_null() && request["organizationId"].is_null());
        // Every part a card has is named, set or not, and no other kind's part is there.
        let part = request["card"].as_object().unwrap();
        assert_eq!(part.len(), 6);
        assert!(part["brand"].is_null() && part["code"].is_null() && part["expYear"].is_null());
        assert!(part["number"].as_str().unwrap().starts_with("2."));
        for absent in ["login", "identity", "sshKey", "secureNote"] {
            assert!(request.get(absent).is_none(), "{absent}");
        }
        let read = read_back(&keys, &request);
        assert_eq!((read.kind, read.name.as_str()), (ItemKind::Card, "Visa"));
        assert_eq!(read.notes.as_deref(), Some("the blue one"));
        let made = read.card.unwrap();
        assert_eq!(made.cardholder_name.as_deref(), Some("A. Holder"));
        assert_eq!(made.number.as_deref(), Some("4111111111111111"));
        assert_eq!(made.exp_month.as_deref(), Some("7"));
        assert!(made.brand.is_none() && made.exp_year.is_none() && made.code.is_none());

        let changed = edit(
            &request,
            &[
                Change::Set(Property::CardBrand, Some("Visa".into())),
                Change::Set(Property::CardExpiryMonth, None),
            ],
        )
        .unwrap();
        let read = read_back(&keys, &changed).card.unwrap();
        assert_eq!(read.brand.as_deref(), Some("Visa"));
        assert_eq!(read.exp_month, None);
        assert_eq!(read.number.as_deref(), Some("4111111111111111"));
        assert_eq!(
            changed["card"]["number"], request["card"]["number"],
            "left as it was"
        );

        // An identity.
        let mut identity = NewItem::named(ItemKind::Identity, "Me");
        identity.properties = vec![
            (Property::IdentityFirstName, "Ada".into()),
            (Property::IdentityPostalCode, "N1 9GU".into()),
        ];
        let request = make(&identity).unwrap();
        assert_eq!(request["type"], 4);
        assert_eq!(request["identity"].as_object().unwrap().len(), 18);
        let made = read_back(&keys, &request).identity.unwrap();
        assert_eq!(made.first_name.as_deref(), Some("Ada"));
        assert_eq!(made.postal_code.as_deref(), Some("N1 9GU"));
        assert!(made.last_name.is_none() && made.ssn.is_none());
        let changed = edit(
            &request,
            &[Change::Set(
                Property::IdentitySsn,
                Some("078-05-1120".into()),
            )],
        );
        let read = read_back(&keys, &changed.unwrap()).identity.unwrap();
        assert_eq!(read.ssn.as_deref(), Some("078-05-1120"));
        assert_eq!(read.first_name.as_deref(), Some("Ada"));

        // A note is its notes.
        let mut note = NewItem::named(ItemKind::SecureNote, "Wifi");
        note.notes = Some("the password is on the fridge".into());
        let request = make(&note).unwrap();
        assert_eq!(request["type"], 2);
        assert_eq!(request["secureNote"], json!({ "type": 0 }));
        let read = read_back(&keys, &request);
        assert_eq!(read.kind, ItemKind::SecureNote);
        assert_eq!(read.notes.as_deref(), Some("the password is on the fridge"));

        // An SSH key.
        let key = crate::crypto::generate_ssh_key().unwrap();
        let mut ssh = NewItem::named(ItemKind::SshKey, "Server");
        ssh.ssh_key = Some(key.clone());
        let request = make(&ssh).unwrap();
        assert_eq!(request["type"], 5);
        let made = read_back(&keys, &request).ssh_key.unwrap();
        assert_eq!(made.private_key.as_deref(), Some(key.private_key.as_str()));
        assert_eq!(made.public_key.as_deref(), Some(key.public_key.as_str()));
        assert_eq!(made.fingerprint.as_deref(), Some(key.fingerprint.as_str()));
        let other = crate::crypto::generate_ssh_key().unwrap();
        let mut stored = request.clone();
        stored["sshKey"]["somethingNew"] = json!("kept");
        let changed = edit(&stored, &[Change::SshKey(other.clone())]).unwrap();
        assert_eq!(changed["sshKey"]["somethingNew"], "kept");
        let read = read_back(&keys, &changed).ssh_key.unwrap();
        assert_eq!(read.public_key.as_deref(), Some(other.public_key.as_str()));
        assert_eq!(
            read.fingerprint.as_deref(),
            Some(other.fingerprint.as_str())
        );

        // A login says how its addresses are matched, and lists each once.
        let mut login = NewItem::named(ItemKind::Login, "Site");
        login.uris = vec![
            "https://a.example".into(),
            UriInput {
                uri: "https://b.example".into(),
                matching: UriMatch::RegularExpression,
            },
            "https://a.example".into(),
        ];
        let request = make(&login).unwrap();
        let made = read_back(&keys, &request).login.unwrap();
        assert_eq!(made.uris, ["https://a.example", "https://b.example"]);
        assert_eq!(
            made.uri_matches,
            [UriMatch::Default, UriMatch::RegularExpression]
        );
        assert!(request["login"]["uris"][0]["match"].is_null());
        assert_eq!(request["login"]["uris"][1]["match"], 4);

        // What only one kind has is not given to another, when making or when changing.
        let refused = |result: Result<Value>, what: &str| match result {
            Err(Error::InvalidInput(why)) => assert!(why.contains(what), "{why}"),
            Err(other) => panic!("refused for another reason: {other}"),
            Ok(_) => panic!("accepted"),
        };
        let mut wrong = NewItem::named(ItemKind::Card, "X");
        wrong.username = Some("someone".into());
        refused(make(&wrong), "only a login");
        let mut wrong = NewItem::named(ItemKind::Card, "X");
        wrong.properties = vec![(Property::IdentityCity, "Paris".into())];
        refused(make(&wrong), "only an identity");
        let mut wrong = NewItem::named(ItemKind::Login, "X");
        wrong.ssh_key = Some(SshKeyInput { ..key.clone() });
        refused(make(&wrong), "only an SSH key item");
        // An SSH key item that is given no key is made a new one, whoever asks for it: no
        // caller has to know that one is needed.
        let keyed = make(&NewItem::named(ItemKind::SshKey, "X")).unwrap();
        let made = read_back(&keys, &keyed).ssh_key.unwrap();
        assert!(made.public_key.unwrap().starts_with("ssh-ed25519 "));
        assert!(made.private_key.unwrap().contains("OPENSSH PRIVATE KEY"));
        assert!(made.fingerprint.unwrap().starts_with("SHA256:"));
        // One that is given a key without the key in it is still refused.
        let mut hollow = NewItem::named(ItemKind::SshKey, "X");
        hollow.ssh_key = Some(SshKeyInput {
            private_key: String::new(),
            ..key.clone()
        });
        refused(make(&hollow), "needs a key");
        refused(make(&NewItem::named(ItemKind::Other, "X")), "does not know");
        refused(make(&NewItem::named(ItemKind::Card, "  ")), "needs a name");
        let card = make(&NewItem::named(ItemKind::Card, "X")).unwrap();
        refused(
            edit(&card, &[Change::Username(Some("x".into()))]),
            "only a login",
        );
        refused(
            edit(&card, &[Change::Set(Property::IdentityCity, None)]),
            "only an identity",
        );
        refused(edit(&card, &[Change::SshKey(key)]), "only an SSH key item");
    }

    /// The account of one of Bitwarden's vectors, on disk the way a login and a sync would
    /// have left it, with nothing listening where its server is said to be.
    pub(super) fn account_on_disk(vector: &str, paths: &Paths) -> String {
        let vector: Value = serde_json::from_str(vector).unwrap();
        let account = &vector["account"];
        let unlock = vector["unlockMethods"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|method| method.get("masterPasswordUnlock"))
            .map(|method| &method["master_password_unlock"])
            .unwrap();
        let wrapped_user_key = unlock["masterKeyWrappedUserKey"].as_str().unwrap();
        let state = &account["accountCryptographicState"];
        let private_key = state["V1"]["private_key"]
            .as_str()
            .or_else(|| state["V2"]["private_key"].as_str())
            .unwrap();
        let stored = Account {
            server: ServerUrls::from_base("http://127.0.0.1:9").unwrap(),
            email: account["email"].as_str().unwrap().to_owned(),
            kdf: kdf(&account["kdf"]),
            protected_user_key: wrapped_user_key.to_owned(),
            protected_private_key: Some(private_key.to_owned()),
            refresh_token: None,
            access_token: "not a token".into(),
            access_token_expires_at: unix_now() + 86_400,
        };
        store::save_account(paths, &stored).unwrap();
        let ciphers: Vec<Value> = vector["vault"]["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cipher| cipher["encrypted"].clone())
            .collect();
        let cache = VaultCache {
            synced_at: unix_now(),
            data: json!({
                "profile": { "key": wrapped_user_key, "privateKey": private_key, "organizations": [] },
                "folders": [],
                "ciphers": ciphers,
            }),
        };
        store::save_vault(paths, &cache).unwrap();
        account["password"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn a_vault_is_unlocked_with_what_only_the_device_can_produce() {
        const CLASSIC: &str =
            include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let (secret, handle) = ([7_u8; 32], b"what the platform needs".as_slice());
        let invalid = |result: Result<Status>, what: &str| match result {
            Err(Error::InvalidInput(why)) => assert!(why.contains(what), "{why}"),
            Err(other) => panic!("refused for another reason: {other}"),
            Ok(_) => panic!("it opened"),
        };

        // It is set up with the vault open, since it is the user key that is put away.
        let core = Core::open(paths.clone()).unwrap();
        assert!(!core.status().device_unlock);
        assert_eq!(core.device_unlock_handle(), None);
        assert!(matches!(
            core.enable_device_unlock(&secret, handle, &password).await,
            Err(Error::Locked)
        ));
        invalid(core.unlock_with_device(&secret), "has not been set up");
        core.unlock(&password).await.unwrap();
        let items = core.list().unwrap().len();
        assert!(items > 0);
        // A secret shorter than the key it stands in for is no secret.
        assert!(matches!(
            core.enable_device_unlock(&secret[..31], handle, &password)
                .await,
            Err(Error::InvalidInput(_))
        ));
        assert!(!core.status().device_unlock);

        core.enable_device_unlock(&secret, handle, &password)
            .await
            .unwrap();
        assert!(core.status().device_unlock);
        assert_eq!(core.device_unlock_handle().as_deref(), Some(handle));
        // What is kept holds neither the secret nor the user key as it is.
        let kept = std::fs::read(paths.device_unlock_file()).unwrap();
        assert!(!kept.windows(8).any(|window| window == &secret[..8]));
        let kept: Value = serde_json::from_slice(&kept).unwrap();
        assert!(kept["wrapped_user_key"].as_str().unwrap().starts_with("2."));
        assert_eq!(kept.as_object().unwrap().len(), 2);

        // Locked, it stays set up. Another secret opens nothing; the right one, the vault.
        core.lock();
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(core.status().device_unlock);

        // Something that cannot do it itself asks for the vault to be unlocked this way.
        // With nobody here who could, that is said, and nothing is asked of anybody.
        match core.ask_device_unlock() {
            Err(Error::Unsupported(why)) => assert!(why.contains("nothing here can ask"), "{why}"),
            _ => panic!("it was asked of nobody"),
        }
        assert_eq!(core.device_unlock_asked(), 0);
        // With a shell that can, the asking is counted, for the shell to see, and the
        // vault is as locked as before: opening it is the shell's to do.
        core.set_asks_device(true);
        let mut changes = core.subscribe();
        assert_eq!(core.ask_device_unlock().unwrap().state, VaultState::Locked);
        assert_eq!(core.device_unlock_asked(), 1);
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        invalid(
            core.unlock_with_device(&[8_u8; 32]),
            "no longer opens the vault",
        );
        invalid(core.unlock_with_device(&secret[..31]), "at least 32 bytes");
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(core.status().device_unlock, "a wrong secret costs nothing");
        let status = core.unlock_with_device(&secret).unwrap();
        // An open vault is not asked about, whoever asks.
        assert_eq!(
            core.ask_device_unlock().unwrap().state,
            VaultState::Unlocked
        );
        assert_eq!(core.device_unlock_asked(), 1);
        assert_eq!(status.state, VaultState::Unlocked);
        assert_eq!(core.list().unwrap().len(), items);
        // The master password works as before.
        core.lock();
        core.unlock(&password).await.unwrap();

        // The program started again: it is still set up, and the device still opens it.
        drop(core);
        let core = Core::open(paths.clone()).unwrap();
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(core.status().device_unlock);
        assert_eq!(core.device_unlock_handle().as_deref(), Some(handle));
        core.unlock_with_device(&secret).unwrap();
        assert_eq!(core.list().unwrap().len(), items);

        // Switched off, what was kept is gone, and the secret opens nothing.
        core.disable_device_unlock().unwrap();
        assert!(!core.status().device_unlock);
        assert!(!paths.device_unlock_file().exists());
        core.lock();
        invalid(core.unlock_with_device(&secret), "has not been set up");

        // Logging out takes it along.
        core.unlock(&password).await.unwrap();
        core.enable_device_unlock(&secret, handle, &password)
            .await
            .unwrap();
        core.logout().unwrap();
        assert!(!core.status().device_unlock);
        assert!(!paths.device_unlock_file().exists());
        assert_eq!(core.device_unlock_handle(), None);
        assert!(matches!(
            core.unlock_with_device(&secret),
            Err(Error::NotLoggedIn)
        ));
    }

    #[tokio::test]
    async fn what_a_device_kept_is_dropped_once_it_is_no_longer_the_accounts_key() {
        const CLASSIC: &str =
            include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        const OTHER: &str =
            include_str!("../tests/vectors/bitwarden/users/v1-argon2id-password.json");
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let secret = [7_u8; 32];
        let core = Core::open(paths.clone()).unwrap();
        core.unlock(&password).await.unwrap();
        core.enable_device_unlock(&secret, b"handle", &password)
            .await
            .unwrap();
        drop(core);

        // The account's keys were changed from somewhere else: what the server now has is
        // under another user key. Here, another account's private key stands for that.
        let other: Value = serde_json::from_str(OTHER).unwrap();
        let other_private_key = other["account"]["accountCryptographicState"]["V1"]["private_key"]
            .as_str()
            .unwrap();
        let mut account = store::load_account(&paths).unwrap().unwrap();
        account.protected_private_key = Some(other_private_key.to_owned());
        store::save_account(&paths, &account).unwrap();

        let core = Core::open(paths.clone()).unwrap();
        assert!(core.status().device_unlock);
        match core.unlock_with_device(&secret) {
            Err(Error::InvalidInput(why)) => assert!(why.contains("keys have changed"), "{why}"),
            _ => panic!("a key that is no longer the account's opened the vault"),
        }
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(!core.status().device_unlock, "and it is not tried again");
        assert!(!paths.device_unlock_file().exists());

        // What was kept for one account does not open another's, even with its secret:
        // logging in as someone else starts from nothing.
        let _ = account_on_disk(CLASSIC, &paths);
        let core = Core::open(paths.clone()).unwrap();
        core.unlock(&password).await.unwrap();
        core.enable_device_unlock(&secret, b"handle", &password)
            .await
            .unwrap();
        let kept = std::fs::read(paths.device_unlock_file()).unwrap();
        drop(core);
        let mut account = store::load_account(&paths).unwrap().unwrap();
        account.email = "someone-else@example.com".into();
        store::save_account(&paths, &account).unwrap();
        std::fs::write(paths.device_unlock_file(), kept).unwrap();
        let core = Core::open(paths).unwrap();
        match core.unlock_with_device(&secret) {
            Err(Error::InvalidInput(why)) => assert!(why.contains("no longer opens"), "{why}"),
            _ => panic!("what was kept for one account opened as another"),
        }
    }

    pub(super) fn keys_of(vector: &str) -> KeyRing {
        let vector: Value = serde_json::from_str(vector).unwrap();
        let account = &vector["account"];
        let wrapped_user_key = vector["unlockMethods"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|method| method.get("masterPasswordUnlock"))
            .map(|method| &method["master_password_unlock"]["masterKeyWrappedUserKey"])
            .and_then(Value::as_str)
            .expect("a master password unlock method");
        let master_key = MasterKey::derive(
            account["password"].as_str().unwrap(),
            account["email"].as_str().unwrap(),
            &kdf(&account["kdf"]),
        )
        .unwrap();
        KeyRing::unlock(&master_key, wrapped_user_key).unwrap()
    }

    /// An account on Bitwarden's newer encryption is read. Nothing in it is changed, because
    /// this client would have to write the older format into a vault that has left it.
    #[test]
    fn an_account_on_the_newer_encryption_is_read_and_not_written() {
        let classic = keys_of(include_str!(
            "../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
        assert!(classic.check_writable().is_ok());
        assert!(classic.for_item(None, None).unwrap().encrypt("x").is_ok());

        for vector in [
            include_str!("../tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"),
            include_str!("../tests/vectors/bitwarden/users/v2-argon2id-blob.json"),
        ] {
            let keys = keys_of(vector);
            let refused = |result: Result<()>| match result {
                Err(Error::Unsupported(what)) => {
                    assert!(what.contains("newer encryption"), "{what}");
                }
                Err(other) => panic!("refused for another reason: {other}"),
                Ok(()) => panic!("an account that is only read was written to"),
            };
            refused(keys.check_writable());
            // Should anything get past that, there is still no encrypting with the key.
            let crypto = keys.for_item(None, None).unwrap();
            refused(crypto.encrypt("x").map(drop));
            let new = NewLogin {
                name: "New".into(),
                ..NewLogin::default()
            };
            refused(write::new_item(&new.into(), &crypto, None, "user").map(drop));
        }
    }

    #[tokio::test]
    async fn an_open_vault_does_not_outlast_a_sleep_or_a_locked_screen() {
        const CLASSIC: &str =
            include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let core = Core::open(paths.clone()).unwrap();
        core.unlock(&password).await.unwrap();
        let hour = Duration::from_secs(3_600);
        let nearly_an_hour = Duration::from_secs(3_500);

        // Just used, it has its hour.
        assert!(core.locks_in().unwrap() > nearly_an_hour);
        assert!(!core.lock_if_idle());

        // The machine sleeps for two hours. The clock that only goes forward stood still for
        // all of it, and the one on the wall did not: that is what moving it back stands for.
        core.state().last_used.wall -= 2 * hour;
        assert_eq!(core.locks_in(), Some(Duration::ZERO));
        assert!(core.lock_if_idle());
        assert_eq!(core.status().state, VaultState::Locked);

        // The clock on the wall set back, to before the vault was last used, buys no time:
        // then the other clock is the one that counts.
        core.unlock(&password).await.unwrap();
        core.state().last_used.wall += 2 * hour;
        let left = core.locks_in().unwrap();
        assert!(left > nearly_an_hour && left <= hour, "{left:?}");

        // Whoever hosts the core says when the machine is left, and the vault locks at once.
        let mut changes = core.subscribe();
        changes.mark_unchanged();
        assert!(core.note_away());
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(changes.has_changed().unwrap());
        // A vault that is already locked has nothing to lock, and nothing is announced.
        changes.mark_unchanged();
        assert!(!core.note_away());
        assert!(!changes.has_changed().unwrap());

        // It is a setting, on unless it is turned off.
        assert!(Settings::default().lock_when_away);
        core.unlock(&password).await.unwrap();
        core.set_settings(Settings {
            lock_when_away: false,
            ..core.settings()
        })
        .unwrap();
        assert!(!core.note_away());
        assert_eq!(core.status().state, VaultState::Unlocked);
    }

    #[test]
    fn the_name_to_save_a_file_under_is_the_part_of_its_name_that_is_one() {
        assert_eq!(save_name("statement.pdf"), Some("statement.pdf"));
        // What it was attached as could be a path, with either kind of slash.
        assert_eq!(save_name("../../etc/passwd"), Some("passwd"));
        assert_eq!(
            save_name("C:\\Users\\someone\\codes.txt"),
            Some("codes.txt")
        );
        // Nothing usable is left of these, and whoever asks offers a name of its own.
        for hollow in ["", "/", "a/..", "folder/."] {
            assert_eq!(save_name(hollow), None, "{hollow}");
        }
    }

    #[test]
    fn an_attached_file_is_saved_in_the_folder_that_was_chosen_under_a_name_that_is_one() {
        let folder = Path::new("/home/me/Downloads");
        let saved = |name: &str, on_windows: bool| file_in(folder, name, on_windows);
        for on_windows in [false, true] {
            assert_eq!(
                saved("report.pdf", on_windows),
                Some(folder.join("report.pdf"))
            );
            // Only what follows the last slash, of either kind.
            assert_eq!(
                saved("../../etc/passwd", on_windows),
                Some(folder.join("passwd"))
            );
            assert_eq!(
                saved("C:\\Users\\me\\x.txt", on_windows),
                Some(folder.join("x.txt"))
            );
            for nothing in ["", ".", "..", "dir/", "a/.."] {
                assert_eq!(saved(nothing, on_windows), None, "{nothing:?}");
            }
        }
        // On Windows a name can say more than a name: a drive, which is somewhere else
        // altogether, a second stream of a file, a device, or a name the system changes.
        for name in [
            "C:evil.cmd",
            "report.pdf:hidden",
            "NUL",
            "nul.txt",
            "CON",
            "com1",
            "LPT9.log",
            "aux .txt",
            "report.",
            "report ",
        ] {
            assert_eq!(saved(name, true), None, "{name:?}");
            // Anywhere else it is a name like any other. Tried on Windows itself, the one
            // with a drive in it is caught all the same: by where joining it to the
            // folder's path leads, which is out of the folder.
            if !cfg!(windows) {
                assert!(
                    saved(name, false).is_some(),
                    "{name:?} is a name anywhere else"
                );
            }
        }
        // What only looks like one of those is a name.
        for name in ["COM10", "console.txt", "null", "LPT", "nul2.txt"] {
            assert_eq!(saved(name, true), Some(folder.join(name)), "{name:?}");
        }
    }

    #[tokio::test]
    async fn the_password_is_checked_against_the_key_the_vault_is_open_with() {
        const CLASSIC: &str =
            include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let core = Core::open(paths.clone()).unwrap();
        core.unlock(&password).await.unwrap();
        core.verify_password(&password).await.unwrap();
        assert!(matches!(
            core.verify_password("not the password").await,
            Err(Error::WrongPassword)
        ));

        // The key that is kept under the password is the server's to send, and a server can
        // wrap a key of its own under a password of its choosing. That password opens
        // something, and is still not the password of the vault that is open.
        let account = core.account().unwrap();
        let KdfParams::Pbkdf2 { iterations } = account.kdf else {
            panic!("the vector is of an account on PBKDF2");
        };
        let theirs = nw_crypto::MasterKey::derive(
            "the server's choice",
            &account.email,
            &nw_crypto::Kdf::Pbkdf2 { iterations },
        )
        .unwrap()
        .wrap_user_key(&nw_crypto::SymmetricKey::generate().unwrap())
        .unwrap();
        core.state().account.as_mut().unwrap().protected_user_key = theirs;
        assert!(matches!(
            core.verify_password("the server's choice").await,
            Err(Error::WrongPassword)
        ));
    }

    #[tokio::test]
    async fn a_login_over_plain_http_takes_saying_that_it_is_meant() {
        let directory = tempfile::tempdir().unwrap();
        let core = Core::open(Paths::in_dir(directory.path())).unwrap();
        let request = |server: &str, allow_unencrypted| LoginRequest {
            server: server.to_owned(),
            email: "someone@example.com".into(),
            password: "a password".to_owned().into(),
            allow_unencrypted,
            two_factor: None,
            device_verification_code: None,
        };

        // 192.0.2.0/24 is set aside for examples. Nothing is there, and nothing is asked:
        // the answer comes at once, where a request would take its time to fail.
        let asked = Instant::now();
        match core.login(request("http://192.0.2.10", false)).await {
            Err(Error::InvalidInput(why)) => assert!(why.contains("plain HTTP"), "{why}"),
            other => panic!("it went ahead: {:?}", other.map(|_| ())),
        }
        assert!(asked.elapsed() < Duration::from_secs(1));

        // Plain HTTP to this machine crosses no network, and is as it was: here it gets as
        // far as finding nothing listening.
        for local in ["http://127.0.0.1:9", "http://localhost:9"] {
            let outcome = core.login(request(local, false)).await;
            assert!(matches!(outcome, Err(Error::Network(_))), "{local}");
        }
        assert!(
            !ServerUrls::from_base("http://[::1]:9")
                .unwrap()
                .is_unencrypted()
        );
    }
}
