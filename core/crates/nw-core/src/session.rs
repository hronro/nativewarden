//! The core's state machine: logged out, locked, unlocked.
//!
//! [`Core`] is the whole API a shell needs. It owns the account, the cached vault and, while
//! unlocked, the keys. Shells never see a key or an encrypted value.

mod attachments;
mod autofill;
mod changes;
mod items;
mod lock;
mod login;
mod sends;
mod ssh;
mod sync;
mod unlock;

pub use attachments::MAX_ATTACHMENT_BYTES;
pub use items::{SavedAttachment, save_name};
pub use login::LoginRequest;
pub use ssh::{SshAgentStatus, SshIdentity, SshPeer, SshRequest};

use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use self::lock::LastUse;

/// A login whose code is to be offered to the person, and where on the screen the login
/// was filled in, where that is known: see [`Core::offer_code`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeOffered {
    pub(crate) item: String,
    pub(crate) near: Option<ScreenBox>,
}

/// What the key that signs the settings is derived for. Changing this makes every settings
/// file there is one that was not written by this program.
const SETTINGS_KEY: &str = "settings";
use crate::{
    api::{Api, Device, ServerUrls},
    autofill::{Equivalents, FillWanted},
    browser::ScreenBox,
    crypto::{KdfParams, KeyRing, LocalKey, MasterKey},
    error::{Error, Result},
    model::{Cipher, Directory, FillFacts, ItemSummary, SyncData},
    paths::Paths,
    store::{self, Account, DeviceUnlock, Settings, VaultCache},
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
    /// Whether the settings were put back to how they start out because their file was not
    /// as it was written, and whoever uses this has not been told yet: see
    /// [`Core::settings_were_reset`].
    #[serde(default)]
    pub settings_reset: bool,
}

/// The core. One per process, shared by everything in it.
pub struct Core {
    paths: Paths,
    settings: Mutex<Settings>,
    /// What the settings file held, but for its signature, when it was last held against
    /// that. It is what the file is written again from: see [`store::save_settings`].
    settings_kept: Mutex<store::SettingsContents>,
    device_id: String,
    state: Mutex<State>,
    /// Held by anything that talks to the server, so that two requests never refresh the same
    /// token or write the same file at once.
    network: tokio::sync::Mutex<()>,
    /// Counts changes to the state, for whoever is watching. See [`Core::subscribe`].
    changes: tokio::sync::watch::Sender<u64>,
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
    /// Whether whoever holds this core has somewhere to show a code to the person at the
    /// machine. See [`Core::set_shows_codes`].
    shows_codes: bool,
    /// The login whose code is waiting to be offered to the person, and the one whose
    /// code went where it was asked for, each until whoever shows codes takes note. See
    /// [`Core::offer_code`].
    code_offered: Option<CodeOffered>,
    code_given: Option<String>,
    /// Whether the settings were reset and nobody has been told: see
    /// [`Core::settings_were_reset`].
    settings_reset: bool,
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
        let mut ciphers: Vec<Cipher> = raw
            .into_iter()
            .filter_map(|cipher| serde_json::from_value(cipher).ok())
            .collect();
        // An id is one item's. Everything that changes an item finds it by its id, and holds
        // what the server then sends against the copy that was read here: so if two entries
        // claim one id, which of them that copy is would be the server's to choose, by the
        // order it lists them in. One that does not decrypt, put first, would stand in for
        // the one the user was shown. Neither is taken: an id that two claim is nobody's.
        let twice = claimed_twice(ciphers.iter().map(|cipher| cipher.id.as_str()));
        ciphers.retain(|cipher| !twice.contains(&cipher.id.to_ascii_lowercase()));
        // The same goes for Sends, which are found by their ids in the same way.
        fn id_of(send: &serde_json::Value) -> Option<&str> {
            send.get("id").and_then(|id| id.as_str())
        }
        let twice = claimed_twice(data.sends.iter().filter_map(id_of));
        data.sends
            .retain(|send| id_of(send).is_some_and(|id| !twice.contains(&id.to_ascii_lowercase())));
        Ok(Self {
            synced_at: cache.synced_at,
            unparsed: total - ciphers.len(),
            data,
            ciphers,
        })
    }
}

/// The ids, of those given, that more than one entry has: in lower case, since an id is the
/// same id however its letters are written.
fn claimed_twice<'a>(ids: impl Iterator<Item = &'a str>) -> std::collections::HashSet<String> {
    let mut seen = std::collections::HashSet::new();
    let mut twice = std::collections::HashSet::new();
    for id in ids {
        let id = id.to_ascii_lowercase();
        if !seen.insert(id.clone()) {
            twice.insert(id);
        }
    }
    twice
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
        let settings = store::load_settings(&paths);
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
            settings_kept: Mutex::default(),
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
                shows_codes: false,
                code_offered: None,
                code_given: None,
                settings_reset: false,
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

    /// The settings as they stand: read from `settings.json` when the core was opened,
    /// held against the file's signature when the vault was unlocked, and changed since by
    /// [`Core::set_settings`].
    pub fn settings(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Changes the settings, for this core at once and for the next one by writing them to
    /// `settings.json`. Another process that has the same directory open, such as an agent
    /// the command line started, goes on with what it read until it is started again.
    ///
    /// Only while the vault is open: locked, that is [`Error::Locked`], and with nobody
    /// logged in [`Error::NotLoggedIn`]. When the vault locks, how long a copied secret
    /// stays, and whether `ssh` is given a signature without being asked are its owner's
    /// to say, and only whoever has opened the vault has shown to be that. Settings made
    /// before anyone logged in would be waiting for whoever logs in next.
    ///
    /// The file is written with a signature that only an open vault can make, which is
    /// what keeps the rule where no client is asked: a file that was changed some other way
    /// is found out the next time the vault is unlocked. See [`Core::settings_were_reset`].
    pub fn set_settings(&self, settings: Settings) -> Result<()> {
        let key = self.state().unlocked()?.keys.local_key(SETTINGS_KEY)?;
        // What a password is made of has to be something a password can be made of, and
        // the shortcut that types a login has to be a shortcut. It is written down the
        // one way there is to write it.
        settings.generator.check()?;
        let mut settings = settings;
        settings.autotype_shortcut = crate::Shortcut::parse(&settings.autotype_shortcut)?.to_text();
        {
            let mut kept = self
                .settings_kept
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *kept = store::save_settings(&self.paths, &settings, &kept, &key)?;
        }
        *self
            .settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
        // When the vault locks and when it is next fetched may both have changed.
        self.announce_change();
        Ok(())
    }

    /// Holds the settings file against its signature, now that the vault is being opened
    /// and there is a key to hold it against. Called with the state in hand, before
    /// anything goes by the settings of an open vault.
    ///
    /// A file that is as it was written is what the settings are. No file is the settings
    /// as they start out. A file that is neither was changed by something other than this
    /// program with the vault open: it is removed, the settings are as they start out, and
    /// that is remembered until whoever uses this has been told. Nothing of an altered file
    /// is kept, however harmless it looks: there is no telling a harmless part from the rest.
    fn check_settings(&self, state: &mut State, key: &LocalKey) {
        let (settings, kept) = match store::check_settings(&self.paths, key) {
            store::KeptSettings::Nothing => Default::default(),
            store::KeptSettings::Genuine(settings, kept) => (*settings, kept),
            store::KeptSettings::Altered => {
                // If it cannot be removed it is found altered again the next time, and
                // is not gone by meanwhile.
                let _ = store::remove_settings(&self.paths);
                state.settings_reset = true;
                Default::default()
            }
        };
        *self
            .settings_kept
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = kept;
        *self
            .settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
    }

    /// Whether the settings were put back to how they start out because their file had
    /// been changed by something other than this program, and nobody has been told yet.
    /// Whoever holds this core tells the person so, and then says that it did with
    /// [`Core::settings_reset_was_told`].
    pub fn settings_were_reset(&self) -> bool {
        self.state().settings_reset
    }

    /// Says that the person has been told that the settings were reset.
    pub fn settings_reset_was_told(&self) {
        let was = std::mem::take(&mut self.state().settings_reset);
        if was {
            self.announce_change();
        }
    }

    /// Whether there is an account whose vault is not open.
    pub(crate) fn is_locked(&self) -> bool {
        let state = self.state();
        state.account.is_some() && state.unlocked.is_none()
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
            settings_reset: state.settings_reset,
        }
    }

    /// Says whether whoever holds this core has somewhere to show a login's code to the
    /// person at the machine: see [`Core::offer_code`]. An app has. The command line's
    /// agent has not, and says nothing, which is no.
    pub fn set_shows_codes(&self, shows: bool) {
        self.state().shows_codes = shows;
    }

    /// Offers a login's code to the person at the machine, for a login that was just
    /// filled in somewhere that had no place for its code: a website asks for the code on
    /// its next page as often as not, and what filled the login in is gone by then. Who
    /// holds the vault shows the code, where it can be typed or copied from: see
    /// `View::code`. Nothing is handed over here but which login it is.
    ///
    /// `near` is where on the screen the login was filled in, where what filled it in
    /// says: the fields it went into. The code is shown beside them, for the person to
    /// find it where they are looking. Without it, whoever shows the code finds a place.
    ///
    /// Returns whether anyone is there to show it. The login waiting is the last that was
    /// offered, and a vault that is locked offers none.
    pub fn offer_code(&self, item: &str, near: Option<ScreenBox>) -> bool {
        {
            let mut state = self.state();
            if !state.shows_codes || state.unlocked.is_none() {
                return false;
            }
            state.code_offered = Some(CodeOffered {
                item: item.to_owned(),
                near,
            });
            state.code_given = None;
        }
        self.announce_change();
        true
    }

    /// Says that a login's code went where it was asked for, by whatever fills logins in:
    /// it is then no longer offered to the person, who has no more use for it.
    pub fn code_was_given(&self, item: &str) {
        {
            let mut state = self.state();
            if !state.shows_codes {
                return;
            }
            if state
                .code_offered
                .as_ref()
                .is_some_and(|offered| offered.item == item)
            {
                state.code_offered = None;
            }
            state.code_given = Some(item.to_owned());
        }
        self.announce_change();
    }

    /// Takes note of what a login was filled in for, by something that fills logins in
    /// and says so. Filled in for its username and password, a login that has a code has
    /// the code offered to the person: see [`Core::offer_code`]. Filled in for its code,
    /// the code is no longer offered.
    pub fn note_filled(&self, item: &str, wanted: FillWanted) {
        match wanted {
            FillWanted::Password => {
                let has_code = self.peek_item(item).is_ok_and(|item| {
                    item.login
                        .as_ref()
                        .and_then(|login| login.totp.as_deref())
                        .is_some_and(|key| !key.is_empty())
                });
                if has_code {
                    // What fills logins in for the system is not told where the fields
                    // are, and so cannot say.
                    self.offer_code(item, None);
                }
            }
            FillWanted::Code => self.code_was_given(item),
        }
    }

    /// The login whose code is to be offered, which is then no longer kept here, and the
    /// one whose code was given where it was asked for. For whoever shows codes.
    pub(crate) fn take_code_offered(&self) -> Option<CodeOffered> {
        self.state().code_offered.take()
    }

    pub(crate) fn take_code_given(&self) -> Option<String> {
        self.state().code_given.take()
    }

    /// A key for something kept on this machine for the account whose vault is open. See
    /// [`KeyRing::local_key`].
    pub(crate) fn local_key(&self, purpose: &str) -> Result<LocalKey> {
        self.state().unlocked()?.keys.local_key(purpose)
    }

    /// The state, for anything that reads the vault or does something with it.
    ///
    /// A vault that has gone unused for longer than it is to stay open is locked here, the
    /// moment something comes to it, and whoever came finds it locked. The timer that locks
    /// an unused vault runs on a clock that stands still while the machine sleeps, so it
    /// can be late by as long as it was told to wait: on waking, the first thing to ask
    /// for a password would otherwise be given it, and would count as use, and the vault
    /// would stay open for as long again. So being late is the timer's affair, and not a
    /// way in.
    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state_as_it_is();
        if self.locks_in_with(&state) == Some(std::time::Duration::ZERO) {
            self.forget_keys(&mut state);
            self.announce_change();
        }
        state
    }

    /// The state without that: for what asks whether the vault is due to be locked, and
    /// must not have the question answered by asking it.
    fn state_as_it_is(&self) -> MutexGuard<'_, State> {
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

#[cfg(test)]
mod tests {
    //! Checks against Bitwarden's own test vectors. See `tests/vectors/bitwarden/README.md`.

    use serde_json::{Value, json};

    use super::*;
    pub(super) use crate::testing::{account_on_disk, kdf};

    const ORGANIZATION: &str =
        include_str!("../tests/vectors/bitwarden/organizations/example-org.json");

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

    #[test]
    fn an_id_that_two_entries_claim_is_nobodys() {
        const CLASSIC: &str =
            include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let vector: Value = serde_json::from_str(CLASSIC).unwrap();
        let genuine: Vec<Value> = vector["vault"]["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cipher| cipher["encrypted"].clone())
            .collect();
        assert!(genuine.len() >= 2);
        let victim = genuine[0]["id"].as_str().unwrap().to_owned();

        // What a server would send to have a change to the first item encrypted under a key
        // of its own making: an entry that says it is that item, kept under an organisation
        // it invented, with nothing in it that decrypts, and listed ahead of the real one.
        // Its id is the same id, written in the other case.
        let mut decoy = genuine[0].clone();
        decoy["id"] = json!(victim.to_uppercase());
        decoy["organizationId"] = json!("11111111-1111-4111-8111-111111111111");
        let mut listed = vec![decoy];
        listed.extend(genuine.iter().cloned());
        let send = |id: &str| json!({ "id": id, "name": "a Send" });
        let cache = VaultCache {
            synced_at: 0,
            data: json!({
                "profile": {},
                "folders": [],
                "ciphers": listed,
                "sends": [send("one"), send("ONE"), send("two"), json!({ "name": "has no id" })],
            }),
        };
        let vault = Vault::parse(&cache).unwrap();

        // Neither claimant is an item of the vault, so nothing can be shown as it or
        // changed as it, whichever of the two a search by id would have found first.
        assert!(
            vault
                .ciphers
                .iter()
                .all(|cipher| !cipher.id.eq_ignore_ascii_case(&victim))
        );
        assert_eq!(vault.ciphers.len(), genuine.len() - 1);
        // They are counted among what could not be read, so that their absence is said.
        assert_eq!(vault.unparsed, 2);
        // The same for Sends, and one with no id is no Send either.
        let kept: Vec<&str> = vault
            .data
            .sends
            .iter()
            .filter_map(|send| send["id"].as_str())
            .collect();
        assert_eq!(kept, ["two"]);
        assert_eq!(vault.data.sends.len(), 1);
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

    /// The settings file is there to be read by anyone, and is believed only as this program
    /// wrote it with the vault open: it carries a signature that takes the vault's key. A
    /// file that something else changed is found out when the vault is next unlocked. Then
    /// nothing of it is kept, and whoever uses the program is to be told.
    #[tokio::test]
    async fn the_settings_file_is_believed_only_as_it_was_written_with_the_vault_open() {
        use crate::{Settings, SshAsk, testing::CLASSIC};

        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let file = paths.settings_file();
        let read = |file: &std::path::Path| -> Value {
            serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
        };
        let core = Core::open(paths.clone()).unwrap();
        core.unlock(&password).await.unwrap();
        assert!(!core.settings_were_reset());
        assert!(!file.exists(), "nothing is written until something is set");

        // Set with the vault open, the file says what was set, for anyone to read, and
        // carries the signature.
        let chosen = Settings {
            lock_timeout_secs: 300,
            ssh_agent: true,
            ssh_agent_ask: SshAsk::Never,
            ..Settings::default()
        };
        core.set_settings(chosen.clone()).unwrap();
        let written = read(&file);
        assert_eq!(written["lock_timeout_secs"], 300);
        assert_eq!(written["ssh_agent_ask"], "never");
        assert!(written["signature"].as_str().unwrap().starts_with("v1."));

        // The program started again reads the file on trust, since it has no key yet, and
        // finds it genuine once the vault is open: nothing is reset, and nobody told.
        // Until then only what something has to go by that soon is taken from it: that
        // the SSH agent is on. How the vault locks and when the agent asks are not.
        drop(core);
        let core = Core::open(paths.clone()).unwrap();
        let on_trust = Settings {
            ssh_agent: true,
            ..Settings::default()
        };
        assert_eq!(core.settings(), on_trust);
        core.unlock(&password).await.unwrap();
        assert_eq!(core.settings(), chosen);
        assert!(!core.status().settings_reset);

        // What is signed is what the file says, not how it is laid out.
        std::fs::write(&file, serde_json::to_string(&written).unwrap()).unwrap();
        core.lock();
        core.unlock(&password).await.unwrap();
        assert_eq!(core.settings(), chosen);
        assert!(!core.settings_were_reset());
        // And a change made here is signed again.
        let changed = Settings {
            sync_interval_secs: 0,
            ..chosen.clone()
        };
        core.set_settings(changed.clone()).unwrap();
        core.lock();
        core.unlock(&password).await.unwrap();
        assert_eq!(core.settings(), changed);
        assert!(!core.settings_were_reset());

        // A setting that this version does not know, in a file a newer version wrote and
        // signed, is as genuine as the rest, and stays when this version writes the file.
        let key = core.local_key(SETTINGS_KEY).unwrap();
        let mut newer = store::SettingsContents::new();
        newer.insert("something_newer".into(), json!({ "kept": true }));
        store::save_settings(&paths, &changed, &newer, &key).unwrap();
        core.lock();
        core.unlock(&password).await.unwrap();
        assert_eq!(core.settings(), changed);
        assert!(!core.settings_were_reset());
        core.set_settings(chosen.clone()).unwrap();
        assert_eq!(read(&file)["something_newer"]["kept"], true);
        core.set_settings(changed.clone()).unwrap();
        // What is written into the file while the vault is open is not taken over, though:
        // the file is written again from what was last found genuine.
        let mut slipped = read(&file);
        slipped["something_else"] = json!("slipped in");
        std::fs::write(&file, serde_json::to_vec(&slipped).unwrap()).unwrap();
        core.set_settings(changed.clone()).unwrap();
        assert!(read(&file).get("something_else").is_none());
        assert_eq!(read(&file)["something_newer"]["kept"], true);

        // Changed by something else while the vault is locked: one number, so that the
        // vault never locks. Nothing is known of it until the vault is opened. Then the
        // settings are as they start out, the file is gone, and it is there to be told.
        core.lock();
        let mut altered = read(&file);
        altered["lock_timeout_secs"] = json!(0);
        std::fs::write(&file, serde_json::to_vec_pretty(&altered).unwrap()).unwrap();
        assert_eq!(core.settings(), changed);
        let status = core.unlock(&password).await.unwrap();
        assert!(status.settings_reset);
        assert!(core.settings_were_reset());
        assert_eq!(core.settings(), Settings::default());
        assert!(!file.exists());
        // Told once. Locking and unlocking with nothing changed tells nothing more.
        core.settings_reset_was_told();
        assert!(!core.settings_were_reset());
        core.lock();
        assert!(!core.unlock(&password).await.unwrap().settings_reset);
        // And settings are made again as before.
        core.set_settings(chosen.clone()).unwrap();
        let genuine = std::fs::read(&file).unwrap();

        // A file with no signature, as written by hand: read on trust by a program that
        // has just started, and not kept once the vault is open.
        drop(core);
        std::fs::write(&file, r#"{ "lock_timeout_secs": 0, "ssh_agent": true }"#).unwrap();
        let core = Core::open(paths.clone()).unwrap();
        assert_eq!(core.settings(), on_trust);
        assert!(!core.settings_were_reset());
        core.unlock(&password).await.unwrap();
        assert!(core.settings_were_reset());
        assert_eq!(core.settings(), Settings::default());
        core.settings_reset_was_told();

        // Nor a file that cannot be read at all, which must not keep the program from
        // starting either. Nor one that kept its signature and lost a setting.
        for altered in [
            b"not settings".to_vec(),
            serde_json::to_vec(&json!({ "signature": written["signature"] })).unwrap(),
        ] {
            core.lock();
            std::fs::write(&file, altered).unwrap();
            drop(Core::open(paths.clone()).unwrap());
            core.unlock(&password).await.unwrap();
            assert!(core.settings_were_reset());
            assert_eq!(core.settings(), Settings::default());
            assert!(!file.exists());
            core.settings_reset_was_told();
        }

        // Another account's settings are not this account's: the key is the vault's.
        let elsewhere = tempfile::tempdir().unwrap();
        let other_paths = Paths::in_dir(elsewhere.path());
        let other_password = account_on_disk(
            include_str!("../tests/vectors/bitwarden/users/v1-argon2id-password.json"),
            &other_paths,
        );
        std::fs::write(other_paths.settings_file(), &genuine).unwrap();
        let other = Core::open(other_paths.clone()).unwrap();
        other.unlock(&other_password).await.unwrap();
        assert!(other.settings_were_reset());
        assert_eq!(other.settings(), Settings::default());

        // Logging out takes the settings along: whoever logs in next starts from how they
        // start out, and is told nothing.
        core.set_settings(chosen).unwrap();
        assert!(file.exists());
        core.logout().unwrap();
        assert!(!file.exists());
        assert_eq!(core.settings(), Settings::default());
        assert!(!core.settings_were_reset());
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
}
