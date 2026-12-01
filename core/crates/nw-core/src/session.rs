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
use crate::{
    api::{Api, Device, ServerUrls},
    autofill::Equivalents,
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
    ///
    /// Not while the vault is locked: that is [`Error::Locked`]. When the vault locks, how
    /// long a copied secret stays, and whether `ssh` is given a signature without being
    /// asked are its owner's to say, and whoever finds the vault locked has not shown to
    /// be its owner. With nobody logged in there is no vault, and nothing is refused.
    ///
    /// This is a rule for whoever uses an app or the command line. It does not guard the
    /// file: `settings.json` is not encrypted, and whoever can write files as the user
    /// can write that one.
    pub fn set_settings(&self, settings: Settings) -> Result<()> {
        if self.is_locked() {
            return Err(Error::Locked);
        }
        store::save_settings(&self.paths, &settings)?;
        *self
            .settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
        // When the vault locks and when it is next fetched may both have changed.
        self.announce_change();
        Ok(())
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
        }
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
    use crate::store::unix_now;

    const ORGANIZATION: &str =
        include_str!("../tests/vectors/bitwarden/organizations/example-org.json");

    pub(super) fn kdf(value: &Value) -> KdfParams {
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
