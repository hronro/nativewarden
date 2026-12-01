//! The session's part in the SSH agent: which keys it lists, and whether one may be used.
//!
//! The agent lets `ssh` and `git` sign with the SSH keys in the vault. A key never leaves:
//! what goes out is the list of public keys and, for each request that is allowed, one
//! signature. Listening for those programs is `nw-agent`'s work and asking the user is a
//! shell's; what is decided here is the policy.
//!
//! - **The keys stay listed while the vault is locked.** `ssh` asks which keys there are
//!   before it asks for a signature, so an agent that listed nothing while locked would
//!   never be asked, and could never offer to be unlocked. The list is the public halves,
//!   as they were when the vault was last open; it is kept in memory and nowhere else, so
//!   until the vault has been open once there is nothing to list.
//! - **A signature needs the vault open,** and, as the user has set it, their say-so:
//!   every time, the first time for each key after unlocking, or never. A request that
//!   needs either waits for the user, for a while.
//! - **Asking takes something to ask with.** A graphical shell says that it is there. Where
//!   none is, as when the command line's agent runs by itself, a request that would have
//!   to ask is refused at once instead of waiting for nobody.

use std::{collections::HashSet, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use super::{Core, State};
use crate::{
    crypto,
    error::{Error, Result},
    model::ItemKind,
    ssh_agent::{self, SshUse},
    store::SshAsk,
};

/// How long a request waits for the user before it is refused. Long enough to type a master
/// password and read what is being asked; `ssh` itself would wait for ever.
const ASK_TIMEOUT: Duration = Duration::from_secs(120);

/// How many requests may wait for the user at once. Each one is a question put to a person,
/// and whatever can reach the agent can ask as often as it likes: beyond this many, a
/// request is refused without being put.
const MOST_WAITING: usize = 8;

/// A key the agent lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshIdentity {
    /// The item the key is in.
    pub item_id: String,
    /// The item's name, which `ssh-add -l` shows next to the key.
    pub name: String,
    /// The public key, as SSH sends one.
    pub blob: Vec<u8>,
    /// The public key's fingerprint, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
    /// Whether the item asks for the master password before its secrets are shown. Such a
    /// key is asked about every time, whatever the setting.
    asks_again: bool,
}

/// Who is asking, as far as whoever listens could tell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshPeer {
    /// The program at the other end of the connection: `ssh`, as a rule.
    pub process: Option<String>,
    /// The program that started it: `git`, a shell, an editor.
    pub parent: Option<String>,
    /// Whether the request comes from another machine, over a connection this machine's
    /// `ssh` forwards the agent on.
    pub forwarded: bool,
}

impl SshPeer {
    /// The program that started the one that asks, where saying so says more than naming
    /// the one that asks: both are known, and they are not called the same. A shell says
    /// who asks from the program and from this, and has no rule of its own about when the
    /// second is worth saying.
    pub fn starter(&self) -> Option<&str> {
        let process = self.process.as_deref()?;
        self.parent.as_deref().filter(|parent| *parent != process)
    }
}

/// A request to sign that is waiting for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshRequest {
    /// What to answer it by.
    pub id: u64,
    /// The item whose key is wanted.
    pub item_id: String,
    /// That item's name.
    pub key_name: String,
    /// The key's fingerprint.
    pub fingerprint: String,
    /// What the signature is for, as far as the request says.
    pub purpose: SshUse,
    /// Who is asking.
    pub peer: SshPeer,
    /// Whether the user is to say yes or no. If not, the request waits only for the vault
    /// to be unlocked, and goes ahead when it is.
    pub needs_approval: bool,
    /// Whether the yes has to be a yes to the question as it is put in words: who asks,
    /// what for, and what there is to be wary of. A shell that can have the device vouch
    /// for the person, with a fingerprint for one, takes that for a yes where this is
    /// false. Where it is true it does not, and unlocking the vault that way is no yes
    /// either: a touch on a sensor answers a prompt that has room for a few words, and a
    /// request from another machine is not to be allowed by someone who was not told so.
    pub in_words: bool,
}

impl SshRequest {
    /// Whether unlocking the vault only leads to being asked about the request, and is not
    /// the yes to it. It is the yes for a request that wants nothing but an open vault. It
    /// is for one the user is to say yes or no to as well, where the vault can be unlocked
    /// with the device and the device's word will do for the request. Everywhere else the
    /// user is asked once the vault is open. A shell says this where it asks for the
    /// master password while the request waits, and does not work it out.
    pub fn asks_after_unlock(&self, device_unlock: bool) -> bool {
        self.needs_approval && (self.in_words || !device_unlock)
    }

    /// What goes with the purpose: for a login the name of the account on the server, for
    /// a signature what kind of thing is signed. `None` for a purpose that has nothing to
    /// go with it, and where the request gave it as nothing: a shell then says the purpose
    /// without it.
    pub fn purpose_detail(&self) -> Option<&str> {
        let detail = match &self.purpose {
            SshUse::Login { user } => user,
            SshUse::Signature { namespace } => namespace,
            SshUse::Git | SshUse::Unknown => return None,
        };
        Some(detail.as_str()).filter(|detail| !detail.is_empty())
    }
}

/// How the SSH agent stands: what a shell without a screen of its own tells the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAgentStatus {
    /// Whether the agent is turned on.
    pub enabled: bool,
    /// When it asks before it uses a key.
    pub ask: SshAsk,
    /// Where `ssh` is to look for it: what `SSH_AUTH_SOCK` is set to.
    pub address: String,
    /// Whether something is running that it can ask the user with. If not, a request that
    /// would have to ask is refused.
    pub can_ask: bool,
    /// How many keys it lists just now.
    pub keys: usize,
}

/// What the session keeps for the agent.
#[derive(Default)]
pub(super) struct SshState {
    /// The keys as they were when the vault was last open.
    identities: Vec<SshIdentity>,
    /// The items whose keys may be used without asking until the vault locks.
    allowed: HashSet<String>,
    waiting: Vec<Waiting>,
    last_id: u64,
    /// Whether something is there to ask the user with.
    can_ask: bool,
}

struct Waiting {
    request: SshRequest,
    /// Taken when the request is answered.
    answer: Option<oneshot::Sender<bool>>,
}

impl SshState {
    /// The vault is about to lock: what was allowed until then is allowed no longer.
    pub(super) fn locking(&mut self) {
        self.allowed.clear();
    }

    /// The account is gone, and with it its keys and whatever was waiting for them.
    pub(super) fn logged_out(&mut self) {
        self.identities.clear();
        self.allowed.clear();
        for waiting in &mut self.waiting {
            if let Some(answer) = waiting.answer.take() {
                let _ = answer.send(false);
            }
        }
    }

    /// The vault has been unlocked: what waited for that and nothing else goes ahead.
    pub(super) fn unlocked(&mut self) {
        for waiting in &mut self.waiting {
            if !waiting.request.needs_approval
                && let Some(answer) = waiting.answer.take()
            {
                let _ = answer.send(true);
            }
        }
    }
}

/// Reads the list of keys out of the open vault. With the vault locked the list stays as it
/// was, which is the point of keeping it.
pub(super) fn refresh_identities(state: &mut State) {
    let (Some(unlocked), Some(vault)) = (&state.unlocked, &state.vault) else {
        return;
    };
    let mut identities = Vec::new();
    for (summary, source) in unlocked.summaries.iter().zip(&unlocked.sources) {
        if summary.kind != ItemKind::SshKey || summary.trashed {
            continue;
        }
        let Some(item) = vault
            .ciphers
            .get(*source)
            .and_then(|cipher| cipher.item(&unlocked.keys, &unlocked.directory).ok())
        else {
            continue;
        };
        // A key this agent cannot sign with is not offered: one of a kind it does not
        // know, or a text that is not a key at all.
        let Some(blob) = item
            .ssh_key
            .as_ref()
            .and_then(|key| key.private_key.as_deref())
            .and_then(|private_key| crypto::ssh_public_blob(private_key).ok())
        else {
            continue;
        };
        // The same key in two items is one key to `ssh`. The first by name stands for it.
        if identities
            .iter()
            .any(|known: &SshIdentity| known.blob == blob)
        {
            continue;
        }
        identities.push(SshIdentity {
            fingerprint: crypto::ssh_fingerprint(&blob),
            item_id: item.id,
            name: item.name,
            blob,
            asks_again: item.reprompt,
        });
    }
    state.ssh.identities = identities;
}

/// Takes a request off the list of those waiting when its wait ends, however it ends:
/// answered, timed out, or abandoned by a client that hung up.
struct Wait<'a> {
    core: &'a Core,
    id: u64,
}

impl Drop for Wait<'_> {
    fn drop(&mut self) {
        self.core
            .state()
            .ssh
            .waiting
            .retain(|waiting| waiting.request.id != self.id);
        self.core.announce_change();
    }
}

impl Core {
    /// Says whether something is there to ask the user with. A graphical shell says yes
    /// for as long as it runs. Without one, a request that would have to ask is refused.
    pub fn set_ssh_can_ask(&self, can_ask: bool) {
        self.state().ssh.can_ask = can_ask;
    }

    /// Where `ssh` is to look for the agent: what `SSH_AUTH_SOCK` is set to.
    pub fn ssh_agent_address(&self) -> String {
        self.paths().ssh_agent_address()
    }

    /// How the SSH agent stands.
    pub fn ssh_agent_status(&self) -> SshAgentStatus {
        let settings = self.settings();
        SshAgentStatus {
            enabled: settings.ssh_agent,
            ask: settings.ssh_agent_ask,
            address: self.ssh_agent_address(),
            keys: self.ssh_identities().len(),
            can_ask: self.state().ssh.can_ask,
        }
    }

    /// Turns the SSH agent on or off, or changes when it asks, or both, and says how it
    /// stands afterwards. What is `None` stays as it is. Whoever serves this core starts or
    /// stops listening accordingly.
    pub fn set_ssh_agent(
        &self,
        enabled: Option<bool>,
        ask: Option<SshAsk>,
    ) -> Result<SshAgentStatus> {
        if enabled.is_some() || ask.is_some() {
            let mut settings = self.settings();
            settings.ssh_agent = enabled.unwrap_or(settings.ssh_agent);
            settings.ssh_agent_ask = ask.unwrap_or(settings.ssh_agent_ask);
            self.set_settings(settings)?;
        }
        Ok(self.ssh_agent_status())
    }

    /// The keys the agent lists: those of the SSH key items that are not in the trash, by
    /// name, each key once. While the vault is locked, the ones it had when it was last
    /// open. None if the agent is turned off. This is not use of the vault.
    pub fn ssh_identities(&self) -> Vec<SshIdentity> {
        if !self.settings().ssh_agent {
            return Vec::new();
        }
        let mut state = self.state();
        refresh_identities(&mut state);
        state.ssh.identities.clone()
    }

    /// The requests that are waiting for the user, oldest first.
    pub fn ssh_requests(&self) -> Vec<SshRequest> {
        self.state()
            .ssh
            .waiting
            .iter()
            .filter(|waiting| waiting.answer.is_some())
            .map(|waiting| waiting.request.clone())
            .collect()
    }

    /// Answers a waiting request. Yes counts only while the vault is open: before that
    /// there is nothing to sign with, and the request goes on waiting. Returns whether the
    /// answer was taken.
    pub fn answer_ssh_request(&self, id: u64, allow: bool) -> bool {
        let mut state = self.state();
        if allow && state.unlocked.is_none() {
            return false;
        }
        let Some(answer) = state
            .ssh
            .waiting
            .iter_mut()
            .find(|waiting| waiting.request.id == id)
            .and_then(|waiting| waiting.answer.take())
        else {
            return false;
        };
        if allow {
            // Saying yes is the person using their vault.
            state.used();
        }
        drop(state);
        let _ = answer.send(allow);
        self.announce_change();
        true
    }

    /// Signs `data` with the key whose public half is `key`, if it is one of the vault's
    /// and its use is allowed: at once, or after the user has unlocked the vault, said
    /// yes, or both, as the settings and the state of the vault require. `flags` are the
    /// request's.
    ///
    /// The answer is the signature as SSH sends it. A request that is refused, that nobody
    /// answers in time, or that nothing is there to ask about, fails.
    pub async fn ssh_sign(
        &self,
        peer: SshPeer,
        key: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>> {
        let settings = self.settings();
        if !settings.ssh_agent {
            return Err(Error::InvalidInput("the SSH agent is turned off".into()));
        }

        let peer_forwarded = peer.forwarded;
        let (identity, waiting) = {
            let mut state = self.state();
            refresh_identities(&mut state);
            let identity = state
                .ssh
                .identities
                .iter()
                .find(|identity| identity.blob == key)
                .cloned()
                .ok_or_else(|| Error::NotFound("the SSH key that was asked for".into()))?;
            let locked = state.unlocked.is_none();
            // A request that another machine sends over a forwarded connection is asked
            // about every time, whatever the setting says and whatever was allowed before:
            // the setting is about this machine's programs, and whoever is in charge of the
            // other one can ask as often as they like for as long as the connection is up.
            let needs_approval = identity.asks_again
                || peer.forwarded
                || match settings.ssh_agent_ask {
                    SshAsk::Always => true,
                    SshAsk::UntilLocked => !state.ssh.allowed.contains(&identity.item_id),
                    SshAsk::Never => false,
                };
            if !locked && !needs_approval {
                (identity, None)
            } else if !state.ssh.can_ask {
                return Err(if locked {
                    Error::Locked
                } else {
                    Error::Unsupported(
                        "the SSH agent is set to ask before a key is used, \
                         and nothing is running that could ask"
                            .into(),
                    )
                });
            } else if state.ssh.waiting.len() >= MOST_WAITING {
                return Err(Error::InvalidInput(
                    "too many requests to use an SSH key are waiting to be answered".into(),
                ));
            } else {
                state.ssh.last_id += 1;
                let id = state.ssh.last_id;
                let (answer, answered) = oneshot::channel();
                state.ssh.waiting.push(Waiting {
                    request: SshRequest {
                        id,
                        item_id: identity.item_id.clone(),
                        key_name: identity.name.clone(),
                        fingerprint: identity.fingerprint.clone(),
                        purpose: ssh_agent::purpose(data),
                        peer,
                        needs_approval,
                        in_words: needs_approval && peer_forwarded,
                    },
                    answer: Some(answer),
                });
                (
                    identity,
                    Some((id, answered, needs_approval && !peer_forwarded)),
                )
            }
        };

        if let Some((id, answered, remembered)) = waiting {
            let wait = Wait { core: self, id };
            self.announce_change();
            let allowed = matches!(
                tokio::time::timeout(ASK_TIMEOUT, answered).await,
                Ok(Ok(true))
            );
            drop(wait);
            if !allowed {
                return Err(Error::InvalidInput(
                    "the use of the SSH key was not allowed".into(),
                ));
            }
            // What was allowed to a program on this machine is allowed until the vault
            // locks, if that is the setting. What was allowed to another machine was allowed
            // that once.
            if remembered && settings.ssh_agent_ask == SshAsk::UntilLocked && !identity.asks_again {
                let mut state = self.state();
                // Allowed until the vault locks, so not if it has locked since.
                if state.unlocked.is_some() {
                    state.ssh.allowed.insert(identity.item_id.clone());
                }
            }
        }

        self.with_cipher(&identity.item_id, |cipher, unlocked| {
            let item = cipher.item(&unlocked.keys, &unlocked.directory)?;
            let private_key = item
                .ssh_key
                .as_ref()
                .and_then(|key| key.private_key.as_deref())
                .filter(|_| !item.trashed)
                .ok_or_else(|| Error::NotFound("the SSH key that was asked for".into()))?;
            crypto::ssh_sign(private_key, &identity.blob, data, flags)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::{
        super::tests::{account_on_disk, keys_of},
        *,
    };
    use crate::{
        ItemKind, NewItem, Paths, Settings, SshKeyInput,
        ssh_agent::login_request,
        store::{self, unix_now},
        write,
    };

    const CLASSIC: &str =
        include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
    /// A key `ssh-keygen` made for the tests of `nw-crypto`, and for nothing else.
    const RSA: &str = include_str!("../../../nw-crypto/tests/vectors/ssh/rsa");

    /// An SSH key item to put into a vault.
    struct Kept {
        name: &'static str,
        key: SshKeyInput,
        trashed: bool,
        asks_again: bool,
    }

    fn kept(name: &'static str, key: &SshKeyInput) -> Kept {
        Kept {
            name,
            key: key.clone(),
            trashed: false,
            asks_again: false,
        }
    }

    /// A core over the vault of one of Bitwarden's vectors with these SSH keys added to
    /// it, unlocked, with the agent turned on and set to ask as `ask` says. Its id is each
    /// item's name.
    async fn core_with(items: &[Kept], ask: SshAsk) -> (tempfile::TempDir, Arc<Core>, String) {
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let keys = keys_of(CLASSIC);
        let crypto = keys.for_item(None, None).unwrap();

        let mut cache = store::load_vault(&paths).unwrap().unwrap();
        let ciphers = cache.data["ciphers"].as_array_mut().unwrap();
        for item in items {
            let mut new = NewItem::named(ItemKind::SshKey, item.name);
            new.ssh_key = Some(item.key.clone());
            new.reprompt = item.asks_again;
            let mut stored = write::new_item(&new, &crypto, None, "user").unwrap();
            stored["id"] = json!(item.name);
            stored["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
            if item.trashed {
                stored["deletedDate"] = json!("2026-01-03T03:04:05.000Z");
            }
            ciphers.push(stored);
        }
        cache.synced_at = unix_now();
        store::save_vault(&paths, &cache).unwrap();

        // The settings are in the profile before the core is opened on it: a locked vault
        // lets none be changed.
        let settings = Settings {
            ssh_agent: true,
            ssh_agent_ask: ask,
            // Nothing here is to lock the vault or reach for a server by itself.
            lock_timeout_secs: 0,
            sync_interval_secs: 0,
            ..Settings::default()
        };
        store::save_settings(&paths, &settings).unwrap();
        let core = Arc::new(Core::open(paths).unwrap());
        core.unlock(&password).await.unwrap();
        (directory, core, password)
    }

    fn blob_of(key: &SshKeyInput) -> Vec<u8> {
        crypto::ssh_public_blob(&key.private_key).unwrap()
    }

    /// The signature the key makes, worked out without the session.
    fn signed_by(key: &SshKeyInput, data: &[u8], flags: u32) -> Vec<u8> {
        crypto::ssh_sign(&key.private_key, &blob_of(key), data, flags).unwrap()
    }

    fn someone() -> SshPeer {
        SshPeer {
            process: Some("ssh".into()),
            parent: Some("git".into()),
            forwarded: false,
        }
    }

    /// Asks the agent for a signature, in the background as a client's connection does.
    fn ask(
        core: &Arc<Core>,
        key: &SshKeyInput,
        data: &[u8],
    ) -> tokio::task::JoinHandle<Result<Vec<u8>>> {
        let (core, blob, data) = (core.clone(), blob_of(key), data.to_vec());
        tokio::spawn(async move { core.ssh_sign(someone(), &blob, &data, 0).await })
    }

    /// The request that is waiting for the user, once there is one.
    async fn waiting(core: &Core) -> SshRequest {
        for _ in 0..10_000 {
            if let Some(request) = core.ssh_requests().into_iter().next() {
                return request;
            }
            tokio::task::yield_now().await;
        }
        panic!("no request came to wait for the user");
    }

    /// Lets everything that can run, run, and says whether a request finished meanwhile.
    async fn settled<T>(request: &tokio::task::JoinHandle<T>) -> bool {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        request.is_finished()
    }

    #[tokio::test]
    async fn the_agent_lists_the_vaults_keys_and_goes_on_listing_them_while_it_is_locked() {
        let first = crate::generate_ssh_key().unwrap();
        let second = crate::read_ssh_key(RSA).unwrap();
        let binned = crate::generate_ssh_key().unwrap();
        let (_directory, core, password) = core_with(
            &[
                kept("zebra", &first),
                kept("Aardvark", &second),
                // The same key again, in another item: one key to `ssh`.
                kept("zebra's twin", &first),
                Kept {
                    trashed: true,
                    ..kept("binned", &binned)
                },
            ],
            SshAsk::Always,
        )
        .await;

        let listed = core.ssh_identities();
        let names: Vec<&str> = listed.iter().map(|key| key.name.as_str()).collect();
        assert_eq!(names, ["Aardvark", "zebra"]);
        assert_eq!(listed[0].item_id, "Aardvark");
        assert_eq!(listed[0].blob, blob_of(&second));
        assert_eq!(listed[0].fingerprint, second.fingerprint);
        assert_eq!(listed[1].blob, blob_of(&first));
        assert_eq!(listed[1].fingerprint, first.fingerprint);

        // Locked, the keys are the ones it had: `ssh` asks which there are before it asks
        // for anything, so this is what lets a locked vault offer to be unlocked.
        core.lock();
        assert_eq!(core.ssh_identities(), listed);
        // Also when nobody had asked for the list while it was open.
        core.unlock(&password).await.unwrap();
        core.lock();
        assert_eq!(core.ssh_identities(), listed);

        // Turned off, there is nothing to list, open or locked, and nothing is signed.
        core.unlock(&password).await.unwrap();
        let mut settings = core.settings();
        settings.ssh_agent = false;
        core.set_settings(settings.clone()).unwrap();
        assert!(core.ssh_identities().is_empty());
        core.lock();
        assert!(core.ssh_identities().is_empty());
        // Whoever finds the vault locked does not turn it on again, nor change when it
        // asks: the settings are changed by whoever has opened the vault.
        let turned_on = Settings {
            ssh_agent: true,
            ..settings.clone()
        };
        assert!(matches!(core.set_settings(turned_on), Err(Error::Locked)));
        let asked = core.set_ssh_agent(Some(true), Some(SshAsk::Never));
        assert!(matches!(asked, Err(Error::Locked)), "{asked:?}");
        assert_eq!(core.settings(), settings);
        // Asking how it stands changes nothing, and is answered.
        assert!(!core.set_ssh_agent(None, None).unwrap().enabled);
        core.unlock(&password).await.unwrap();
        let refused = core.ssh_sign(someone(), &listed[1].blob, b"data", 0).await;
        assert!(
            matches!(refused, Err(Error::InvalidInput(_))),
            "{refused:?}"
        );
        settings.ssh_agent = true;
        core.set_settings(settings).unwrap();
        assert_eq!(core.ssh_identities(), listed);

        // The keys are the account's, and go when it does.
        core.logout().unwrap();
        assert!(core.ssh_identities().is_empty());
    }

    #[tokio::test]
    async fn a_key_is_used_without_asking_only_where_that_is_what_was_set() {
        let ed25519 = crate::generate_ssh_key().unwrap();
        let rsa = crate::read_ssh_key(RSA).unwrap();
        let binned = crate::generate_ssh_key().unwrap();
        let (_directory, core, _password) = core_with(
            &[
                kept("ed25519", &ed25519),
                kept("rsa", &rsa),
                Kept {
                    trashed: true,
                    ..kept("binned", &binned)
                },
            ],
            SshAsk::Never,
        )
        .await;
        let data = login_request("git", "publickey");

        // Nothing is there to ask with, and with this setting nothing needs to be.
        let signature = core
            .ssh_sign(someone(), &blob_of(&ed25519), &data, 0)
            .await
            .unwrap();
        assert_eq!(signature, signed_by(&ed25519, &data, 0));
        for flags in [2, 4] {
            let signature = core
                .ssh_sign(someone(), &blob_of(&rsa), &data, flags)
                .await
                .unwrap();
            assert_eq!(signature, signed_by(&rsa, &data, flags));
        }
        assert!(core.ssh_requests().is_empty());

        // An RSA signature with SHA-1 is not made, a key that is not the vault's is not
        // found, and one in the trash is not the vault's.
        let refused = core.ssh_sign(someone(), &blob_of(&rsa), &data, 0).await;
        assert!(
            matches!(refused, Err(Error::InvalidInput(_))),
            "{refused:?}"
        );
        for unknown in [blob_of(&binned), b"not a key".to_vec()] {
            let refused = core.ssh_sign(someone(), &unknown, &data, 0).await;
            assert!(matches!(refused, Err(Error::NotFound(_))), "{refused:?}");
        }

        // Locked, a signature takes unlocking, which takes asking, and nothing can.
        core.lock();
        let refused = core.ssh_sign(someone(), &blob_of(&ed25519), &data, 0).await;
        assert!(matches!(refused, Err(Error::Locked)), "{refused:?}");

        // Set to ask, and nothing to ask with: refused at once, not left to wait.
        let (_directory, core, _password) =
            core_with(&[kept("ed25519", &ed25519)], SshAsk::Always).await;
        let refused = core.ssh_sign(someone(), &blob_of(&ed25519), &data, 0).await;
        assert!(matches!(refused, Err(Error::Unsupported(_))), "{refused:?}");
        assert!(core.ssh_requests().is_empty());
    }

    #[test]
    fn who_asks_and_what_for_is_said_as_far_as_it_says_something() {
        let peer = |process: Option<&str>, parent: Option<&str>| SshPeer {
            process: process.map(str::to_owned),
            parent: parent.map(str::to_owned),
            forwarded: false,
        };
        // The program that started the one that asks is worth saying where both are known
        // and are not called the same.
        assert_eq!(peer(Some("ssh"), Some("git")).starter(), Some("git"));
        assert_eq!(peer(Some("ssh"), Some("ssh")).starter(), None);
        assert_eq!(peer(Some("ssh"), None).starter(), None);
        assert_eq!(peer(None, Some("git")).starter(), None);

        let request = |purpose: SshUse| SshRequest {
            id: 1,
            item_id: String::new(),
            key_name: String::new(),
            fingerprint: String::new(),
            purpose,
            peer: SshPeer::default(),
            needs_approval: true,
            in_words: true,
        };
        let login = |user: &str| SshUse::Login { user: user.into() };
        let signature = |namespace: &str| SshUse::Signature {
            namespace: namespace.into(),
        };
        assert_eq!(request(login("git")).purpose_detail(), Some("git"));
        assert_eq!(request(login("")).purpose_detail(), None);
        assert_eq!(request(signature("file")).purpose_detail(), Some("file"));
        assert_eq!(request(signature("")).purpose_detail(), None);
        assert_eq!(request(SshUse::Git).purpose_detail(), None);
        assert_eq!(request(SshUse::Unknown).purpose_detail(), None);

        // What unlocking comes to for a request that waits: the yes, or only the question.
        let waits = |needs_approval: bool, in_words: bool| SshRequest {
            needs_approval,
            in_words,
            ..request(SshUse::Git)
        };
        assert!(!waits(false, false).asks_after_unlock(false));
        assert!(!waits(false, false).asks_after_unlock(true));
        assert!(waits(true, false).asks_after_unlock(false));
        assert!(!waits(true, false).asks_after_unlock(true));
        assert!(waits(true, true).asks_after_unlock(false));
        assert!(waits(true, true).asks_after_unlock(true));
    }

    #[tokio::test]
    async fn a_request_waits_for_the_user_who_says_yes_or_no() {
        let key = crate::generate_ssh_key().unwrap();
        let (_directory, core, _password) =
            core_with(&[kept("deploy", &key)], SshAsk::Always).await;
        core.set_ssh_can_ask(true);
        let mut changes = core.subscribe();
        let data = login_request("git", "publickey");

        let request = ask(&core, &key, &data);
        let shown = waiting(&core).await;
        assert_eq!(shown.item_id, "deploy");
        assert_eq!(shown.key_name, "deploy");
        assert_eq!(shown.fingerprint, key.fingerprint);
        assert_eq!(shown.purpose, SshUse::Login { user: "git".into() });
        assert_eq!(shown.peer, someone());
        assert!(shown.needs_approval);
        // From a program on this machine, a proof that the person is there will do.
        assert!(!shown.in_words);
        // Whoever draws from the core is told that there is something to show.
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        assert!(!settled(&request).await, "it waits");

        // An answer to some other request is no answer to this one.
        assert!(!core.answer_ssh_request(shown.id + 1, true));
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, &data, 0));
        assert!(core.ssh_requests().is_empty());
        assert!(changes.has_changed().unwrap());
        // It has been answered, and cannot be answered again.
        assert!(!core.answer_ssh_request(shown.id, false));

        // Asked every time: the next one waits as well, and this time the answer is no.
        let request = ask(&core, &key, b"SSHSIG\0\0\0\x03git");
        let shown = waiting(&core).await;
        assert_eq!(shown.purpose, SshUse::Git);
        assert!(core.answer_ssh_request(shown.id, false));
        let refused = request.await.unwrap();
        assert!(
            matches!(refused, Err(Error::InvalidInput(_))),
            "{refused:?}"
        );
        assert!(core.ssh_requests().is_empty());

        // Two at once wait in the order they came, each for its own answer.
        let first = ask(&core, &key, b"one");
        let earlier = waiting(&core).await;
        let second = ask(&core, &key, b"two");
        while core.ssh_requests().len() < 2 {
            tokio::task::yield_now().await;
        }
        let both = core.ssh_requests();
        assert_eq!(both[0], earlier);
        assert_eq!(both[0].purpose, SshUse::Unknown);
        assert!(core.answer_ssh_request(both[1].id, true));
        assert_eq!(second.await.unwrap().unwrap(), signed_by(&key, b"two", 0));
        assert_eq!(core.ssh_requests(), std::slice::from_ref(&earlier));

        // A client that hangs up takes its request with it.
        first.abort();
        let _ = first.await;
        assert!(core.ssh_requests().is_empty());
        assert!(!core.answer_ssh_request(earlier.id, true));
    }

    #[tokio::test]
    async fn a_request_that_nobody_answers_is_refused_in_the_end() {
        let key = crate::generate_ssh_key().unwrap();
        let (_directory, core, _password) =
            core_with(&[kept("deploy", &key)], SshAsk::Always).await;
        core.set_ssh_can_ask(true);

        tokio::time::pause();
        let request = ask(&core, &key, b"data");
        waiting(&core).await;
        tokio::time::advance(ASK_TIMEOUT - Duration::from_secs(1)).await;
        assert!(!settled(&request).await);
        tokio::time::advance(Duration::from_secs(2)).await;
        let refused = request.await.unwrap();
        assert!(
            matches!(refused, Err(Error::InvalidInput(_))),
            "{refused:?}"
        );
        assert!(core.ssh_requests().is_empty());
    }

    #[tokio::test]
    async fn what_was_allowed_until_the_vault_locks_is_asked_about_again_after_it_has() {
        let one = crate::generate_ssh_key().unwrap();
        let other = crate::generate_ssh_key().unwrap();
        let (_directory, core, password) = core_with(
            &[kept("one", &one), kept("other", &other)],
            SshAsk::UntilLocked,
        )
        .await;
        core.set_ssh_can_ask(true);

        // The first use of a key is asked about.
        let request = ask(&core, &one, b"first");
        let shown = waiting(&core).await;
        assert!(shown.needs_approval);
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(
            request.await.unwrap().unwrap(),
            signed_by(&one, b"first", 0)
        );
        // The next is not.
        let signature = core.ssh_sign(someone(), &blob_of(&one), b"second", 0).await;
        assert_eq!(signature.unwrap(), signed_by(&one, b"second", 0));
        assert!(core.ssh_requests().is_empty());

        // Another key is another question. Saying no allows nothing later either.
        let request = ask(&core, &other, b"third");
        let shown = waiting(&core).await;
        assert_eq!(shown.key_name, "other");
        assert!(core.answer_ssh_request(shown.id, false));
        assert!(request.await.unwrap().is_err());
        let request = ask(&core, &other, b"fourth");
        let shown = waiting(&core).await;
        assert!(core.answer_ssh_request(shown.id, false));
        assert!(request.await.unwrap().is_err());

        // Locking forgets what was allowed.
        core.lock();
        core.unlock(&password).await.unwrap();
        let request = ask(&core, &one, b"fifth");
        let shown = waiting(&core).await;
        assert!(shown.needs_approval);
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(
            request.await.unwrap().unwrap(),
            signed_by(&one, b"fifth", 0)
        );
    }

    #[tokio::test]
    async fn what_another_machine_asks_is_asked_about_every_time_whatever_was_set() {
        let key = crate::generate_ssh_key().unwrap();
        let from_afar = || SshPeer {
            forwarded: true,
            ..someone()
        };
        let ask_from_afar = |core: &Arc<Core>, data: &'static [u8]| {
            let (core, blob) = (core.clone(), blob_of(&key));
            tokio::spawn(async move { core.ssh_sign(from_afar(), &blob, data, 0).await })
        };

        // Set never to ask: a program on this machine is not asked about, and a request
        // that comes over a forwarded connection is, each time.
        let (_directory, core, _password) = core_with(&[kept("deploy", &key)], SshAsk::Never).await;
        core.set_ssh_can_ask(true);
        let signature = core.ssh_sign(someone(), &blob_of(&key), b"here", 0).await;
        assert_eq!(signature.unwrap(), signed_by(&key, b"here", 0));
        for data in [b"one".as_slice(), b"two".as_slice()] {
            let request = ask_from_afar(&core, data);
            let shown = waiting(&core).await;
            assert!(shown.needs_approval);
            assert!(shown.peer.forwarded);
            // And it is a question to put in words, not one a fingerprint answers.
            assert!(shown.in_words);
            assert!(core.answer_ssh_request(shown.id, true));
            assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, data, 0));
        }
        // With nothing here to ask, it is refused, not signed.
        core.set_ssh_can_ask(false);
        let refused = core
            .ssh_sign(from_afar(), &blob_of(&key), b"three", 0)
            .await;
        assert!(matches!(refused, Err(Error::Unsupported(_))), "{refused:?}");

        // Set to ask once until the vault locks: what was allowed to a program here does
        // not cover the other machine, and what was allowed to the other machine covers
        // nothing afterwards, not even this one.
        let (_directory, core, _password) =
            core_with(&[kept("deploy", &key)], SshAsk::UntilLocked).await;
        core.set_ssh_can_ask(true);
        let request = ask_from_afar(&core, b"four");
        let shown = waiting(&core).await;
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, b"four", 0));
        let request = ask(&core, &key, b"five");
        let shown = waiting(&core).await;
        assert!(
            shown.needs_approval,
            "the local program is still asked about"
        );
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, b"five", 0));
        let request = ask_from_afar(&core, b"six");
        let shown = waiting(&core).await;
        assert!(
            shown.needs_approval,
            "the other machine is asked about again"
        );
        assert!(core.answer_ssh_request(shown.id, false));
        assert!(request.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn only_so_many_requests_wait_for_the_user_at_once() {
        let key = crate::generate_ssh_key().unwrap();
        let (_directory, core, _password) =
            core_with(&[kept("deploy", &key)], SshAsk::Always).await;
        core.set_ssh_can_ask(true);
        let asked: Vec<_> = (0..MOST_WAITING)
            .map(|_| ask(&core, &key, b"data"))
            .collect();
        for _ in 0..10_000 {
            if core.ssh_requests().len() == MOST_WAITING {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(core.ssh_requests().len(), MOST_WAITING);
        // One more is not put to anybody.
        let refused = core.ssh_sign(someone(), &blob_of(&key), b"data", 0).await;
        assert!(
            matches!(&refused, Err(Error::InvalidInput(why)) if why.contains("too many")),
            "{refused:?}"
        );
        assert_eq!(core.ssh_requests().len(), MOST_WAITING);
        // Once one is answered there is room again.
        let first = core.ssh_requests()[0].id;
        assert!(core.answer_ssh_request(first, false));
        for _ in 0..10_000 {
            if core.ssh_requests().len() < MOST_WAITING {
                break;
            }
            tokio::task::yield_now().await;
        }
        let again = ask(&core, &key, b"data");
        for _ in 0..10_000 {
            if core.ssh_requests().len() == MOST_WAITING {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(core.ssh_requests().len(), MOST_WAITING);
        for request in asked.into_iter().chain([again]) {
            request.abort();
        }
    }

    #[tokio::test]
    async fn a_request_to_a_locked_vault_waits_for_it_to_be_unlocked() {
        let key = crate::generate_ssh_key().unwrap();

        // Set never to ask: unlocking is all it waits for.
        let (_directory, core, password) = core_with(&[kept("deploy", &key)], SshAsk::Never).await;
        core.set_ssh_can_ask(true);
        core.lock();
        let request = ask(&core, &key, b"data");
        let shown = waiting(&core).await;
        assert!(!shown.needs_approval);
        // Yes means nothing while there is nothing to sign with.
        assert!(!core.answer_ssh_request(shown.id, true));
        assert!(!settled(&request).await);
        assert_eq!(core.ssh_requests(), [shown]);
        core.unlock(&password).await.unwrap();
        assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, b"data", 0));
        assert!(core.ssh_requests().is_empty());
        // No can be said at any time.
        core.lock();
        let request = ask(&core, &key, b"data");
        let shown = waiting(&core).await;
        assert!(core.answer_ssh_request(shown.id, false));
        assert!(request.await.unwrap().is_err());

        // Set to ask: unlocking is not yet a yes.
        let (_directory, core, password) = core_with(&[kept("deploy", &key)], SshAsk::Always).await;
        core.set_ssh_can_ask(true);
        core.lock();
        let request = ask(&core, &key, b"data");
        let shown = waiting(&core).await;
        assert!(shown.needs_approval);
        core.unlock(&password).await.unwrap();
        assert!(!settled(&request).await);
        assert_eq!(core.ssh_requests(), std::slice::from_ref(&shown));
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, b"data", 0));

        // Logging out answers for the user: there is no key any more.
        let request = ask(&core, &key, b"data");
        waiting(&core).await;
        core.logout().unwrap();
        assert!(request.await.unwrap().is_err());
        assert!(core.ssh_requests().is_empty());
    }

    /// An SSH key item for the vault of the vector these tests use, kept as a file. The apps
    /// test against a vault that is written to disk and never meets a server, and they have
    /// no way to encrypt an item for it; this is the one they add. The key was made for
    /// this and guards nothing.
    ///
    /// Run with `NW_UPDATE_VECTORS=1` to make the file anew, with a new key.
    #[tokio::test]
    async fn the_ssh_key_item_kept_for_the_apps_tests_is_one_the_vault_reads() {
        const NAME: &str = "Deploy key";
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/ssh-key-item.json");
        if std::env::var_os("NW_UPDATE_VECTORS").is_some() {
            let key = crate::generate_ssh_key().unwrap();
            let keys = keys_of(CLASSIC);
            let crypto = keys.for_item(None, None).unwrap();
            let mut new = NewItem::named(ItemKind::SshKey, NAME);
            new.ssh_key = Some(key.clone());
            let mut cipher = write::new_item(&new, &crypto, None, "user").unwrap();
            cipher["id"] = json!("5f0e5d3c-7a3b-4c1d-9e2f-000000000005");
            cipher["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
            let kept = json!({
                "about": "An SSH key item for the vault of v1-pbkdf2-password.json, \
                          for tests. The key guards nothing.",
                "name": NAME,
                "public_key": key.public_key,
                "fingerprint": key.fingerprint,
                "encrypted": cipher,
            });
            let mut text = serde_json::to_string_pretty(&kept).unwrap();
            text.push('\n');
            std::fs::write(&file, text).unwrap();
        }
        let kept: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();

        // Into the vector's vault, as the apps' tests put it there.
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let mut cache = store::load_vault(&paths).unwrap().unwrap();
        let ciphers = cache.data["ciphers"].as_array_mut().unwrap();
        ciphers.push(kept["encrypted"].clone());
        store::save_vault(&paths, &cache).unwrap();
        let settings = Settings {
            ssh_agent: true,
            ssh_agent_ask: SshAsk::Never,
            ..Settings::default()
        };
        store::save_settings(&paths, &settings).unwrap();
        let core = Core::open(paths).unwrap();
        core.unlock(&password).await.unwrap();

        let listed = core.ssh_identities();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, kept["name"].as_str().unwrap());
        assert_eq!(listed[0].fingerprint, kept["fingerprint"].as_str().unwrap());
        let item = core.peek_item(&listed[0].item_id).unwrap();
        let key = item.ssh_key.unwrap();
        assert_eq!(key.public_key.as_deref(), kept["public_key"].as_str());
        let signature = core.ssh_sign(someone(), &listed[0].blob, b"data", 0).await;
        assert!(signature.is_ok(), "{signature:?}");
    }

    #[tokio::test]
    async fn an_item_that_asks_for_the_master_password_again_is_asked_about_every_time() {
        let key = crate::generate_ssh_key().unwrap();
        for setting in [SshAsk::Never, SshAsk::UntilLocked] {
            let (_directory, core, _password) = core_with(
                &[Kept {
                    asks_again: true,
                    ..kept("careful", &key)
                }],
                setting,
            )
            .await;
            core.set_ssh_can_ask(true);
            for _ in 0..2 {
                let request = ask(&core, &key, b"data");
                let shown = waiting(&core).await;
                assert!(shown.needs_approval, "{setting:?}");
                assert!(core.answer_ssh_request(shown.id, true));
                assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, b"data", 0));
            }
        }
    }
}
