//! SSH agent policy and signing logic: key enumeration, approval queuing, and signing.
//!
//! Allows `ssh` and `git` to authenticate and sign using SSH keys stored in the vault without
//! private keys ever leaving the core. Socket serving lives in `nw-agent` and user prompts
//! live in the client; policy lives here:
//!
//! - **Keys remain listed while locked.** `ssh` enumerates public keys before requesting a
//!   signature, so keeping the public-key list cached in memory while locked allows a locked
//!   vault to prompt for unlock on demand. Until the vault has been unlocked at least once,
//!   the list is empty.
//! - **Signing requires an unlocked vault** and, depending on settings, user approval (always,
//!   once per key until locked, or never). Pending requests wait up to [`ASK_TIMEOUT`].
//! - **Interactive prompts require a UI host.** Desktop apps register via
//!   [`Core::set_ssh_can_ask`]; headless agents refuse requests requiring approval immediately
//!   instead of hanging.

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

/// Maximum time a signing request waits for unlock or user approval before failing.
/// Prevents `ssh` from blocking indefinitely.
const ASK_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum number of concurrent pending SSH signing requests allowed in the queue.
/// Additional requests beyond this limit are rejected immediately.
const MOST_WAITING: usize = 8;

/// Public SSH key exposed by the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshIdentity {
    /// Vault item ID containing the key.
    pub item_id: String,
    /// Item name, displayed as the key comment in `ssh-add -l`.
    pub name: String,
    /// Public key encoded in SSH wire format.
    pub blob: Vec<u8>,
    /// Public key SHA-256 fingerprint (matching `ssh-keygen -l`).
    pub fingerprint: String,
    /// Whether the underlying vault item has master password reprompt enabled (always requires
    /// confirmation regardless of the global SSH agent setting).
    asks_again: bool,
}

/// Information about the process requesting an SSH signature, when available from the OS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshPeer {
    /// Immediate client process on the socket (typically `ssh`).
    pub process: Option<String>,
    /// Parent process that spawned the client (e.g. `git`, a shell, or an editor).
    pub parent: Option<String>,
    /// Whether the request arrived over a forwarded SSH agent connection from a remote host.
    pub forwarded: bool,
}

impl SshPeer {
    /// Returns the parent process name when both `process` and `parent` are known and distinct.
    pub fn starter(&self) -> Option<&str> {
        let process = self.process.as_deref()?;
        self.parent.as_deref().filter(|parent| *parent != process)
    }
}

/// A pending SSH signing request waiting for unlock or user approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshRequest {
    /// Request ID used to answer via [`Core::answer_ssh_request`].
    pub id: u64,
    /// Vault item ID for the requested key.
    pub item_id: String,
    /// Vault item name.
    pub key_name: String,
    /// Key fingerprint.
    pub fingerprint: String,
    /// Inferred signing purpose (login, Git commit, etc.).
    pub purpose: SshUse,
    /// Requesting process information.
    pub peer: SshPeer,
    /// Whether explicit approval is required. When false, the request waits only for unlock
    /// and proceeds automatically once the vault is unlocked.
    pub needs_approval: bool,
    /// Whether approval must come from an explicit confirmation dialog rather than biometric
    /// device verification (true for forwarded requests from remote machines, where the user
    /// must see the full requester details).
    pub in_words: bool,
}

impl SshRequest {
    /// Returns whether unlocking the vault alone will not approve this request and an explicit
    /// confirmation dialog will still be shown afterward.
    pub fn asks_after_unlock(&self, device_unlock: bool) -> bool {
        self.needs_approval && (self.in_words || !device_unlock)
    }

    /// Returns the non-empty detail string associated with `purpose` (remote username for
    /// logins, namespace for signatures), or `None` if absent.
    pub fn purpose_detail(&self) -> Option<&str> {
        let detail = match &self.purpose {
            SshUse::Login { user } => user,
            SshUse::Signature { namespace } => namespace,
            SshUse::Git | SshUse::Unknown => return None,
        };
        Some(detail.as_str()).filter(|detail| !detail.is_empty())
    }
}

/// Summary of SSH agent configuration and runtime status (for CLI and diagnostics).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAgentStatus {
    /// Whether the SSH agent is enabled.
    pub enabled: bool,
    /// Confirmation policy before signing with a key.
    pub ask: SshAsk,
    /// Listen address for `SSH_AUTH_SOCK`.
    pub address: String,
    /// Whether an interactive UI is available to prompt for approval or unlock.
    pub can_ask: bool,
    /// Number of SSH keys currently listed by the agent.
    pub keys: usize,
}

/// Per-session SSH agent state.
#[derive(Default)]
pub(super) struct SshState {
    /// Cached public keys from when the vault was last unlocked.
    identities: Vec<SshIdentity>,
    /// Item IDs approved for signing until the next vault lock.
    allowed: HashSet<String>,
    waiting: Vec<Waiting>,
    last_id: u64,
    /// Whether an interactive UI host is registered to prompt the user.
    can_ask: bool,
}

struct Waiting {
    request: SshRequest,
    /// Consumed once the request is answered.
    answer: Option<oneshot::Sender<bool>>,
}

impl SshState {
    /// Clears session-scoped approvals when the vault locks.
    pub(super) fn locking(&mut self) {
        self.allowed.clear();
    }

    /// Clears cached keys and denies all pending requests on logout.
    pub(super) fn logged_out(&mut self) {
        self.identities.clear();
        self.allowed.clear();
        for waiting in &mut self.waiting {
            if let Some(answer) = waiting.answer.take() {
                let _ = answer.send(false);
            }
        }
    }

    /// Automatically approves pending requests that only needed the vault unlocked.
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

/// Refreshes the cached public-key list from the unlocked vault.
/// Leaves the cached list intact when the vault is locked.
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
        // Skip keys with unsupported algorithms or malformed private key data.
        let Some(blob) = item
            .ssh_key
            .as_ref()
            .and_then(|key| key.private_key.as_deref())
            .and_then(|private_key| crypto::ssh_public_blob(private_key).ok())
        else {
            continue;
        };
        // Deduplicate identical keys across items, keeping the first item by sort order.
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

/// RAII guard that removes a pending request from the queue when its wait ends (answered,
/// timed out, or canceled by client disconnect).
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
    /// Sets whether an interactive UI is available to prompt for SSH approval or unlock.
    /// Desktop apps enable this; headless agents leave it false so requests requiring prompts
    /// fail fast.
    pub fn set_ssh_can_ask(&self, can_ask: bool) {
        self.state().ssh.can_ask = can_ask;
    }

    /// Returns the SSH agent listen address (for `SSH_AUTH_SOCK`).
    pub fn ssh_agent_address(&self) -> String {
        self.paths().ssh_agent_address()
    }

    /// Returns the current SSH agent status snapshot.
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

    /// Updates SSH agent settings (`enabled` and/or `ask` policy) and returns the new status.
    /// `None` leaves the corresponding setting unchanged.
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

    /// Returns the deduplicated list of non-trashed SSH keys exposed by the agent (or the
    /// cached list while locked; empty if the SSH agent is disabled). Does not reset the
    /// vault auto-lock timer.
    pub fn ssh_identities(&self) -> Vec<SshIdentity> {
        if !self.settings().ssh_agent {
            return Vec::new();
        }
        let mut state = self.state();
        refresh_identities(&mut state);
        state.ssh.identities.clone()
    }

    /// Returns pending SSH signing requests in FIFO order.
    pub fn ssh_requests(&self) -> Vec<SshRequest> {
        self.state()
            .ssh
            .waiting
            .iter()
            .filter(|waiting| waiting.answer.is_some())
            .map(|waiting| waiting.request.clone())
            .collect()
    }

    /// Responds to a pending SSH signing request. Approvals are ignored while the vault is
    /// locked. Returns `true` if a matching pending request was answered.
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
            // Approving a signing request counts as active vault use.
            state.used();
        }
        drop(state);
        let _ = answer.send(allow);
        self.announce_change();
        true
    }

    /// Signs `data` using the vault SSH key matching public blob `key` with SSH signature `flags`.
    ///
    /// Depending on vault state and settings, signs immediately or waits for vault unlock
    /// and/or user approval. Fails if the request is denied, times out, or cannot be prompted.
    pub async fn ssh_sign(
        &self,
        peer: SshPeer,
        key: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>> {
        let settings = self.settings();
        if !settings.ssh_agent {
            return Err(Error::InvalidInput("SSH agent is turned off".into()));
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
                .ok_or_else(|| Error::NotFound("requested SSH key".into()))?;
            let locked = state.unlocked.is_none();
            // Always require approval for forwarded requests from remote hosts regardless of
            // local settings or prior approvals, since a remote host can issue arbitrary requests.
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
                        "SSH agent requires confirmation, and no interactive UI is running to \
                         prompt"
                            .into(),
                    )
                });
            } else if state.ssh.waiting.len() >= MOST_WAITING {
                return Err(Error::InvalidInput(
                    "too many SSH key requests are already pending".into(),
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
                    "SSH key signing request was denied".into(),
                ));
            }
            // Remember approval until lock for local requests when configured to `UntilLocked`;
            // forwarded requests are always one-time approvals.
            if remembered && settings.ssh_agent_ask == SshAsk::UntilLocked && !identity.asks_again {
                let mut state = self.state();
                // Only cache the approval if the vault hasn't locked in the meantime.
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
                .ok_or_else(|| Error::NotFound("requested SSH key".into()))?;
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
    /// Test RSA key generated by `ssh-keygen` for `nw-crypto` tests.
    const RSA: &str = include_str!("../../../nw-crypto/tests/vectors/ssh/rsa");

    /// Test helper describing an SSH key item to insert into the vault.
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

    /// Creates an unlocked test core populated with the given SSH keys and confirmation policy.
    /// Each item's ID is set to its name.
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

        let core = Arc::new(Core::open(paths).unwrap());
        core.unlock(&password).await.unwrap();
        // Configure settings while unlocked.
        core.set_settings(Settings {
            ssh_agent: true,
            ssh_agent_ask: ask,
            // Disable background auto-lock and sync during tests.
            lock_timeout_secs: 0,
            sync_interval_secs: 0,
            ..Settings::default()
        })
        .unwrap();
        (directory, core, password)
    }

    fn blob_of(key: &SshKeyInput) -> Vec<u8> {
        crypto::ssh_public_blob(&key.private_key).unwrap()
    }

    /// Computes the expected SSH signature directly via `nw-crypto`.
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

    /// Spawns a background SSH signing request, simulating a client connection.
    fn ask(
        core: &Arc<Core>,
        key: &SshKeyInput,
        data: &[u8],
    ) -> tokio::task::JoinHandle<Result<Vec<u8>>> {
        let (core, blob, data) = (core.clone(), blob_of(key), data.to_vec());
        tokio::spawn(async move { core.ssh_sign(someone(), &blob, &data, 0).await })
    }

    /// Polls until a pending SSH request appears in the queue.
    async fn waiting(core: &Core) -> SshRequest {
        for _ in 0..10_000 {
            if let Some(request) = core.ssh_requests().into_iter().next() {
                return request;
            }
            tokio::task::yield_now().await;
        }
        panic!("timed out waiting for pending SSH request");
    }

    /// Yields to the runtime briefly and returns whether the signing task finished.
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
                // Duplicate key in a second item is deduplicated.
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

        // Keys remain listed while locked so `ssh` can request signatures and trigger unlock.
        core.lock();
        assert_eq!(core.ssh_identities(), listed);
        // Also cached on lock even if identities were not queried while unlocked.
        core.unlock(&password).await.unwrap();
        core.lock();
        assert_eq!(core.ssh_identities(), listed);

        // When disabled, no keys are listed and signing fails.
        core.unlock(&password).await.unwrap();
        let mut settings = core.settings();
        settings.ssh_agent = false;
        core.set_settings(settings.clone()).unwrap();
        assert!(core.ssh_identities().is_empty());
        core.lock();
        assert!(core.ssh_identities().is_empty());
        // SSH agent settings cannot be modified while locked.
        let turned_on = Settings {
            ssh_agent: true,
            ..settings.clone()
        };
        assert!(matches!(core.set_settings(turned_on), Err(Error::Locked)));
        let asked = core.set_ssh_agent(Some(true), Some(SshAsk::Never));
        assert!(matches!(asked, Err(Error::Locked)), "{asked:?}");
        assert_eq!(core.settings(), settings);
        // Querying status without changes succeeds while locked.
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

        // Logging out clears all cached identities.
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

        // With `SshAsk::Never`, signing succeeds without an interactive UI.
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

        // Reject SHA-1 RSA signatures, unknown keys, and trashed keys.
        let refused = core.ssh_sign(someone(), &blob_of(&rsa), &data, 0).await;
        assert!(
            matches!(refused, Err(Error::InvalidInput(_))),
            "{refused:?}"
        );
        for unknown in [blob_of(&binned), b"not a key".to_vec()] {
            let refused = core.ssh_sign(someone(), &unknown, &data, 0).await;
            assert!(matches!(refused, Err(Error::NotFound(_))), "{refused:?}");
        }

        // Locked vault without an interactive UI returns Error::Locked immediately.
        core.lock();
        let refused = core.ssh_sign(someone(), &blob_of(&ed25519), &data, 0).await;
        assert!(matches!(refused, Err(Error::Locked)), "{refused:?}");

        // Requiring approval without an interactive UI fails fast with Error::Unsupported.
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
        // `starter` returns parent only when both process and parent are known and differ.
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

        // Verify whether an explicit confirmation dialog is still required after unlock.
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
        // Local requests may be approved with biometric verification.
        assert!(!shown.in_words);
        // Subscribers are notified when a request is queued.
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        assert!(!settled(&request).await, "request remains pending");

        // Answering a different request ID has no effect.
        assert!(!core.answer_ssh_request(shown.id + 1, true));
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, &data, 0));
        assert!(core.ssh_requests().is_empty());
        assert!(changes.has_changed().unwrap());
        // Already-answered requests cannot be answered again.
        assert!(!core.answer_ssh_request(shown.id, false));

        // With `SshAsk::Always`, the next request prompts again; denying it returns an error.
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

        // Multiple concurrent requests stay queued in FIFO order and can be answered independently.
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

        // Canceling the client task removes its request from the queue.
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

        // First use of a key prompts for approval.
        let request = ask(&core, &one, b"first");
        let shown = waiting(&core).await;
        assert!(shown.needs_approval);
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(
            request.await.unwrap().unwrap(),
            signed_by(&one, b"first", 0)
        );
        // Subsequent uses of the same key succeed without prompting.
        let signature = core.ssh_sign(someone(), &blob_of(&one), b"second", 0).await;
        assert_eq!(signature.unwrap(), signed_by(&one, b"second", 0));
        assert!(core.ssh_requests().is_empty());

        // A different key still prompts; denying it does not cache approval.
        let request = ask(&core, &other, b"third");
        let shown = waiting(&core).await;
        assert_eq!(shown.key_name, "other");
        assert!(core.answer_ssh_request(shown.id, false));
        assert!(request.await.unwrap().is_err());
        let request = ask(&core, &other, b"fourth");
        let shown = waiting(&core).await;
        assert!(core.answer_ssh_request(shown.id, false));
        assert!(request.await.unwrap().is_err());

        // Locking clears cached approvals so keys prompt again after unlock.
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

        // Even with `SshAsk::Never`, forwarded requests always require explicit dialog approval.
        let (_directory, core, _password) = core_with(&[kept("deploy", &key)], SshAsk::Never).await;
        core.set_ssh_can_ask(true);
        let signature = core.ssh_sign(someone(), &blob_of(&key), b"here", 0).await;
        assert_eq!(signature.unwrap(), signed_by(&key, b"here", 0));
        for data in [b"one".as_slice(), b"two".as_slice()] {
            let request = ask_from_afar(&core, data);
            let shown = waiting(&core).await;
            assert!(shown.needs_approval);
            assert!(shown.peer.forwarded);
            // Forwarded requests require an explicit dialog, never biometric-only approval.
            assert!(shown.in_words);
            assert!(core.answer_ssh_request(shown.id, true));
            assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, data, 0));
        }
        // Without an interactive UI, forwarded requests fail with Error::Unsupported.
        core.set_ssh_can_ask(false);
        let refused = core
            .ssh_sign(from_afar(), &blob_of(&key), b"three", 0)
            .await;
        assert!(matches!(refused, Err(Error::Unsupported(_))), "{refused:?}");

        // With `SshAsk::UntilLocked`, approving a forwarded request never caches approval
        // for either local or future forwarded requests.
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
            "local program still requires approval"
        );
        assert!(core.answer_ssh_request(shown.id, true));
        assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, b"five", 0));
        let request = ask_from_afar(&core, b"six");
        let shown = waiting(&core).await;
        assert!(
            shown.needs_approval,
            "remote forwarded request still requires approval"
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
        // Requests beyond MOST_WAITING are rejected immediately.
        let refused = core.ssh_sign(someone(), &blob_of(&key), b"data", 0).await;
        assert!(
            matches!(&refused, Err(Error::InvalidInput(why)) if why.contains("too many")),
            "{refused:?}"
        );
        assert_eq!(core.ssh_requests().len(), MOST_WAITING);
        // Answering one request frees a slot in the queue.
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

        // With `SshAsk::Never`, unlocking the vault completes the request automatically.
        let (_directory, core, password) = core_with(&[kept("deploy", &key)], SshAsk::Never).await;
        core.set_ssh_can_ask(true);
        core.lock();
        let request = ask(&core, &key, b"data");
        let shown = waiting(&core).await;
        assert!(!shown.needs_approval);
        // Approval is ignored while the vault is locked.
        assert!(!core.answer_ssh_request(shown.id, true));
        assert!(!settled(&request).await);
        assert_eq!(core.ssh_requests(), [shown]);
        core.unlock(&password).await.unwrap();
        assert_eq!(request.await.unwrap().unwrap(), signed_by(&key, b"data", 0));
        assert!(core.ssh_requests().is_empty());
        // Denial works even while locked.
        core.lock();
        let request = ask(&core, &key, b"data");
        let shown = waiting(&core).await;
        assert!(core.answer_ssh_request(shown.id, false));
        assert!(request.await.unwrap().is_err());

        // With `SshAsk::Always`, unlocking leaves the request waiting for explicit approval.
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

        // Logging out denies all pending requests.
        let request = ask(&core, &key, b"data");
        waiting(&core).await;
        core.logout().unwrap();
        assert!(request.await.unwrap().is_err());
        assert!(core.ssh_requests().is_empty());
    }

    /// Verifies (and optionally regenerates with `NW_UPDATE_VECTORS=1`) the fixture SSH key
    /// item in `tests/vectors/ssh-key-item.json` used by offline desktop app tests.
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

        // Inject the fixture into the vector vault just as desktop app tests do.
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let mut cache = store::load_vault(&paths).unwrap().unwrap();
        let ciphers = cache.data["ciphers"].as_array_mut().unwrap();
        ciphers.push(kept["encrypted"].clone());
        store::save_vault(&paths, &cache).unwrap();
        let core = Core::open(paths).unwrap();
        core.unlock(&password).await.unwrap();
        core.set_settings(Settings {
            ssh_agent: true,
            ssh_agent_ask: SshAsk::Never,
            ..Settings::default()
        })
        .unwrap();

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
