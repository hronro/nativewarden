//! The client's side of the socket for whatever fills logins in.
//!
//! What fills logins in is a program of its own, with no vault and no keys: on a Mac, the
//! extension that the system shows where a password is wanted. It asks the app that holds
//! the vault, over the socket [`serve_fills`](crate::serve_fills) listens on, and this is
//! everything it asks: how things stand, to be unlocked, which logins there are to offer,
//! and for the one that was chosen.
//!
//! The connection is made when it is first needed and made again when it has gone, as it
//! has when the app was started anew. What answers at the socket is checked before a word
//! is sent to it, where whoever made the client can tell the app from another program: the
//! master password is among what is sent.

use std::{
    io,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use nw_core::{
    ErrorCode, FillCandidate, FillCredential, FillTarget, FillWanted, Status, VaultState,
};

use crate::{
    Client, FillPeerCheck,
    protocol::{NotThat, Reply, Request},
};

/// How long an app that was asked to start is waited for, and how often it is looked for
/// meanwhile.
const APP_AWAITED_FOR: Duration = Duration::from_secs(10);
const APP_LOOKED_FOR_EVERY: Duration = Duration::from_millis(250);

/// How things stand between what fills logins in and the app that holds the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillState {
    /// Nothing answers: the app is not running, or cannot be reached.
    Unreachable,
    /// The app answers, and is another version than this: one of the two is still the one
    /// from before an update.
    Incompatible,
    /// What answers is not the app: the check refused it. Nothing was said to it. The app,
    /// started, takes its place.
    Untrusted,
    /// Nobody is logged in.
    LoggedOut,
    /// The vault is locked.
    Locked,
    /// The vault is open.
    Unlocked,
}

/// Why a request to the app came to nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unanswered {
    /// Nothing answers.
    Unreachable,
    /// The app is another version than this.
    Incompatible,
    /// What answers is not the app, and was told nothing.
    Untrusted,
    /// The app refused, for this reason. What it said about it is
    /// [`FillClient::message`].
    Failed(ErrorCode),
    /// The app answered something that does not fit what was asked.
    Unexpected,
}

/// A client of the app that holds the vault, for what fills logins in.
pub struct FillClient {
    socket: PathBuf,
    /// Says whether what answers at the socket is the app, where that can be told.
    peers: Option<FillPeerCheck>,
    client: Option<Client>,
    targets: Vec<FillTarget>,
    /// What the last failure said, for the user.
    message: Option<String>,
    /// The account the app has open, as it last said.
    account: Option<String>,
    /// Whether the vault can be unlocked with the device, as the app last said.
    device_unlock: bool,
}

impl FillClient {
    /// A client of the app that listens at `socket`. Nothing is connected yet, and the app
    /// need not be running. With `peers`, whatever answers at the socket is asked about
    /// before a word is sent to it.
    pub fn new(socket: impl Into<PathBuf>, peers: Option<FillPeerCheck>) -> Self {
        Self {
            socket: socket.into(),
            peers,
            client: None,
            targets: Vec::new(),
            message: None,
            account: None,
            device_unlock: false,
        }
    }

    /// Says what asks for a login: a page's address, or a domain an app belongs to. The
    /// logins offered are those for any of what was said.
    pub fn add_target(&mut self, target: FillTarget) {
        self.targets.push(target);
    }

    /// The email address of the account the app has open, as it said the last time it was
    /// asked how things stand or was unlocked.
    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// Whether the vault can be unlocked with the device, as the app last said.
    pub fn offers_device_unlock(&self) -> bool {
        self.device_unlock
    }

    /// What the app said about the last request it refused, for the user.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Asks the app how things stand.
    pub fn state(&mut self) -> FillState {
        match self.status(|| Request::Status) {
            Ok(state) => state,
            Err(Unanswered::Incompatible) => FillState::Incompatible,
            Err(Unanswered::Untrusted) => FillState::Untrusted,
            Err(_) => FillState::Unreachable,
        }
    }

    /// Waits for the app to be there after it was asked to start, and says how things
    /// stand once it is, or that it is unreachable if it does not come. What answers in the
    /// app's place, if something does, is there until the app has taken the place, so that
    /// is waited out as well. How long is waited is decided here. This blocks.
    pub fn wait_for_app(&mut self) -> FillState {
        let started = Instant::now();
        loop {
            let state = self.state();
            let waiting = matches!(state, FillState::Unreachable | FillState::Untrusted);
            if !waiting || started.elapsed() >= APP_AWAITED_FOR {
                return state;
            }
            thread::sleep(APP_LOOKED_FOR_EVERY);
        }
    }

    /// Asks the app to unlock the vault with the device. It is the app that has the device
    /// prove its owner is there, and nothing of that comes through here. That the app was
    /// asked is not yet the vault being open.
    pub fn ask_device_unlock(&mut self) -> Result<(), Unanswered> {
        self.status(|| Request::AskDeviceUnlock).map(|_| ())
    }

    /// Unlocks the app's vault with the master password.
    pub fn unlock(&mut self, password: &str) -> Result<(), Unanswered> {
        self.status(|| Request::Unlock {
            password: password.to_owned().into(),
        })
        .map(|_| ())
    }

    /// The logins to offer: those for what [`FillClient::add_target`] said asks, or, if
    /// `search` is not empty, those anywhere in the vault that have it in their name, their
    /// username or one of their addresses. With `with_code`, only those that have a
    /// verification code: what is offered where a code is what was asked for.
    pub fn candidates(
        &mut self,
        search: &str,
        with_code: bool,
    ) -> Result<Vec<FillCandidate>, Unanswered> {
        let targets = self.targets.clone();
        let candidates = self
            .ask(|| Request::FillCandidates {
                targets: targets.clone(),
                search: search.to_owned(),
            })?
            .candidates()
            .map_err(unexpected)?;
        Ok(candidates
            .into_iter()
            // Where a code is what is wanted, a login without one is no candidate.
            .filter(|candidate| candidate.has_code || !with_code)
            .collect())
    }

    /// The login with this id, to be filled in. `password` is the master password, for an
    /// item that asks for it again. `wanted` says what it is filled in for. Filled in for
    /// its username and password, a login that has a code has the code offered by the app
    /// to the person at the machine, for the page that asks for it next: the app shows
    /// it, and what fills logins in has no business with it once it is gone. Filled in
    /// for its code, the app offers the code no longer.
    pub fn credential(
        &mut self,
        id: &str,
        password: Option<&str>,
        wanted: FillWanted,
    ) -> Result<FillCredential, Unanswered> {
        self.ask(|| Request::FillCredential {
            id: id.to_owned(),
            password: password.map(|password| password.to_owned().into()),
            wanted: Some(wanted),
        })?
        .credential()
        .map_err(unexpected)
    }

    /// Asks something that is answered with how the vault stands, and takes note of what
    /// the app says about itself with that.
    fn status(&mut self, request: impl Fn() -> Request) -> Result<FillState, Unanswered> {
        let status = self.ask(request)?.status().map_err(unexpected)?;
        Ok(self.note(&status))
    }

    /// Sends one request and reads the answer, over a connection that is made if there is
    /// none. A connection that has gone, as it has when the app was started again, is made
    /// anew once.
    fn ask(&mut self, request: impl Fn() -> Request) -> Result<Reply, Unanswered> {
        self.message = None;
        for attempt in 0..2 {
            if self.client.is_none() {
                let peers = self.peers.as_ref().map(|check| check.as_ref());
                match Client::connect_for_fills(&self.socket, peers) {
                    Ok(client) if client.is_compatible() => self.client = Some(client),
                    Ok(_) => return Err(Unanswered::Incompatible),
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(Unanswered::Untrusted);
                    }
                    Err(_) => return Err(Unanswered::Unreachable),
                }
            }
            let Some(client) = &mut self.client else {
                return Err(Unanswered::Unreachable);
            };
            match client.call(request()) {
                Ok(Reply::Failure(failure)) => {
                    self.message = Some(failure.message);
                    return Err(Unanswered::Failed(failure.code));
                }
                Ok(reply) => return Ok(reply),
                Err(_) if attempt == 0 => self.client = None,
                Err(_) => {
                    self.client = None;
                    return Err(Unanswered::Unreachable);
                }
            }
        }
        Err(Unanswered::Unreachable)
    }

    fn note(&mut self, status: &Status) -> FillState {
        self.account = status.email.clone();
        self.device_unlock = status.device_unlock;
        match status.state {
            VaultState::LoggedOut => FillState::LoggedOut,
            VaultState::Locked => FillState::Locked,
            VaultState::Unlocked => FillState::Unlocked,
        }
    }
}

/// A reply that was not what it should have been. A failure never gets this far: asking
/// has taken it out already, with what it said.
fn unexpected(_: NotThat) -> Unanswered {
    Unanswered::Unexpected
}
