//! Logging in and out, and keeping the access token that every request to the server needs.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Core, SETTINGS_KEY, Status, Unlocked, derive};
use crate::{
    api::{Api, Authorized, Call, ServerUrls},
    crypto::KeyRing,
    error::{Error, Result},
    model::TwoFactorAnswer,
    store::{self, Account, unix_now},
};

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

impl Core {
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
        let settings_key = keys.local_key(SETTINGS_KEY)?;
        {
            let mut state = self.state();
            state.unlocked = Some(Unlocked::build(keys, None, None));
            state.vault = None;
            state.account = Some(account);
            state.used();
            // Settings that were here before anyone logged in were not made by whoever
            // logs in now: there are none after a logout, so something else wrote them.
            self.check_settings(&mut state, &settings_key);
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

    /// Logs out and removes the account's data from this machine.
    pub fn logout(&self) -> Result<()> {
        let mut state = self.state();
        state.unlocked = None;
        state.vault = None;
        state.account = None;
        state.device_unlock = None;
        state.code_offered = None;
        state.code_given = None;
        state.ssh.logged_out();
        // The settings were the account's to make, and go with it: whoever logs in next
        // starts from how they start out.
        state.settings_reset = false;
        drop(state);
        *self
            .settings_kept
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Default::default();
        *self
            .settings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = crate::Settings::default();
        self.announce_change();
        store::remove_settings(&self.paths)?;
        store::remove_account(&self.paths)
    }

    /// Returns an access token the server should accept, refreshing it if it has expired.
    pub(super) async fn access_token(&self, api: &Api, force_refresh: bool) -> Result<String> {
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

    /// Makes a request that needs the access token. If the server refuses the token, it is
    /// refreshed and the request is made once more; a second refusal ends the session.
    pub(super) async fn authorized(&self, api: &Api, call: Call<'_>) -> Result<serde_json::Value> {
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
}

fn normalize_email(email: &str) -> Result<String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() {
        return Err(Error::InvalidInput("the email address is empty".into()));
    }
    Ok(email)
}

/// When to stop using an access token: a minute before the server says it expires.
fn expiry(expires_in: u64) -> u64 {
    // How long it is good for is the server's to say, and it could say anything.
    unix_now().saturating_add(expires_in.saturating_sub(60))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::paths::Paths;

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
