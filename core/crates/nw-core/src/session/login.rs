//! Logging in, logging out, and refreshing OAuth access tokens.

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

/// Credentials and options collected from the user to log in.
#[derive(Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    /// Server base URL entered by the user.
    pub server: String,
    /// Account email address.
    pub email: String,
    /// Master password (zeroized on drop).
    pub password: Zeroizing<String>,
    /// Explicit opt-in to allow logging in over plain HTTP to a non-localhost server.
    #[serde(default)]
    pub allow_unencrypted: bool,
    /// Two-step login code submitted on a retry after [`Error::TwoFactorRequired`].
    pub two_factor: Option<TwoFactorAnswer>,
    /// Emailed new-device verification code submitted after [`Error::DeviceVerificationRequired`].
    pub device_verification_code: Option<String>,
}

impl Core {
    /// Authenticates with the server, downloads the vault, and leaves it unlocked.
    ///
    /// Returns [`Error::TwoFactorRequired`] or [`Error::DeviceVerificationRequired`] when the
    /// server requires a verification code; the client collects the code and retries.
    /// Logging in replaces any previously logged-in account on this machine.
    pub async fn login(&self, request: LoginRequest) -> Result<Status> {
        let _network = self.network.lock().await;
        let urls = ServerUrls::from_base(&request.server)?;
        // Refuse plain HTTP for non-localhost servers unless explicitly confirmed, since
        // password hashes and auth tokens would travel unencrypted across the network.
        if urls.is_unencrypted() && !request.allow_unencrypted {
            return Err(Error::InvalidInput(
                "server URL uses plain HTTP, which would send credentials unencrypted; \
                 use https:// or explicitly allow unencrypted connections"
                    .into(),
            ));
        }
        let email = normalize_email(&request.email)?;
        let api = self.api(urls.clone()).await?;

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
                "this account has no master-password key; accounts using only SSO or a key \
                 connector are not supported yet"
                    .into(),
            )
        })?;
        let keys =
            KeyRing::unlock(&master_key, &protected_user_key).map_err(|error| match error {
                // The server already accepted the password hash, so decryption failure is a
                // key/crypto error rather than a mistyped password.
                Error::WrongPassword => Error::Crypto(
                    "server accepted the password, but the user key failed to decrypt".into(),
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
            // Reject any pre-existing settings file left on disk before login.
            self.check_settings(&mut state, &settings_key);
            // Clear any device-unlock material and SSH identities from a previous account.
            state.device_unlock = None;
            state.ssh.logged_out();
        }
        self.announce_change();
        self.sync_with(&api).await?;
        Ok(self.status())
    }

    /// Requests that the server send a two-step login code by email.
    /// Clients call this when the user selects email verification; the server verifies the
    /// master password hash before sending the email.
    pub async fn request_email_code(
        &self,
        server: &str,
        email: &str,
        password: &str,
    ) -> Result<()> {
        let _network = self.network.lock().await;
        let email = normalize_email(email)?;
        let api = self.api(ServerUrls::from_base(server)?).await?;
        let kdf = api.prelogin(&email).await?;
        let master_key = derive(password, email.clone(), kdf).await?;
        api.send_email_code(&email, &master_key.server_hash(password))
            .await
    }

    /// Logs out and removes all local account data, cached vault files, and settings.
    pub fn logout(&self) -> Result<()> {
        let mut state = self.state();
        state.unlocked = None;
        state.vault = None;
        state.account = None;
        state.device_unlock = None;
        state.code_offered = None;
        state.code_given = None;
        state.typed.clear();
        state.save_offered = None;
        state.ssh.logged_out();
        // Reset account-specific settings so the next account starts clean.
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

    /// Returns a valid access token, refreshing it if expired or when `force_refresh` is true.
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

    /// Executes an authenticated API call, refreshing the access token once on HTTP 401.
    /// A second 401 ends the session and logs out.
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

    /// Logs out and wipes local data when the server revokes our session (for example, after
    /// the user deauthorizes sessions on a lost device), matching official Bitwarden clients.
    fn end_session(&self) -> Error {
        let _ = self.logout();
        Error::SessionExpired
    }
}

fn normalize_email(email: &str) -> Result<String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() {
        return Err(Error::InvalidInput("email address cannot be empty".into()));
    }
    Ok(email)
}

/// Computes the local token refresh deadline, 60 seconds before server-reported expiration.
fn expiry(expires_in: u64) -> u64 {
    // Saturate arithmetic because `expires_in` comes from untrusted server data.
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

        // 192.0.2.0/24 is a reserved documentation range; rejection should happen immediately
        // before attempting any network connection.
        let asked = Instant::now();
        match core.login(request("http://192.0.2.10", false)).await {
            Err(Error::InvalidInput(why)) => assert!(why.contains("plain HTTP"), "{why}"),
            other => panic!("expected InvalidInput, got {:?}", other.map(|_| ())),
        }
        assert!(asked.elapsed() < Duration::from_secs(1));

        // Loopback HTTP stays local and is allowed without opt-in (here hitting unused port 9).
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
