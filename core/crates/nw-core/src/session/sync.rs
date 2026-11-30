//! Downloading the vault again: when it is asked for and when it is due, and where to listen
//! for the server saying that something changed.

use std::time::Duration;

use super::{Core, Status, Unlocked, Vault, device_binding};
use crate::{
    api::{Api, Call},
    error::{Error, Result},
    store::{self, VaultCache, unix_now},
};

impl Core {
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

    pub(super) async fn sync_with(&self, api: &Api) -> Result<()> {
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
