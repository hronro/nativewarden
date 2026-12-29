//! Vault synchronization (manual and periodic) and push-notification target setup.

use std::time::Duration;

use super::{Core, Status, Unlocked, Vault, device_binding};
use crate::{
    api::{Api, Call},
    error::{Error, Result},
    store::{self, VaultCache, unix_now},
};

impl Core {
    /// Downloads the latest vault snapshot from the server. Works while locked or unlocked.
    pub async fn sync(&self) -> Result<Status> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server).await?;
        self.sync_with(&api).await?;
        Ok(self.status())
    }

    /// Syncs the vault if the local cache is past the configured sync interval, returning
    /// whether a sync ran.
    ///
    /// Re-checks `sync_is_due` after acquiring the network lock so concurrent syncs (such as
    /// at the end of login) are not duplicated.
    pub async fn sync_if_due(&self) -> Result<bool> {
        let _network = self.network.lock().await;
        if !self.sync_is_due() {
            return Ok(false);
        }
        let api = self.api(self.account()?.server).await?;
        self.sync_with(&api).await?;
        Ok(true)
    }

    /// Returns whether the cached vault is old enough to trigger a background sync.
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

    /// Returns the duration until the next background sync is due (`Duration::ZERO` if overdue,
    /// or `None` if logged out or automatic sync is disabled).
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

    /// Builds the authenticated push-notification connection target (see [`crate::push`]).
    pub(crate) async fn push_target(&self) -> Result<crate::push::Target> {
        let _network = self.network.lock().await;
        let account = self.account()?;
        let api = self.api(account.server.clone()).await?;
        let token = self.access_token(&api, false).await?;
        Ok(crate::push::Target {
            url: crate::push::hub_url(&account.server.base, &token)?,
            device: self.device_id.clone(),
            account: device_binding(&account),
        })
    }

    /// Returns a unique `(server, email)` identifier for the logged-in account, or `None`.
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
        // Parse before writing to disk so an unreadable response never overwrites a valid cache.
        let vault = Vault::parse(&cache)?;

        let mut state = self.state();
        let state = &mut *state;
        // Verify the same account is still logged in under the state lock so a sync that
        // finishes after logout or account switch never writes stale data to disk.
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
