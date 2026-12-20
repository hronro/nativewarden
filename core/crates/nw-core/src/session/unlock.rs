//! Unlocking the vault using the master password or a hardware-backed device secret.

use super::{Core, SETTINGS_KEY, Status, Unlocked, derive, device_binding};
use crate::{
    crypto::KeyRing,
    error::{Error, Result},
    store::{self, DeviceUnlock},
};

impl Core {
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
        let settings_key = keys.local_key(SETTINGS_KEY)?;
        let unlocked = Unlocked::build(
            keys,
            state.vault.as_ref(),
            current.protected_private_key.as_deref(),
        );
        state.unlocked = Some(unlocked);
        state.used();
        self.check_settings(&mut state, &settings_key);
        state.ssh.unlocked();
        drop(state);
        self.announce_change();
        Ok(self.status())
    }

    /// Verifies `password` against the currently unlocked vault's master password without
    /// changing session state. Used for master password reprompt.
    pub async fn verify_password(&self, password: &str) -> Result<()> {
        let account = self.account()?;
        self.state().unlocked()?;
        let master_key = derive(password, account.email.clone(), account.kdf).await?;
        let opened = KeyRing::unlock(&master_key, &account.protected_user_key)?;
        // Verify that `password` unwraps the exact user key currently loaded in memory, not
        // just any key the server might have wrapped into `protected_user_key` during a sync.
        if self.state().unlocked()?.keys.has_user_key_of(&opened) {
            Ok(())
        } else {
            Err(Error::WrongPassword)
        }
    }

    // -----------------------------------------------------------------------------------------
    // Device unlock
    // -----------------------------------------------------------------------------------------

    /// Enables device unlock (e.g. Touch ID or Windows Hello) for the currently unlocked vault.
    ///
    /// Wraps the user key under a key derived from the hardware-backed `secret` and stores the
    /// wrapped key alongside the opaque platform `handle` (returned later by
    /// [`Core::device_unlock_handle`]). `secret` itself is never persisted.
    ///
    /// Requires master password verification even though the vault is unlocked so an
    /// opportunistic local attacker with temporary access to an unlocked session cannot enroll
    /// a persistent unlock method.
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

    /// Disables device unlock and deletes stored unlock material.
    /// Returns [`Error::Locked`] if the vault is locked.
    pub fn disable_device_unlock(&self) -> Result<()> {
        if self.is_locked() {
            return Err(Error::Locked);
        }
        self.remove_device_unlock()
    }

    /// Removes stored device-unlock material regardless of lock state.
    fn remove_device_unlock(&self) -> Result<()> {
        self.state().device_unlock = None;
        self.announce_change();
        store::remove_device_unlock(&self.paths)
    }

    /// Returns the opaque platform handle saved when device unlock was enabled, or `None`.
    pub fn device_unlock_handle(&self) -> Option<Vec<u8>> {
        let state = self.state();
        state.account.as_ref()?;
        let handle = &state.device_unlock.as_ref()?.handle;
        data_encoding::BASE64.decode(handle.as_bytes()).ok()
    }

    /// Sets whether the hosting process can trigger biometric/device unlock prompts
    /// (see [`Core::ask_device_unlock`]). Desktop apps enable this; headless agents leave it off.
    pub fn set_asks_device(&self, asks: bool) {
        self.state().asks_device = asks;
    }

    /// Returns how many times external clients have requested device unlock.
    pub fn device_unlock_asked(&self) -> u64 {
        self.state().device_unlock_asked
    }

    /// Signals the hosting desktop app to trigger a device unlock prompt (e.g. Touch ID or
    /// Windows Hello) on behalf of an external client such as an AutoFill extension.
    ///
    /// Returns immediately without waiting for the prompt result. No-op if already unlocked.
    /// Returns [`Error::Unsupported`] if device unlock is not set up or no UI host is available.
    pub fn ask_device_unlock(&self) -> Result<Status> {
        {
            let mut state = self.state();
            if state.account.is_none() {
                return Err(Error::NotLoggedIn);
            }
            if state.unlocked.is_none() {
                if state.device_unlock.is_none() {
                    return Err(Error::Unsupported("device unlock is not set up".into()));
                }
                if !state.asks_device {
                    return Err(Error::Unsupported(
                        "no interactive UI is available to prompt for device unlock".into(),
                    ));
                }
                state.device_unlock_asked += 1;
            }
        }
        self.announce_change();
        Ok(self.status())
    }

    /// Declares whether the hosting app unlocks the vault where the person is when the browser
    /// extension asks for it (see [`Core::browser_unlock`]), instead of being opened for it. Off
    /// unless the app says so.
    pub fn set_unlocks_for_browser(&self, unlocks: bool) {
        self.state().unlocks_for_browser = unlocks;
    }

    /// Returns how many times the hosting app took the browser extension's request to unlock
    /// (see [`Core::browser_unlock`]).
    pub fn browser_unlock_asked(&self) -> u64 {
        self.state().browser_unlock_asked
    }

    /// Asks the hosting app to unlock the vault where the person is, for the browser extension
    /// whose popup offered to open NativeWarden.
    ///
    /// Returns `true` if the app takes the request: the vault is locked and the hosting app
    /// unlocks where asked (see [`Core::set_unlocks_for_browser`]). Otherwise returns `false`,
    /// and the caller opens the app instead, which is also where someone logs in or turns on the
    /// browser extension.
    ///
    /// The app shows its unlock prompt and nothing more: device unlock is never prompted for on
    /// this request, because any local process can make it, just as it can run `nw`.
    pub fn browser_unlock(&self) -> bool {
        {
            let mut state = self.state();
            if !state.unlocks_for_browser || state.account.is_none() || state.unlocked.is_some() {
                return false;
            }
            state.browser_unlock_asked += 1;
        }
        self.announce_change();
        true
    }

    /// Unlocks the vault using a hardware-backed `secret` produced by the device.
    ///
    /// If the unwrapped user key no longer decrypts the account's private key (e.g. after a key
    /// rotation), removes the stale device-unlock material and returns an error instructing the
    /// user to unlock with their master password.
    pub fn unlock_with_device(&self, secret: &[u8]) -> Result<Status> {
        let stale = {
            let mut state = self.state();
            let account = state.account.clone().ok_or(Error::NotLoggedIn)?;
            let kept = state
                .device_unlock
                .clone()
                .ok_or_else(|| Error::InvalidInput("device unlock is not set up".into()))?;
            let keys = KeyRing::unlock_with_device(
                secret,
                &device_binding(&account),
                &kept.wrapped_user_key,
            )?;
            // Confirm the recovered user key still matches the account's current private key.
            let still_fits = account
                .protected_private_key
                .as_deref()
                .is_none_or(|private_key| keys.add_private_key(private_key).is_ok());
            if still_fits {
                let settings_key = keys.local_key(SETTINGS_KEY)?;
                let unlocked = Unlocked::build(
                    keys,
                    state.vault.as_ref(),
                    account.protected_private_key.as_deref(),
                );
                state.unlocked = Some(unlocked);
                state.used();
                self.check_settings(&mut state, &settings_key);
                state.ssh.unlocked();
            }
            !still_fits
        };
        if stale {
            // Remove stale device-unlock material so the user isn't prompted with it again.
            self.remove_device_unlock()?;
            return Err(Error::InvalidInput(
                "the account's encryption keys have changed since device unlock was set up; \
                 unlock with your master password and set it up again"
                    .into(),
            ));
        }
        self.announce_change();
        Ok(self.status())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::{
        super::{VaultState, tests::account_on_disk},
        *,
    };
    use crate::{crypto::KdfParams, paths::Paths};

    #[tokio::test]
    async fn a_vault_is_unlocked_with_what_only_the_device_can_produce() {
        const CLASSIC: &str =
            include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let (secret, handle) = ([7_u8; 32], b"what the platform needs".as_slice());
        let invalid = |result: Result<Status>, what: &str| match result {
            Err(Error::InvalidInput(why)) => assert!(why.contains(what), "{why}"),
            Err(other) => panic!("rejected with unexpected error: {other}"),
            Ok(_) => panic!("expected error, but unlock succeeded"),
        };

        // Enabling device unlock requires an unlocked vault.
        let core = Core::open(paths.clone()).unwrap();
        assert!(!core.status().device_unlock);
        assert_eq!(core.device_unlock_handle(), None);
        assert!(matches!(
            core.enable_device_unlock(&secret, handle, &password).await,
            Err(Error::Locked)
        ));
        invalid(core.unlock_with_device(&secret), "not set up");
        core.unlock(&password).await.unwrap();
        let items = core.list().unwrap().len();
        assert!(items > 0);
        // Reject device secrets shorter than 32 bytes.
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
        // Stored file must not contain the raw secret or plaintext user key.
        let kept = std::fs::read(paths.device_unlock_file()).unwrap();
        assert!(!kept.windows(8).any(|window| window == &secret[..8]));
        let kept: Value = serde_json::from_slice(&kept).unwrap();
        assert!(kept["wrapped_user_key"].as_str().unwrap().starts_with("2."));
        assert_eq!(kept.as_object().unwrap().len(), 2);

        // Device unlock remains configured after locking.
        core.lock();
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(core.status().device_unlock);

        // External unlock requests fail when no UI host is registered.
        match core.ask_device_unlock() {
            Err(Error::Unsupported(why)) => assert!(why.contains("no interactive UI"), "{why}"),
            _ => panic!("expected Unsupported when no UI host is registered"),
        }
        assert_eq!(core.device_unlock_asked(), 0);
        // With a UI host registered, the request increments the counter while remaining locked.
        core.set_asks_device(true);
        let mut changes = core.subscribe();
        assert_eq!(core.ask_device_unlock().unwrap().state, VaultState::Locked);
        assert_eq!(core.device_unlock_asked(), 1);
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        invalid(core.unlock_with_device(&[8_u8; 32]), "no longer valid");
        invalid(core.unlock_with_device(&secret[..31]), "at least 32 bytes");
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(
            core.status().device_unlock,
            "failed attempt leaves device unlock configured"
        );
        let status = core.unlock_with_device(&secret).unwrap();
        // External unlock requests are a no-op once unlocked.
        assert_eq!(
            core.ask_device_unlock().unwrap().state,
            VaultState::Unlocked
        );
        assert_eq!(core.device_unlock_asked(), 1);
        assert_eq!(status.state, VaultState::Unlocked);
        assert_eq!(core.list().unwrap().len(), items);
        // Master password unlock still works.
        core.lock();
        core.unlock(&password).await.unwrap();

        // Device unlock persists across process restarts.
        drop(core);
        let core = Core::open(paths.clone()).unwrap();
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(core.status().device_unlock);
        assert_eq!(core.device_unlock_handle().as_deref(), Some(handle));
        core.unlock_with_device(&secret).unwrap();
        assert_eq!(core.list().unwrap().len(), items);

        // Disabling device unlock requires an unlocked vault.
        core.lock();
        assert!(matches!(core.disable_device_unlock(), Err(Error::Locked)));
        assert!(core.status().device_unlock);
        assert!(paths.device_unlock_file().exists());
        core.unlock_with_device(&secret).unwrap();

        // Disabling removes the stored file and prevents further device unlocks.
        core.disable_device_unlock().unwrap();
        assert!(!core.status().device_unlock);
        assert!(!paths.device_unlock_file().exists());
        core.lock();
        invalid(core.unlock_with_device(&secret), "not set up");

        // Logging out removes device-unlock material as well.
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
            include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        const OTHER: &str =
            include_str!("../../tests/vectors/bitwarden/users/v1-argon2id-password.json");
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

        // Simulate an account key rotation by substituting another account's encrypted private key.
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
            _ => panic!("stale user key should not unlock the vault"),
        }
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(
            !core.status().device_unlock,
            "stale device unlock is removed automatically"
        );
        assert!(!paths.device_unlock_file().exists());

        // Device-unlock material is bound to `(server, email)` and fails for any other account.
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
            Err(Error::InvalidInput(why)) => assert!(why.contains("no longer valid"), "{why}"),
            _ => panic!("device unlock material from another account should not succeed"),
        }
    }

    #[tokio::test]
    async fn the_browser_is_answered_with_an_unlock_only_by_an_app_that_unlocks_where_asked() {
        const CLASSIC: &str =
            include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());

        // Logged out: the app is opened so the person can log in.
        let core = Core::open(paths.clone()).unwrap();
        core.set_unlocks_for_browser(true);
        assert!(!core.browser_unlock());
        assert_eq!(core.browser_unlock_asked(), 0);

        let password = account_on_disk(CLASSIC, &paths);
        let core = Core::open(paths.clone()).unwrap();
        assert_eq!(core.status().state, VaultState::Locked);
        // An app that has not said it unlocks where asked, or no app at all, is opened instead.
        assert!(!core.browser_unlock());
        assert_eq!(core.browser_unlock_asked(), 0);

        core.set_unlocks_for_browser(true);
        let mut changes = core.subscribe();
        assert!(core.browser_unlock());
        assert_eq!(core.browser_unlock_asked(), 1);
        assert!(changes.has_changed().unwrap());
        // Asking again is a new request, so the app shows its prompt again where the person is.
        assert!(core.browser_unlock());
        assert_eq!(core.browser_unlock_asked(), 2);

        // Once unlocked, there is nothing to unlock: the app is opened, as for turning the
        // extension on.
        core.unlock(&password).await.unwrap();
        changes.mark_unchanged();
        assert!(!core.browser_unlock());
        assert_eq!(core.browser_unlock_asked(), 2);
        assert!(!changes.has_changed().unwrap());
    }

    #[tokio::test]
    async fn the_password_is_checked_against_the_key_the_vault_is_open_with() {
        const CLASSIC: &str =
            include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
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

        // Even if a malicious server replaces `protected_user_key` with a key wrapped under an
        // attacker-chosen password, `verify_password` must reject it because it does not match
        // the unlocked vault's user key.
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
}
