//! Unlocking the vault: with the master password, or with what only the device can produce.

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

    /// Checks that `password` is the account's master password, without changing anything.
    /// For an item that asks for it again before its secrets are shown. It takes as long as
    /// unlocking does, for the same reason.
    pub async fn verify_password(&self, password: &str) -> Result<()> {
        let account = self.account()?;
        self.state().unlocked()?;
        let master_key = derive(password, account.email.clone(), account.kdf).await?;
        let opened = KeyRing::unlock(&master_key, &account.protected_user_key)?;
        // The key that is kept under the password comes from the server, which sends it
        // again with every sync, and a server can wrap any key under any password. So it is
        // not enough that the password opens something: it has to open the key the vault is
        // open with.
        if self.state().unlocked()?.keys.has_user_key_of(&opened) {
            Ok(())
        } else {
            Err(Error::WrongPassword)
        }
    }

    // -----------------------------------------------------------------------------------------
    // Unlocking with the device
    // -----------------------------------------------------------------------------------------

    /// Sets the vault up to be unlocked with this device instead of the master password.
    ///
    /// `secret` is something only the device can produce, and only once its owner has
    /// proved to be there: on a Mac, what a key in the Secure Enclave agrees on after Touch
    /// ID. The user key is wrapped under a key made from it and kept on disk; the secret
    /// itself is not kept anywhere. `handle` is whatever the platform needs in order to
    /// have the same secret made again, which is kept as it is and handed back by
    /// [`Core::device_unlock_handle`]. The vault has to be unlocked, since it is the user
    /// key that is being put away.
    ///
    /// What is kept is useless without the device and its owner. It is removed when the
    /// account is logged out, and when it turns out no longer to open the vault.
    ///
    /// It takes the master password, although the vault is open. This decides who can open
    /// the vault from now on, and an open vault is not proof of who is sitting at it:
    /// someone who came upon one, and knows enough to add a fingerprint of their own to the
    /// machine, would otherwise make themselves a way in that outlasts the moment.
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

    /// Stops the vault from being unlocked with this device, and removes what was kept
    /// for it. Not while the vault is locked, which is [`Error::Locked`]: how the vault is
    /// opened is changed by whoever has opened it, like every other setting.
    pub fn disable_device_unlock(&self) -> Result<()> {
        if self.is_locked() {
            return Err(Error::Locked);
        }
        self.remove_device_unlock()
    }

    /// Removes what was kept for unlocking with this device, whatever state the vault is in.
    fn remove_device_unlock(&self) -> Result<()> {
        self.state().device_unlock = None;
        self.announce_change();
        store::remove_device_unlock(&self.paths)
    }

    /// What the platform gave to be kept when unlocking with this device was set up, or
    /// `None` if it is not set up.
    pub fn device_unlock_handle(&self) -> Option<Vec<u8>> {
        let state = self.state();
        state.account.as_ref()?;
        let handle = &state.device_unlock.as_ref()?.handle;
        data_encoding::BASE64.decode(handle.as_bytes()).ok()
    }

    /// Says whether whoever holds this core can have the device prove that its owner is
    /// there, and so unlock the vault when that is asked for: see
    /// [`Core::ask_device_unlock`]. An app can. The command line's agent has no face to do
    /// it with, and says nothing, which is no.
    pub fn set_asks_device(&self, asks: bool) {
        self.state().asks_device = asks;
    }

    /// How often it was asked that the vault be unlocked with the device. A shell that can
    /// do that watches this go up.
    pub fn device_unlock_asked(&self) -> u64 {
        self.state().device_unlock_asked
    }

    /// Asks whoever holds the vault to unlock it with the device: with a fingerprint, for
    /// one. This is for something that has no way of doing that itself and no business
    /// holding what the device gives: whatever fills logins in, which is a client of the
    /// app that holds the vault.
    ///
    /// The asking is all this does, and it returns at once. Whether anything came of it is
    /// seen in the state: the owner may not be there, or may say no. A vault that is open
    /// already is not asked about. Where unlocking with the device is not set up, or
    /// nobody here could do it, that is said: [`Error::Unsupported`].
    pub fn ask_device_unlock(&self) -> Result<Status> {
        {
            let mut state = self.state();
            if state.account.is_none() {
                return Err(Error::NotLoggedIn);
            }
            if state.unlocked.is_none() {
                if state.device_unlock.is_none() {
                    return Err(Error::Unsupported(
                        "unlocking with this device has not been set up".into(),
                    ));
                }
                if !state.asks_device {
                    return Err(Error::Unsupported(
                        "nothing here can ask the device to unlock the vault".into(),
                    ));
                }
                state.device_unlock_asked += 1;
            }
        }
        self.announce_change();
        Ok(self.status())
    }

    /// Unlocks the vault with the secret the device has produced again.
    ///
    /// A secret that is not the one the user key was kept under opens nothing. If the key
    /// that comes out is no longer the account's, because the account's keys were changed
    /// from somewhere else, what was kept is removed and the master password is the way in.
    pub fn unlock_with_device(&self, secret: &[u8]) -> Result<Status> {
        let stale = {
            let mut state = self.state();
            let account = state.account.clone().ok_or(Error::NotLoggedIn)?;
            let kept = state.device_unlock.clone().ok_or_else(|| {
                Error::InvalidInput("unlocking with this device has not been set up".into())
            })?;
            let keys = KeyRing::unlock_with_device(
                secret,
                &device_binding(&account),
                &kept.wrapped_user_key,
            )?;
            // The key that was kept is the account's key only if it still opens what the
            // account's key opens.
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
            // What was kept opens nothing any more, and is removed by the core itself.
            self.remove_device_unlock()?;
            return Err(Error::InvalidInput(
                "the account's keys have changed since this device was set up to unlock it; \
                 unlock with the master password and set it up again"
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
            Err(other) => panic!("refused for another reason: {other}"),
            Ok(_) => panic!("it opened"),
        };

        // It is set up with the vault open, since it is the user key that is put away.
        let core = Core::open(paths.clone()).unwrap();
        assert!(!core.status().device_unlock);
        assert_eq!(core.device_unlock_handle(), None);
        assert!(matches!(
            core.enable_device_unlock(&secret, handle, &password).await,
            Err(Error::Locked)
        ));
        invalid(core.unlock_with_device(&secret), "has not been set up");
        core.unlock(&password).await.unwrap();
        let items = core.list().unwrap().len();
        assert!(items > 0);
        // A secret shorter than the key it stands in for is no secret.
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
        // What is kept holds neither the secret nor the user key as it is.
        let kept = std::fs::read(paths.device_unlock_file()).unwrap();
        assert!(!kept.windows(8).any(|window| window == &secret[..8]));
        let kept: Value = serde_json::from_slice(&kept).unwrap();
        assert!(kept["wrapped_user_key"].as_str().unwrap().starts_with("2."));
        assert_eq!(kept.as_object().unwrap().len(), 2);

        // Locked, it stays set up. Another secret opens nothing; the right one, the vault.
        core.lock();
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(core.status().device_unlock);

        // Something that cannot do it itself asks for the vault to be unlocked this way.
        // With nobody here who could, that is said, and nothing is asked of anybody.
        match core.ask_device_unlock() {
            Err(Error::Unsupported(why)) => assert!(why.contains("nothing here can ask"), "{why}"),
            _ => panic!("it was asked of nobody"),
        }
        assert_eq!(core.device_unlock_asked(), 0);
        // With a shell that can, the asking is counted, for the shell to see, and the
        // vault is as locked as before: opening it is the shell's to do.
        core.set_asks_device(true);
        let mut changes = core.subscribe();
        assert_eq!(core.ask_device_unlock().unwrap().state, VaultState::Locked);
        assert_eq!(core.device_unlock_asked(), 1);
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        invalid(
            core.unlock_with_device(&[8_u8; 32]),
            "no longer opens the vault",
        );
        invalid(core.unlock_with_device(&secret[..31]), "at least 32 bytes");
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(core.status().device_unlock, "a wrong secret costs nothing");
        let status = core.unlock_with_device(&secret).unwrap();
        // An open vault is not asked about, whoever asks.
        assert_eq!(
            core.ask_device_unlock().unwrap().state,
            VaultState::Unlocked
        );
        assert_eq!(core.device_unlock_asked(), 1);
        assert_eq!(status.state, VaultState::Unlocked);
        assert_eq!(core.list().unwrap().len(), items);
        // The master password works as before.
        core.lock();
        core.unlock(&password).await.unwrap();

        // The program started again: it is still set up, and the device still opens it.
        drop(core);
        let core = Core::open(paths.clone()).unwrap();
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(core.status().device_unlock);
        assert_eq!(core.device_unlock_handle().as_deref(), Some(handle));
        core.unlock_with_device(&secret).unwrap();
        assert_eq!(core.list().unwrap().len(), items);

        // Whoever finds the vault locked does not switch it off: how the vault is opened
        // is changed by whoever has opened it.
        core.lock();
        assert!(matches!(core.disable_device_unlock(), Err(Error::Locked)));
        assert!(core.status().device_unlock);
        assert!(paths.device_unlock_file().exists());
        core.unlock_with_device(&secret).unwrap();

        // Switched off, what was kept is gone, and the secret opens nothing.
        core.disable_device_unlock().unwrap();
        assert!(!core.status().device_unlock);
        assert!(!paths.device_unlock_file().exists());
        core.lock();
        invalid(core.unlock_with_device(&secret), "has not been set up");

        // Logging out takes it along.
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

        // The account's keys were changed from somewhere else: what the server now has is
        // under another user key. Here, another account's private key stands for that.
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
            _ => panic!("a key that is no longer the account's opened the vault"),
        }
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(!core.status().device_unlock, "and it is not tried again");
        assert!(!paths.device_unlock_file().exists());

        // What was kept for one account does not open another's, even with its secret:
        // logging in as someone else starts from nothing.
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
            Err(Error::InvalidInput(why)) => assert!(why.contains("no longer opens"), "{why}"),
            _ => panic!("what was kept for one account opened as another"),
        }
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

        // The key that is kept under the password is the server's to send, and a server can
        // wrap a key of its own under a password of its choosing. That password opens
        // something, and is still not the password of the vault that is open.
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
