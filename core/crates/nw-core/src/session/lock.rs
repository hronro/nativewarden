//! Vault locking: manual lock, lock on sleep/screen-lock, and idle auto-lock.

use std::time::{Duration, Instant, SystemTime};

use super::{Core, State, ssh};

/// Tracks last vault activity using both a monotonic clock and wall-clock time.
///
/// On macOS and Linux, `Instant` pauses while the machine sleeps, so a vault left open across
/// sleep would still have most of its timeout remaining on wake. `SystemTime` advances through
/// sleep, while `Instant` cannot be rolled back by setting the system clock. Taking the max of
/// both elapsed durations handles sleep without allowing clock rollback to extend the timeout.
#[derive(Clone, Copy)]
pub(super) struct LastUse {
    awake: Instant,
    wall: SystemTime,
}

impl LastUse {
    pub(super) fn now() -> Self {
        Self {
            awake: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// Returns how long the vault has been idle.
    fn idle(&self) -> Duration {
        let on_the_wall = self.wall.elapsed().unwrap_or(Duration::ZERO);
        self.awake.elapsed().max(on_the_wall)
    }
}

impl Core {
    /// Clears decryption keys from memory while keeping the account logged in.
    pub fn lock(&self) {
        let mut state = self.state();
        self.forget_keys(&mut state);
        drop(state);
        self.announce_change();
    }

    /// Called by the host when the system sleeps, locks its screen, or switches users.
    /// Locks an unlocked vault when `lock_when_away` is enabled. Returns `true` if the vault
    /// was locked.
    pub fn note_away(&self) -> bool {
        if !self.settings().lock_when_away {
            return false;
        }
        let mut state = self.state();
        if state.unlocked.is_none() {
            return false;
        }
        self.forget_keys(&mut state);
        drop(state);
        self.announce_change();
        true
    }

    /// Clears in-memory keys and transient unlocked state. Refreshes cached SSH public keys
    /// beforehand so the agent can keep listing them while locked, and clears per-session SSH
    /// approvals.
    pub(super) fn forget_keys(&self, state: &mut State) {
        if state.unlocked.is_some() && self.settings().ssh_agent {
            ssh::refresh_identities(state);
        }
        state.ssh.locking();
        state.unlocked = None;
        // Clear pending TOTP code and browser save offers on lock.
        state.code_offered = None;
        state.code_given = None;
        state.typed.clear();
        state.save_offered = None;
    }

    /// Records active user interaction with the vault, resetting the idle auto-lock timer.
    pub fn note_use(&self) {
        self.state().used();
    }

    /// Returns the time remaining until idle auto-lock, or `None` if locked or disabled.
    pub fn locks_in(&self) -> Option<Duration> {
        self.locks_in_with(&self.state_as_it_is())
    }

    /// Locks the vault if the idle timeout has elapsed and returns whether it locked.
    /// Called periodically by the host's housekeeping timer; the core owns the policy.
    pub fn lock_if_idle(&self) -> bool {
        let mut state = self.state_as_it_is();
        if self.locks_in_with(&state) == Some(Duration::ZERO) {
            self.forget_keys(&mut state);
            drop(state);
            self.announce_change();
            return true;
        }
        false
    }

    pub(super) fn locks_in_with(&self, state: &State) -> Option<Duration> {
        state.unlocked.as_ref()?;
        let timeout = match self.settings().lock_timeout_secs {
            0 => return None,
            seconds => Duration::from_secs(seconds),
        };
        Some(timeout.saturating_sub(state.last_used.idle()))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{VaultState, tests::account_on_disk},
        *,
    };
    use crate::{paths::Paths, store::Settings};

    #[tokio::test]
    async fn a_vault_that_has_outstayed_its_time_is_locked_for_whoever_comes_to_it() {
        const CLASSIC: &str =
            include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let core = Core::open(paths).unwrap();
        core.unlock(&password).await.unwrap();
        assert!(!core.list().unwrap().is_empty());

        // Simulate waking after the timeout expired before the background timer ran.
        let mut changes = core.subscribe();
        changes.mark_unchanged();
        core.state_as_it_is().last_used.wall -= Duration::from_secs(2 * 3_600);
        assert_eq!(core.locks_in(), Some(Duration::ZERO));

        // The very first access locks the vault and returns Error::Locked without extending use.
        assert!(matches!(core.list(), Err(crate::Error::Locked)));
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(
            changes.has_changed().unwrap(),
            "subscribers are notified of the lock"
        );
        core.note_use();
        assert!(matches!(core.list(), Err(crate::Error::Locked)));
        assert_eq!(core.locks_in(), None);
        // Subsequent timer check sees the vault is already locked.
        assert!(!core.lock_if_idle());

        // Re-unlocking resets the full timeout window.
        core.unlock(&password).await.unwrap();
        assert!(core.list().is_ok());
        assert!(core.locks_in().unwrap() > Duration::from_secs(3_500));
    }

    #[tokio::test]
    async fn an_open_vault_does_not_outlast_a_sleep_or_a_locked_screen() {
        const CLASSIC: &str =
            include_str!("../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");
        let directory = tempfile::tempdir().unwrap();
        let paths = Paths::in_dir(directory.path());
        let password = account_on_disk(CLASSIC, &paths);
        let core = Core::open(paths.clone()).unwrap();
        core.unlock(&password).await.unwrap();
        let hour = Duration::from_secs(3_600);
        let nearly_an_hour = Duration::from_secs(3_500);

        // Freshly unlocked vault has its full one-hour timeout.
        assert!(core.locks_in().unwrap() > nearly_an_hour);
        assert!(!core.lock_if_idle());

        // Simulate 2 hours of sleep: monotonic clock paused while wall clock advanced.
        core.state().last_used.wall -= 2 * hour;
        assert_eq!(core.locks_in(), Some(Duration::ZERO));
        assert!(core.lock_if_idle());
        assert_eq!(core.status().state, VaultState::Locked);

        // Rolling the wall clock backward cannot extend the timeout (monotonic clock still applies).
        core.unlock(&password).await.unwrap();
        core.state().last_used.wall += 2 * hour;
        let left = core.locks_in().unwrap();
        assert!(left > nearly_an_hour && left <= hour, "{left:?}");

        // System away notifications (sleep/screen lock) lock the vault immediately.
        let mut changes = core.subscribe();
        changes.mark_unchanged();
        assert!(core.note_away());
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(changes.has_changed().unwrap());
        // Calling note_away while already locked is a no-op.
        changes.mark_unchanged();
        assert!(!core.note_away());
        assert!(!changes.has_changed().unwrap());

        // `lock_when_away` defaults to enabled and can be disabled in settings.
        assert!(Settings::default().lock_when_away);
        core.unlock(&password).await.unwrap();
        core.set_settings(Settings {
            lock_when_away: false,
            ..core.settings()
        })
        .unwrap();
        assert!(!core.note_away());
        assert_eq!(core.status().state, VaultState::Unlocked);
    }
}
