//! Locking the vault: when it is asked for, when the machine is left, and when the vault has
//! gone unused for too long.

use std::time::{Duration, Instant, SystemTime};

use super::{Core, State, ssh};

/// When the vault was last used, by two clocks.
///
/// The one that only ever goes forward stops while the machine sleeps, on macOS and on Linux:
/// by it alone, a vault left open when a lid was closed would still be open, with nearly all
/// of its time left, whenever the lid is opened again. The clock on the wall goes on through
/// sleep, but can be set, forward or back. So the vault has gone unused for the longer of
/// what the two say: setting the clock back buys no time, and setting it forward only locks
/// the vault early.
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

    /// How long ago that was.
    fn idle(&self) -> Duration {
        let on_the_wall = self.wall.elapsed().unwrap_or(Duration::ZERO);
        self.awake.elapsed().max(on_the_wall)
    }
}

impl Core {
    /// Forgets the keys. The account stays logged in.
    pub fn lock(&self) {
        let mut state = self.state();
        self.forget_keys(&mut state);
        drop(state);
        self.announce_change();
    }

    /// Notes that the machine has been left: it is going to sleep, its screen was locked, or
    /// the person's session was switched away from. Whoever hosts the core and can tell says
    /// so here. An open vault is locked, unless the settings say to leave it: from here on
    /// what stands in front of it would be the machine's own lock and nothing else. Returns
    /// whether it locked.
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

    /// Locks the vault that `state` is the state of. The SSH agent goes on listing the keys
    /// the vault had, so they are looked up a last time; what it was allowed to do without
    /// asking, it is allowed no longer.
    pub(super) fn forget_keys(&self, state: &mut State) {
        if state.unlocked.is_some() && self.settings().ssh_agent {
            ssh::refresh_identities(state);
        }
        state.ssh.locking();
        state.unlocked = None;
        // What nobody came for is not kept past the vault being open.
        state.code_offered = None;
        state.code_given = None;
    }

    /// Notes that the person is actively using the vault, which postpones the automatic lock.
    pub fn note_use(&self) {
        self.state().used();
    }

    /// How long until the vault locks itself, if it is unlocked and set to lock.
    pub fn locks_in(&self) -> Option<Duration> {
        self.locks_in_with(&self.state_as_it_is())
    }

    /// Locks the vault if it has gone unused for longer than the lock timeout. Returns whether
    /// it did. The host calls this from a timer; the decision is the core's.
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

        // As after a night asleep: the vault's time is long up, and the timer that would
        // have locked it has not had its turn yet.
        let mut changes = core.subscribe();
        changes.mark_unchanged();
        core.state_as_it_is().last_used.wall -= Duration::from_secs(2 * 3_600);
        assert_eq!(core.locks_in(), Some(Duration::ZERO));

        // The first thing to ask for anything finds the vault locked, and its asking is
        // not use of the vault: nothing it does opens it again.
        assert!(matches!(core.list(), Err(crate::Error::Locked)));
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(
            changes.has_changed().unwrap(),
            "and whoever watches is told"
        );
        core.note_use();
        assert!(matches!(core.list(), Err(crate::Error::Locked)));
        assert_eq!(core.locks_in(), None);
        // The timer, when it comes round, has nothing left to do.
        assert!(!core.lock_if_idle());

        // Opened again, it is open for its whole time again.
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

        // Just used, it has its hour.
        assert!(core.locks_in().unwrap() > nearly_an_hour);
        assert!(!core.lock_if_idle());

        // The machine sleeps for two hours. The clock that only goes forward stood still for
        // all of it, and the one on the wall did not: that is what moving it back stands for.
        core.state().last_used.wall -= 2 * hour;
        assert_eq!(core.locks_in(), Some(Duration::ZERO));
        assert!(core.lock_if_idle());
        assert_eq!(core.status().state, VaultState::Locked);

        // The clock on the wall set back, to before the vault was last used, buys no time:
        // then the other clock is the one that counts.
        core.unlock(&password).await.unwrap();
        core.state().last_used.wall += 2 * hour;
        let left = core.locks_in().unwrap();
        assert!(left > nearly_an_hour && left <= hour, "{left:?}");

        // Whoever hosts the core says when the machine is left, and the vault locks at once.
        let mut changes = core.subscribe();
        changes.mark_unchanged();
        assert!(core.note_away());
        assert_eq!(core.status().state, VaultState::Locked);
        assert!(changes.has_changed().unwrap());
        // A vault that is already locked has nothing to lock, and nothing is announced.
        changes.mark_unchanged();
        assert!(!core.note_away());
        assert!(!changes.has_changed().unwrap());

        // It is a setting, on unless it is turned off.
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
