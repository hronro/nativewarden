//! The core's periodic duties: the things that should happen without anyone asking.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;

use crate::session::Core;

/// The longest to sleep before looking again. Everything that matters wakes the loop sooner;
/// this only bounds how wrong a sleeping machine's clock can make it.
const MAX_TICK: Duration = Duration::from_secs(60);

/// How long to wait before trying again after a background sync failed, so that being offline
/// does not turn into a request to the server every minute.
const SYNC_RETRY: Duration = Duration::from_secs(5 * 60);

/// Locks the vault when it has gone unused for longer than the lock timeout, and refreshes the
/// local copy when it has gone stale. Runs until the future is dropped.
///
/// Whatever hosts a core runs exactly one of these for it: the agent does, and so does a
/// graphical shell. The decisions are the core's; this only gives them a clock.
pub async fn keep_house(core: Arc<Core>) {
    // Whoever keeps house also listens for the server saying that something changed
    // elsewhere, for as long as the house is kept.
    struct Listening(tokio::task::JoinHandle<()>);
    impl Drop for Listening {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _listening = Listening(tokio::spawn(crate::push::follow(core.clone())));

    let mut changes = core.subscribe();
    let syncing = Arc::new(AtomicBool::new(false));
    // Set only when a sync fails. A sync that succeeds is followed by the next one on schedule.
    let retry_at = Arc::new(Mutex::new(Instant::now()));

    loop {
        core.lock_if_idle();

        let mut sync_wait = core.sync_due_in();
        if sync_wait == Some(Duration::ZERO) {
            let now = Instant::now();
            let retry_at_now = *retry_at
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if syncing.load(Ordering::SeqCst) {
                // One is under way. If it succeeds, the change it announces wakes this loop.
                sync_wait = None;
            } else if now < retry_at_now {
                sync_wait = Some(retry_at_now - now);
            } else {
                syncing.store(true, Ordering::SeqCst);
                sync_wait = None;
                let core = core.clone();
                let syncing = syncing.clone();
                let retry_at = retry_at.clone();
                tokio::spawn(async move {
                    if let Err(error) = core.sync_if_due().await {
                        eprintln!("background sync failed: {error}");
                        *retry_at
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                            Instant::now() + SYNC_RETRY;
                    }
                    syncing.store(false, Ordering::SeqCst);
                });
            }
        }

        let tick = [core.locks_in(), sync_wait]
            .into_iter()
            .flatten()
            .fold(MAX_TICK, Duration::min)
            .max(Duration::from_secs(1));
        tokio::select! {
            _ = tokio::time::sleep(tick) => {}
            changed = changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}
