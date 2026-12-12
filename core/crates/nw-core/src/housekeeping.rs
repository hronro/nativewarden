//! Periodic background tasks for the core (idle auto-lock, scheduled sync, and push updates).

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;

use crate::session::Core;

/// Maximum sleep interval between checks. State changes wake the loop immediately; this cap
/// only bounds drift after system sleep.
const MAX_TICK: Duration = Duration::from_secs(60);

/// Backoff duration after a failed background sync so being offline does not hammer the server.
const SYNC_RETRY: Duration = Duration::from_secs(5 * 60);

/// Runs background maintenance for `core`: idle auto-lock, periodic vault sync, and live push
/// notifications. Runs until the future is dropped.
///
/// Each host (the local agent or a desktop app) spawns one instance of this loop. Policy lives
/// in `Core`; this task only drives the timers.
pub async fn keep_house(core: Arc<Core>) {
    // Run the server push listener alongside the housekeeping loop and abort it on drop.
    struct Listening(tokio::task::JoinHandle<()>);
    impl Drop for Listening {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _listening = Listening(tokio::spawn(crate::push::follow(core.clone())));

    let mut changes = core.subscribe();
    let syncing = Arc::new(AtomicBool::new(false));
    // Set only after a failed sync; successful syncs follow the normal sync interval.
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
                // Sync already in progress; completion notifies the watch channel.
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
