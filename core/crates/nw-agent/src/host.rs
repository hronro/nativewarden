//! Starting the core inside a graphical app.
//!
//! Every graphical shell starts the same way: it opens the profile, starts the background
//! runtime, puts the presentation layer on top, and either hosts the local agent or only keeps
//! house. The C library and the Linux app both start here, so that neither repeats the rules for
//! taking over from a standalone agent.

use std::{path::Path, sync::Arc, time::Duration};

use nw_core::{App, Core, Paths, keep_house};
use tokio::runtime::{Handle, Runtime};

use crate::{
    ServeError, default_paths, is_sandboxed, keep_memory_out_of_core_files, serve, stop_serving,
    system_proxy,
};

/// The core as a graphical shell runs it: the presentation layer, the core behind it, and the
/// background runtime they work on.
///
/// Dropping it stops the background work without waiting for it, so it can be dropped on the UI
/// thread.
pub struct ShellHost {
    app: Arc<App>,
    core: Arc<Core>,
    /// Taken when dropped, to shut it down without blocking.
    runtime: Option<Runtime>,
}

impl ShellHost {
    /// Opens the profile in `data_dir`, or the default one when `None`, and starts the core
    /// for a graphical shell.
    ///
    /// With `host_agent`, this process also serves the `nw` CLI, the browser extension, and
    /// the SSH agent, taking over from a standalone agent that serves the profile; without it,
    /// only the periodic housekeeping runs. `on_change` is called, from any thread, whenever
    /// the view changes (see [`App::new`]).
    ///
    /// Fails with a message for the person when the profile cannot be opened or the runtime
    /// cannot start.
    pub fn start(
        data_dir: Option<&Path>,
        host_agent: bool,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let paths = match data_dir {
            Some(dir) => Paths::in_dir(dir),
            None => default_paths().map_err(|error| error.to_string())?,
        };
        // Keep decrypted vault keys out of core dumps if the process crashes.
        keep_memory_out_of_core_files();
        let core = Arc::new(Core::open(paths).map_err(|error| error.to_string())?);
        // A Mac App Store build runs sandboxed and can only open files picked in the app.
        core.set_sandboxed(is_sandboxed());
        core.set_system_proxy(system_proxy);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nativewarden")
            .enable_all()
            .build()
            .map_err(|error| format!("failed to start background runtime: {error}"))?;
        let app = App::new(core.clone(), runtime.handle().clone(), on_change);
        if host_agent {
            runtime.spawn(serve_in_app(core.clone()));
        } else {
            runtime.spawn(keep_house(core.clone()));
        }
        Ok(Self {
            app,
            core,
            runtime: Some(runtime),
        })
    }

    /// The presentation layer: everything a shell shows and every command it sends.
    pub fn app(&self) -> &Arc<App> {
        &self.app
    }

    /// The core behind [`ShellHost::app`], for what is served beside the app, such as AutoFill
    /// requests. A shell's own screens go through the app, which is where master password
    /// reprompt and confirmations are enforced.
    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// The background runtime, to run more work beside the app.
    pub fn runtime(&self) -> &Handle {
        self.runtime
            .as_ref()
            .expect("the runtime is only taken when dropped")
            .handle()
    }

    /// Declares whether this build of the app may type into other apps (see
    /// [`Core::set_types_into_apps`]). It may unless told otherwise.
    pub fn set_types_into_apps(&self, types: bool) {
        self.core.set_types_into_apps(types);
    }

    /// Declares whether this app unlocks the vault where the person is when the browser
    /// extension asks it to (see [`Core::set_unlocks_for_browser`]). It does not unless told
    /// otherwise.
    pub fn set_unlocks_for_browser(&self, unlocks: bool) {
        self.core.set_unlocks_for_browser(unlocks);
    }
}

impl Drop for ShellHost {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // Shut down in the background: dropping the runtime blocks on its worker threads,
            // and this may run on the UI thread.
            runtime.shutdown_background();
        }
    }
}

/// Hosts the local CLI agent in this process and runs periodic housekeeping.
///
/// If a standalone background agent is already serving this profile, it is asked to stop so only
/// one process holds the unlocked vault. Another GUI app instance is never forcibly stopped; if
/// one is already serving, this instance logs an error and continues without hosting the agent.
async fn serve_in_app(core: Arc<Core>) {
    // Wait briefly for an existing standalone agent to release the profile socket.
    for _ in 0..50 {
        match serve(core.clone()).await {
            Err(ServeError::AlreadyRunning) => {
                let paths = core.paths().clone();
                let stopped = tokio::task::spawn_blocking(move || {
                    stop_serving(&paths, |agent| !agent.in_app)
                })
                .await;
                if let Ok(Err(error)) = stopped {
                    eprintln!("failed to host CLI agent: {error}");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => {
                eprintln!("failed to host CLI agent: {error}");
                break;
            }
            // Stopped via `nw agent stop`; keep the app running without hosting the agent.
            Ok(()) => break,
        }
    }
    keep_house(core).await;
}
