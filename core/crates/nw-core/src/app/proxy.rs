//! The choice of proxy, as a settings screen shows and changes it.
//!
//! No proxy and the system's are in use as soon as they are chosen. A proxy entered by hand is
//! in use once it is saved, which checks all of it together: it would make no sense half typed.

use super::{App, Problem};
use crate::{
    error::Result,
    proxy::{ProxyInput, ProxyKind, ProxyMode},
};

/// What a form for choosing the proxy shows. Read it again whenever
/// [`View::settings_revision`](super::View::settings_revision) changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyForm {
    /// The choice to show as made. The fields below are for [`ProxyMode::Manual`] only.
    pub mode: ProxyMode,
    /// Whether connections follow `mode`. They do not yet while a first proxy is being entered,
    /// until [`App::save_proxy`].
    pub in_use: bool,
    /// How to speak to the proxy.
    pub kind: ProxyKind,
    /// The proxy's host name or IP address.
    pub host: String,
    /// The proxy's port.
    pub port: String,
    /// The user name the proxy asks for.
    pub username: String,
    /// Whether a password is saved. It is never shown: a form says that there is one, and an
    /// empty password field leaves it as it is.
    pub has_password: bool,
    /// Incremented whenever the fields are to be filled in anew, with the password field left
    /// empty. It stays when what was typed is refused, so that it can be corrected.
    pub revision: u64,
}

impl App {
    /// Returns what a form for choosing the proxy shows.
    pub fn proxy(&self) -> ProxyForm {
        let choice = self.core.proxy_choice();
        let (wanted, revision) = {
            let ui = self.ui();
            (ui.proxy_wanted, ui.proxy_revision)
        };
        let manual = choice.manual.as_ref();
        ProxyForm {
            mode: if wanted {
                ProxyMode::Manual
            } else {
                choice.mode
            },
            in_use: !wanted,
            kind: manual.map(|proxy| proxy.kind).unwrap_or_default(),
            host: manual.map(|proxy| proxy.host.clone()).unwrap_or_default(),
            port: manual
                .map(|proxy| proxy.port.to_string())
                .unwrap_or_default(),
            username: manual
                .map(|proxy| proxy.username.clone())
                .unwrap_or_default(),
            has_password: manual.is_some_and(|proxy| !proxy.password.is_empty()),
            revision,
        }
    }

    /// Chooses which proxy to connect through. Choosing [`ProxyMode::Manual`] goes back to the
    /// proxy last entered, or if there is none only shows the form for one.
    ///
    /// Available while [`Command::ChangeProxy`](super::Command::ChangeProxy) is. If the choice
    /// is refused or cannot be kept, the error is recorded in [`Problem`].
    pub fn choose_proxy(&self, mode: ProxyMode) {
        let enters_first = mode == ProxyMode::Manual
            && self.core.proxy_choice().manual.is_none()
            && !self.core.is_locked();
        let result = if enters_first {
            Ok(())
        } else {
            self.core.set_proxy_mode(mode)
        };
        self.proxy_chosen(enters_first, result);
    }

    /// Saves a proxy entered by hand and connects through it from now on. On failure, such as
    /// for an invalid port, records the error in [`Problem`] and leaves the choice as it was.
    pub fn save_proxy(&self, input: ProxyInput<'_>) {
        let result = self.core.set_manual_proxy(input);
        let still_entering = result.is_err() && self.ui().proxy_wanted;
        self.proxy_chosen(still_entering, result);
    }

    fn proxy_chosen(&self, enters_first: bool, result: Result<()>) {
        {
            let mut ui = self.ui();
            ui.proxy_wanted = enters_first;
            // Always bump the revision so that a form shows the choice again if it was refused.
            ui.settings_revision += 1;
            if result.is_ok() {
                ui.proxy_revision += 1;
            }
            ui.problem = result.as_ref().err().map(Problem::from);
        }
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::runtime::Handle;

    use super::*;
    use crate::{Core, ErrorCode, Paths};

    const TYPED: ProxyInput<'_> = ProxyInput {
        kind: ProxyKind::Socks5,
        host: "proxy.example",
        port: "1080",
        username: "alice",
        password: "s3cret",
    };

    #[tokio::test]
    async fn a_proxy_can_be_chosen_before_logging_in() {
        let directory = tempfile::tempdir().unwrap();
        let open = || {
            let core = Core::open(Paths::in_dir(directory.path())).unwrap();
            App::new(Arc::new(core), Handle::current(), || {})
        };
        let app = open();
        let problem = || app.view().problem.clone().map(|problem| problem.code);

        // The system's, until something else is chosen.
        let form = app.proxy();
        assert_eq!((form.mode, form.in_use), (ProxyMode::System, true));
        assert_eq!((form.host.as_str(), form.port.as_str()), ("", ""));

        // With no proxy entered yet, choosing to enter one changes nothing but the form.
        let revision = app.view().settings_revision;
        app.choose_proxy(ProxyMode::Manual);
        assert!(app.view().settings_revision > revision);
        let form = app.proxy();
        assert_eq!((form.mode, form.in_use), (ProxyMode::Manual, false));
        assert_eq!(app.core.proxy_choice().mode, ProxyMode::System);

        // What makes no proxy is refused, and can be corrected.
        app.save_proxy(ProxyInput { port: "x", ..TYPED });
        assert_eq!(problem(), Some(ErrorCode::InvalidInput));
        assert_eq!(app.proxy(), form);
        app.save_proxy(TYPED);
        assert_eq!(problem(), None);
        let entering = form.revision;
        let form = app.proxy();
        assert!(form.revision > entering);
        assert_eq!((form.mode, form.in_use), (ProxyMode::Manual, true));
        assert_eq!(
            (form.host.as_str(), form.port.as_str()),
            ("proxy.example", "1080")
        );
        assert_eq!(
            (form.kind, form.username.as_str()),
            (ProxyKind::Socks5, "alice")
        );
        assert!(form.has_password);

        // It is remembered while another choice is made, and after a restart.
        app.choose_proxy(ProxyMode::Off);
        let other = app.proxy();
        assert_eq!((other.mode, other.in_use), (ProxyMode::Off, true));
        assert_eq!(other.host, "proxy.example");
        app.choose_proxy(ProxyMode::Manual);
        let unnumbered = |form: ProxyForm| ProxyForm {
            revision: 0,
            ..form
        };
        let form = unnumbered(form);
        assert_eq!(unnumbered(app.proxy()), form);
        assert_eq!(unnumbered(open().proxy()), form);
    }
}
