//! Login form state managed by the core.
//!
//! Server URL, plain-HTTP confirmation, and two-step method selection live here rather than in
//! shells so all platforms share the same rules: plain-HTTP confirmation resets when the server
//! URL changes, a single two-step method is not shown as a picker, email codes are only offered
//! when Email is selected, and unsupported methods reject code submission. Email and password
//! inputs have no presentation rules and stay in the shell until submitted.

use std::sync::Arc;

use super::{App, Challenge, LoginForm, Ui};
use crate::{ServerUrls, error::Error, model::TwoFactorProvider};

impl App {
    /// Updates the server URL in the login form (see [`LoginForm::server`]). Resets plain-HTTP
    /// confirmation whenever the URL changes.
    pub fn set_login_server(&self, server: &str) {
        {
            let mut ui = self.ui();
            if ui.login_server == server {
                return;
            }
            ui.login_server = server.to_owned();
            // Plain-HTTP confirmation applies only to the specific URL it was granted for.
            ui.login_allows_unencrypted = false;
        }
        self.refresh();
    }

    /// Sets whether the user confirmed logging in over plain HTTP. Only takes effect when
    /// [`LoginForm::warns_unencrypted`] is `true`.
    pub fn set_login_allows_unencrypted(&self, allows: bool) {
        {
            let mut ui = self.ui();
            let allows = allows && warns_unencrypted(&ui);
            if ui.login_allows_unencrypted == allows {
                return;
            }
            ui.login_allows_unencrypted = allows;
        }
        self.refresh();
    }

    /// Selects a two-step verification method by index in the active [`Challenge::TwoFactor`]
    /// list (see [`LoginForm::chosen_method`]).
    pub fn choose_two_factor(&self, method: usize) {
        {
            let mut ui = self.ui();
            if method >= methods(&ui).len() {
                drop(ui);
                return self.fail(&Error::InvalidInput(
                    "invalid two-step verification method index".into(),
                ));
            }
            if ui.chosen_method == method {
                return;
            }
            ui.chosen_method = method;
        }
        self.refresh();
    }

    /// Submits the login form using its current server URL and plain-HTTP confirmation state.
    pub fn submit_login(self: &Arc<Self>, email: &str, password: &str) {
        let (server, allows) = {
            let ui = self.ui();
            (
                ui.login_server.clone(),
                warns_unencrypted(&ui) && ui.login_allows_unencrypted,
            )
        };
        self.login(&server, email, password, allows);
    }

    /// Submits a verification code for the active challenge (either the selected two-step method
    /// or new-device verification).
    pub fn answer_code(self: &Arc<Self>, code: &str) {
        let (challenge, chosen) = {
            let ui = self.ui();
            (
                ui.pending.as_ref().map(|pending| pending.challenge.clone()),
                ui.chosen_method,
            )
        };
        match challenge {
            Some(Challenge::TwoFactor(methods)) => match methods.get(chosen) {
                Some(method) if method.is_supported() => self.answer_two_factor(*method, code),
                _ => self.fail(&Error::Unsupported(
                    "this two-step verification method is not supported".into(),
                )),
            },
            Some(Challenge::DeviceVerification) => self.answer_device_verification(code),
            None => self.fail(&Error::InvalidInput(
                "no login is waiting for a code".into(),
            )),
        }
    }
}

/// Resets login form fields back to their defaults after a successful login.
pub(super) fn start_over(ui: &mut Ui) {
    ui.login_server = ServerUrls::DEFAULT.to_owned();
    ui.login_allows_unencrypted = false;
    ui.chosen_method = 0;
}

/// Returns the offered two-step methods if a two-step challenge is active.
fn methods(ui: &Ui) -> &[TwoFactorProvider] {
    match ui.pending.as_ref().map(|pending| &pending.challenge) {
        Some(Challenge::TwoFactor(methods)) => methods,
        _ => &[],
    }
}

/// Returns whether the form should warn about plain HTTP (disabled while waiting for a code).
fn warns_unencrypted(ui: &Ui) -> bool {
    ui.pending.is_none()
        && ServerUrls::from_base(&ui.login_server).is_ok_and(|urls| urls.is_unencrypted())
}

/// Computes the [`LoginForm`] snapshot for the view.
pub(super) fn form(ui: &Ui) -> LoginForm {
    let warns = warns_unencrypted(ui);
    let methods = methods(ui);
    let chosen = methods.get(ui.chosen_method).copied();
    let waits_for_device = matches!(
        ui.pending.as_ref().map(|pending| &pending.challenge),
        Some(Challenge::DeviceVerification)
    );
    LoginForm {
        server: ui.login_server.clone(),
        warns_unencrypted: warns,
        allows_unencrypted: warns && ui.login_allows_unencrypted,
        chosen_method: chosen.map(|_| ui.chosen_method),
        offers_methods: methods.len() > 1,
        offers_email_code: chosen == Some(TwoFactorProvider::Email),
        takes_code: waits_for_device || chosen.is_some_and(TwoFactorProvider::is_supported),
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::Handle;

    use super::*;
    use crate::{Core, LoginRequest};

    /// Creates a logged-out app instance for testing login form state.
    fn app() -> (tempfile::TempDir, Arc<App>) {
        let directory = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::open(crate::Paths::in_dir(directory.path())).unwrap());
        (directory, App::new(core, Handle::current(), || {}))
    }

    fn wait_for(app: &Arc<App>, challenge: Challenge) {
        let request = LoginRequest {
            server: "https://vault.example".into(),
            email: "someone@example.com".into(),
            password: "the master password".to_owned().into(),
            allow_unencrypted: false,
            two_factor: None,
            device_verification_code: None,
        };
        {
            let mut ui = app.ui();
            app.await_code(&mut ui, request, challenge);
        }
        app.refresh();
    }

    #[tokio::test]
    async fn a_yes_to_plain_http_is_for_one_address_and_one_login() {
        let (_directory, app) = app();
        let form = || app.view().login.clone();

        // Starts at the default HTTPS server; plain-HTTP confirmation has no effect there.
        assert_eq!(form().server, ServerUrls::DEFAULT);
        assert!(!form().warns_unencrypted);
        app.set_login_allows_unencrypted(true);
        assert!(!form().allows_unencrypted);

        // Plain HTTP to a remote host triggers a warning and accepts explicit confirmation.
        app.set_login_server("http://vault.example");
        assert!(form().warns_unencrypted && !form().allows_unencrypted);
        app.set_login_allows_unencrypted(true);
        assert!(form().allows_unencrypted);
        // Setting the same URL again preserves confirmation.
        app.set_login_server("http://vault.example");
        assert!(form().allows_unencrypted);

        // Changing the URL clears plain-HTTP confirmation.
        app.set_login_server("http://vault.example.org");
        assert!(form().warns_unencrypted && !form().allows_unencrypted);
        app.set_login_allows_unencrypted(true);
        app.set_login_server("https://vault.example.org");
        assert!(!form().warns_unencrypted && !form().allows_unencrypted);
        app.set_login_server("http://vault.example.org");
        assert!(form().warns_unencrypted && !form().allows_unencrypted);
        // Localhost and invalid URLs do not trigger the plain-HTTP warning.
        for address in [
            "http://localhost:8080",
            "http://127.0.0.1",
            "not an address",
            "",
        ] {
            app.set_login_server(address);
            assert!(!form().warns_unencrypted, "{address}");
        }

        // Entering a verification challenge clears the one-time confirmation, even if canceled.
        app.set_login_server("http://vault.example");
        app.set_login_allows_unencrypted(true);
        wait_for(&app, Challenge::DeviceVerification);
        assert!(!form().warns_unencrypted && !form().allows_unencrypted);
        app.set_login_allows_unencrypted(true);
        assert!(!form().allows_unencrypted);
        app.cancel_login();
        assert_eq!(form().server, "http://vault.example");
        assert!(form().warns_unencrypted && !form().allows_unencrypted);
    }

    #[tokio::test]
    async fn the_step_for_a_code_is_put_as_the_methods_call_for() {
        use TwoFactorProvider::{Authenticator, Duo, Email, WebAuthn, Yubikey};
        let (_directory, app) = app();
        let form = || app.view().login.clone();

        // With no active challenge, no code or method selection is available.
        assert_eq!(form().chosen_method, None);
        assert!(!form().takes_code && !form().offers_methods && !form().offers_email_code);
        app.choose_two_factor(0);
        assert!(
            app.view().problem.is_some(),
            "selecting a method without an active challenge should fail"
        );

        // A single method is selected automatically without showing a picker.
        wait_for(&app, Challenge::TwoFactor(vec![Authenticator]));
        assert_eq!(form().chosen_method, Some(0));
        assert!(form().takes_code && !form().offers_methods && !form().offers_email_code);

        // Multiple methods enable the picker; email code sending is offered only for Email.
        wait_for(
            &app,
            Challenge::TwoFactor(vec![Authenticator, Email, Yubikey]),
        );
        assert_eq!(form().chosen_method, Some(0));
        assert!(form().offers_methods && form().takes_code && !form().offers_email_code);
        app.choose_two_factor(1);
        assert_eq!(form().chosen_method, Some(1));
        assert!(form().offers_email_code && form().takes_code);
        app.choose_two_factor(2);
        assert!(!form().offers_email_code && form().takes_code);
        // Out-of-bounds indices fail without changing the current selection.
        app.choose_two_factor(3);
        assert_eq!(form().chosen_method, Some(2));
        assert!(app.view().problem.is_some());

        // Starting a new challenge resets selection to index 0.
        wait_for(&app, Challenge::TwoFactor(vec![Email, Authenticator]));
        assert_eq!(form().chosen_method, Some(0));
        assert!(form().offers_email_code);

        // Unsupported methods are displayed for explanation, but reject code submission.
        wait_for(&app, Challenge::TwoFactor(vec![Duo, WebAuthn]));
        assert!(form().offers_methods && !form().takes_code && !form().offers_email_code);
        app.answer_code("123456");
        assert!(
            app.view()
                .problem
                .as_ref()
                .is_some_and(|problem| problem.code == crate::ErrorCode::Unsupported),
            "{:?}",
            app.view().problem
        );

        // New-device verification accepts a code directly without method selection.
        wait_for(&app, Challenge::DeviceVerification);
        assert_eq!(form().chosen_method, None);
        assert!(form().takes_code && !form().offers_methods && !form().offers_email_code);

        // Canceling returns to the initial form state.
        app.cancel_login();
        assert!(!form().takes_code);
        app.answer_code("123456");
        assert!(
            app.view().problem.is_some(),
            "answering without a challenge should fail"
        );
    }
}
