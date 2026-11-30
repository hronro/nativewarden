//! The form a login is entered in, as far as the core holds it.
//!
//! Where the login goes, whether going there unencrypted was said to be meant, and which
//! method the code is to come from are kept here and not in a shell, because each comes with
//! a rule: a yes to one address is not a yes to the next; a list of one method is not a
//! choice; a code is sent by email only for the method that is email; no code is taken for
//! a method this client cannot finish a login with. Kept here, every shell has them the
//! same. What is typed for the email address and the master password has no rule, and stays
//! in the shell until it is sent.

use std::sync::Arc;

use super::{App, Challenge, LoginForm, Ui};
use crate::{ServerUrls, error::Error, model::TwoFactorProvider};

impl App {
    /// Says where a login is to go: the server's address, as far as it has been typed. A
    /// shell calls this whenever what is in its field for the address changes. See
    /// [`LoginForm::server`].
    pub fn set_login_server(&self, server: &str) {
        {
            let mut ui = self.ui();
            if ui.login_server == server {
                return;
            }
            ui.login_server = server.to_owned();
            // A yes to one address is not a yes to the next one that is typed.
            ui.login_allows_unencrypted = false;
        }
        self.refresh();
    }

    /// Says whether logging in to the address in the form, unencrypted, is meant. It is
    /// taken only where [`LoginForm::warns_unencrypted`] has asked for it.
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

    /// Chooses the method the code is to come from, by its position among the methods of
    /// the [`Challenge::TwoFactor`] that is waiting. See [`LoginForm::chosen_method`].
    pub fn choose_two_factor(&self, method: usize) {
        {
            let mut ui = self.ui();
            if method >= methods(&ui).len() {
                drop(ui);
                return self.fail(&Error::InvalidInput(
                    "no such method is offered for this login".into(),
                ));
            }
            if ui.chosen_method == method {
                return;
            }
            ui.chosen_method = method;
        }
        self.refresh();
    }

    /// Starts logging in to the server in the form, with what was typed for the rest. The
    /// outcome is a change of screen, a [`Challenge`], or a problem. Whether the login may
    /// go unencrypted is what the form holds on that, and not for a shell to pass.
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

    /// Answers what the login is waiting for with a code: the two-step login by the method
    /// that is chosen, or the verification of this device.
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
                    "a login cannot be finished with this method here".into(),
                )),
            },
            Some(Challenge::DeviceVerification) => self.answer_device_verification(code),
            None => self.fail(&Error::InvalidInput(
                "no login is waiting for a code".into(),
            )),
        }
    }
}

/// The form as it is for whoever logs in next: nothing typed, nothing said.
pub(super) fn start_over(ui: &mut Ui) {
    ui.login_server = ServerUrls::DEFAULT.to_owned();
    ui.login_allows_unencrypted = false;
    ui.chosen_method = 0;
}

/// The methods a code can come from, where a login is waiting for a two-step code.
fn methods(ui: &Ui) -> &[TwoFactorProvider] {
    match ui.pending.as_ref().map(|pending| &pending.challenge) {
        Some(Challenge::TwoFactor(methods)) => methods,
        _ => &[],
    }
}

/// Whether the address in the form is one to warn about. Once a login waits for its code
/// there is no address left to decide on.
fn warns_unencrypted(ui: &Ui) -> bool {
    ui.pending.is_none()
        && ServerUrls::from_base(&ui.login_server).is_ok_and(|urls| urls.is_unencrypted())
}

/// What a shell is to draw of the form: see [`LoginForm`].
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

    /// An app nobody is logged in to, and a way to have a login of it wait for a code.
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

        // The form starts at Bitwarden's own service, which is nothing to warn about, and
        // there a yes is a yes to nothing.
        assert_eq!(form().server, ServerUrls::DEFAULT);
        assert!(!form().warns_unencrypted);
        app.set_login_allows_unencrypted(true);
        assert!(!form().allows_unencrypted);

        // Plain HTTP to another machine is warned about, and logged in to on a yes.
        app.set_login_server("http://vault.example");
        assert!(form().warns_unencrypted && !form().allows_unencrypted);
        app.set_login_allows_unencrypted(true);
        assert!(form().allows_unencrypted);
        // The same address said again is the same address.
        app.set_login_server("http://vault.example");
        assert!(form().allows_unencrypted);

        // The yes was to that address. To another, plain or not, nothing has been said.
        app.set_login_server("http://vault.example.org");
        assert!(form().warns_unencrypted && !form().allows_unencrypted);
        app.set_login_allows_unencrypted(true);
        app.set_login_server("https://vault.example.org");
        assert!(!form().warns_unencrypted && !form().allows_unencrypted);
        app.set_login_server("http://vault.example.org");
        assert!(form().warns_unencrypted && !form().allows_unencrypted);
        // This machine is not across a network, and what is no address is not warned about:
        // logging in to it fails by itself.
        for address in [
            "http://localhost:8080",
            "http://127.0.0.1",
            "not an address",
            "",
        ] {
            app.set_login_server(address);
            assert!(!form().warns_unencrypted, "{address}");
        }

        // And it was for one login. Once that login waits for its code there is no address
        // left to decide on, and a login that is abandoned there starts unsaid.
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

        // With no login waiting there is no code to take, and nothing to choose.
        assert_eq!(form().chosen_method, None);
        assert!(!form().takes_code && !form().offers_methods && !form().offers_email_code);
        app.choose_two_factor(0);
        assert!(
            app.view().problem.is_some(),
            "a method of no challenge is refused"
        );

        // One method is not a choice. It is the one that is chosen.
        wait_for(&app, Challenge::TwoFactor(vec![Authenticator]));
        assert_eq!(form().chosen_method, Some(0));
        assert!(form().takes_code && !form().offers_methods && !form().offers_email_code);

        // Several are, and the first is chosen until another is. Only for the email method
        // is a code to be had by asking.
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
        // One that is not among them is refused, and what was chosen stays chosen.
        app.choose_two_factor(3);
        assert_eq!(form().chosen_method, Some(2));
        assert!(app.view().problem.is_some());

        // A challenge that comes after begins with its own first method.
        wait_for(&app, Challenge::TwoFactor(vec![Email, Authenticator]));
        assert_eq!(form().chosen_method, Some(0));
        assert!(form().offers_email_code);

        // Methods this client cannot finish a login with are shown, so that it can be said
        // why the login goes no further, and no code is taken for them.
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

        // The code that verifies a device has no method: it is taken, and that is all.
        wait_for(&app, Challenge::DeviceVerification);
        assert_eq!(form().chosen_method, None);
        assert!(form().takes_code && !form().offers_methods && !form().offers_email_code);

        // Abandoned, the form is back at its first step.
        app.cancel_login();
        assert!(!form().takes_code);
        app.answer_code("123456");
        assert!(app.view().problem.is_some(), "there is nothing to answer");
    }
}
