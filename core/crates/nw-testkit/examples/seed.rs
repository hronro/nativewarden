//! Creates a throwaway account with a few sample items on a test server and prints how to log
//! in to it. Handy for trying the client by hand:
//!
//! ```sh
//! NW_TEST_SERVER=http://127.0.0.1:8181 cargo run -p nw-testkit --example seed
//! ```
//!
//! With `--two-factor` the account also gets two-step login by authenticator app, and the
//! output a `code` that completes one login if it is used within half a minute. That is for
//! tests that cannot work out codes themselves, such as those of the macOS app.
//!
//! With `--guarded` it also gets a login, "Sealed", that asks for the master password again
//! and has had another password before: for the tests of an app that cannot yet mark an
//! item so, or change a password, itself.

use nw_testkit::{LoginSpec, TestAccount, TestKdf};
use serde_json::json;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let server = nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server");
    let account = TestAccount::register(&server, TestKdf::Pbkdf2).await;
    let folder = account.create_folder("Work").await;
    account
        .create_login(&LoginSpec {
            name: "GitHub",
            username: Some("octocat"),
            password: Some("correct horse battery staple"),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            uris: &["https://github.com/login"],
            notes: Some("A sample login."),
            fields: &[("API key", "ghp_example", true)],
            folder_id: Some(&folder),
            item_key: true,
            reprompt: false,
            past_passwords: &[],
        })
        .await;
    account
        .create_login(&LoginSpec {
            name: "Example",
            username: Some("someone@example.com"),
            password: Some("hunter2"),
            uris: &["https://example.com"],
            ..LoginSpec::default()
        })
        .await;
    account
        .create_item(json!({
            "type": 2, "name": "Wifi", "notes": "The password is swordfish.", "favorite": false,
            "reprompt": 0, "secureNote": { "type": 0 },
        }))
        .await;

    if std::env::args().any(|argument| argument == "--guarded") {
        account
            .create_login(&LoginSpec {
                name: "Sealed",
                username: Some("keeper"),
                password: Some("under seal"),
                reprompt: true,
                past_passwords: &["under wraps"],
                ..LoginSpec::default()
            })
            .await;
    }

    let code = if std::env::args().any(|argument| argument == "--two-factor") {
        let key = account.enable_authenticator().await;
        Some(nw_testkit::next_authenticator_code(&key))
    } else {
        None
    };

    println!(
        "{}",
        json!({
            "server": account.server,
            "email": account.email,
            "password": account.password,
            "code": code,
        })
    );
}
