//! Tests of the core against a real server.
//!
//! They are ignored by default because they need a server to talk to. Start a throwaway
//! Vaultwarden (see the README) and run:
//!
//! ```sh
//! NW_TEST_SERVER=http://127.0.0.1:8181 cargo test -- --ignored
//! ```

use nw_core::{
    Change, Core, Error, FieldInput, FieldKind, FieldSelector, ItemKind, ItemQuery, LoginRequest,
    NewLogin, Paths, TwoFactorAnswer, TwoFactorProvider, VaultState,
};
use nw_testkit::{LoginSpec, Mailbox, TestAccount, TestKdf, next_authenticator_code};
use serde_json::json;

fn server() -> String {
    nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server")
}

fn open(dir: &tempfile::TempDir) -> Core {
    Core::open(Paths::in_dir(dir.path())).expect("open the core")
}

fn request(account: &TestAccount) -> LoginRequest {
    LoginRequest {
        server: account.server.clone(),
        email: account.email.clone(),
        password: account.password.clone(),
        two_factor: None,
        device_verification_code: None,
    }
}

fn query(text: &str) -> ItemQuery {
    ItemQuery {
        text: text.into(),
        ..ItemQuery::default()
    }
}

const NOW: u64 = 1_700_000_000;

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_login_reads_every_part_of_a_login_item() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let folder = account.create_folder("Work").await;
    account
        .create_login(&LoginSpec {
            name: "GitHub",
            username: Some("octocat"),
            password: Some("correct horse battery staple"),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            uris: &["https://github.com/login", "https://gist.github.com"],
            notes: Some("line one\nline two"),
            fields: &[("API key", "s3cr3t", true), ("Plan", "free", false)],
            folder_id: Some(&folder),
            item_key: false,
        })
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    assert_eq!(core.status().state, VaultState::LoggedOut);
    assert!(matches!(core.list(), Err(Error::NotLoggedIn)));

    let status = core.login(request(&account)).await.unwrap();
    assert_eq!(status.state, VaultState::Unlocked);
    assert_eq!(status.email.as_deref(), Some(account.email.as_str()));
    assert_eq!(status.items, Some(1));
    assert_eq!(status.unreadable_items, 0);
    assert!(status.last_sync.is_some());

    let summaries = core.list().unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].name, "GitHub");
    assert_eq!(summaries[0].kind, ItemKind::Login);
    assert_eq!(summaries[0].username.as_deref(), Some("octocat"));
    assert_eq!(summaries[0].folder.as_deref(), Some("Work"));
    assert_eq!(summaries[0].uris.len(), 2);

    let item = core.get(&query("GitHub")).unwrap();
    let field = |name: &str| item.field(&FieldSelector::parse(name), NOW).unwrap();
    assert_eq!(field("password"), "correct horse battery staple");
    assert_eq!(field("username"), "octocat");
    assert_eq!(field("uri"), "https://github.com/login");
    assert_eq!(field("notes"), "line one\nline two");
    assert_eq!(field("API key"), "s3cr3t");
    assert_eq!(field("plan"), "free");
    // The independent implementation in the test kit agrees on the authenticator code.
    assert_eq!(
        field("totp"),
        nw_testkit::authenticator_code_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", NOW)
    );
    assert!(matches!(
        item.field(&FieldSelector::parse("nope"), NOW),
        Err(Error::NoSuchField(_))
    ));

    // The same item is found by the host of either address, and by its id.
    assert_eq!(core.get(&query("github.com")).unwrap().id, item.id);
    assert_eq!(core.get(&query("gist.github.com")).unwrap().id, item.id);
    assert_eq!(core.get(&query(&item.id)).unwrap().name, "GitHub");
    assert!(matches!(
        core.get(&query("gitlab")),
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn locking_unlocking_and_restarting_work_offline() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "Bank",
            password: Some("p4ss"),
            ..LoginSpec::default()
        })
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    core.lock();
    assert_eq!(core.status().state, VaultState::Locked);
    assert!(matches!(core.get(&query("Bank")), Err(Error::Locked)));
    assert!(matches!(
        core.unlock("not the password").await,
        Err(Error::WrongPassword)
    ));
    assert_eq!(core.status().state, VaultState::Locked);
    assert_eq!(core.unlock(&account.password).await.unwrap().items, Some(1));
    drop(core);

    // A new process finds the account on disk, locked, and can unlock it without the network.
    let reopened = open(&dir);
    let status = reopened.status();
    assert_eq!(status.state, VaultState::Locked);
    assert_eq!(status.email.as_deref(), Some(account.email.as_str()));
    reopened.unlock(&account.password).await.unwrap();
    let item = reopened.get(&query("Bank")).unwrap();
    assert_eq!(item.field(&FieldSelector::Password, NOW).unwrap(), "p4ss");

    reopened.logout().unwrap();
    assert_eq!(reopened.status().state, VaultState::LoggedOut);
    assert_eq!(open(&dir).status().state, VaultState::LoggedOut);
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_argon2id_account_and_items_with_their_own_keys_decrypt() {
    let account = TestAccount::register(&server(), TestKdf::Argon2id).await;
    account
        .create_login(&LoginSpec {
            name: "Keyed",
            username: Some("someone"),
            password: Some("item-key-password"),
            fields: &[("Hidden", "value", true)],
            item_key: true,
            ..LoginSpec::default()
        })
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();
    let item = core.get(&query("Keyed")).unwrap();
    assert_eq!(
        item.field(&FieldSelector::Password, NOW).unwrap(),
        "item-key-password"
    );
    assert_eq!(
        item.field(&FieldSelector::parse("Hidden"), NOW).unwrap(),
        "value"
    );

    core.lock();
    core.unlock(&account.password).await.unwrap();
    assert_eq!(
        core.get(&query("Keyed"))
            .unwrap()
            .login
            .unwrap()
            .username
            .as_deref(),
        Some("someone")
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn organisation_items_decrypt_with_the_organisation_key() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let organization = account.create_organization("Acme").await;
    for item_key in [false, true] {
        account
            .create_organization_login(
                &organization,
                &LoginSpec {
                    name: if item_key { "Shared keyed" } else { "Shared" },
                    password: Some("shared-password"),
                    item_key,
                    ..LoginSpec::default()
                },
            )
            .await;
    }
    account
        .create_login(&LoginSpec {
            name: "Mine",
            password: Some("my-password"),
            ..LoginSpec::default()
        })
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    let status = core.login(request(&account)).await.unwrap();
    assert_eq!(status.items, Some(3));
    assert_eq!(status.unreadable_items, 0);

    for name in ["Shared", "Shared keyed"] {
        let item = core.get(&query(name)).unwrap();
        assert_eq!(item.organization.as_deref(), Some("Acme"));
        assert_eq!(
            item.field(&FieldSelector::Password, NOW).unwrap(),
            "shared-password"
        );
    }
    assert_eq!(core.get(&query("Mine")).unwrap().organization, None);

    // The organisation key has to be recoverable after a restart too.
    drop(core);
    let reopened = open(&dir);
    reopened.unlock(&account.password).await.unwrap();
    assert_eq!(reopened.status().unreadable_items, 0);
    assert_eq!(
        reopened
            .get(&query("Shared"))
            .unwrap()
            .field(&FieldSelector::Password, NOW)
            .unwrap(),
        "shared-password"
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn other_item_types_and_the_trash() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_item(json!({
            "type": 3, "name": "Visa", "notes": null, "favorite": true, "reprompt": 0,
            "card": { "cardholderName": "A Person", "brand": "Visa", "number": "4111111111111111",
                      "expMonth": "12", "expYear": "2030", "code": "123" },
        }))
        .await;
    account
        .create_item(json!({
            "type": 2, "name": "Wifi", "notes": "the password is swordfish", "favorite": false,
            "reprompt": 0, "secureNote": { "type": 0 },
        }))
        .await;
    account
        .create_item(json!({
            "type": 4, "name": "Me", "notes": null, "favorite": false, "reprompt": 0,
            "identity": { "firstName": "Ada", "lastName": "Lovelace", "email": "ada@example.com" },
        }))
        .await;
    let trashed = account
        .create_login(&LoginSpec {
            name: "Old login",
            password: Some("gone"),
            ..LoginSpec::default()
        })
        .await;
    account.trash(&trashed).await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    let status = core.login(request(&account)).await.unwrap();
    assert_eq!(status.items, Some(3), "the trashed item is not counted");

    let card = core.get(&query("Visa")).unwrap();
    assert_eq!(card.kind, ItemKind::Card);
    assert!(card.favorite);
    assert_eq!(
        card.field(&FieldSelector::parse("number"), NOW).unwrap(),
        "4111111111111111"
    );
    assert_eq!(
        card.field(&FieldSelector::parse("exp-month"), NOW).unwrap(),
        "12"
    );
    // "code" means the authenticator code for a login; a card has none, so it is an error
    // rather than the card's security code. That one is asked for as "cvv".
    assert!(matches!(
        card.field(&FieldSelector::parse("password"), NOW),
        Err(Error::NoSuchField(_))
    ));
    assert_eq!(
        card.field(&FieldSelector::parse("cvv"), NOW).unwrap(),
        "123"
    );

    let note = core.get(&query("wifi")).unwrap();
    assert_eq!(note.kind, ItemKind::SecureNote);
    assert_eq!(
        note.field(&FieldSelector::Notes, NOW).unwrap(),
        "the password is swordfish"
    );

    let identity = core.get(&query("Me")).unwrap();
    assert_eq!(
        identity
            .field(&FieldSelector::parse("first name"), NOW)
            .unwrap(),
        "Ada"
    );
    assert_eq!(
        identity.field(&FieldSelector::parse("email"), NOW).unwrap(),
        "ada@example.com"
    );

    // The trashed item is listed, flagged, and never matched by a lookup.
    let listed = core.list().unwrap();
    assert!(
        listed
            .iter()
            .any(|item| item.name == "Old login" && item.trashed)
    );
    assert!(matches!(
        core.get(&query("Old login")),
        Err(Error::NotFound(_))
    ));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_sync_picks_up_changes_while_unlocked_and_while_locked() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    assert_eq!(core.login(request(&account)).await.unwrap().items, Some(0));

    account
        .create_login(&LoginSpec {
            name: "First",
            password: Some("1"),
            ..LoginSpec::default()
        })
        .await;
    assert!(matches!(core.get(&query("First")), Err(Error::NotFound(_))));
    assert_eq!(core.sync().await.unwrap().items, Some(1));
    assert_eq!(core.get(&query("First")).unwrap().name, "First");

    core.lock();
    account
        .create_login(&LoginSpec {
            name: "Second",
            password: Some("2"),
            ..LoginSpec::default()
        })
        .await;
    assert_eq!(core.sync().await.unwrap().state, VaultState::Locked);
    assert_eq!(core.unlock(&account.password).await.unwrap().items, Some(2));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn wrong_credentials_and_two_step_login() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);

    let mut wrong = request(&account);
    wrong.password = "not the password".into();
    assert!(matches!(
        core.login(wrong).await,
        Err(Error::InvalidCredentials)
    ));
    assert_eq!(core.status().state, VaultState::LoggedOut);

    let authenticator_key = account.enable_authenticator().await;
    match core.login(request(&account)).await {
        Err(Error::TwoFactorRequired(providers)) => {
            assert!(
                providers.contains(&TwoFactorProvider::Authenticator),
                "{providers:?}"
            );
        }
        other => panic!(
            "expected a two-step login challenge, got {:?}",
            other.map(|s| s.state)
        ),
    }
    assert_eq!(core.status().state, VaultState::LoggedOut);

    let mut bad_code = request(&account);
    bad_code.two_factor = Some(TwoFactorAnswer {
        provider: TwoFactorProvider::Authenticator,
        code: "000000".into(),
    });
    assert!(core.login(bad_code).await.is_err());

    let mut with_code = request(&account);
    with_code.two_factor = Some(TwoFactorAnswer {
        provider: TwoFactorProvider::Authenticator,
        code: next_authenticator_code(&authenticator_key),
    });
    assert_eq!(
        core.login(with_code).await.unwrap().state,
        VaultState::Unlocked
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_session_the_server_ended_logs_out_and_removes_the_local_copy() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "Secret",
            password: Some("s"),
            ..LoginSpec::default()
        })
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    account.deauthorize_sessions().await;
    assert!(matches!(core.sync().await, Err(Error::SessionExpired)));
    assert_eq!(core.status().state, VaultState::LoggedOut);
    assert!(!dir.path().join("vault.json").exists());
    assert!(!dir.path().join("account.json").exists());
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_unreachable_server_is_a_network_error() {
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    let result = core
        .login(LoginRequest {
            // Nothing listens on port 9, the discard port.
            server: "http://127.0.0.1:9".into(),
            email: "nobody@example.com".into(),
            password: "x".into(),
            two_factor: None,
            device_verification_code: None,
        })
        .await;
    assert!(
        matches!(result, Err(Error::Network(_))),
        "{:?}",
        result.map(|s| s.state)
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn files_on_disk_are_private_and_hold_no_plaintext() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_login(&LoginSpec {
            name: "Plaintext canary name",
            username: Some("plaintext-canary-user"),
            password: Some("plaintext-canary-password"),
            ..LoginSpec::default()
        })
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    for name in ["account.json", "vault.json", "device-id"] {
        let file = dir.path().join(name);
        let contents = std::fs::read_to_string(&file).unwrap();
        assert!(
            !contents.contains("plaintext-canary"),
            "{name} holds plaintext"
        );
        assert!(
            !contents.contains("Plaintext canary"),
            "{name} holds plaintext"
        );
        assert!(
            !contents.contains(&account.password),
            "{name} holds the master password"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} is readable by others");
        }
    }
}

/// The mailbox the test server delivers to, or `None` (with a note) when mail is not set up.
fn mailbox() -> Option<&'static Mailbox> {
    let mailbox = Mailbox::shared();
    if mailbox.is_none() {
        eprintln!(
            "skipped: set {} to test email",
            nw_testkit::MAIL_PORT_VARIABLE
        );
    }
    mailbox
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn two_step_login_with_a_code_sent_by_email() {
    let Some(mailbox) = mailbox() else { return };
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account.enable_email_two_factor(mailbox).await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);

    match core.login(request(&account)).await {
        Err(Error::TwoFactorRequired(providers)) => {
            assert_eq!(providers, [TwoFactorProvider::Email]);
        }
        other => panic!(
            "expected a two-step login challenge, got {:?}",
            other.map(|s| s.state)
        ),
    }
    // Even as the account's only method, the code is sent when the client asks, not before.
    core.request_email_code(&account.server, &account.email, &account.password)
        .await
        .unwrap();
    let mut with_code = request(&account);
    with_code.two_factor = Some(TwoFactorAnswer {
        provider: TwoFactorProvider::Email,
        code: mailbox.next_code(&account.email),
    });
    assert_eq!(
        core.login(with_code).await.unwrap().state,
        VaultState::Unlocked
    );
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_email_code_can_be_asked_for_when_email_is_one_of_several_methods() {
    let Some(mailbox) = mailbox() else { return };
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account.enable_email_two_factor(mailbox).await;
    account.enable_authenticator().await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);

    match core.login(request(&account)).await {
        Err(Error::TwoFactorRequired(providers)) => assert_eq!(
            providers,
            [TwoFactorProvider::Authenticator, TwoFactorProvider::Email]
        ),
        other => panic!(
            "expected a two-step login challenge, got {:?}",
            other.map(|s| s.state)
        ),
    }
    core.request_email_code(&account.server, &account.email, &account.password)
        .await
        .unwrap();
    let mut with_code = request(&account);
    with_code.two_factor = Some(TwoFactorAnswer {
        provider: TwoFactorProvider::Email,
        code: mailbox.next_code(&account.email),
    });
    assert_eq!(
        core.login(with_code).await.unwrap().state,
        VaultState::Unlocked
    );
}

fn field(name: &str, value: &str, hidden: Option<bool>) -> FieldInput {
    FieldInput {
        name: name.into(),
        value: value.into(),
        hidden,
    }
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_item_can_be_created_changed_trashed_restored_and_deleted() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account.create_folder("Work").await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    let created = core
        .create_login(NewLogin {
            name: "New site".into(),
            username: Some("me@example.com".into()),
            password: Some("first password".into()),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            uris: vec!["https://new.example/login".into()],
            notes: Some("a note".into()),
            folder: Some("Work".into()),
            favorite: true,
            fields: vec![
                field("PIN", "1234", Some(true)),
                field("Plan", "free", None),
            ],
        })
        .await
        .unwrap();
    assert_eq!(created.name, "New site");
    assert_eq!(created.folder.as_deref(), Some("Work"));
    assert_eq!(created.uris, ["https://new.example/login"]);
    assert!(created.favorite);

    let item = core.get(&query("New site")).unwrap();
    assert_eq!(
        item.field(&FieldSelector::Password, NOW).unwrap(),
        "first password"
    );
    assert_eq!(item.field(&FieldSelector::Totp, NOW).unwrap().len(), 6);
    assert_eq!(item.notes.as_deref(), Some("a note"));
    assert_eq!(item.fields[0].kind, FieldKind::Hidden);
    assert_eq!(item.fields[1].kind, FieldKind::Text);

    let changed = core
        .edit(
            &query("New site"),
            vec![
                Change::Name("Renamed site".into()),
                Change::Password(Some("second password".into())),
                Change::RemoveUri("https://new.example/login".into()),
                Change::AddUri("https://other.example".into()),
                Change::Folder(None),
                Change::Notes(None),
                Change::SetField(field("PIN", "9999", None)),
                Change::RemoveField("Plan".into()),
                Change::Favorite(false),
            ],
        )
        .await
        .unwrap();
    assert_eq!(changed.id, created.id);
    assert_eq!(changed.name, "Renamed site");
    assert_eq!(changed.folder, None);

    // A second installation, which has never seen the item, reads the same thing from the
    // server: the change is really there, not just in this process's memory.
    let other_dir = tempfile::tempdir().unwrap();
    let other = open(&other_dir);
    other.login(request(&account)).await.unwrap();
    for core in [&core, &other] {
        assert!(matches!(
            core.get(&query("New site")),
            Err(Error::NotFound(_))
        ));
        let item = core.get(&query("Renamed site")).unwrap();
        let login = item.login.as_ref().unwrap();
        assert_eq!(login.password.as_deref(), Some("second password"));
        assert_eq!(login.username.as_deref(), Some("me@example.com"));
        assert_eq!(login.uris, ["https://other.example"]);
        assert_eq!(item.notes, None);
        assert!(!item.favorite);
        assert_eq!(item.fields.len(), 1);
        assert_eq!(item.fields[0].value.as_deref(), Some("9999"));
        assert_eq!(
            item.fields[0].kind,
            FieldKind::Hidden,
            "an edit keeps a field concealed"
        );
    }
    // The old password is in the item's history on the server, and the change is dated.
    let stored = account.item(&created.id).await;
    assert_eq!(stored["passwordHistory"].as_array().unwrap().len(), 1);
    assert!(stored["login"]["passwordRevisionDate"].is_string());

    let in_trash = ItemQuery {
        in_trash: true,
        ..query("Renamed site")
    };
    assert!(core.trash(&query("Renamed site")).await.unwrap().trashed);
    assert!(matches!(
        core.get(&query("Renamed site")),
        Err(Error::NotFound(_))
    ));
    assert!(!core.restore(&in_trash).await.unwrap().trashed);
    assert_eq!(core.get(&query("Renamed site")).unwrap().id, created.id);

    core.delete(&query("Renamed site")).await.unwrap();
    assert!(matches!(
        core.get(&query("Renamed site")),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(core.get(&in_trash), Err(Error::NotFound(_))));
    assert_eq!(core.status().items, Some(0));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn an_edit_keeps_what_another_client_stored() {
    // Items as other clients make them: one with a key of its own, one owned by an organisation.
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let keyed = account
        .create_login(&LoginSpec {
            name: "Keyed",
            username: Some("before"),
            password: Some("keyed password"),
            totp: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            uris: &["https://keyed.example"],
            notes: Some("keyed notes"),
            fields: &[("Hidden", "secret", true)],
            item_key: true,
            ..LoginSpec::default()
        })
        .await;
    let organization = account.create_organization("Acme").await;
    account
        .create_organization_login(
            &organization,
            &LoginSpec {
                name: "Shared",
                username: Some("team"),
                password: Some("shared password"),
                ..LoginSpec::default()
            },
        )
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    let before = account.item(&keyed).await;
    core.edit(
        &query("Keyed"),
        vec![Change::Username(Some("after".into()))],
    )
    .await
    .unwrap();
    let after = account.item(&keyed).await;
    // Only the username's ciphertext differs; the rest is byte for byte what the other client
    // stored, including the item's own key.
    assert_ne!(after["login"]["username"], before["login"]["username"]);
    for path in [
        "/name",
        "/notes",
        "/key",
        "/login/password",
        "/login/totp",
        "/login/uris/0/uri",
        "/fields/0/name",
        "/fields/0/value",
    ] {
        assert_eq!(
            after.pointer(path),
            before.pointer(path),
            "{path} was altered"
        );
    }
    let item = core.get(&query("Keyed")).unwrap();
    assert_eq!(
        item.login.as_ref().unwrap().username.as_deref(),
        Some("after")
    );
    assert_eq!(
        item.field(&FieldSelector::Password, NOW).unwrap(),
        "keyed password"
    );
    assert_eq!(
        item.field(&FieldSelector::parse("Hidden"), NOW).unwrap(),
        "secret"
    );

    // An organisation's item is changed with the organisation's key and stays in it.
    core.edit(
        &query("Shared"),
        vec![Change::Password(Some("rotated".into()))],
    )
    .await
    .unwrap();
    let shared = core.get(&query("Shared")).unwrap();
    assert_eq!(shared.organization.as_deref(), Some("Acme"));
    assert_eq!(
        shared.field(&FieldSelector::Password, NOW).unwrap(),
        "rotated"
    );
    assert_eq!(shared.field(&FieldSelector::Username, NOW).unwrap(), "team");
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn changes_that_cannot_be_made_are_refused_before_anything_is_sent() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    account
        .create_item(json!({
            "type": 2, "name": "A note", "notes": "text", "favorite": false, "reprompt": 0,
            "secureNote": { "type": 0 },
        }))
        .await;
    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    let new = |name: &str, folder: Option<&str>| NewLogin {
        name: name.into(),
        folder: folder.map(str::to_owned),
        ..NewLogin::default()
    };
    assert!(matches!(
        core.create_login(new("  ", None)).await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        core.create_login(new("X", Some("No such folder"))).await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        core.edit(&query("No such item"), vec![Change::Favorite(true)])
            .await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        core.edit(&query("A note"), vec![]).await,
        Err(Error::InvalidInput(_))
    ));
    // A note has no password to set.
    assert!(matches!(
        core.edit(&query("A note"), vec![Change::Password(Some("x".into()))])
            .await,
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        core.edit(&query("A note"), vec![Change::RemoveField("Nope".into())])
            .await,
        Err(Error::NoSuchField(_))
    ));
    // Nothing above changed the vault.
    assert_eq!(core.sync().await.unwrap().items, Some(1));
    assert_eq!(
        core.get(&query("A note")).unwrap().notes.as_deref(),
        Some("text")
    );

    // A locked vault cannot be changed.
    core.lock();
    assert!(matches!(
        core.create_login(new("X", None)).await,
        Err(Error::Locked)
    ));
    assert!(matches!(
        core.trash(&query("A note")).await,
        Err(Error::Locked)
    ));
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn attachments_are_listed_downloaded_and_decrypted() {
    let account = TestAccount::register(&server(), TestKdf::Pbkdf2).await;
    let item_id = account
        .create_login(&LoginSpec {
            name: "With files",
            password: Some("p"),
            ..LoginSpec::default()
        })
        .await;
    // Not text, and longer than one cipher block, so that a wrong key or a wrong framing shows.
    let contents: Vec<u8> = (0..5000u32).map(|n| (n * 7 % 251) as u8).collect();
    let attachment_id = account.attach(&item_id, "report.bin", &contents).await;
    account
        .attach(&item_id, "../escape.txt", b"contained")
        .await;

    let dir = tempfile::tempdir().unwrap();
    let core = open(&dir);
    core.login(request(&account)).await.unwrap();

    let item = core.get(&query("With files")).unwrap();
    let names: Vec<&str> = item
        .attachments
        .iter()
        .map(|file| file.file_name.as_str())
        .collect();
    assert_eq!(names, ["report.bin", "../escape.txt"]);
    assert_eq!(item.attachments[0].id, attachment_id);
    assert!(
        item.attachments[0].size.unwrap() > 5000,
        "the size is of the encrypted file"
    );

    let downloads = tempfile::tempdir().unwrap();
    // Into a directory, under its own name; by name and by id.
    let saved = core
        .save_attachment(&query("With files"), "report.bin", downloads.path(), false)
        .await
        .unwrap();
    assert_eq!(saved.bytes, 5000);
    assert_eq!(
        std::fs::read(downloads.path().join("report.bin")).unwrap(),
        contents
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&saved.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // An existing file is not replaced unless asked.
    let again = core
        .save_attachment(
            &query("With files"),
            &attachment_id,
            downloads.path(),
            false,
        )
        .await;
    assert!(
        matches!(again, Err(Error::InvalidInput(message)) if message.contains("already exists"))
    );
    core.save_attachment(&query("With files"), &attachment_id, downloads.path(), true)
        .await
        .unwrap();
    // To a named file.
    let named = downloads.path().join("copy.bin");
    core.save_attachment(&query("With files"), "report.bin", &named, false)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&named).unwrap(), contents);

    // A name that tries to climb out of the directory is reduced to its last part.
    let inner = downloads.path().join("inner");
    std::fs::create_dir(&inner).unwrap();
    let saved = core
        .save_attachment(&query("With files"), "../escape.txt", &inner, false)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(inner.join("escape.txt")).unwrap(),
        b"contained"
    );
    assert!(
        !downloads.path().join("escape.txt").exists(),
        "{}",
        saved.path
    );

    assert!(matches!(
        core.save_attachment(&query("With files"), "nothing.txt", downloads.path(), false)
            .await,
        Err(Error::NoSuchField(_))
    ));
}
