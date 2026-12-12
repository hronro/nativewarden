//! Integration tests for Sends against a live server, with `nw-testkit` acting as the
//! recipient opening the share link.
//!
//! Like the tests in `live.rs`, these are ignored by default because they require a server:
//!
//! ```sh
//! NW_TEST_SERVER=http://127.0.0.1:8181 cargo test -- --ignored
//! ```

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nw_core::{
    Core, Error, LoginRequest, MAX_SEND_LIFETIME_SECS, NewSend, Paths, SendChange, SendContent,
    SendKind,
};
use nw_testkit::{TestAccount, TestKdf, receive_send};

fn server() -> String {
    nw_testkit::server().expect("set NW_TEST_SERVER to the address of a test server")
}

fn open(dir: &tempfile::TempDir) -> Core {
    Core::open(Paths::in_dir(dir.path())).expect("open the core")
}

async fn logged_in(account: &TestAccount, dir: &tempfile::TempDir) -> Core {
    let core = open(dir);
    core.login(LoginRequest {
        server: account.server.clone(),
        email: account.email.clone(),
        password: account.password.clone().into(),
        // The test server runs over plain HTTP.
        allow_unencrypted: true,
        two_factor: None,
        device_verification_code: None,
    })
    .await
    .expect("log in");
    core
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn text(name: &str, text: &str) -> NewSend {
    NewSend {
        name: name.into(),
        notes: None,
        content: SendContent::Text {
            text: text.into(),
            hidden: false,
        },
        deletion_date: now() + 7 * 86_400,
        expiration_date: None,
        max_access_count: None,
        password: None,
        hide_email: false,
        disabled: false,
    }
}

fn file(path: &std::path::Path) -> NewSend {
    NewSend {
        content: SendContent::File {
            path: path.to_owned(),
        },
        ..text(path.file_name().unwrap().to_str().unwrap(), "")
    }
}

/// Computes the encrypted size of a file of `plain` bytes: PKCS#7 block padding plus the
/// 1-byte cipher type, 16-byte IV, and 32-byte HMAC.
fn encrypted_size(plain: usize) -> u64 {
    (plain as u64 / 16 + 1) * 16 + 1 + 16 + 32
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_text_send_is_made_opened_changed_and_deleted() {
    let server = server();
    let account = TestAccount::register(&server, TestKdf::Pbkdf2).await;
    let dir = tempfile::tempdir().unwrap();
    let core = logged_in(&account, &dir).await;
    assert!(core.sends().unwrap().is_empty());
    assert!(core.peek_sends().unwrap().is_empty());

    // Creating a Send notifies state subscribers.
    let mut changes = core.subscribe();
    changes.borrow_and_update();
    let new = NewSend {
        notes: Some("for the guests".into()),
        max_access_count: Some(2),
        ..text("Wifi", "the password is hunter2 ☕")
    };
    let asked_at = now();
    let made = core.create_send(new).await.unwrap();
    assert!(changes.has_changed().unwrap());
    assert_eq!(made.name, "Wifi");
    assert_eq!(made.kind, SendKind::Text);
    assert_eq!(made.text.as_deref(), Some("the password is hunter2 ☕"));
    assert!(!made.text_hidden);
    assert_eq!(made.notes.as_deref(), Some("for the guests"));
    assert_eq!((made.file_name.clone(), made.file_size), (None, None));
    assert_eq!(made.access_count, 0);
    assert_eq!(made.max_access_count, Some(2));
    assert!(!made.has_password && !made.disabled && !made.hide_email);
    assert!(made.emails.is_empty());
    assert!(made.deletion_date.abs_diff(asked_at + 7 * 86_400) < 5);
    assert_eq!(made.expiration_date, None);
    assert!(made.revision_date.unwrap().abs_diff(asked_at) < 300);
    assert!(!made.id.is_empty() && !made.access_id.is_empty());

    // Present in the local cache and retrievable by ID or case-insensitive name.
    assert!(core.sends().unwrap() == [made.clone()]);
    assert!(core.get_send(&made.id).unwrap() == made);
    assert!(core.get_send("wifi").unwrap() == made);
    assert!(matches!(core.get_send("Wi"), Err(Error::NotFound(_))));

    // Share link points to this server with the access ID and a 16-byte URL-safe base64 key.
    let link = core.send_link("Wifi").unwrap();
    let (address, secret) = link.rsplit_once('/').unwrap();
    assert_eq!(address, format!("{server}/#/send/{}", made.access_id));
    assert_eq!(secret.len(), 22);
    assert_eq!(core.send_link(&made.id).unwrap(), link);

    // Recipients with the share link can decrypt the text and see the sender's email.
    let received = receive_send(&server, &link, None).await.unwrap();
    assert_eq!(received.name, "Wifi");
    assert_eq!(received.text.as_deref(), Some("the password is hunter2 ☕"));
    assert!(!received.text_hidden);
    assert_eq!(received.file, None);
    assert_eq!(received.from.as_deref(), Some(account.email.as_str()));
    // Modifying the link secret prevents decryption.
    let mut other: Vec<char> = secret.chars().collect();
    other[5] = if other[5] == 'A' { 'B' } else { 'A' };
    let wrong_link = format!("{address}/{}", other.into_iter().collect::<String>());
    let refused = receive_send(&server, &wrong_link, None).await.unwrap_err();
    assert!(
        refused.contains("failed to decrypt Send field"),
        "{refused}"
    );

    // Both accesses count toward `max_access_count`, blocking further downloads at the limit.
    core.sync().await.unwrap();
    assert_eq!(core.get_send("Wifi").unwrap().access_count, 2);
    assert!(receive_send(&server, &link, None).await.is_err());

    // Editing updates only the specified fields while keeping the same ID and share link.
    let changed = core
        .edit_send(
            "Wifi",
            vec![
                SendChange::Name("Guest wifi".into()),
                SendChange::Text("the password is now hunter3".into()),
                SendChange::TextHidden(true),
                SendChange::Notes(None),
                SendChange::MaxAccessCount(None),
                SendChange::HideEmail(true),
                SendChange::DeletionDate(now() + 86_400),
            ],
        )
        .await
        .unwrap();
    assert_eq!(changed.id, made.id);
    assert_eq!(changed.name, "Guest wifi");
    assert_eq!(changed.text.as_deref(), Some("the password is now hunter3"));
    assert!(changed.text_hidden && changed.hide_email);
    assert_eq!(changed.notes, None);
    assert_eq!(changed.max_access_count, None);
    assert_eq!(changed.access_count, 2);
    assert!(changed.deletion_date.abs_diff(now() + 86_400) < 5);
    assert_eq!(core.send_link(&made.id).unwrap(), link);
    assert!(matches!(core.get_send("Wifi"), Err(Error::NotFound(_))));
    let received = receive_send(&server, &link, None).await.unwrap();
    assert_eq!(received.name, "Guest wifi");
    assert_eq!(
        received.text.as_deref(),
        Some("the password is now hunter3")
    );
    assert!(received.text_hidden);
    assert_eq!(received.from, None, "sender email should be hidden");

    // Disabling blocks access without deleting the Send; re-enabling restores access.
    let off = core
        .edit_send(&made.id, vec![SendChange::Disabled(true)])
        .await
        .unwrap();
    assert!(off.disabled);
    assert!(receive_send(&server, &link, None).await.is_err());
    core.edit_send(&made.id, vec![SendChange::Disabled(false)])
        .await
        .unwrap();
    assert!(receive_send(&server, &link, None).await.is_ok());

    // Password-protected Sends require the matching password before serving content.
    let protected = core
        .edit_send(&made.id, vec![SendChange::Password("open sesame ✓".into())])
        .await
        .unwrap();
    assert!(protected.has_password);
    assert!(receive_send(&server, &link, None).await.is_err());
    assert!(
        receive_send(&server, &link, Some("open sesame"))
            .await
            .is_err()
    );
    let received = receive_send(&server, &link, Some("open sesame ✓"))
        .await
        .unwrap();
    assert_eq!(
        received.text.as_deref(),
        Some("the password is now hunter3")
    );
    // Unrelated edits preserve the existing password, and overwriting it directly is rejected.
    let renamed = core
        .edit_send(&made.id, vec![SendChange::Name("Still locked".into())])
        .await
        .unwrap();
    assert!(renamed.has_password);
    assert!(receive_send(&server, &link, None).await.is_err());
    assert!(
        receive_send(&server, &link, Some("open sesame ✓"))
            .await
            .is_ok()
    );
    match core
        .edit_send(&made.id, vec![SendChange::Password("another".into())])
        .await
    {
        Err(Error::InvalidInput(said)) => assert!(said.contains("already has a password")),
        other => panic!(
            "expected InvalidInput for duplicate password, got {:?}",
            other.is_ok()
        ),
    }
    assert!(receive_send(&server, &link, Some("another")).await.is_err());
    // Removing the password allows link-only access again and lets a new password be set.
    let open = core.remove_send_password(&made.id).await.unwrap();
    assert!(!open.has_password);
    assert!(receive_send(&server, &link, None).await.is_ok());
    core.edit_send(&made.id, vec![SendChange::Password("another".into())])
        .await
        .unwrap();
    assert!(receive_send(&server, &link, Some("another")).await.is_ok());
    assert!(receive_send(&server, &link, None).await.is_err());
    core.remove_send_password(&made.id).await.unwrap();

    // Expired Sends cannot be accessed until expiration is cleared or extended.
    core.edit_send(&made.id, vec![SendChange::ExpirationDate(Some(now() + 2))])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(receive_send(&server, &link, None).await.is_err());
    let expired = core.get_send(&made.id).unwrap();
    assert!(expired.expiration_date.unwrap() <= now());
    core.edit_send(&made.id, vec![SendChange::ExpirationDate(None)])
        .await
        .unwrap();
    assert!(receive_send(&server, &link, None).await.is_ok());

    // Invalid edits are rejected locally without modifying the Send.
    for changes in [
        vec![],
        vec![SendChange::Name(String::new())],
        vec![SendChange::DeletionDate(now() - 1)],
        vec![SendChange::DeletionDate(
            now() + MAX_SEND_LIFETIME_SECS + 3_600,
        )],
        vec![SendChange::ExpirationDate(Some(now() + 2 * 86_400))],
        vec![SendChange::MaxAccessCount(Some(0))],
    ] {
        assert!(matches!(
            core.edit_send(&made.id, changes).await,
            Err(Error::InvalidInput(_))
        ));
    }
    assert_eq!(core.get_send(&made.id).unwrap().name, "Still locked");
    assert!(matches!(
        core.edit_send("No such Send", vec![SendChange::Disabled(true)])
            .await,
        Err(Error::NotFound(_))
    ));

    // Deleting removes the Send from server and cache and invalidates its link.
    let mut changes = core.subscribe();
    changes.borrow_and_update();
    let deleted = core.delete_send("Still locked").await.unwrap();
    assert_eq!(deleted.id, made.id);
    assert!(changes.has_changed().unwrap());
    assert!(core.sends().unwrap().is_empty());
    assert!(receive_send(&server, &link, None).await.is_err());
    for gone in [
        core.get_send(&made.id).map(drop),
        core.send_link(&made.id).map(drop),
        core.delete_send(&made.id).await.map(drop),
        core.remove_send_password(&made.id).await.map(drop),
    ] {
        assert!(matches!(gone, Err(Error::NotFound(_))));
    }

    // Locked vaults reject all Send operations with Error::Locked.
    core.create_send(text("One more", "text")).await.unwrap();
    core.lock();
    assert!(matches!(core.sends(), Err(Error::Locked)));
    assert!(matches!(core.peek_sends(), Err(Error::Locked)));
    assert!(matches!(core.send_link("One more"), Err(Error::Locked)));
    assert!(matches!(
        core.create_send(text("Another", "text")).await,
        Err(Error::Locked)
    ));
    assert!(matches!(
        core.delete_send("One more").await,
        Err(Error::Locked)
    ));
    core.unlock(&account.password).await.unwrap();
    assert_eq!(core.sends().unwrap().len(), 1);
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn a_file_reaches_whoever_has_the_link_byte_for_byte() {
    let server = server();
    let account = TestAccount::register(&server, TestKdf::Argon2id).await;
    let dir = tempfile::tempdir().unwrap();
    let core = logged_in(&account, &dir).await;

    // Non-block-aligned binary payload covering all byte values.
    let files = tempfile::tempdir().unwrap();
    let contents: Vec<u8> = (0..200_003_u32).map(|n| (n * 7 + n / 251) as u8).collect();
    let path = files.path().join("holiday photo ☀.bin");
    std::fs::write(&path, &contents).unwrap();

    let made = core
        .create_send(NewSend {
            name: "Photos".into(),
            notes: Some("from the trip".into()),
            ..file(&path)
        })
        .await
        .unwrap();
    assert_eq!(made.kind, SendKind::File);
    assert_eq!(made.name, "Photos");
    assert_eq!(made.file_name.as_deref(), Some("holiday photo ☀.bin"));
    assert_eq!(made.file_size, Some(encrypted_size(contents.len())));
    assert_eq!(made.text, None);
    assert_eq!(made.notes.as_deref(), Some("from the trip"));

    let link = core.send_link("Photos").unwrap();
    let received = receive_send(&server, &link, None).await.unwrap();
    assert_eq!(received.name, "Photos");
    assert_eq!(received.text, None);
    let (name, bytes) = received.file.expect("a file");
    assert_eq!(name, "holiday photo ☀.bin");
    assert!(
        bytes == contents,
        "downloaded file bytes differ from original"
    );
    // Downloading the file increments `access_count`.
    core.sync().await.unwrap();
    assert_eq!(core.get_send("Photos").unwrap().access_count, 1);

    // File Send created with both a password and a single-use access limit.
    let protected = core
        .create_send(NewSend {
            name: "Locked photos".into(),
            password: Some("open sesame".into()),
            max_access_count: Some(1),
            ..file(&path)
        })
        .await
        .unwrap();
    assert!(protected.has_password);
    let protected_link = core.send_link(&protected.id).unwrap();
    assert_ne!(protected_link, link);
    assert!(receive_send(&server, &protected_link, None).await.is_err());
    assert!(
        receive_send(&server, &protected_link, Some("wrong"))
            .await
            .is_err()
    );
    let received = receive_send(&server, &protected_link, Some("open sesame"))
        .await
        .unwrap();
    assert!(received.file.unwrap().1 == contents);
    assert!(
        receive_send(&server, &protected_link, Some("open sesame"))
            .await
            .is_err(),
        "single-use Send should not open a second time"
    );

    // Name and notes can be edited on a file Send; setting text content is rejected.
    let renamed = core
        .edit_send(
            "Photos",
            vec![SendChange::Name("Pictures".into()), SendChange::Notes(None)],
        )
        .await
        .unwrap();
    assert_eq!(renamed.file_name.as_deref(), Some("holiday photo ☀.bin"));
    assert_eq!(renamed.file_size, Some(encrypted_size(contents.len())));
    assert_eq!(renamed.notes, None);
    let received = receive_send(&server, &link, None).await.unwrap();
    assert_eq!(received.name, "Pictures");
    assert!(received.file.unwrap().1 == contents);
    assert!(matches!(
        core.edit_send("Pictures", vec![SendChange::Text("words".into())])
            .await,
        Err(Error::InvalidInput(_))
    ));

    // Zero-byte files are valid file Sends.
    let empty = files.path().join("empty");
    std::fs::write(&empty, b"").unwrap();
    let made = core.create_send(file(&empty)).await.unwrap();
    assert_eq!(made.file_size, Some(encrypted_size(0)));
    let received = receive_send(&server, &core.send_link("empty").unwrap(), None)
        .await
        .unwrap();
    assert_eq!(received.file, Some(("empty".into(), Vec::new())));

    // Missing files, directories, and relative paths are rejected without leaving orphaned Sends.
    let before = core.sends().unwrap().len();
    for not_a_file in [
        files.path().join("missing.bin"),
        files.path().to_owned(),
        "holiday photo ☀.bin".into(),
    ] {
        assert!(
            matches!(
                core.create_send(file(&not_a_file)).await,
                Err(Error::InvalidInput(_))
            ),
            "{}",
            not_a_file.display()
        );
    }
    core.sync().await.unwrap();
    assert_eq!(core.sends().unwrap().len(), before);

    for send in core.sends().unwrap() {
        core.delete_send(&send.id).await.unwrap();
    }
    assert!(receive_send(&server, &link, None).await.is_err());
}

#[tokio::test]
#[ignore = "needs NW_TEST_SERVER"]
async fn sends_belong_to_the_account_and_are_seen_wherever_it_is_logged_in() {
    let server = server();
    let account = TestAccount::register(&server, TestKdf::Pbkdf2).await;
    let (here, there) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let core = logged_in(&account, &here).await;
    let made = core
        .create_send(NewSend {
            password: Some("open sesame".into()),
            expiration_date: Some(now() + 86_400),
            disabled: true,
            hide_email: true,
            ..text("Shared", "from here")
        })
        .await
        .unwrap();
    assert!(made.has_password && made.disabled && made.hide_email);
    assert!(made.expiration_date.unwrap().abs_diff(now() + 86_400) < 5);
    let second = core
        .create_send(text("shared", "also from here"))
        .await
        .unwrap();
    // Sorted by name, breaking case-insensitive ties by exact case.
    let names: Vec<String> = core.sends().unwrap().into_iter().map(|s| s.name).collect();
    assert_eq!(names, ["Shared", "shared"]);
    assert_eq!(core.get_send("Shared").unwrap().id, made.id);
    assert_eq!(core.get_send("shared").unwrap().id, second.id);
    match core.get_send("SHARED") {
        Err(Error::AmbiguousSend { ids, .. }) => {
            assert_eq!(ids, [made.id.clone(), second.id.clone()]);
        }
        other => panic!("{:?}", other.is_ok()),
    }

    // A second client logged into the same account syncs the same Sends and links, and
    // preserves them offline across restarts.
    let elsewhere = logged_in(&account, &there).await;
    assert!(elsewhere.sends().unwrap() == core.sends().unwrap());
    assert_eq!(
        elsewhere.send_link("Shared").unwrap(),
        core.send_link("Shared").unwrap()
    );
    drop(elsewhere);
    let elsewhere = open(&there);
    elsewhere.unlock(&account.password).await.unwrap();
    assert!(elsewhere.sends().unwrap() == core.sends().unwrap());

    // Changes from the second client appear on the first client after syncing.
    elsewhere.delete_send(&second.id).await.unwrap();
    elsewhere
        .edit_send(&made.id, vec![SendChange::Text("from there".into())])
        .await
        .unwrap();
    assert_eq!(core.sends().unwrap().len(), 2);
    core.sync().await.unwrap();
    let seen = core.sends().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].text.as_deref(), Some("from there"));
    assert!(seen[0].has_password && seen[0].disabled);

    // Other accounts cannot see or delete this account's Sends.
    let stranger = TestAccount::register(&server, TestKdf::Pbkdf2).await;
    let other_dir = tempfile::tempdir().unwrap();
    let other = logged_in(&stranger, &other_dir).await;
    assert!(other.sends().unwrap().is_empty());
    assert!(matches!(
        other.delete_send(&made.id).await,
        Err(Error::NotFound(_))
    ));

    // Logging out removes all local Send data along with the vault.
    core.logout().unwrap();
    assert!(matches!(core.sends(), Err(Error::NotLoggedIn)));
    assert!(matches!(core.peek_sends(), Err(Error::NotLoggedIn)));
    assert!(matches!(
        core.create_send(text("Nobody's", "text")).await,
        Err(Error::NotLoggedIn)
    ));
}
