//! Sends, against a real server, with the test kit standing in for whoever is given the link.
//!
//! Like the tests in `live.rs`, these are ignored by default because they need a server:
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
        // The test server is wherever the tests were told it is, over plain HTTP.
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

/// How large a file of this many bytes is once encrypted: padded to whole blocks, with the
/// type, the IV and the authentication code in front.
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

    // Whoever is watching the core hears of a new Send.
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

    // It is what the local copy now has, under its id and under its name.
    assert!(core.sends().unwrap() == [made.clone()]);
    assert!(core.get_send(&made.id).unwrap() == made);
    assert!(core.get_send("wifi").unwrap() == made);
    assert!(matches!(core.get_send("Wi"), Err(Error::NotFound(_))));

    // The link is on this server, names the Send by the id it goes by there, and ends in
    // sixteen bytes of secret. It is the same link every time.
    let link = core.send_link("Wifi").unwrap();
    let (address, secret) = link.rsplit_once('/').unwrap();
    assert_eq!(address, format!("{server}/#/send/{}", made.access_id));
    assert_eq!(secret.len(), 22);
    assert_eq!(core.send_link(&made.id).unwrap(), link);

    // Whoever has the link gets the text, and is told who it is from.
    let received = receive_send(&server, &link, None).await.unwrap();
    assert_eq!(received.name, "Wifi");
    assert_eq!(received.text.as_deref(), Some("the password is hunter2 ☕"));
    assert!(!received.text_hidden);
    assert_eq!(received.file, None);
    assert_eq!(received.from.as_deref(), Some(account.email.as_str()));
    // The secret is the whole of it: the same Send under another does not decrypt.
    let mut other: Vec<char> = secret.chars().collect();
    other[5] = if other[5] == 'A' { 'B' } else { 'A' };
    let wrong_link = format!("{address}/{}", other.into_iter().collect::<String>());
    let refused = receive_send(&server, &wrong_link, None).await.unwrap_err();
    assert!(refused.contains("does not decrypt"), "{refused}");

    // The server counted both of those, and stops handing the Send out at the limit.
    core.sync().await.unwrap();
    assert_eq!(core.get_send("Wifi").unwrap().access_count, 2);
    assert!(receive_send(&server, &link, None).await.is_err());

    // A change changes what it names. The Send stays the same Send, with the same link.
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
    assert_eq!(received.from, None, "the owner's address is kept back");

    // Switched off, it is still there and nobody gets it; switched on, they do again.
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

    // A password is asked for by the server before it hands the Send over.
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
    // The Send keeps its password through a change to something else, and is not given a
    // second one over it.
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
        other => panic!("a second password was accepted: {:?}", other.is_ok()),
    }
    assert!(receive_send(&server, &link, Some("another")).await.is_err());
    // Taken off, the link alone is enough again; and then it can be given another.
    let open = core.remove_send_password(&made.id).await.unwrap();
    assert!(!open.has_password);
    assert!(receive_send(&server, &link, None).await.is_ok());
    core.edit_send(&made.id, vec![SendChange::Password("another".into())])
        .await
        .unwrap();
    assert!(receive_send(&server, &link, Some("another")).await.is_ok());
    assert!(receive_send(&server, &link, None).await.is_err());
    core.remove_send_password(&made.id).await.unwrap();

    // Past the moment it expires, it is not handed out, though it has not been deleted.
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

    // What no server would take is refused here, and nothing is changed by the attempt.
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

    // Deleted, it is gone from the server and from the local copy, and its link is dead.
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

    // A locked vault shows no Sends and makes no links.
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

    // A file whose length is not a whole number of blocks, with every byte value in it.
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
    assert!(bytes == contents, "the file arrived changed");
    // Opening a file counts when the file is fetched.
    core.sync().await.unwrap();
    assert_eq!(core.get_send("Photos").unwrap().access_count, 1);

    // With a password from the start, and a limit on how often it is opened.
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
        "a Send that can be opened once was opened twice"
    );

    // Its name and notes can be changed. The file stays, and cannot be made into text.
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

    // An empty file is a file.
    let empty = files.path().join("empty");
    std::fs::write(&empty, b"").unwrap();
    let made = core.create_send(file(&empty)).await.unwrap();
    assert_eq!(made.file_size, Some(encrypted_size(0)));
    let received = receive_send(&server, &core.send_link("empty").unwrap(), None)
        .await
        .unwrap();
    assert_eq!(received.file, Some(("empty".into(), Vec::new())));

    // What is not one file, named by its whole path, is not sent, and no Send is left
    // behind for it.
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
    // Sorted by name, and two that differ only in case are told apart by it.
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

    // Another installation of the same account reads the same Sends, with the same links,
    // from its own download of the vault, and after being restarted from its own disk.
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

    // What one of them does, the other sees after a sync and not before.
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

    // Another account sees none of it, and cannot name it either.
    let stranger = TestAccount::register(&server, TestKdf::Pbkdf2).await;
    let other_dir = tempfile::tempdir().unwrap();
    let other = logged_in(&stranger, &other_dir).await;
    assert!(other.sends().unwrap().is_empty());
    assert!(matches!(
        other.delete_send(&made.id).await,
        Err(Error::NotFound(_))
    ));

    // Logging out takes the Sends off this machine with everything else.
    core.logout().unwrap();
    assert!(matches!(core.sends(), Err(Error::NotLoggedIn)));
    assert!(matches!(core.peek_sends(), Err(Error::NotLoggedIn)));
    assert!(matches!(
        core.create_send(text("Nobody's", "text")).await,
        Err(Error::NotLoggedIn)
    ));
}
