//! What an unlocked vault decrypted is gone from the program's memory once it is let go of,
//! and all of it once the vault locks.
//!
//! The test looks at its own memory the way another program with the right to would: through
//! `/proc/self/mem`, over everything this program can write to that is not a file. That is
//! Linux's way; the allocator that does the wiping is the same on every system.

#![cfg(target_os = "linux")]

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    time::{Duration, Instant},
};

use nw_agent::ShellHost;
use nw_core::{
    ItemKind, NewItem, Paths, Screen, UriInput, UriMatch,
    testing::{CLASSIC, account_on_disk, items_on_disk},
};

/// What each byte looked for is kept as, so that the test's own copy of what it looks for is
/// not one of the things it finds.
const MASK: u8 = 0x5a;

/// A text nothing else in this program holds, ending in `what`, and the same kept masked.
fn marked(what: &str) -> (String, Vec<u8>) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let text = format!("wiped-{stamp:x}-{:x}-{what}", std::process::id());
    let masked = text.bytes().map(|byte| byte ^ MASK).collect();
    (text, masked)
}

/// How many times the text kept as `masked` is in memory this program can write to that is
/// not a file's: its heap, what it mapped for itself, and its threads' stacks.
fn found(memory: &mut File, masked: &[u8]) -> usize {
    let regions = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut count = 0;
    let mut read = vec![0u8; 1 << 20];
    for region in regions.lines() {
        let mut parts = region.split_whitespace();
        let (Some(span), Some(rights)) = (parts.next(), parts.next()) else {
            continue;
        };
        let named = parts.nth(3).unwrap_or_default();
        let own = named.is_empty() || named == "[heap]" || named.starts_with("[stack");
        if !rights.starts_with("rw") || !own {
            continue;
        }
        let Some((start, end)) = span.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        // Read a stretch at a time, each starting a little before the last one ended, so
        // that a text lying across two is in one of them whole.
        let mut at = start;
        while at < end {
            let wanted = read.len().min((end - at) as usize);
            if memory.seek(SeekFrom::Start(at)).is_err() {
                break;
            }
            let Ok(got) = memory.read(&mut read[..wanted]) else {
                // A page that is there to stop a stack from growing is not to be read.
                break;
            };
            if got == 0 {
                break;
            }
            count += read[..got]
                .windows(masked.len())
                .filter(|window| {
                    window
                        .iter()
                        .zip(masked)
                        .all(|(byte, kept)| byte ^ MASK == *kept)
                })
                .count();
            if got < masked.len() {
                break;
            }
            at += (got - (masked.len() - 1)) as u64;
            if got < wanted {
                break;
            }
        }
    }
    // What was read is a copy of memory, and not to be found in turn.
    read.fill(0);
    count
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn what_was_decrypted_is_gone_from_memory_once_the_vault_locks() {
    // The program is closed to other programs' eyes once it hosts a vault, and to its own
    // way in by the same door. A door opened before stays open.
    let mut memory = File::open("/proc/self/mem").unwrap();

    let folder = tempfile::tempdir().unwrap();
    let paths = Paths::in_dir(folder.path());
    let master_password = account_on_disk(CLASSIC, &paths);
    let (name, name_kept) = marked("name");
    let (username, username_kept) = marked("username");
    let (password, password_kept) = marked("password");
    let (notes, notes_kept) = marked("notes");
    let (website, website_kept) = marked("website.example");
    let ids = items_on_disk(
        CLASSIC,
        &paths,
        &[NewItem {
            username: Some(username),
            password: Some(password),
            notes: Some(notes),
            uris: vec![UriInput {
                uri: format!("https://{website}/login"),
                matching: UriMatch::default(),
            }],
            ..NewItem::named(ItemKind::Login, &name)
        }],
    );
    drop(name);
    drop(website);
    let all = [
        ("name", &name_kept),
        ("username", &username_kept),
        ("password", &password_kept),
        ("notes", &notes_kept),
        ("website", &website_kept),
    ];
    // The vault on disk is encrypted, and what was encrypted for it has been let go of.
    for (what, kept) in all {
        assert_eq!(found(&mut memory, kept), 0, "the {what} before unlocking");
    }

    let host = ShellHost::start(Some(folder.path()), false, || {}).unwrap();
    let app = host.app().clone();
    app.unlock(&master_password);
    until("the vault to unlock", || {
        app.view().screen == Screen::Unlocked
    });

    // An unlocked vault has its items' names, usernames, and websites decrypted, to list
    // and to search them: they are in memory, which is how this test knows it can see.
    let row = |app: &nw_core::App| app.view().items.iter().any(|row| row.id == ids[0]);
    assert!(row(&app));
    for (what, kept) in [("name", &name_kept), ("username", &username_kept)] {
        assert!(found(&mut memory, kept) > 0, "the {what} while unlocked");
    }
    // A password is not: it is decrypted when someone looks at it, and gone once they let
    // go of it, with the vault still unlocked.
    assert_eq!(
        found(&mut memory, &password_kept),
        0,
        "the password, unasked for"
    );
    app.select(Some(&ids[0]));
    until("the item to be shown", || {
        app.view()
            .detail
            .as_ref()
            .is_some_and(|detail| detail.id == ids[0])
    });
    let detail = app.view().detail.clone().unwrap();
    let concealed = detail
        .fields
        .iter()
        .position(|field| field.role == nw_core::FieldRole::Password)
        .unwrap();
    let revealed = app.reveal(&ids[0], concealed).unwrap();
    assert_eq!(
        revealed
            .bytes()
            .map(|byte| byte ^ MASK)
            .collect::<Vec<u8>>(),
        password_kept
    );
    assert!(
        found(&mut memory, &password_kept) > 0,
        "the password while it is shown"
    );
    drop(revealed);
    drop(detail);
    // The app works on other threads too, which let go a moment after they are done.
    until("the password to be gone once it is let go of", || {
        found(&mut memory, &password_kept) == 0
    });

    // Locking lets go of everything, and nothing of the item is left anywhere.
    app.lock();
    until("the vault to lock", || app.view().screen == Screen::Locked);
    for (what, kept) in all {
        until(&format!("the {what} to be gone after locking"), || {
            found(&mut memory, kept) == 0
        });
    }
}
