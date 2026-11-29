//! This crate held against Bitwarden's own implementation, in both directions: whatever one
//! of the two writes, the other has to read, and what one refuses the other should too.
//!
//! The newer encryption is only read by this crate, so there the comparison runs one way:
//! what Bitwarden's implementation writes, this crate has to read. The other way round it
//! is the tests' own writer that is held against Bitwarden's implementation, so that what the
//! other tests are built on is known to be the real thing.
//!
//! Bitwarden's implementation is not a dependency of anything here. It is built as a program
//! of its own, in `core/reference`, and asked questions over a pipe. That keeps the versions
//! it pins away from what is shipped, and means the two sides share nothing but the formats.
//!
//! Building it fetches and compiles Bitwarden's crate, which takes a few minutes the first
//! time and needs the network, so these tests are ignored unless asked for:
//!
//! ```sh
//! cargo test -p nw-crypto -- --ignored
//! ```

use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::LazyLock,
};

use data_encoding::BASE64;
use nw_crypto::{
    Error, Kdf, MasterKey, PrivateKey, PublicKey, SealedAs, SendSecret, SymmetricKey,
    cbor::Value as Cbor,
};
use serde_json::{Value, json};

mod support;
use support::{Cipher, Made, holds, padded, sealing, write};

/// Bitwarden's implementation, running, and ready to be asked.
struct Reference {
    process: Child,
    questions: ChildStdin,
    answers: BufReader<ChildStdout>,
}

/// Builds the reference program once for all the tests.
static PROGRAM: LazyLock<PathBuf> = LazyLock::new(|| {
    let core = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // Next to the workspace's own build output, wherever that has been put.
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| core.join("target"), PathBuf::from)
        .join("reference");
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .arg("build")
        .arg("--locked")
        .arg("--manifest-path")
        .arg(core.join("reference/Cargo.toml"))
        .arg("--target-dir")
        .arg(&target);
    // Cargo describes the package under test to its tests through the environment. Passed
    // on, that would read as changed settings to build scripts that watch them.
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if ["CARGO_PKG_", "CARGO_MANIFEST_", "CARGO_BIN_"]
            .iter()
            .any(|prefix| text.starts_with(prefix))
            || [
                "CARGO_CRATE_NAME",
                "CARGO_PRIMARY_PACKAGE",
                "CARGO_TARGET_TMPDIR",
                "OUT_DIR",
            ]
            .contains(&&*text)
        {
            cargo.env_remove(&name);
        }
    }
    let output = cargo.output().expect("cargo should run");
    assert!(
        output.status.success(),
        "building Bitwarden's implementation failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    target
        .join("debug/nw-reference")
        .with_extension(std::env::consts::EXE_EXTENSION)
});

impl Reference {
    fn start() -> Self {
        let mut process = Command::new(&*PROGRAM)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the reference program should start");
        Self {
            questions: process.stdin.take().unwrap(),
            answers: BufReader::new(process.stdout.take().unwrap()),
            process,
        }
    }

    /// Asks one question. `Err` is Bitwarden's implementation refusing, in its own words.
    fn ask(&mut self, question: Value) -> Result<Value, String> {
        writeln!(self.questions, "{question}").expect("ask the reference program");
        let mut answer = String::new();
        self.answers
            .read_line(&mut answer)
            .expect("hear from the reference program");
        let answer: Value = serde_json::from_str(&answer)
            .unwrap_or_else(|_| panic!("the reference program said {answer:?}"));
        match answer.get("error").and_then(Value::as_str) {
            Some(error) => Err(error.to_owned()),
            None => Ok(answer["ok"].clone()),
        }
    }

    /// Asks a question that has to have an answer, and returns one field of it.
    fn told(&mut self, question: Value, field: &str) -> String {
        let answer = self.ask(question.clone()).unwrap_or_else(|error| {
            panic!("Bitwarden's implementation refused {question}: {error}")
        });
        answer[field]
            .as_str()
            .unwrap_or_else(|| panic!("the answer has no {field}: {answer}"))
            .to_owned()
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Repeatable noise, so that a failure can be run again.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }
}

fn b64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

fn from_b64(text: &str) -> Vec<u8> {
    BASE64.decode(text.as_bytes()).expect("base64")
}

fn key_text(key: &SymmetricKey) -> String {
    b64(&key.to_bytes())
}

fn kdf_json(kdf: &Kdf) -> Value {
    match *kdf {
        Kdf::Pbkdf2 { iterations } => json!({ "kind": "pbkdf2", "iterations": iterations }),
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => json!({
            "kind": "argon2id", "iterations": iterations,
            "memory_mib": memory_mib, "parallelism": parallelism,
        }),
    }
}

const ARGON2: Kdf = Kdf::Argon2id {
    iterations: 3,
    memory_mib: 64,
    parallelism: 4,
};
const PBKDF2: Kdf = Kdf::Pbkdf2 {
    iterations: 600_000,
};

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn the_same_password_proves_itself_the_same_way() {
    let mut bitwarden = Reference::start();
    let accounts = [
        ("correct horse battery staple", "someone@example.com"),
        // The address is the salt, and both have to treat it the same way.
        ("correct horse battery staple", "  Someone@Example.COM "),
        ("pässwörd ☕ 密码", "ünïcödé@exämple.com"),
        ("", "empty@example.com"),
        (" spaces around ", "spaces@example.com"),
    ];
    let settings = [
        PBKDF2,
        Kdf::Pbkdf2 { iterations: 5_000 },
        Kdf::Pbkdf2 {
            iterations: 100_001,
        },
        ARGON2,
        Kdf::Argon2id {
            iterations: 2,
            memory_mib: 16,
            parallelism: 1,
        },
        Kdf::Argon2id {
            iterations: 10,
            memory_mib: 19,
            parallelism: 3,
        },
    ];
    for (password, email) in accounts {
        for kdf in &settings {
            let ours = MasterKey::derive(password, email, kdf)
                .unwrap()
                .server_hash(password);
            let theirs = bitwarden.told(
                json!({ "op": "derive", "password": password, "email": email, "kdf": kdf_json(kdf) }),
                "server_hash",
            );
            assert_eq!(ours, theirs, "{password:?} {email:?} {kdf:?}");
        }
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn both_refuse_the_same_weak_settings() {
    let mut bitwarden = Reference::start();
    let argon2 = |iterations, memory_mib, parallelism| Kdf::Argon2id {
        iterations,
        memory_mib,
        parallelism,
    };
    // Either side of each floor.
    let settings = [
        Kdf::Pbkdf2 { iterations: 1 },
        Kdf::Pbkdf2 { iterations: 4_999 },
        Kdf::Pbkdf2 { iterations: 5_000 },
        argon2(1, 16, 1),
        argon2(2, 16, 1),
        argon2(2, 15, 1),
        argon2(3, 16, 1),
        argon2(2, 17, 1),
        argon2(2, 16, 2),
    ];
    for kdf in settings {
        let ours = MasterKey::derive("password", "someone@example.com", &kdf).is_ok();
        let theirs = bitwarden
            .ask(json!({
                "op": "derive", "password": "password", "email": "someone@example.com",
                "kdf": kdf_json(&kdf),
            }))
            .is_ok();
        assert_eq!(
            ours, theirs,
            "{kdf:?}: we accept {ours}, Bitwarden accepts {theirs}"
        );
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn each_opens_the_user_key_the_other_wrapped() {
    let mut bitwarden = Reference::start();
    for kdf in [PBKDF2, ARGON2] {
        let (password, email) = ("correct horse battery staple", "Someone@Example.com");
        let account = json!({ "password": password, "email": email, "kdf": kdf_json(&kdf) });
        let with = |op: &str, extra: Value| {
            let mut question = account.clone();
            question["op"] = json!(op);
            for (name, value) in extra.as_object().into_iter().flatten() {
                question[name] = value.clone();
            }
            question
        };
        let master_key = MasterKey::derive(password, email, &kdf).unwrap();

        // Theirs, opened by us.
        let made = bitwarden.ask(with("make_user_key", json!({}))).unwrap();
        let protected = made["protected"].as_str().unwrap();
        let user_key = master_key.unwrap_user_key(protected).unwrap();
        assert_eq!(key_text(&user_key), made["user_key"].as_str().unwrap());

        // Ours, opened by them.
        let user_key = SymmetricKey::generate().unwrap();
        let protected = master_key.wrap_user_key(&user_key).unwrap();
        let opened = bitwarden.told(
            with("open_user_key", json!({ "protected": protected })),
            "user_key",
        );
        assert_eq!(opened, key_text(&user_key));

        // And with the wrong password, by neither.
        let wrong = MasterKey::derive("not the password", email, &kdf).unwrap();
        assert_eq!(
            wrong.unwrap_user_key(&protected).unwrap_err(),
            Error::NotAuthentic
        );
        let mut question = with("open_user_key", json!({ "protected": protected }));
        question["password"] = json!("not the password");
        assert!(bitwarden.ask(question).is_err());
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn each_reads_what_the_other_encrypted() {
    let mut bitwarden = Reference::start();
    let mut noise = Noise(0x0123_4567_89AB_CDEF);
    // Every length around the block boundaries, and a few long ones.
    let lengths = (0..=66).chain([127, 128, 129, 1_000, 65_536, 65_537]);
    for length in lengths {
        let key = SymmetricKey::generate().unwrap();
        let plaintext = noise.bytes(length);

        let theirs = bitwarden.told(
            json!({ "op": "encrypt", "key": key_text(&key), "plaintext": b64(&plaintext) }),
            "value",
        );
        assert_eq!(
            *key.decrypt(&theirs).unwrap(),
            plaintext,
            "theirs, {length} bytes"
        );

        let ours = key.encrypt(&plaintext).unwrap();
        let read = bitwarden.told(
            json!({ "op": "decrypt", "key": key_text(&key), "value": ours }),
            "plaintext",
        );
        assert_eq!(from_b64(&read), plaintext, "ours, {length} bytes");
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn each_reads_the_files_the_other_stored() {
    let mut bitwarden = Reference::start();
    let mut noise = Noise(0xFEDC_BA98_7654_3210);
    for length in [0, 1, 15, 16, 17, 4_096, 100_000] {
        let key = SymmetricKey::generate().unwrap();
        let contents = noise.bytes(length);

        let theirs = bitwarden.told(
            json!({ "op": "encrypt_file", "key": key_text(&key), "contents": b64(&contents) }),
            "stored",
        );
        assert_eq!(
            *key.decrypt_file(&from_b64(&theirs)).unwrap(),
            contents,
            "theirs, {length} bytes"
        );

        let ours = key.encrypt_file(&contents).unwrap();
        let read = bitwarden.told(
            json!({ "op": "decrypt_file", "key": key_text(&key), "stored": b64(&ours) }),
            "contents",
        );
        assert_eq!(from_b64(&read), contents, "ours, {length} bytes");
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn the_secret_of_a_send_makes_the_same_key_and_the_same_proof_for_both() {
    let mut bitwarden = Reference::start();
    let mut noise = Noise(0x0F1E_2D3C_4B5A_6978);
    for round in 0..3 {
        let secret = SendSecret::from_bytes(&noise.bytes(SendSecret::LENGTH)).unwrap();
        let in_base64 = b64(&secret.to_bytes());

        // The key, and with it what either writes for the other to read.
        let key = secret.key().unwrap();
        let theirs = bitwarden.told(json!({ "op": "send_key", "secret": in_base64 }), "key");
        assert_eq!(theirs, key_text(&key), "round {round}");
        let said = noise.bytes(40);
        let written = bitwarden.told(
            json!({ "op": "encrypt", "key": theirs, "plaintext": b64(&said) }),
            "value",
        );
        assert_eq!(*key.decrypt(&written).unwrap(), said);
        let read = bitwarden.told(
            json!({ "op": "decrypt", "key": theirs, "value": key.encrypt(&said).unwrap() }),
            "plaintext",
        );
        assert_eq!(from_b64(&read), said);

        // What the server is given in place of a password.
        for password in ["", "a", "correct horse battery staple", "pässwörd ☕ 密码"] {
            let theirs = bitwarden.told(
                json!({ "op": "send_password", "secret": in_base64, "password": password }),
                "proof",
            );
            assert_eq!(theirs, secret.password_proof(password), "{password:?}");
        }

        // The owner's copy of the secret, as Bitwarden's implementation puts it away under
        // a user key of each kind, and as this crate does under the kind it writes with.
        let user_key = SymmetricKey::generate().unwrap();
        let kept = bitwarden.told(
            json!({ "op": "encrypt", "key": key_text(&user_key), "plaintext": in_base64 }),
            "value",
        );
        assert_eq!(
            *user_key.unwrap_send_secret(&kept).unwrap().to_bytes(),
            *secret.to_bytes()
        );
        let read = bitwarden.told(
            json!({
                "op": "decrypt", "key": key_text(&user_key),
                "value": user_key.wrap_send_secret(&secret).unwrap(),
            }),
            "plaintext",
        );
        assert_eq!(read, in_base64);
        for (kind, _) in NEWER {
            let (written, user_key) = their_key(&mut bitwarden, kind);
            let kept = bitwarden.told(
                json!({ "op": "encrypt", "key": written, "plaintext": in_base64 }),
                "value",
            );
            assert!(kept.starts_with("7."), "{kind}");
            assert_eq!(
                *user_key.unwrap_send_secret(&kept).unwrap().to_bytes(),
                *secret.to_bytes(),
                "{kind}"
            );
        }
    }

    // Both want sixteen bytes and nothing else.
    for length in [0, 15, 17, 32] {
        let secret = noise.bytes(length);
        assert!(
            bitwarden
                .ask(json!({ "op": "send_key", "secret": b64(&secret) }))
                .is_err()
        );
        assert_eq!(
            SendSecret::from_bytes(&secret).unwrap_err(),
            Error::KeyLength(length)
        );
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn key_pairs_made_by_either_work_for_both() {
    let mut bitwarden = Reference::start();
    let user_key = SymmetricKey::generate().unwrap();

    // A key pair of theirs: we unwrap the private key, and each wraps a key for it.
    let made = bitwarden
        .ask(json!({ "op": "make_key_pair", "user_key": key_text(&user_key) }))
        .unwrap();
    let (wrapped_private, public) = (
        made["private"].as_str().unwrap(),
        made["public"].as_str().unwrap(),
    );
    let private = user_key.unwrap_private_key(wrapped_private).unwrap();
    assert_eq!(b64(&private.public_key().to_spki_der().unwrap()), public);

    let shared = SymmetricKey::generate().unwrap();
    let by_them = bitwarden.told(
        json!({ "op": "wrap_key_for", "public": public, "key": key_text(&shared) }),
        "value",
    );
    assert_eq!(
        key_text(&private.unwrap_key(&by_them).unwrap()),
        key_text(&shared)
    );

    let by_us = PublicKey::from_spki_der(&from_b64(public))
        .unwrap()
        .wrap_key(&shared)
        .unwrap();
    let opened = bitwarden.told(
        json!({
            "op": "open_wrapped_key", "user_key": key_text(&user_key),
            "private": wrapped_private, "value": by_us,
        }),
        "key",
    );
    assert_eq!(opened, key_text(&shared));

    // A key pair of ours: they unwrap the private key, and open what each wrapped for it.
    let private = PrivateKey::generate().unwrap();
    let wrapped_private = user_key.wrap_private_key(&private).unwrap();
    let public = b64(&private.public_key().to_spki_der().unwrap());
    let by_them = bitwarden.told(
        json!({ "op": "wrap_key_for", "public": public, "key": key_text(&shared) }),
        "value",
    );
    assert_eq!(
        key_text(&private.unwrap_key(&by_them).unwrap()),
        key_text(&shared)
    );
    for value in [by_them, private.public_key().wrap_key(&shared).unwrap()] {
        let opened = bitwarden.told(
            json!({
                "op": "open_wrapped_key", "user_key": key_text(&user_key),
                "private": wrapped_private, "value": value,
            }),
            "key",
        );
        assert_eq!(opened, key_text(&shared));
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn we_read_nothing_altered_that_bitwarden_would_not() {
    let mut bitwarden = Reference::start();
    let mut noise = Noise(0x5DEE_CE66_D1CE_4E5B);
    let key = SymmetricKey::generate().unwrap();
    let (mut both_refused, mut only_we_refused) = (0, Vec::new());

    for round in 0..3_000 {
        let length = noise.below(80);
        let plaintext = noise.bytes(length);
        let genuine = key.encrypt(&plaintext).unwrap();
        let rest = genuine.strip_prefix("2.").unwrap();
        let mut parts: Vec<Vec<u8>> = rest.split('|').map(from_b64).collect();

        // One alteration: a flipped bit, a part cut short or lengthened, parts swapped or
        // dropped, another type in front.
        let mut kind = "2".to_owned();
        match noise.below(7) {
            0 | 1 => {
                let part = noise.below(3);
                let byte = noise.below(parts[part].len());
                parts[part][byte] ^= 1 << noise.below(8);
            }
            2 => {
                let part = noise.below(3);
                let keep = noise.below(parts[part].len());
                parts[part].truncate(keep);
            }
            3 => {
                let part = noise.below(3);
                let length = 1 + noise.below(16);
                let extra = noise.bytes(length);
                parts[part].extend(extra);
            }
            4 => parts.swap(noise.below(3), noise.below(3)),
            5 => {
                parts.remove(noise.below(3));
            }
            _ => kind = ["0", "1", "3", "4", "6", "8", ""][noise.below(7)].to_owned(),
        }
        let encoded: Vec<String> = parts.iter().map(|part| b64(part)).collect();
        let altered = if kind.is_empty() {
            encoded.join("|")
        } else {
            format!("{kind}.{}", encoded.join("|"))
        };
        if altered == genuine {
            continue;
        }

        let ours = key.decrypt(&altered);
        let theirs =
            bitwarden.ask(json!({ "op": "decrypt", "key": key_text(&key), "value": altered }));
        match (ours, theirs) {
            (Err(_), Err(_)) => both_refused += 1,
            (Err(_), Ok(_)) => only_we_refused.push(altered),
            // Whatever was altered, reading it at all is the failure.
            (Ok(_), _) => panic!("round {round}: we decrypted the altered value {altered}"),
        }
    }
    assert!(
        both_refused > 2_000,
        "only {both_refused} alterations were refused by both"
    );
    // Being stricter than Bitwarden's implementation would be allowed, but there is nothing
    // of that kind here, and the day there is deserves a look.
    assert!(
        only_we_refused.is_empty(),
        "Bitwarden's implementation read {} altered values that we refused, such as {:?}",
        only_we_refused.len(),
        only_we_refused.first()
    );
}

// ---------------------------------------------------------------------------------------
// The newer encryption
// ---------------------------------------------------------------------------------------

/// The kinds of key that encrypt values in the newer encryption, by Bitwarden's
/// implementation's names for them here and by the tests' own.
const NEWER: [(&str, Cipher); 2] = [
    ("xchacha20-poly1305", Cipher::XChaCha20Poly1305),
    ("xaes-256-gcm", Cipher::XAes256Gcm),
];

/// A key Bitwarden's implementation made: as it wrote it, and as we read it.
fn their_key(bitwarden: &mut Reference, kind: &str) -> (String, SymmetricKey) {
    let written = bitwarden.told(json!({ "op": "make_key", "kind": kind }), "key");
    let key = SymmetricKey::from_bytes(&from_b64(&written))
        .unwrap_or_else(|error| panic!("a {kind} key of theirs is not one of ours: {error}"));
    // Written again, it is what it was read from.
    assert_eq!(key_text(&key), written, "{kind}");
    (written, key)
}

/// What was read from CBOR, as the JSON Bitwarden's implementation was given to seal.
fn json_of(value: &Cbor) -> Value {
    match value {
        Cbor::Null => Value::Null,
        Cbor::Bool(bool) => json!(bool),
        Cbor::Integer(integer) => match u64::try_from(*integer) {
            Ok(positive) => json!(positive),
            Err(_) => json!(i64::try_from(*integer).expect("a number JSON can hold")),
        },
        Cbor::Float(float) => json!(float),
        Cbor::Text(text) => json!(text),
        Cbor::Bytes(bytes) => json!(bytes),
        Cbor::Array(items) => items.iter().map(json_of).collect(),
        Cbor::Map(pairs) => Value::Object(
            pairs
                .iter()
                .map(|(key, value)| match key {
                    Cbor::Text(key) => (key.clone(), json_of(value)),
                    other => panic!("a key that is not text: {other:?}"),
                })
                .collect(),
        ),
        Cbor::Tagged(_, value) => json_of(value),
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn we_read_what_bitwarden_writes_with_keys_of_the_newer_kinds() {
    let mut bitwarden = Reference::start();
    let mut noise = Noise(0x1357_9BDF_0246_8ACE);
    for (kind, _) in NEWER {
        let (written, key) = their_key(&mut bitwarden, kind);
        assert!(!key.can_encrypt(), "{kind}");

        // Text of every length around the steps its padding goes up in.
        let letters: Vec<char> = "pässwörd ☕ 密码 plain ascii".chars().collect();
        for length in (0..=66).chain([95, 96, 97, 127, 128, 129, 1_000, 70_000]) {
            let text: String = (0..length)
                .map(|_| letters[noise.below(letters.len())])
                .collect();
            let theirs = bitwarden.told(
                json!({ "op": "encrypt_text", "key": written, "text": text }),
                "value",
            );
            assert!(theirs.starts_with("7."), "{kind}");
            assert_eq!(
                key.decrypt_text(&theirs).unwrap(),
                text,
                "{kind}, {length} letters"
            );
        }

        // Bytes, which are not padded, and files, which are bytes with the type in front.
        for length in (0..=34).chain([255, 256, 257, 65_536, 100_000]) {
            let plaintext = noise.bytes(length);
            let theirs = bitwarden.told(
                json!({ "op": "encrypt", "key": written, "plaintext": b64(&plaintext) }),
                "value",
            );
            assert_eq!(
                *key.decrypt(&theirs).unwrap(),
                plaintext,
                "{kind}, {length} bytes"
            );
            let theirs = bitwarden.told(
                json!({ "op": "encrypt_file", "key": written, "contents": b64(&plaintext) }),
                "stored",
            );
            let stored = from_b64(&theirs);
            assert_eq!(stored[0], 7, "{kind}");
            assert_eq!(
                *key.decrypt_file(&stored).unwrap(),
                plaintext,
                "{kind}, a file of {length} bytes"
            );
        }
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn we_unwrap_every_kind_of_key_from_under_every_kind() {
    let mut bitwarden = Reference::start();
    let wrapping_kinds = ["classic", "xchacha20-poly1305", "xaes-256-gcm"];
    let wrapped_kinds = [
        "classic",
        "xchacha20-poly1305",
        "xaes-256-gcm",
        "aes-256-gcm",
    ];
    for wrapping_kind in wrapping_kinds {
        for wrapped_kind in wrapped_kinds {
            let what = format!("a {wrapped_kind} key under a {wrapping_kind} key");
            let (wrapping_text, wrapping) = their_key(&mut bitwarden, wrapping_kind);
            let (wrapped_text, wrapped) = their_key(&mut bitwarden, wrapped_kind);

            let theirs = bitwarden.told(
                json!({ "op": "wrap_key", "wrapping": wrapping_text, "key": wrapped_text }),
                "value",
            );
            let unwrapped = wrapping.unwrap_key(&theirs).unwrap_or_else(|error| {
                panic!("{what}: {error}");
            });
            assert_eq!(key_text(&unwrapped), wrapped_text, "{what}");

            // The key that came out does what the key that went in did.
            if wrapped_kind != "aes-256-gcm" {
                let value = bitwarden.told(
                    json!({ "op": "encrypt_text", "key": wrapped_text, "text": "under it" }),
                    "value",
                );
                assert_eq!(
                    unwrapped.decrypt_text(&value).unwrap(),
                    "under it",
                    "{what}"
                );
            }

            // Under a key we write with, we wrap as well, and they unwrap.
            if wrapping.can_encrypt() {
                let ours = wrapping.wrap_key(&wrapped).unwrap();
                let read = bitwarden.told(
                    json!({ "op": "unwrap_key", "wrapping": wrapping_text, "value": ours }),
                    "key",
                );
                assert_eq!(read, wrapped_text, "{what}, wrapped by us");
            }

            // No other key unwraps it.
            let (_, stranger) = their_key(&mut bitwarden, wrapping_kind);
            assert!(stranger.unwrap_key(&theirs).is_err(), "{what}");
        }
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn a_user_key_of_a_newer_kind_is_kept_under_the_master_key_by_both() {
    let mut bitwarden = Reference::start();
    for kdf in [PBKDF2, ARGON2] {
        let (password, email) = ("correct horse battery staple", "Someone@Example.com");
        let master_key = MasterKey::derive(password, email, &kdf).unwrap();
        for (kind, _) in NEWER {
            let (user_key_text, user_key) = their_key(&mut bitwarden, kind);
            let account = |op: &str| json!({ "op": op, "password": password, "email": email, "kdf": kdf_json(&kdf) });

            // Wrapped by them, opened by us.
            let mut question = account("wrap_user_key");
            question["user_key"] = json!(user_key_text);
            let theirs = bitwarden.told(question, "protected");
            assert!(theirs.starts_with("2."), "{kind}");
            assert_eq!(
                key_text(&master_key.unwrap_user_key(&theirs).unwrap()),
                user_key_text,
                "{kind}"
            );
            let wrong = MasterKey::derive("not the password", email, &kdf).unwrap();
            assert_eq!(
                wrong.unwrap_user_key(&theirs).unwrap_err(),
                Error::NotAuthentic
            );

            // Wrapped by us, opened by them.
            let mut question = account("open_user_key");
            question["protected"] = json!(master_key.wrap_user_key(&user_key).unwrap());
            assert_eq!(
                bitwarden.told(question, "user_key"),
                user_key_text,
                "{kind}"
            );
        }
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn key_pairs_are_kept_under_keys_of_the_newer_kinds() {
    let mut bitwarden = Reference::start();
    for (kind, _) in NEWER {
        let (user_key_text, user_key) = their_key(&mut bitwarden, kind);
        let made = bitwarden
            .ask(json!({ "op": "make_key_pair", "user_key": user_key_text }))
            .unwrap();
        let (wrapped_private, public) = (
            made["private"].as_str().unwrap(),
            made["public"].as_str().unwrap(),
        );
        assert!(wrapped_private.starts_with("7."), "{kind}");
        let private = user_key.unwrap_private_key(wrapped_private).unwrap();
        assert_eq!(b64(&private.public_key().to_spki_der().unwrap()), public);
        // The private key is not taken for a symmetric key, or read by another key.
        assert_eq!(
            user_key.unwrap_key(wrapped_private).unwrap_err(),
            Error::WrongKind
        );
        let (_, stranger) = their_key(&mut bitwarden, kind);
        assert_eq!(
            stranger.unwrap_private_key(wrapped_private).unwrap_err(),
            Error::WrongKey
        );

        // A key of any kind shared with the pair, which is how an organisation's key gets
        // to a member: wrapped by them and by us, opened by us and by them.
        for shared_kind in ["classic", "xchacha20-poly1305", "xaes-256-gcm"] {
            let (shared_text, shared) = their_key(&mut bitwarden, shared_kind);
            let by_them = bitwarden.told(
                json!({ "op": "wrap_key_for", "public": public, "key": shared_text }),
                "value",
            );
            assert_eq!(
                key_text(&private.unwrap_key(&by_them).unwrap()),
                shared_text,
                "{shared_kind} under {kind}"
            );
            let by_us = private.public_key().wrap_key(&shared).unwrap();
            let opened = bitwarden.told(
                json!({
                    "op": "open_wrapped_key", "user_key": user_key_text,
                    "private": wrapped_private, "value": by_us,
                }),
                "key",
            );
            assert_eq!(opened, shared_text, "{shared_kind} under {kind}");
        }
    }
}

/// Contents to seal: every kind of thing JSON can say, and text of lengths that carry the
/// whole across each step of the padding.
fn contents_to_seal(noise: &mut Noise) -> Vec<Value> {
    let mut contents = vec![
        json!({}),
        json!({ "name": "An item" }),
        json!({
            "name": "Ünïcödé ☕ 密码",
            "notes": null,
            "favorite": true,
            "edit": false,
            "reprompt": 0,
            "revision": 18_446_744_073_709_551_615u64,
            "offset": -9_223_372_036_854_775_808i64,
            "small": -1,
            "ratio": 1.5,
            "tenth": 0.1,
            "tiny": 5.0e-324,
            "huge": 1.797_693_134_862_315_7e308,
            "typeData": {
                "type": "login",
                "username": "someone@example.com",
                "password": "correct horse battery staple",
                "totp": null,
                "uris": [
                    { "uri": "https://example.com", "match": null },
                    { "uri": "https://example.org", "match": 1 },
                ],
            },
            "fields": [
                { "name": "", "value": "", "type": 0 },
                [[[]]],
                [1, "two", 3.0, null, [true]],
            ],
        }),
    ];
    for length in (0..140).step_by(7).chain([4_000, 70_000]) {
        let letters: String = (0..length)
            .map(|_| char::from(b'a' + noise.below(26) as u8))
            .collect();
        contents.push(json!({ "notes": letters }));
    }
    contents
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn we_open_what_bitwarden_seals() {
    let mut bitwarden = Reference::start();
    let mut noise = Noise(0x0F1E_2D3C_4B5A_6978);
    for kind in ["classic", "xchacha20-poly1305", "xaes-256-gcm"] {
        let (key_text, key) = their_key(&mut bitwarden, kind);
        let (_, stranger) = their_key(&mut bitwarden, kind);
        for contents in contents_to_seal(&mut noise) {
            let sealed = bitwarden
                .ask(json!({ "op": "seal", "key": key_text, "contents": contents }))
                .unwrap();
            let (sealed, wrapped_key) = (
                sealed["sealed"].as_str().unwrap(),
                sealed["wrapped_key"].as_str().unwrap(),
            );
            let opened = key
                .unseal(wrapped_key, sealed, SealedAs::VaultItem)
                .unwrap_or_else(|error| panic!("sealed under a {kind} key: {error}"));
            let read = nw_crypto::cbor::decode(&opened).unwrap();
            assert_eq!(
                json_of(&read),
                json!({ "version": "1", "content": contents }),
                "sealed under a {kind} key"
            );
            // Nothing but the key it was wrapped for opens it.
            assert!(
                stranger
                    .unseal(wrapped_key, sealed, SealedAs::VaultItem)
                    .is_err()
            );
        }
    }
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn bitwarden_reads_what_these_tests_write_in_the_newer_encryption() {
    let mut bitwarden = Reference::start();
    let mut noise = Noise(0x7F4A_7C15_9E37_79B9);
    let classic = SymmetricKey::generate().unwrap();

    for cipher in Cipher::FOR_VALUES {
        let made = Made::new(cipher);
        let made_text = b64(&made.stored());

        // Text and bytes.
        for length in [0, 1, 31, 32, 33, 64, 500] {
            let text: String = (0..length)
                .map(|_| char::from(b'a' + noise.below(26) as u8))
                .collect();
            let read = bitwarden.told(
                json!({ "op": "decrypt_text", "key": made_text, "value": made.text(&text) }),
                "text",
            );
            assert_eq!(read, text, "{cipher:?}");

            let bytes = noise.bytes(length);
            let value = made.value(holds::bytes(), &bytes);
            let read = bitwarden.told(
                json!({ "op": "decrypt", "key": made_text, "value": value }),
                "plaintext",
            );
            assert_eq!(from_b64(&read), bytes, "{cipher:?}");
        }

        // Keys: a classic one written the old way, and a newer one written both ways.
        let value = made.value(holds::legacy_key(), &classic.to_bytes());
        let read = bitwarden.told(
            json!({ "op": "unwrap_key", "wrapping": made_text, "value": value }),
            "key",
        );
        assert_eq!(read, key_text(&classic), "{cipher:?}");
        for inner_cipher in Cipher::ALL {
            let inner = Made::new(inner_cipher);
            for value in [
                made.value(holds::legacy_key(), &inner.stored()),
                made.value(holds::cose_key(), &inner.described()),
                classic.encrypt(&inner.stored()).unwrap(),
            ] {
                let wrapping = if value.starts_with("2.") {
                    key_text(&classic)
                } else {
                    made_text.clone()
                };
                let read = bitwarden.told(
                    json!({ "op": "unwrap_key", "wrapping": wrapping, "value": value }),
                    "key",
                );
                assert_eq!(
                    read,
                    b64(&inner.stored()),
                    "{inner_cipher:?} under {cipher:?}"
                );
            }
        }
    }

    // Sealed data, under each kind of key that seals.
    let contents = write::map(&[
        (write::text("version"), write::text("1")),
        (
            write::text("content"),
            write::map(&[
                (write::text("name"), write::text("An item")),
                (write::text("reprompt"), write::int(0)),
                (write::text("offset"), write::int(-70_000)),
            ]),
        ),
    ]);
    for cipher in Cipher::ALL {
        let content_key = Made::new(cipher);
        let sealed = content_key
            .message(&sealing(&content_key), &padded(&contents, 64))
            .as_base64();
        let wrapped_key = classic.encrypt(&content_key.stored()).unwrap();
        let read = bitwarden
            .ask(json!({
                "op": "unseal", "key": key_text(&classic),
                "sealed": sealed, "wrapped_key": wrapped_key,
            }))
            .unwrap_or_else(|error| panic!("sealed with {cipher:?}: {error}"));
        assert_eq!(
            read["contents"],
            json!({ "name": "An item", "reprompt": 0, "offset": -70_000 }),
            "{cipher:?}"
        );
    }
}

/// One alteration of some bytes: a flipped bit, a byte taken out or put in, or the end cut
/// off.
fn altered(noise: &mut Noise, original: &[u8]) -> Vec<u8> {
    let mut bytes = original.to_vec();
    let at = noise.below(bytes.len());
    match noise.below(5) {
        0 | 1 => bytes[at] ^= 1 << noise.below(8),
        2 => {
            bytes.remove(at);
        }
        3 => bytes.insert(at, noise.next() as u8),
        _ => bytes.truncate(at),
    }
    bytes
}

#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn we_read_nothing_altered_in_the_newer_encryption_that_bitwarden_would_not() {
    let mut bitwarden = Reference::start();
    let mut noise = Noise(0x6A09_E667_F3BC_C908);
    let (mut both_refused, mut both_read) = (0, 0);
    let (mut only_we_refused, mut only_we_read) = (Vec::new(), Vec::new());

    // Values.
    for (kind, _) in NEWER {
        let (written, key) = their_key(&mut bitwarden, kind);
        for round in 0..1_500 {
            let text: String = (0..noise.below(70))
                .map(|_| char::from(b'a' + noise.below(26) as u8))
                .collect();
            let genuine = bitwarden.told(
                json!({ "op": "encrypt_text", "key": written, "text": text }),
                "value",
            );
            let message = from_b64(genuine.strip_prefix("7.").unwrap());
            let changed = altered(&mut noise, &message);
            if changed == message {
                continue;
            }
            let changed = format!("7.{}", b64(&changed));

            let ours = key.decrypt_text(&changed);
            let theirs =
                bitwarden.ask(json!({ "op": "decrypt_text", "key": written, "value": changed }));
            match (ours, theirs) {
                (Err(_), Err(_)) => both_refused += 1,
                (Err(_), Ok(_)) => only_we_refused.push(changed),
                // The part around the nonce is not authenticated and can be spelled in
                // more than one way. A value that is still read has to be the same value.
                (Ok(ours), theirs) => {
                    assert_eq!(ours, text, "{kind}, round {round}: {changed}");
                    match theirs {
                        Ok(theirs) => {
                            assert_eq!(theirs["text"], json!(text));
                            both_read += 1;
                        }
                        Err(_) => only_we_read.push(changed),
                    }
                }
            }
        }
    }

    // Sealed data.
    let (written, key) = their_key(&mut bitwarden, "classic");
    for round in 0..1_500 {
        let contents = json!({ "name": "An item", "round": round });
        let genuine = bitwarden
            .ask(json!({ "op": "seal", "key": written, "contents": contents }))
            .unwrap();
        let wrapped_key = genuine["wrapped_key"].as_str().unwrap();
        let sealed = from_b64(genuine["sealed"].as_str().unwrap());
        let changed = altered(&mut noise, &sealed);
        if changed == sealed {
            continue;
        }
        let changed = b64(&changed);

        let ours = key.unseal(wrapped_key, &changed, SealedAs::VaultItem);
        let theirs = bitwarden.ask(json!({
            "op": "unseal", "key": written, "sealed": changed, "wrapped_key": wrapped_key,
        }));
        match (ours, theirs) {
            (Err(_), Err(_)) => both_refused += 1,
            (Err(_), Ok(_)) => only_we_refused.push(changed),
            (Ok(ours), theirs) => {
                let ours = json_of(&nw_crypto::cbor::decode(&ours).unwrap());
                assert_eq!(
                    ours["content"], contents,
                    "sealed, round {round}: {changed}"
                );
                match theirs {
                    Ok(theirs) => {
                        assert_eq!(theirs["contents"], contents);
                        both_read += 1;
                    }
                    Err(_) => only_we_read.push(changed),
                }
            }
        }
    }

    assert!(
        both_refused > 4_000,
        "only {both_refused} alterations were refused by both"
    );
    // What both still read is the same value written differently, and there is next to none
    // of it.
    assert!(
        both_read < 20,
        "{both_read} altered values were read by both"
    );
    // Reading what Bitwarden's implementation refuses would be the one difference that
    // matters. Refusing what it reads is allowed, and is looked at when it happens.
    assert!(
        only_we_read.is_empty(),
        "we read {} altered values that Bitwarden's implementation refused, such as {:?}",
        only_we_read.len(),
        only_we_read.first()
    );
    assert!(
        only_we_refused.is_empty(),
        "Bitwarden's implementation read {} altered values that we refused, such as {:?}",
        only_we_refused.len(),
        only_we_refused.first()
    );
}

/// The places where this crate refuses something of the newer encryption that Bitwarden's
/// implementation reads. Each is something no client writes, so nothing is lost by it, and
/// each is here so that the difference is a decision and not an accident: should Bitwarden's
/// implementation start refusing one of these too, this test says so, and the list in the
/// README gets shorter.
#[test]
#[ignore = "builds Bitwarden's own implementation to compare with"]
fn where_this_crate_is_stricter_than_bitwarden_about_the_newer_encryption() {
    let mut bitwarden = Reference::start();
    let made = Made::new(Cipher::XAes256Gcm);
    let (key, made_text) = (made.key(), b64(&made.stored()));

    // Padding is written as so many bytes that each say how many. Bitwarden's implementation
    // goes by the last one alone.
    let value = made.value(holds::text(), b"text\x09\x09\x03");
    let theirs = bitwarden.told(
        json!({ "op": "decrypt_text", "key": made_text, "value": value }),
        "text",
    );
    assert_eq!(theirs, "text");
    assert_eq!(key.decrypt_text(&value).unwrap_err(), Error::Decrypt);

    // A value can say there is something in it that its reader has to understand.
    // Bitwarden's implementation does not look.
    let demanding = made
        .header(holds::text())
        .with(2, write::array(&[write::int(-99_999)]))
        .with(-99_999, write::text("understand this"));
    let value = made.message(&demanding, &padded(b"text", 32)).as_text();
    let theirs = bitwarden.told(
        json!({ "op": "decrypt_text", "key": made_text, "value": value }),
        "text",
    );
    assert_eq!(theirs, "text");
    assert!(matches!(key.decrypt_text(&value), Err(Error::Malformed(_))));

    // A private key is taken out of any value by Bitwarden's implementation, and here only
    // out of one that says it holds a private key.
    let private = PrivateKey::generate().unwrap();
    let shared = SymmetricKey::generate().unwrap();
    let wrapped_private = made.value(holds::bytes(), &private.to_pkcs8_der().unwrap());
    let theirs = bitwarden.told(
        json!({
            "op": "open_wrapped_key", "user_key": made_text, "private": wrapped_private,
            "value": private.public_key().wrap_key(&shared).unwrap(),
        }),
        "key",
    );
    assert_eq!(theirs, key_text(&shared));
    assert_eq!(
        key.unwrap_private_key(&wrapped_private).unwrap_err(),
        Error::WrongKind
    );

    // Sealed data says what it was sealed as, in numbers. Bitwarden's implementation passes
    // over a saying that is not a number, as if nothing had been said.
    let contents = write::map(&[
        (write::text("version"), write::text("1")),
        (write::text("content"), write::map(&[])),
    ]);
    let classic = SymmetricKey::generate().unwrap();
    let content_key = Made::new(Cipher::Aes256Gcm);
    let wrapped_key = classic.encrypt(&content_key.stored()).unwrap();
    let unsaid = sealing(&content_key).with(-80_001, write::text("an invitation"));
    let sealed = content_key
        .message(&unsaid, &padded(&contents, 64))
        .as_base64();
    let theirs = bitwarden
        .ask(json!({
            "op": "unseal", "key": key_text(&classic),
            "sealed": sealed, "wrapped_key": wrapped_key,
        }))
        .unwrap();
    assert_eq!(theirs["contents"], json!({}));
    assert!(matches!(
        classic.unseal(&wrapped_key, &sealed, SealedAs::VaultItem),
        Err(Error::Malformed(_))
    ));

    // A key says what kind of key it is. Bitwarden's implementation takes any kind that
    // has the fields of a symmetric one.
    let mut fields = made.fields();
    fields.retain(|(field, _)| *field != write::int(1));
    fields.push((write::int(1), write::int(1)));
    let not_symmetric = support::stored(&write::map(&fields));
    let theirs = bitwarden.told(
        json!({
            "op": "decrypt_text", "key": b64(&not_symmetric), "value": made.text("text"),
        }),
        "text",
    );
    assert_eq!(theirs, "text");
    assert!(matches!(
        SymmetricKey::from_bytes(&not_symmetric),
        Err(Error::Malformed(_))
    ));
}
