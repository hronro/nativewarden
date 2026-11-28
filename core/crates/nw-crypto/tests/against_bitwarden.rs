//! This crate held against Bitwarden's own implementation, in both directions: whatever one
//! of the two writes, the other has to read, and what one refuses the other should too.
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
use nw_crypto::{Error, Kdf, MasterKey, PrivateKey, PublicKey, SymmetricKey};
use serde_json::{Value, json};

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
    b64(&*key.to_bytes())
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
