//! Test support: creates accounts and vault data on a real server.
//!
//! The live tests need a vault to read, with more in it than nativewarden can write yet, so
//! this crate does what a full client would: it derives keys, encrypts fields and calls the
//! server's write endpoints directly. It shares no code with `nw-core`, so that a mistake in
//! the core's reading of the protocol is not mirrored here.
//!
//! The cryptography is the exception: it is `nw-crypto`'s, as the core's is. A mistake there
//! would be mirrored, which is why that crate is held against Bitwarden's own implementation
//! in tests of its own, and why some of the tests that use this crate bring in Bitwarden's
//! official client as a third party.
//!
//! Everything panics on failure. That is the right behaviour for a test fixture.

mod mail;
mod recipient;
mod tls;

pub use mail::{MAIL_PORT_VARIABLE, Mailbox};
pub use recipient::{ReceivedSend, receive_send};
pub use tls::TlsFront;

use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use nw_crypto::{Kdf, MasterKey, PrivateKey, PublicKey, SymmetricKey};
use serde_json::{Value, json};

/// The environment variable that names the server the live tests run against, for example
/// `http://127.0.0.1:8181`. The tests are skipped unless it is set.
pub const SERVER_VARIABLE: &str = "NW_TEST_SERVER";

/// The server to test against, if one was configured.
pub fn server() -> Option<String> {
    std::env::var(SERVER_VARIABLE)
        .ok()
        .map(|server| server.trim_end_matches('/').to_owned())
        .filter(|server| !server.is_empty())
}

/// Which key derivation a test account uses.
#[derive(Clone, Copy)]
pub enum TestKdf {
    /// PBKDF2 with Bitwarden's current default iteration count.
    Pbkdf2,
    /// Argon2id with Bitwarden's default settings.
    Argon2id,
}

/// A login item to create.
#[derive(Default)]
pub struct LoginSpec<'a> {
    /// The item's name.
    pub name: &'a str,
    /// The login's username.
    pub username: Option<&'a str>,
    /// The login's password.
    pub password: Option<&'a str>,
    /// The authenticator key.
    pub totp: Option<&'a str>,
    /// The login's addresses.
    pub uris: &'a [&'a str],
    /// The item's notes.
    pub notes: Option<&'a str>,
    /// Custom fields as `(name, value, hidden)`.
    pub fields: &'a [(&'a str, &'a str, bool)],
    /// The folder to put the item in.
    pub folder_id: Option<&'a str>,
    /// Give the item its own key, as current official clients do, instead of encrypting it
    /// directly with the user or organisation key.
    pub item_key: bool,
    /// Have the item ask for the master password again before it gives up its secrets.
    pub reprompt: bool,
    /// Passwords the item is to have had before the one it has now, newest first.
    pub past_passwords: &'a [&'a str],
}

/// An organisation created by a test account.
pub struct TestOrganization {
    /// The organisation's id.
    pub id: String,
    /// The id of the organisation's default collection.
    pub collection_id: String,
    key: SymmetricKey,
}

/// A freshly registered account, logged in and able to write to its vault.
pub struct TestAccount {
    /// The server's address.
    pub server: String,
    /// The account's email address.
    pub email: String,
    /// The account's master password.
    pub password: String,
    http: reqwest::Client,
    user_id: String,
    user_key: SymmetricKey,
    public_key: PublicKey,
    password_hash: String,
    access_token: String,
}

impl TestAccount {
    /// Registers a new account with a random email address and logs in.
    pub async fn register(server: &str, kdf: TestKdf) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::new();
        let email = format!("nw-test-{}@example.com", uuid::Uuid::new_v4().simple());
        let password = format!("correct horse {}", uuid::Uuid::new_v4().simple());

        let (kdf, kdf_json) = match kdf {
            TestKdf::Pbkdf2 => (
                Kdf::Pbkdf2 {
                    iterations: 600_000,
                },
                json!({ "kdf": 0, "kdfIterations": 600_000 }),
            ),
            TestKdf::Argon2id => (
                Kdf::Argon2id {
                    iterations: 3,
                    memory_mib: 64,
                    parallelism: 4,
                },
                json!({ "kdf": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4 }),
            ),
        };

        // What every account has: a random user key under the master key, and a key pair
        // whose private half is under the user key.
        let master_key = MasterKey::derive(&password, &email, &kdf).expect("derive master key");
        let password_hash = master_key.server_hash(&password);
        let user_key = SymmetricKey::generate().expect("make a user key");
        let protected_user_key = master_key
            .wrap_user_key(&user_key)
            .expect("wrap the user key");
        let private_key = PrivateKey::generate().expect("make a key pair");
        let public_key = private_key.public_key();
        let encoded_public_key =
            BASE64.encode(&public_key.to_spki_der().expect("encode the public key"));
        let protected_private_key = user_key
            .wrap_private_key(&private_key)
            .expect("wrap the private key");

        // Registration is two steps. With email verification off, the server hands back the
        // token it would otherwise have emailed.
        let token = http
            .post(format!(
                "{server}/identity/accounts/register/send-verification-email"
            ))
            .json(&json!({ "email": email, "name": "nw test", "receiveMarketingEmails": false }))
            .send()
            .await
            .expect("request a registration token");
        let token = text_of(token, "request a registration token").await;
        let token = token.trim().trim_matches('"');

        let mut body = json!({
            "email": email,
            "emailVerificationToken": token,
            "masterPasswordHash": password_hash,
            "masterPasswordHint": null,
            "userSymmetricKey": protected_user_key,
            "userAsymmetricKeys": {
                "publicKey": encoded_public_key,
                "encryptedPrivateKey": protected_private_key,
            },
        });
        merge(&mut body, kdf_json);
        let response = http
            .post(format!("{server}/identity/accounts/register/finish"))
            .json(&body)
            .send()
            .await
            .expect("finish registration");
        text_of(response, "finish registration").await;

        let form = [
            ("grant_type", "password"),
            ("username", email.as_str()),
            ("password", password_hash.as_str()),
            ("scope", "api offline_access"),
            ("client_id", "web"),
            ("deviceType", "10"),
            ("deviceIdentifier", &uuid::Uuid::new_v4().to_string()),
            ("deviceName", "nw-testkit"),
        ];
        let response = http
            .post(format!("{server}/identity/connect/token"))
            .form(&form)
            .send()
            .await
            .expect("log in");
        let token: Value =
            serde_json::from_str(&text_of(response, "log in").await).expect("token JSON");
        let access_token = token["access_token"]
            .as_str()
            .expect("access token")
            .to_owned();

        let profile = http
            .get(format!("{server}/api/accounts/profile"))
            .bearer_auth(&access_token)
            .send()
            .await
            .expect("fetch the profile");
        let profile: Value =
            serde_json::from_str(&text_of(profile, "fetch the profile").await).expect("profile");
        let user_id = profile["id"].as_str().expect("user id").to_owned();

        Self {
            server: server.to_owned(),
            email,
            password,
            http,
            user_id,
            user_key,
            public_key,
            password_hash,
            access_token,
        }
    }

    /// Asks the server's icon service for a site's icon and waits for whatever it answers.
    ///
    /// A server looks for an icon the first time it is asked, and one that is cut off from
    /// the internet takes most of a minute to give up and answer with a placeholder. After
    /// this it knows its answer, and gives it at once to a test that asks next.
    pub async fn warm_icon(&self, host: &str) {
        let asked = self
            .http
            .get(format!("{}/icons/{host}/icon.png", self.server))
            .timeout(std::time::Duration::from_secs(120))
            .send()
            .await;
        if let Ok(answer) = asked {
            let _ = answer.bytes().await;
        }
    }

    /// Creates a folder and returns its id.
    pub async fn create_folder(&self, name: &str) -> String {
        let body = json!({ "name": encrypt(name, &self.user_key) });
        id_of(&self.post("/api/folders", &body).await)
    }

    /// Creates a login in the personal vault and returns its id.
    pub async fn create_login(&self, spec: &LoginSpec<'_>) -> String {
        let body = login_body(spec, &self.user_key, &self.user_id);
        id_of(&self.post("/api/ciphers", &body).await)
    }

    /// Creates an item from a ready-made template and returns its id.
    ///
    /// Every string value in `template` is encrypted with the user key, except `folderId`. This
    /// keeps the tests for cards, identities, notes and SSH keys short.
    pub async fn create_item(&self, mut template: Value) -> String {
        encrypt_strings(&mut template, &self.user_key);
        template["encryptedFor"] = json!(self.user_id);
        id_of(&self.post("/api/ciphers", &template).await)
    }

    /// Attaches a file to an item in the personal vault that has no key of its own, and returns
    /// the attachment's id.
    ///
    /// As current clients do, the file gets a key of its own: the contents are encrypted with
    /// it, and it and the file's name are encrypted with the item's key, here the user key.
    pub async fn attach(&self, item_id: &str, file_name: &str, contents: &[u8]) -> String {
        let file_key = SymmetricKey::generate().expect("make an attachment key");
        let wrapped_key = self
            .user_key
            .wrap_key(&file_key)
            .expect("wrap the attachment key");
        let encrypted = file_key
            .encrypt_file(contents)
            .expect("encrypt the attachment");
        let encrypted_name = encrypt(file_name, &self.user_key);

        // Uploading takes two requests: one to announce the file, one to send it.
        let body = json!({
            "key": wrapped_key,
            "fileName": encrypted_name,
            "fileSize": encrypted.len(),
            "adminRequest": false,
        });
        let announced = self
            .post(&format!("/api/ciphers/{item_id}/attachment/v2"), &body)
            .await;
        let attachment_id = announced["attachmentId"]
            .as_str()
            .unwrap_or_else(|| panic!("the reply has no attachment id: {announced}"))
            .to_owned();
        let part = reqwest::multipart::Part::bytes(encrypted).file_name(encrypted_name);
        let form = reqwest::multipart::Form::new().part("data", part);
        let response = self
            .http
            .post(format!(
                "{}/api/ciphers/{item_id}/attachment/{attachment_id}",
                self.server
            ))
            .bearer_auth(&self.access_token)
            .multipart(form)
            .send()
            .await
            .expect("upload the attachment");
        text_of(response, "upload the attachment").await;
        attachment_id
    }

    /// An item exactly as the server stores it, still encrypted.
    pub async fn item(&self, id: &str) -> Value {
        self.get(&format!("/api/ciphers/{id}")).await
    }

    /// Moves an item to the trash.
    pub async fn trash(&self, id: &str) {
        let response = self
            .http
            .put(format!("{}/api/ciphers/{id}/delete", self.server))
            .bearer_auth(&self.access_token)
            .send()
            .await
            .expect("trash an item");
        text_of(response, "trash an item").await;
    }

    /// Creates an organisation owned by this account.
    pub async fn create_organization(&self, name: &str) -> TestOrganization {
        let key = SymmetricKey::generate().expect("make an organisation key");
        let shared_key = self
            .public_key
            .wrap_key(&key)
            .expect("wrap the organisation key");
        let body = json!({
            "name": name,
            "billingEmail": self.email,
            "key": shared_key,
            "collectionName": encrypt("Default collection", &key),
            "planType": 0,
        });
        let id = id_of(&self.post("/api/organizations", &body).await);
        let collections = self
            .get(&format!("/api/organizations/{id}/collections"))
            .await;
        let collection_id = collections["data"][0]["id"]
            .as_str()
            .expect("the organisation's default collection")
            .to_owned();
        TestOrganization {
            id,
            collection_id,
            key,
        }
    }

    /// Creates a login owned by an organisation and returns its id.
    pub async fn create_organization_login(
        &self,
        organization: &TestOrganization,
        spec: &LoginSpec<'_>,
    ) -> String {
        let mut cipher = login_body(spec, &organization.key, &self.user_id);
        cipher["organizationId"] = json!(organization.id);
        let body = json!({ "cipher": cipher, "collectionIds": [organization.collection_id] });
        id_of(&self.post("/api/ciphers/create", &body).await)
    }

    /// Turns on two-step login with an authenticator app and returns the authenticator key.
    pub async fn enable_authenticator(&self) -> String {
        let body = json!({ "masterPasswordHash": self.password_hash });
        let reply = self.post("/api/two-factor/get-authenticator", &body).await;
        // Current servers nest the key and add a token that the enabling request must echo.
        let key = reply["authenticator"]["key"]
            .as_str()
            .or_else(|| reply["key"].as_str())
            .unwrap_or_else(|| panic!("the reply has no authenticator key: {reply}"))
            .to_owned();
        let body = json!({
            "masterPasswordHash": self.password_hash,
            "key": key,
            "token": authenticator_code(&key),
            "userVerificationToken": reply["userVerificationToken"],
        });
        let response = self
            .http
            .put(format!("{}/api/two-factor/authenticator", self.server))
            .bearer_auth(&self.access_token)
            .json(&body)
            .send()
            .await
            .expect("enable the authenticator");
        text_of(response, "enable the authenticator").await;
        key
    }

    /// Turns on two-step login by email. The server emails a code to confirm the address, which
    /// is read from `mailbox`.
    pub async fn enable_email_two_factor(&self, mailbox: &Mailbox) {
        // Changing two-step login settings takes a short-lived token that proves the master
        // password was just given. Each of the following requests has to carry it.
        let body = json!({ "masterPasswordHash": self.password_hash });
        let reply = self.post("/api/two-factor/get-email", &body).await;
        let verification = reply["userVerificationToken"].clone();

        let body = json!({
            "email": self.email,
            "masterPasswordHash": self.password_hash,
            "userVerificationToken": verification,
        });
        self.post("/api/two-factor/send-email", &body).await;
        let body = json!({
            "email": self.email,
            "masterPasswordHash": self.password_hash,
            "userVerificationToken": verification,
            "token": mailbox.next_code(&self.email),
        });
        let response = self
            .http
            .put(format!("{}/api/two-factor/email", self.server))
            .bearer_auth(&self.access_token)
            .json(&body)
            .send()
            .await
            .expect("enable email codes");
        text_of(response, "enable email codes").await;
    }

    /// Ends every session of this account, as "Deauthorize sessions" does in the web vault.
    pub async fn deauthorize_sessions(&self) {
        let body = json!({ "masterPasswordHash": self.password_hash });
        self.post("/api/accounts/security-stamp", &body).await;
    }

    async fn post(&self, path: &str, body: &Value) -> Value {
        let response = self
            .http
            .post(format!("{}{path}", self.server))
            .bearer_auth(&self.access_token)
            .json(body)
            .send()
            .await
            .unwrap_or_else(|error| panic!("POST {path}: {error}"));
        let text = text_of(response, path).await;
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    async fn get(&self, path: &str) -> Value {
        let response = self
            .http
            .get(format!("{}{path}", self.server))
            .bearer_auth(&self.access_token)
            .send()
            .await
            .unwrap_or_else(|error| panic!("GET {path}: {error}"));
        serde_json::from_str(&text_of(response, path).await).expect("JSON reply")
    }
}

/// The current six-digit code for a base32 authenticator key. This is an independent, minimal
/// implementation: SHA-1, thirty-second steps.
pub fn authenticator_code(base32_key: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    authenticator_code_at(base32_key, now)
}

/// The code for the next thirty-second step.
///
/// Servers refuse a step they have already accepted, so a test that has just enabled the
/// authenticator cannot log in with the current code. They do accept one step of clock drift,
/// which makes the next step's code valid now.
pub fn next_authenticator_code(base32_key: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    authenticator_code_at(base32_key, now + 30)
}

/// The six-digit code for a base32 authenticator key at a given time.
pub fn authenticator_code_at(base32_key: &str, unix_time: u64) -> String {
    let key = data_encoding::BASE32_NOPAD
        .decode(
            base32_key
                .trim_end_matches('=')
                .to_ascii_uppercase()
                .as_bytes(),
        )
        .expect("base32 key");
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&key).expect("HMAC key");
    mac.update(&(unix_time / 30).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let value = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", value % 1_000_000)
}

fn login_body(spec: &LoginSpec<'_>, owner_key: &SymmetricKey, user_id: &str) -> Value {
    // With an item key, the fields are encrypted with a fresh key and that key is wrapped with
    // the owner's key. Without one, the owner's key encrypts the fields directly.
    let item_key = spec
        .item_key
        .then(|| SymmetricKey::generate().expect("make an item key"));
    let wrapped_item_key = item_key
        .as_ref()
        .map(|item_key| owner_key.wrap_key(item_key).expect("wrap the item key"));
    let key = item_key.as_ref().unwrap_or(owner_key);
    let optional = |value: Option<&str>| value.map(|value| encrypt(value, key));

    json!({
        "type": 1,
        "name": encrypt(spec.name, key),
        "notes": optional(spec.notes),
        "favorite": false,
        "reprompt": u8::from(spec.reprompt),
        "folderId": spec.folder_id,
        "key": wrapped_item_key,
        // The id of the user whose keys the item was encrypted with. Servers require it.
        "encryptedFor": user_id,
        "login": {
            "username": optional(spec.username),
            "password": optional(spec.password),
            "totp": optional(spec.totp),
            // Each address with its checksum, as Bitwarden's clients write one: the base64
            // SHA-256 of the address, encrypted like any other field. A client drops an
            // address without it from an item that has a key of its own.
            "uris": spec.uris.iter().map(|uri| {
                use sha2::Digest;
                let checksum = BASE64.encode(&sha2::Sha256::digest(uri.as_bytes()));
                json!({
                    "uri": encrypt(uri, key),
                    "match": null,
                    "uriChecksum": encrypt(&checksum, key),
                })
            }).collect::<Vec<_>>(),
        },
        "passwordHistory": spec.past_passwords.iter().map(|password| json!({
            "lastUsedDate": "2024-05-06T07:08:09.000Z",
            "password": encrypt(password, key),
        })).collect::<Vec<_>>(),
        "fields": spec.fields.iter().map(|(name, value, hidden)| json!({
            "type": if *hidden { 1 } else { 0 },
            "name": encrypt(name, key),
            "value": encrypt(value, key),
        })).collect::<Vec<_>>(),
    })
}

fn encrypt(text: &str, key: &SymmetricKey) -> String {
    key.encrypt(text.as_bytes()).expect("encrypt")
}

fn encrypt_strings(value: &mut Value, key: &SymmetricKey) {
    match value {
        Value::String(text) => *text = encrypt(text, key),
        Value::Array(items) => items.iter_mut().for_each(|item| encrypt_strings(item, key)),
        Value::Object(map) => {
            for (name, item) in map.iter_mut() {
                if name != "folderId" {
                    encrypt_strings(item, key);
                }
            }
        }
        _ => {}
    }
}

fn merge(target: &mut Value, extra: Value) {
    if let (Value::Object(target), Value::Object(extra)) = (target, extra) {
        target.extend(extra);
    }
}

fn id_of(reply: &Value) -> String {
    reply["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the reply has no id: {reply}"))
        .to_owned()
}

async fn text_of(response: reqwest::Response, action: &str) -> String {
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    assert!(status.is_success(), "{action} failed with {status}: {text}");
    text
}
