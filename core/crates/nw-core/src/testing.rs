//! Support for tests, of this crate and of those built on it: an account that is on disk as
//! a login and a sync would have left it, with no server anywhere, which a test then unlocks.
//!
//! Built for this crate's own tests, and for another crate's when it asks for the `testing`
//! feature among what it needs for its tests. Nothing that is handed out is built with it.

use serde_json::{Value, json};

use crate::{
    Paths,
    api::ServerUrls,
    crypto::KdfParams,
    store::{self, Account, VaultCache, unix_now},
};

/// One of Bitwarden's vectors: an account on the classic encryption, with a few items.
pub const CLASSIC: &str = include_str!("../tests/vectors/bitwarden/users/v1-pbkdf2-password.json");

/// How a vector's account derives its key from the master password.
pub fn kdf(value: &Value) -> KdfParams {
    let number = |value: &Value| u32::try_from(value.as_u64().expect("a number")).unwrap();
    if let Some(pbkdf2) = value.get("pBKDF2") {
        KdfParams::Pbkdf2 {
            iterations: number(&pbkdf2["iterations"]),
        }
    } else {
        let argon2id = &value["argon2id"];
        KdfParams::Argon2id {
            iterations: number(&argon2id["iterations"]),
            memory_mib: number(&argon2id["memory"]),
            parallelism: number(&argon2id["parallelism"]),
        }
    }
}

/// The account of one of Bitwarden's vectors, on disk the way a login and a sync would
/// have left it, with nothing listening where its server is said to be.
pub fn account_on_disk(vector: &str, paths: &Paths) -> String {
    let vector: Value = serde_json::from_str(vector).unwrap();
    let account = &vector["account"];
    let unlock = vector["unlockMethods"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|method| method.get("masterPasswordUnlock"))
        .map(|method| &method["master_password_unlock"])
        .unwrap();
    let wrapped_user_key = unlock["masterKeyWrappedUserKey"].as_str().unwrap();
    let state = &account["accountCryptographicState"];
    let private_key = state["V1"]["private_key"]
        .as_str()
        .or_else(|| state["V2"]["private_key"].as_str())
        .unwrap();
    let stored = Account {
        server: ServerUrls::from_base("http://127.0.0.1:9").unwrap(),
        email: account["email"].as_str().unwrap().to_owned(),
        kdf: kdf(&account["kdf"]),
        protected_user_key: wrapped_user_key.to_owned(),
        protected_private_key: Some(private_key.to_owned()),
        refresh_token: None,
        access_token: "not a token".into(),
        access_token_expires_at: unix_now() + 86_400,
    };
    store::save_account(paths, &stored).unwrap();
    let ciphers: Vec<Value> = vector["vault"]["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|cipher| cipher["encrypted"].clone())
        .collect();
    let cache = VaultCache {
        synced_at: unix_now(),
        data: json!({
            "profile": { "key": wrapped_user_key, "privateKey": private_key, "organizations": [] },
            "folders": [],
            "ciphers": ciphers,
        }),
    };
    store::save_vault(paths, &cache).unwrap();
    account["password"].as_str().unwrap().to_owned()
}
