//! Bitwarden's own implementation of its encryption, answering questions on standard input.
//!
//! `nw-crypto` is our implementation of the same formats. Its tests start this program and
//! ask it, one line of JSON at a time, to do what they have just done, or to undo it, and
//! compare. Each request has an `op` and its arguments; each answer is `{"ok": …}` or
//! `{"error": "…"}`. Bytes travel as base64.
//!
//! Nothing here is shipped: it exists so that our implementation can be held against the
//! one whose formats it follows.

// The operations on a bare key, as opposed to a key in a key store, are marked deprecated in
// favour of the store. They are exactly what a comparison needs.
#![allow(deprecated)]

use std::{
    io::{BufRead, Write},
    num::NonZeroU32,
    str::FromStr,
};

use bitwarden_crypto::{
    EncString, HashPurpose, Kdf, KeyDecryptable, KeyEncryptable, MasterKey, OctetStreamBytes,
    Pkcs8PrivateKeyBytes, PrivateKey, PublicKey, PublicKeyEncryptionAlgorithm, SpkiPublicKeyBytes,
    SymmetricCryptoKey, UnsignedSharedKey,
};
use data_encoding::BASE64;
use serde_json::{Value, json};

type Answer = Result<Value, String>;

fn main() {
    let mut output = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("read a request");
        let answer = serde_json::from_str::<Value>(&line)
            .map_err(|error| format!("the request is not JSON: {error}"))
            .and_then(|request| answer(&request));
        let answer = match answer {
            Ok(value) => json!({ "ok": value }),
            Err(error) => json!({ "error": error }),
        };
        writeln!(output, "{answer}").expect("write an answer");
        output.flush().expect("write an answer");
    }
}

fn answer(request: &Value) -> Answer {
    let op = text(request, "op")?;
    match op {
        // What is sent to a server as proof of the master password.
        "derive" => {
            let password = text(request, "password")?;
            let hash = master_key(request)?
                .derive_master_key_hash(password.as_bytes(), HashPurpose::ServerAuthorization);
            Ok(json!({ "server_hash": hash.to_string() }))
        }
        // A new user key, wrapped with the master key.
        "make_user_key" => {
            let (user_key, protected) = master_key(request)?.make_user_key().map_err(said)?;
            Ok(json!({
                "protected": protected.to_string(),
                "user_key": user_key.0.to_base64().to_string(),
            }))
        }
        // The user key out of its wrapping.
        "open_user_key" => {
            let protected = enc_string(request, "protected")?;
            let user_key = master_key(request)?
                .decrypt_user_key(protected)
                .map_err(said)?;
            Ok(json!({ "user_key": user_key.to_base64().to_string() }))
        }
        "encrypt" => {
            let value = OctetStreamBytes::from(bytes(request, "plaintext")?)
                .encrypt_with_key(&key(request, "key")?)
                .map_err(said)?;
            Ok(json!({ "value": value.to_string() }))
        }
        "decrypt" => {
            let plaintext: Vec<u8> = enc_string(request, "value")?
                .decrypt_with_key(&key(request, "key")?)
                .map_err(said)?;
            Ok(json!({ "plaintext": BASE64.encode(&plaintext) }))
        }
        // The same two, with the value laid out as a file is stored.
        "encrypt_file" => {
            let stored = OctetStreamBytes::from(bytes(request, "contents")?)
                .encrypt_with_key(&key(request, "key")?)
                .and_then(|value| value.to_buffer())
                .map_err(said)?;
            Ok(json!({ "stored": BASE64.encode(&stored) }))
        }
        "decrypt_file" => {
            let key = key(request, "key")?;
            let contents: Vec<u8> = EncString::from_buffer(&bytes(request, "stored")?)
                .and_then(|value| value.decrypt_with_key(&key))
                .map_err(said)?;
            Ok(json!({ "contents": BASE64.encode(&contents) }))
        }
        // A new key pair: the private key wrapped with the user key, the public key bare.
        "make_key_pair" => {
            let private = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
            let public = private.to_public_key().to_der().map_err(said)?;
            let wrapped = private
                .to_der()
                .map_err(said)?
                .encrypt_with_key(&key(request, "user_key")?)
                .map_err(said)?;
            Ok(json!({
                "private": wrapped.to_string(),
                "public": BASE64.encode(public.as_ref()),
            }))
        }
        // A key encrypted to a public key.
        "wrap_key_for" => {
            let public = PublicKey::from_der(&SpkiPublicKeyBytes::from(bytes(request, "public")?))
                .map_err(said)?;
            let value = UnsignedSharedKey::encapsulate_key_unsigned(&key(request, "key")?, &public)
                .map_err(said)?;
            Ok(json!({ "value": value.to_string() }))
        }
        // That key again, by way of the wrapped private key.
        "open_wrapped_key" => {
            let der: Vec<u8> = enc_string(request, "private")?
                .decrypt_with_key(&key(request, "user_key")?)
                .map_err(said)?;
            let private = PrivateKey::from_der(&Pkcs8PrivateKeyBytes::from(der)).map_err(said)?;
            let opened = UnsignedSharedKey::from_str(text(request, "value")?)
                .map_err(said)?
                .decapsulate_key_unsigned(&private)
                .map_err(said)?;
            Ok(json!({ "key": opened.to_base64().to_string() }))
        }
        other => Err(format!("there is no operation called {other}")),
    }
}

fn master_key(request: &Value) -> Result<MasterKey, String> {
    let kdf = &request["kdf"];
    let number = |name: &str| {
        kdf[name]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .and_then(NonZeroU32::new)
            .ok_or_else(|| format!("the key derivation needs a {name} above zero"))
    };
    let kdf = match text(kdf, "kind")? {
        "pbkdf2" => Kdf::PBKDF2 {
            iterations: number("iterations")?,
        },
        "argon2id" => Kdf::Argon2id {
            iterations: number("iterations")?,
            memory: number("memory_mib")?,
            parallelism: number("parallelism")?,
        },
        other => return Err(format!("there is no key derivation called {other}")),
    };
    MasterKey::derive(text(request, "password")?, text(request, "email")?, &kdf).map_err(said)
}

fn key(request: &Value, name: &str) -> Result<SymmetricCryptoKey, String> {
    SymmetricCryptoKey::try_from(text(request, name)?.to_owned()).map_err(said)
}

fn enc_string(request: &Value, name: &str) -> Result<EncString, String> {
    EncString::from_str(text(request, name)?).map_err(said)
}

fn bytes(request: &Value, name: &str) -> Result<Vec<u8>, String> {
    BASE64
        .decode(text(request, name)?.as_bytes())
        .map_err(|error| format!("{name} is not base64: {error}"))
}

fn text<'a>(request: &'a Value, name: &str) -> Result<&'a str, String> {
    request[name]
        .as_str()
        .ok_or_else(|| format!("the request has no {name}"))
}

fn said(error: impl std::fmt::Display) -> String {
    error.to_string()
}
