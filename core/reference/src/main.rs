//! JSON-over-stdin/stdout wrapper around Bitwarden's official `bitwarden-crypto` crate.
//!
//! `nw-crypto` integration tests spawn this binary and send one JSON request per line
//! (`{"op": "...", ...}`), comparing results against `nw-crypto` in both directions.
//! Each response is `{"ok": ...}` or `{"error": "..."}`, with binary payloads base64-encoded.
//!
//! This helper is never shipped; it exists solely for cryptographic cross-checking.

// Bare-key operations are deprecated upstream in favor of KeyStore, but direct key calls
// are exactly what we need for differential testing.
#![allow(deprecated)]

use std::{
    io::{BufRead, Write},
    num::NonZeroU32,
    str::FromStr,
};

use bitwarden_crypto::{
    EncString, HashPurpose, Kdf, KeyDecryptable, KeyEncryptable, KeyStore, MasterKey,
    OctetStreamBytes, Pkcs8PrivateKeyBytes, PrivateKey, PublicKey, PublicKeyEncryptionAlgorithm,
    SpkiPublicKeyBytes, SymmetricCryptoKey, SymmetricKeyAlgorithm, UnsignedSharedKey,
    derive_shareable_key, generate_versioned_sealable, key_slot_ids, pbkdf2,
    safe::{DataEnvelope, DataEnvelopeNamespace, SealableData, SealableVersionedData},
};
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type Answer = Result<Value, String>;

// Key wrapping and DataEnvelope sealing require keys stored in a KeyStore slot.
// Requests are stateless, so each request populates a fresh local KeyStore.
key_slot_ids! {
    #[symmetric]
    pub enum SymmetricKeyId {
        User,
        #[local]
        Local(LocalId),
    }

    #[private]
    pub enum PrivateKeyId {
        User,
        #[local]
        Local(LocalId),
    }

    #[signing]
    pub enum SigningKeyId {
        User,
        #[local]
        Local(LocalId),
    }

    pub KeyIds => SymmetricKeyId, PrivateKeyId, SigningKeyId;
}

/// Arbitrary JSON payload for a sealed vault item in tests.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
struct ItemV1(Value);

impl SealableData for ItemV1 {}

// Generates the versioned envelope wrapper (`{"version": "1", "content": ...}`).
generate_versioned_sealable!(
    Item,
    DataEnvelopeNamespace::VaultItem,
    [ItemV1 => "1"]
);

fn main() {
    let mut output = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("failed to read request line");
        let answer = serde_json::from_str::<Value>(&line)
            .map_err(|error| format!("invalid JSON request: {error}"))
            .and_then(|request| answer(&request));
        let answer = match answer {
            Ok(value) => json!({ "ok": value }),
            Err(error) => json!({ "error": error }),
        };
        writeln!(output, "{answer}").expect("failed to write response");
        output.flush().expect("failed to flush stdout");
    }
}

fn answer(request: &Value) -> Answer {
    let op = text(request, "op")?;
    match op {
        // Derive the server authentication hash from the master password.
        "derive" => {
            let password = text(request, "password")?;
            let hash = master_key(request)?
                .derive_master_key_hash(password.as_bytes(), HashPurpose::ServerAuthorization);
            Ok(json!({ "server_hash": hash.to_string() }))
        }
        // Generate a new user key wrapped with the master key.
        "make_user_key" => {
            let (user_key, protected) = master_key(request)?.make_user_key().map_err(said)?;
            Ok(json!({
                "protected": protected.to_string(),
                "user_key": user_key.0.to_base64().to_string(),
            }))
        }
        // Unwrap a protected user key using the master key.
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
        // Binary file encryption/decryption using Bitwarden's buffer layout.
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
        // Generate an RSA key pair: private key wrapped with user_key, public key as raw DER.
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
        // Encrypt a symmetric key to an RSA public key.
        "wrap_key_for" => {
            let public = PublicKey::from_der(&SpkiPublicKeyBytes::from(bytes(request, "public")?))
                .map_err(said)?;
            let value = UnsignedSharedKey::encapsulate_key_unsigned(&key(request, "key")?, &public)
                .map_err(said)?;
            Ok(json!({ "value": value.to_string() }))
        }
        // Decrypt a shared key using the user's wrapped RSA private key.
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
        // Generate a symmetric key for the requested algorithm (last three are v2).
        "make_key" => {
            let algorithm = match text(request, "kind")? {
                "classic" => SymmetricKeyAlgorithm::Aes256CbcHmac,
                "xchacha20-poly1305" => SymmetricKeyAlgorithm::XChaCha20Poly1305,
                "xaes-256-gcm" => SymmetricKeyAlgorithm::XAes256Gcm,
                "aes-256-gcm" => SymmetricKeyAlgorithm::Aes256Gcm,
                other => return Err(format!("unknown key kind: {other}")),
            };
            Ok(json!({ "key": SymmetricCryptoKey::make(algorithm).to_base64().to_string() }))
        }
        // Encrypt/decrypt UTF-8 text (v2 encryption pads and tags strings as text).
        "encrypt_text" => {
            let value = text(request, "text")?
                .to_owned()
                .encrypt_with_key(&key(request, "key")?)
                .map_err(said)?;
            Ok(json!({ "value": value.to_string() }))
        }
        "decrypt_text" => {
            let text: String = enc_string(request, "value")?
                .decrypt_with_key(&key(request, "key")?)
                .map_err(said)?;
            Ok(json!({ "text": text }))
        }
        // Wrap/unwrap a symmetric key under another symmetric key (e.g., item key under user key).
        "wrap_key" => {
            let store = KeyStore::<KeyIds>::default();
            let mut keys = store.context_mut();
            let wrapping = keys.add_local_symmetric_key(key(request, "wrapping")?);
            let wrapped = keys.add_local_symmetric_key(key(request, "key")?);
            let value = keys.wrap_symmetric_key(wrapping, wrapped).map_err(said)?;
            Ok(json!({ "value": value.to_string() }))
        }
        "unwrap_key" => {
            let store = KeyStore::<KeyIds>::default();
            let mut keys = store.context_mut();
            let wrapping = keys.add_local_symmetric_key(key(request, "wrapping")?);
            let unwrapped = keys
                .unwrap_symmetric_key(wrapping, &enc_string(request, "value")?)
                .map_err(said)?;
            let unwrapped = keys.dangerous_get_symmetric_key(unwrapped).map_err(said)?;
            Ok(json!({ "key": unwrapped.to_base64().to_string() }))
        }
        // Wrap an existing user key under the master key.
        "wrap_user_key" => {
            let protected = master_key(request)?
                .encrypt_user_key(&key(request, "user_key")?)
                .map_err(said)?;
            Ok(json!({ "protected": protected.to_string() }))
        }
        // Seal/unseal vault item JSON using a DataEnvelope and a wrapped per-item key.
        "seal" => {
            let store = KeyStore::<KeyIds>::default();
            let mut keys = store.context_mut();
            let wrapping = keys.add_local_symmetric_key(key(request, "key")?);
            let contents = Item::from(ItemV1(request["contents"].clone()));
            let (sealed, wrapped_key) =
                DataEnvelope::seal_with_wrapping_key(contents, &wrapping, &mut keys)
                    .map_err(said)?;
            Ok(json!({
                "sealed": String::from(sealed),
                "wrapped_key": wrapped_key.to_string(),
            }))
        }
        "unseal" => {
            let store = KeyStore::<KeyIds>::default();
            let mut keys = store.context_mut();
            let wrapping = keys.add_local_symmetric_key(key(request, "key")?);
            let sealed: DataEnvelope = text(request, "sealed")?.parse().map_err(said)?;
            let Item::ItemV1(ItemV1(contents)) = sealed
                .unseal_with_wrapping_key(
                    &wrapping,
                    &enc_string(request, "wrapped_key")?,
                    &mut keys,
                )
                .map_err(said)?;
            Ok(json!({ "contents": contents }))
        }
        // Derive a Send's encryption key and server password hash from its 16-byte secret.
        // The HKDF salt/info ("send") and PBKDF2 iteration count (100,000) match Bitwarden's
        // Send implementation, which lives outside bitwarden-crypto.
        "send_key" => {
            let secret: [u8; 16] = bytes(request, "secret")?
                .try_into()
                .map_err(|_| "Send secret must be 16 bytes".to_owned())?;
            let key = derive_shareable_key(secret.into(), "send", Some("send"));
            let key = SymmetricCryptoKey::Aes256CbcHmacKey(key);
            Ok(json!({ "key": key.to_base64().to_string() }))
        }
        "send_password" => {
            let proof = pbkdf2(
                text(request, "password")?.as_bytes(),
                &bytes(request, "secret")?,
                100_000,
            );
            Ok(json!({ "proof": BASE64.encode(&proof) }))
        }
        other => Err(format!("unknown operation: {other}")),
    }
}

fn master_key(request: &Value) -> Result<MasterKey, String> {
    let kdf = &request["kdf"];
    let number = |name: &str| {
        kdf[name]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .and_then(NonZeroU32::new)
            .ok_or_else(|| format!("KDF parameter '{name}' must be a positive integer"))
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
        other => return Err(format!("unknown KDF kind: {other}")),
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
        .map_err(|error| format!("invalid base64 for '{name}': {error}"))
}

fn text<'a>(request: &'a Value, name: &str) -> Result<&'a str, String> {
    request[name]
        .as_str()
        .ok_or_else(|| format!("missing string field '{name}'"))
}

fn said(error: impl std::fmt::Display) -> String {
    error.to_string()
}
