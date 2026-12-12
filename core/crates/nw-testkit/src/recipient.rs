//! Recipient-side Bitwarden Send client for integration tests.
//!
//! Because `nw-core` only creates and manages Sends, live tests use this module to fetch and
//! decrypt a Send from its public share link (acquiring a `send_access` token from the
//! identity endpoint and decrypting with the link secret), verifying end-to-end compatibility.

use data_encoding::BASE64URL_NOPAD;
use nw_crypto::SendSecret;
use serde_json::Value;

/// Decrypted Send payload as seen by a recipient.
#[derive(Debug, PartialEq, Eq)]
pub struct ReceivedSend {
    /// Send name.
    pub name: String,
    /// Send text body (for text Sends).
    pub text: Option<String>,
    /// Whether the text is hidden by default until toggled.
    pub text_hidden: bool,
    /// Filename and decrypted file bytes (for file Sends).
    pub file: Option<(String, Vec<u8>)>,
    /// Sender's email address, unless hidden by the sender.
    pub from: Option<String>,
}

/// Fetches and decrypts the Send identified by `link` from `server`, supplying `password` if
/// the Send is password-protected.
///
/// Only the trailing `/<access_id>/<secret>` path segments of `link` are parsed, so `server`
/// may differ from the host in `link`. Returns `Err` with the server's error response or a
/// decryption failure description.
pub async fn receive_send(
    server: &str,
    link: &str,
    password: Option<&str>,
) -> Result<ReceivedSend, String> {
    // The same ring provider as nw-core uses: see `nw_core::api::Api::new`.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = reqwest::Client::new();

    let mut parts = link.trim().rsplit('/');
    let (Some(secret), Some(access_id)) = (parts.next(), parts.next()) else {
        return Err(format!("invalid Send link: {link}"));
    };
    let secret = BASE64URL_NOPAD
        .decode(secret.as_bytes())
        .map_err(|error| format!("Send link secret is not valid base64: {error}"))?;
    let secret = SendSecret::from_bytes(&secret).map_err(|error| error.to_string())?;
    let key = secret.key().map_err(|error| error.to_string())?;
    let text = |encrypted: &Value| -> Result<Option<String>, String> {
        match encrypted.as_str() {
            Some(encrypted) => key
                .decrypt_text(encrypted)
                .map(Some)
                .map_err(|error| format!("failed to decrypt Send field: {error}")),
            None => Ok(None),
        }
    };

    let mut form = vec![
        ("grant_type", "send_access".to_owned()),
        ("client_id", "send".to_owned()),
        ("scope", "api.send.access".to_owned()),
        ("send_id", access_id.to_owned()),
    ];
    if let Some(password) = password {
        form.push(("password_hash_b64", secret.password_proof(password)));
    }
    let token = said(
        http.post(format!("{server}/identity/connect/token"))
            .form(&form)
            .send()
            .await,
    )
    .await?;
    let token = token["access_token"]
        .as_str()
        .ok_or_else(|| format!("server response missing access_token: {token}"))?;

    let send = said(
        http.post(format!("{server}/api/sends/access"))
            .bearer_auth(token)
            .send()
            .await,
    )
    .await?;

    let file = match send["file"].as_object() {
        Some(file) => {
            let id = file
                .get("id")
                .and_then(Value::as_str)
                .ok_or("Send file missing id")?;
            let name = text(&file["fileName"])?.ok_or("Send file missing fileName")?;
            let location = said(
                http.post(format!("{server}/api/sends/access/file/{id}"))
                    .bearer_auth(token)
                    .send()
                    .await,
            )
            .await?;
            let url = location["url"]
                .as_str()
                .ok_or_else(|| format!("server response missing file URL: {location}"))?;
            let stored = http
                .get(url)
                .send()
                .await
                .map_err(|error| error.to_string())?;
            if !stored.status().is_success() {
                return Err(format!("failed to download Send file: {}", stored.status()));
            }
            let stored = stored.bytes().await.map_err(|error| error.to_string())?;
            let contents = key
                .decrypt_file(&stored)
                .map_err(|error| format!("failed to decrypt Send file: {error}"))?;
            Some((name, contents.to_vec()))
        }
        None => None,
    };

    Ok(ReceivedSend {
        name: text(&send["name"])?.unwrap_or_default(),
        text: text(&send["text"]["text"])?,
        text_hidden: send["text"]["hidden"].as_bool().unwrap_or_default(),
        file,
        from: send["creatorIdentifier"].as_str().map(str::to_owned),
    })
}

/// Parses a JSON response body, returning status and raw body on non-2xx responses.
async fn said(response: Result<reqwest::Response, reqwest::Error>) -> Result<Value, String> {
    let response = response.map_err(|error| error.to_string())?;
    let status = response.status();
    let body = response.text().await.map_err(|error| error.to_string())?;
    if !status.is_success() {
        return Err(format!("{status}: {body}"));
    }
    serde_json::from_str(&body).map_err(|error| format!("not JSON ({error}): {body}"))
}
