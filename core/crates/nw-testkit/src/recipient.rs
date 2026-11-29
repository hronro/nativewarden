//! The other end of a Send: whoever was given the link.
//!
//! The core makes Sends and does not open other people's, so it has no code for this. A test
//! that wants to know what a recipient would get has to be one: ask the server for the Send
//! by the id in its link, prove the password if there is one, and decrypt what comes back
//! with the secret that is in the link and nowhere else. That is what this does, the way
//! Bitwarden's current clients do it: a token first, from the identity endpoint, and the
//! Send with that.

use data_encoding::BASE64URL_NOPAD;
use nw_crypto::SendSecret;
use serde_json::Value;

/// What a recipient gets out of a Send.
#[derive(Debug, PartialEq, Eq)]
pub struct ReceivedSend {
    /// The Send's name.
    pub name: String,
    /// The text, for a Send that carries text.
    pub text: Option<String>,
    /// Whether the text is to be concealed until asked for.
    pub text_hidden: bool,
    /// The file's name and contents, for a Send that carries a file.
    pub file: Option<(String, Vec<u8>)>,
    /// The email address of whoever made the Send, unless they chose to keep it back.
    pub from: Option<String>,
}

/// Opens the Send behind `link`, with `password` if it asks for one.
///
/// `server` is the address to reach the server at, which need not be the one in the link:
/// only the end of the link is read, for the id the Send goes by and its secret. `Err` is
/// the server refusing, in its own words, or what came back not decrypting.
pub async fn receive_send(
    server: &str,
    link: &str,
    password: Option<&str>,
) -> Result<ReceivedSend, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = reqwest::Client::new();

    let mut parts = link.trim().rsplit('/');
    let (Some(secret), Some(access_id)) = (parts.next(), parts.next()) else {
        return Err(format!("{link} is not the link to a Send"));
    };
    let secret = BASE64URL_NOPAD
        .decode(secret.as_bytes())
        .map_err(|error| format!("the secret in the link is not base64: {error}"))?;
    let secret = SendSecret::from_bytes(&secret).map_err(|error| error.to_string())?;
    let key = secret.key().map_err(|error| error.to_string())?;
    let text = |encrypted: &Value| -> Result<Option<String>, String> {
        match encrypted.as_str() {
            Some(encrypted) => key
                .decrypt_text(encrypted)
                .map(Some)
                .map_err(|error| format!("what the server sent does not decrypt: {error}")),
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
        .ok_or_else(|| format!("the server gave no token: {token}"))?;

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
                .ok_or("the file has no id")?;
            let name = text(&file["fileName"])?.ok_or("the file has no name")?;
            let location = said(
                http.post(format!("{server}/api/sends/access/file/{id}"))
                    .bearer_auth(token)
                    .send()
                    .await,
            )
            .await?;
            let url = location["url"]
                .as_str()
                .ok_or_else(|| format!("the server did not say where the file is: {location}"))?;
            let stored = http
                .get(url)
                .send()
                .await
                .map_err(|error| error.to_string())?;
            if !stored.status().is_success() {
                return Err(format!(
                    "the file could not be fetched: {}",
                    stored.status()
                ));
            }
            let stored = stored.bytes().await.map_err(|error| error.to_string())?;
            let contents = key
                .decrypt_file(&stored)
                .map_err(|error| format!("the file does not decrypt: {error}"))?;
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

/// The JSON a server answered with, or what it said in refusing.
async fn said(response: Result<reqwest::Response, reqwest::Error>) -> Result<Value, String> {
    let response = response.map_err(|error| error.to_string())?;
    let status = response.status();
    let body = response.text().await.map_err(|error| error.to_string())?;
    if !status.is_success() {
        return Err(format!("{status}: {body}"));
    }
    serde_json::from_str(&body).map_err(|error| format!("not JSON ({error}): {body}"))
}
