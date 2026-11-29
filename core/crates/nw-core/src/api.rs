//! The HTTP client for the parts of the Bitwarden API this client uses.
//!
//! The protocol is not formally documented; the request and response shapes here follow what
//! Bitwarden's own clients send and what Vaultwarden accepts.

use std::{collections::HashMap, time::Duration};

use data_encoding::BASE64URL_NOPAD;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    crypto::KdfParams,
    error::{Error, Result},
    model::{TwoFactorAnswer, TwoFactorProvider},
};

/// The OAuth client id sent at login. Servers only accept the ids of the official clients, so a
/// third-party client has to pick one; the user agent still says who we are.
const CLIENT_ID: &str = "desktop";

/// The API level this client claims to speak. Servers use it to decide what a client can handle,
/// for example whether to include SSH-key items in a sync.
const CLIENT_VERSION: &str = "2026.6.0";

/// Where one server's endpoints live.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerUrls {
    /// The address the user gave, normalised.
    pub base: String,
    /// The API endpoint.
    pub api: String,
    /// The identity (login) endpoint.
    pub identity: String,
}

impl ServerUrls {
    /// The address of Bitwarden's own hosted service, used when the user names no server.
    pub const DEFAULT: &'static str = "https://vault.bitwarden.com";

    /// Works out the endpoints from the address a user types.
    ///
    /// Bitwarden's hosted service uses separate hosts for the API and for login. Every
    /// self-hosted server, Vaultwarden included, serves both under one address.
    pub fn from_base(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidInput("the server address is empty".into()));
        }
        let with_scheme = if trimmed.contains("://") {
            trimmed.to_owned()
        } else {
            format!("https://{trimmed}")
        };
        let url = Url::parse(&with_scheme)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
            .ok_or_else(|| {
                Error::InvalidInput(format!("\"{input}\" is not a usable server address"))
            })?;
        let base = url.as_str().trim_end_matches('/').to_owned();

        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        for region in ["com", "eu"] {
            let cloud = format!("bitwarden.{region}");
            if host == cloud || host == format!("vault.{cloud}") {
                return Ok(Self {
                    base: format!("https://vault.{cloud}"),
                    api: format!("https://api.{cloud}"),
                    identity: format!("https://identity.{cloud}"),
                });
            }
        }
        Ok(Self {
            api: format!("{base}/api"),
            identity: format!("{base}/identity"),
            base,
        })
    }
}

impl ServerUrls {
    /// Whether logging in to this server would send the password hash and the session tokens
    /// over the network unencrypted: plain HTTP to anything but this machine.
    pub fn is_unencrypted(&self) -> bool {
        let Ok(url) = Url::parse(&self.identity) else {
            return false;
        };
        // An IPv6 address comes back in brackets.
        let host = url.host_str().unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let local = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        url.scheme() == "http" && !local
    }
}

/// How this installation identifies itself to the server.
#[derive(Clone)]
pub(crate) struct Device {
    pub id: String,
    kind: u32,
    name: &'static str,
}

impl Device {
    pub(crate) fn new(id: String) -> Self {
        // The protocol's device types for the desktop clients.
        let (kind, name) = if cfg!(target_os = "windows") {
            (6, "nativewarden (Windows)")
        } else if cfg!(target_os = "macos") {
            (7, "nativewarden (macOS)")
        } else {
            (8, "nativewarden (Linux)")
        };
        Self { id, kind, name }
    }
}

/// A successful answer from the token endpoint.
pub(crate) struct Token {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: u64,
    /// The user key, wrapped with the master key. Only present after a password login.
    pub protected_user_key: Option<String>,
    /// The account's private key, wrapped with the user key.
    pub protected_private_key: Option<String>,
    pub kdf: Option<KdfParams>,
}

/// What a request that carries the access token came back with.
pub(crate) enum Authorized<T> {
    Data(T),
    /// The access token was not accepted. The caller refreshes it and tries again.
    Unauthorized,
}

/// The requests that carry the access token.
pub(crate) enum Call<'a> {
    /// Download the whole vault, still encrypted.
    Sync,
    /// Fetch one item as the server currently has it.
    Item(&'a str),
    /// Create an item in the user's own vault.
    CreateItem(&'a Value),
    /// Replace the item with this id.
    UpdateItem(&'a str, &'a Value),
    /// Move an item to the trash, from where it can be restored.
    TrashItem(&'a str),
    /// Take an item back out of the trash.
    RestoreItem(&'a str),
    /// Delete an item for good.
    DeleteItem(&'a str),
    /// Ask where the contents of an item's attachment can be downloaded from.
    Attachment(&'a str, &'a str),
    /// Make a folder.
    CreateFolder(&'a Value),
    /// Rename the folder with this id.
    UpdateFolder(&'a str, &'a Value),
    /// Delete the folder with this id. Its items stay.
    DeleteFolder(&'a str),
}

pub(crate) struct Api {
    http: reqwest::Client,
    urls: ServerUrls,
    device: Device,
}

impl Api {
    pub(crate) fn new(urls: ServerUrls, device: Device) -> Result<Self> {
        // reqwest is built without a TLS crypto provider, so one has to be installed once per
        // process. An error only means another caller got there first.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut headers = reqwest::header::HeaderMap::new();
        let mut header = |name: &'static str, value: String| {
            if let Ok(value) = value.parse() {
                headers.insert(name, value);
            }
        };
        header("Bitwarden-Client-Name", CLIENT_ID.to_owned());
        header("Bitwarden-Client-Version", CLIENT_VERSION.to_owned());
        header("Device-Type", device.kind.to_string());

        let http = reqwest::Client::builder()
            .user_agent(concat!("nativewarden/", env!("CARGO_PKG_VERSION")))
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|error| {
                Error::Network(format!("could not set up the HTTP client: {error}"))
            })?;
        Ok(Self { http, urls, device })
    }

    /// Asks how the master key for this account is derived.
    ///
    /// Servers answer for unknown emails too, with default parameters, so that this endpoint
    /// cannot be used to find out who has an account.
    pub(crate) async fn prelogin(&self, email: &str) -> Result<KdfParams> {
        let response = self
            .http
            .post(format!("{}/accounts/prelogin", self.urls.identity))
            .json(&serde_json::json!({ "email": email }))
            .send()
            .await
            .map_err(network_error)?;
        let (status, body) = read(response).await?;
        if !status.is_success() {
            return Err(Error::Server(server_message(status, &body)));
        }
        let kdf: KdfBody = serde_json::from_str(&body).map_err(unexpected_body)?;
        kdf.into_params()?
            .ok_or_else(|| Error::Server("the server did not say how to derive the key".into()))
    }

    /// Logs in with the master password hash.
    pub(crate) async fn login(
        &self,
        email: &str,
        password_hash: &str,
        two_factor: Option<&TwoFactorAnswer>,
        device_verification_code: Option<&str>,
    ) -> Result<Token> {
        let device_type = self.device.kind.to_string();
        let mut form = vec![
            ("grant_type", "password".to_owned()),
            ("username", email.to_owned()),
            ("password", password_hash.to_owned()),
            ("scope", "api offline_access".to_owned()),
            ("client_id", CLIENT_ID.to_owned()),
            ("deviceType", device_type),
            ("deviceIdentifier", self.device.id.clone()),
            ("deviceName", self.device.name.to_owned()),
        ];
        if let Some(answer) = two_factor {
            form.push(("twoFactorToken", answer.code.trim().to_owned()));
            form.push(("twoFactorProvider", answer.provider.wire_id().to_string()));
            form.push(("twoFactorRemember", "0".to_owned()));
        }
        if let Some(code) = device_verification_code {
            form.push(("newDeviceOtp", code.trim().to_owned()));
        }

        let response = self
            .http
            .post(format!("{}/connect/token", self.urls.identity))
            // Bitwarden's hosted service has required this header at times; others ignore it.
            .header("Auth-Email", BASE64URL_NOPAD.encode(email.as_bytes()))
            .form(&form)
            .send()
            .await
            .map_err(network_error)?;
        let (status, body) = read(response).await?;
        if status.is_success() {
            return parse_token(&body);
        }
        Err(login_error(
            status,
            &body,
            two_factor.is_some(),
            device_verification_code.is_some(),
        ))
    }

    /// Exchanges the refresh token for a new access token.
    ///
    /// A refusal means the server has ended the session, for instance because the master
    /// password changed or the user deauthorised their sessions.
    pub(crate) async fn refresh(&self, refresh_token: &str) -> Result<Token> {
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", CLIENT_ID),
            ("refresh_token", refresh_token),
        ];
        let response = self
            .http
            .post(format!("{}/connect/token", self.urls.identity))
            .form(&form)
            .send()
            .await
            .map_err(network_error)?;
        let (status, body) = read(response).await?;
        if status.is_success() {
            return parse_token(&body);
        }
        if matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED) {
            return Err(Error::SessionExpired);
        }
        Err(Error::Server(server_message(status, &body)))
    }

    /// Asks the server to email a two-step login code.
    ///
    /// Servers used to send it unprompted when email was the account's only method. They stopped
    /// doing that for clients from 2025.5 on, which are expected to ask, as this one does.
    pub(crate) async fn send_email_code(&self, email: &str, password_hash: &str) -> Result<()> {
        let response = self
            .http
            .post(format!("{}/two-factor/send-email-login", self.urls.api))
            .json(&serde_json::json!({
                "email": email,
                "masterPasswordHash": password_hash,
                "deviceIdentifier": self.device.id,
            }))
            .send()
            .await
            .map_err(network_error)?;
        let (status, body) = read(response).await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(Error::Server(server_message(status, &body)))
        }
    }

    /// Makes one request that carries the access token.
    pub(crate) async fn call(
        &self,
        access_token: &str,
        call: &Call<'_>,
    ) -> Result<Authorized<Value>> {
        let request = match call {
            Call::Sync => self
                .http
                .get(format!("{}/sync", self.urls.api))
                .query(&[("excludeDomains", "true")]),
            Call::Item(id) => self.http.get(self.item_url(id, "")),
            Call::CreateItem(item) => self
                .http
                .post(format!("{}/ciphers", self.urls.api))
                .json(item),
            Call::UpdateItem(id, item) => self.http.put(self.item_url(id, "")).json(item),
            Call::TrashItem(id) => self.http.put(self.item_url(id, "/delete")),
            Call::RestoreItem(id) => self.http.put(self.item_url(id, "/restore")),
            Call::DeleteItem(id) => self.http.delete(self.item_url(id, "")),
            Call::Attachment(item, attachment) => {
                let attachment: String = attachment
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                self.http
                    .get(self.item_url(item, &format!("/attachment/{attachment}")))
            }
            Call::CreateFolder(folder) => self
                .http
                .post(format!("{}/folders", self.urls.api))
                .json(folder),
            Call::UpdateFolder(id, folder) => self.http.put(self.folder_url(id)).json(folder),
            Call::DeleteFolder(id) => self.http.delete(self.folder_url(id)),
        };
        self.authorized(request, access_token).await
    }

    /// Downloads an attachment's encrypted contents from the address the server gave for it.
    /// The address carries its own short-lived authorisation, so no token is sent.
    pub(crate) async fn download(&self, url: &str) -> Result<Vec<u8>> {
        let response = self.http.get(url).send().await.map_err(network_error)?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::Server(format!(
                "the attachment could not be downloaded (HTTP {})",
                status.as_u16()
            )));
        }
        Ok(response.bytes().await.map_err(network_error)?.to_vec())
    }

    fn item_url(&self, id: &str, suffix: &str) -> String {
        // Item ids come from the server, but they end up in a path, so keep them to what an id
        // can contain.
        let id: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        format!("{}/ciphers/{id}{suffix}", self.urls.api)
    }

    fn folder_url(&self, id: &str) -> String {
        let id: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        format!("{}/folders/{id}", self.urls.api)
    }

    /// Sends a request with the access token and reads a JSON reply. Some successful replies
    /// have no body, which comes back as `null`.
    async fn authorized(
        &self,
        request: reqwest::RequestBuilder,
        access_token: &str,
    ) -> Result<Authorized<Value>> {
        let response = request
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(network_error)?;
        let (status, body) = read(response).await?;
        if status == StatusCode::UNAUTHORIZED {
            return Ok(Authorized::Unauthorized);
        }
        if !status.is_success() {
            return Err(Error::Server(server_message(status, &body)));
        }
        if body.trim().is_empty() {
            return Ok(Authorized::Data(Value::Null));
        }
        serde_json::from_str(&body)
            .map(Authorized::Data)
            .map_err(unexpected_body)
    }
}

/// The KDF settings as they appear in both the prelogin and the token response. Bitwarden's
/// identity server writes these keys in PascalCase and its API in camelCase.
#[derive(Deserialize)]
struct KdfBody {
    #[serde(rename = "kdf", alias = "Kdf")]
    kind: Option<u32>,
    #[serde(rename = "kdfIterations", alias = "KdfIterations")]
    iterations: Option<u32>,
    #[serde(rename = "kdfMemory", alias = "KdfMemory")]
    memory: Option<u32>,
    #[serde(rename = "kdfParallelism", alias = "KdfParallelism")]
    parallelism: Option<u32>,
}

impl KdfBody {
    fn into_params(self) -> Result<Option<KdfParams>> {
        let (Some(kind), Some(iterations)) = (self.kind, self.iterations) else {
            return Ok(None);
        };
        match kind {
            0 => Ok(Some(KdfParams::Pbkdf2 { iterations })),
            1 => match (self.memory, self.parallelism) {
                (Some(memory_mib), Some(parallelism)) => Ok(Some(KdfParams::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                })),
                _ => Err(Error::Server(
                    "the account uses Argon2id but the server left out its settings".into(),
                )),
            },
            other => Err(Error::Unsupported(format!(
                "the account uses key derivation method {other}"
            ))),
        }
    }
}

#[derive(Deserialize)]
struct TokenBody {
    access_token: String,
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: u64,
    #[serde(rename = "Key", alias = "key")]
    key: Option<String>,
    #[serde(rename = "PrivateKey", alias = "privateKey")]
    private_key: Option<String>,
    #[serde(flatten)]
    kdf: KdfBody,
}

fn parse_token(body: &str) -> Result<Token> {
    let token: TokenBody = serde_json::from_str(body).map_err(unexpected_body)?;
    Ok(Token {
        access_token: token.access_token,
        refresh_token: token.refresh_token,
        expires_in: token.expires_in,
        protected_user_key: token.key.filter(|key| !key.is_empty()),
        protected_private_key: token.private_key.filter(|key| !key.is_empty()),
        kdf: token.kdf.into_params()?,
    })
}

#[derive(Default, Deserialize)]
struct ErrorBody {
    error: Option<String>,
    error_description: Option<String>,
    message: Option<String>,
    #[serde(rename = "TwoFactorProviders2", alias = "twoFactorProviders2")]
    two_factor_providers: Option<HashMap<String, Value>>,
    #[serde(rename = "ErrorModel", alias = "errorModel")]
    error_model: Option<ErrorModel>,
}

#[derive(Deserialize)]
struct ErrorModel {
    #[serde(rename = "Message", alias = "message")]
    message: Option<String>,
}

impl ErrorBody {
    fn parse(body: &str) -> Self {
        serde_json::from_str(body).unwrap_or_default()
    }

    /// The most specific human-readable text the server gave.
    fn text(&self) -> Option<&str> {
        [
            self.error_model
                .as_ref()
                .and_then(|model| model.message.as_deref()),
            self.message.as_deref(),
            self.error_description.as_deref(),
            self.error.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find(|text| !text.trim().is_empty())
    }
}

/// Works out why a login was refused. The token endpoint answers 400 for all of these and the
/// cases are told apart by the body, and by what the request had in it: whether it answered
/// a request for a two-step login code, and whether it carried a device verification code.
fn login_error(
    status: StatusCode,
    body: &str,
    answered_two_factor: bool,
    answered_device_verification: bool,
) -> Error {
    let error = login_refusal(status, body);
    if status != StatusCode::BAD_REQUEST {
        return error;
    }
    // A request is only answered with a question once the password has been accepted. So if
    // the server refuses a request that carried the answer, or asks the same question again,
    // it is the code that it does not like, whatever words it uses for that. A different
    // question is still a question.
    let code_refused = match &error {
        Error::TwoFactorRequired(_) => answered_two_factor,
        Error::DeviceVerificationRequired => answered_device_verification,
        Error::InvalidCredentials | Error::Server(_) => {
            answered_two_factor || answered_device_verification
        }
        _ => false,
    };
    if code_refused {
        Error::InvalidCode(server_message(status, body))
    } else {
        error
    }
}

/// What a refusal says, going by its body alone.
fn login_refusal(status: StatusCode, body: &str) -> Error {
    let parsed = ErrorBody::parse(body);
    if let Some(providers) = &parsed.two_factor_providers {
        let mut providers: Vec<TwoFactorProvider> = providers
            .keys()
            .filter_map(|id| id.parse().ok())
            .map(TwoFactorProvider::from_wire_id)
            .collect();
        providers.sort_by_key(|provider| provider.wire_id());
        return Error::TwoFactorRequired(providers);
    }

    let text = parsed.text().unwrap_or_default().to_lowercase();
    if text.contains("new device verification required") {
        return Error::DeviceVerificationRequired;
    }
    let description = parsed
        .error_description
        .as_deref()
        .unwrap_or_default()
        .to_lowercase();
    if description.contains("invalid_username_or_password")
        || text.contains("username or password is incorrect")
    {
        return Error::InvalidCredentials;
    }
    Error::Server(server_message(status, body))
}

fn server_message(status: StatusCode, body: &str) -> String {
    match ErrorBody::parse(body).text() {
        Some(text) => format!("{text} (HTTP {})", status.as_u16()),
        None => format!("HTTP {status}"),
    }
}

async fn read(response: reqwest::Response) -> Result<(StatusCode, String)> {
    let status = response.status();
    let body = response.text().await.map_err(network_error)?;
    Ok((status, body))
}

fn network_error(error: reqwest::Error) -> Error {
    // The URL is dropped from the message: it adds nothing the user does not know and can be
    // long. The chain of causes is kept, because "connection refused" is the useful part.
    let error = error.without_url();
    let mut message = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message = format!("{message}: {cause}");
        source = cause.source();
    }
    Error::Network(message)
}

fn unexpected_body(error: serde_json::Error) -> Error {
    Error::Server(format!(
        "the server sent a reply this client cannot read: {error}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_self_hosted_address_serves_everything_under_one_base() {
        for input in [
            "https://vault.example.com",
            "vault.example.com/",
            "  https://vault.example.com//  ",
        ] {
            let urls = ServerUrls::from_base(input).unwrap();
            assert_eq!(urls.base, "https://vault.example.com");
            assert_eq!(urls.api, "https://vault.example.com/api");
            assert_eq!(urls.identity, "https://vault.example.com/identity");
        }
        let with_path = ServerUrls::from_base("http://localhost:8080/vw/").unwrap();
        assert_eq!(with_path.api, "http://localhost:8080/vw/api");
    }

    #[test]
    fn the_hosted_service_uses_separate_hosts() {
        for input in [
            "bitwarden.com",
            "https://vault.bitwarden.com/",
            ServerUrls::DEFAULT,
        ] {
            let urls = ServerUrls::from_base(input).unwrap();
            assert_eq!(urls.api, "https://api.bitwarden.com");
            assert_eq!(urls.identity, "https://identity.bitwarden.com");
        }
        let eu = ServerUrls::from_base("vault.bitwarden.eu").unwrap();
        assert_eq!(eu.identity, "https://identity.bitwarden.eu");
    }

    #[test]
    fn only_plain_http_to_another_machine_counts_as_unencrypted() {
        let unencrypted = |input: &str| ServerUrls::from_base(input).unwrap().is_unencrypted();
        assert!(unencrypted("http://vault.example.com"));
        assert!(unencrypted("http://192.168.1.10:8080"));
        assert!(!unencrypted("https://vault.example.com"));
        assert!(!unencrypted("vault.example.com"));
        assert!(!unencrypted("http://localhost:8080"));
        assert!(!unencrypted("http://127.0.0.1:8181"));
        assert!(!unencrypted("http://[::1]:8181"));
        assert!(!unencrypted("bitwarden.com"));
    }

    #[test]
    fn nonsense_addresses_are_rejected() {
        for input in ["", "   ", "ftp://example.com", "https://"] {
            assert!(ServerUrls::from_base(input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn login_refusals_are_told_apart_by_their_body() {
        let two_factor = r#"{"error":"invalid_grant","error_description":"Two factor required.",
            "TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"1":{"Email":"a***@b.c"},"0":null}}"#;
        assert!(matches!(
            login_error(StatusCode::BAD_REQUEST, two_factor, false, false),
            Error::TwoFactorRequired(providers)
                if providers == [TwoFactorProvider::Authenticator, TwoFactorProvider::Email]
        ));

        let wrong = r#"{"error":"invalid_grant","error_description":"invalid_username_or_password",
            "ErrorModel":{"Message":"Username or password is incorrect. Try again","Object":"error"}}"#;
        assert!(matches!(
            login_error(StatusCode::BAD_REQUEST, wrong, false, false),
            Error::InvalidCredentials
        ));

        let new_device = r#"{"error":"invalid_grant","error_description":"invalid_username_or_password",
            "ErrorModel":{"Message":"new device verification required","Object":"error"}}"#;
        assert!(matches!(
            login_error(StatusCode::BAD_REQUEST, new_device, false, false),
            Error::DeviceVerificationRequired
        ));

        assert!(matches!(
            login_error(StatusCode::BAD_GATEWAY, "<html>oops</html>", false, false),
            Error::Server(message) if message.contains("502")
        ));
    }

    #[test]
    fn a_refused_code_is_told_apart_from_a_refused_password() {
        let refused = |body: &str, two_factor: bool, device: bool| {
            login_error(StatusCode::BAD_REQUEST, body, two_factor, device)
        };

        // What Vaultwarden says to a wrong authenticator code. With no code in the request,
        // it would be some other complaint.
        let vaultwarden = r#"{"error":"invalid_grant",
            "error_description":"Invalid TOTP code! Server time: 2026-11-28 06:16:12 UTC",
            "ErrorModel":{"Message":"Invalid TOTP code! Server time: 2026-11-28 06:16:12 UTC",
            "Object":"error"}}"#;
        assert!(matches!(
            refused(vaultwarden, true, false),
            Error::InvalidCode(said) if said.contains("Invalid TOTP code")
        ));
        assert!(matches!(
            refused(vaultwarden, false, false),
            Error::Server(_)
        ));

        // Bitwarden's own service files a wrong code under the same heading as a wrong
        // password. The password had already been accepted when the code was asked for.
        let hosted = r#"{"error":"invalid_grant",
            "error_description":"invalid_username_or_password",
            "ErrorModel":{"Message":"Two-step token is invalid. Try again.","Object":"error"}}"#;
        assert!(matches!(
            refused(hosted, true, false),
            Error::InvalidCode(_)
        ));
        assert!(matches!(
            refused(hosted, false, true),
            Error::InvalidCode(_)
        ));

        // A server that answers a wrong code by asking for one again.
        let asks_again = r#"{"error":"invalid_grant","TwoFactorProviders2":{"0":null}}"#;
        assert!(matches!(
            refused(asks_again, true, false),
            Error::InvalidCode(_)
        ));
        let new_device = r#"{"error":"invalid_grant",
            "ErrorModel":{"Message":"new device verification required","Object":"error"}}"#;
        assert!(matches!(
            refused(new_device, false, true),
            Error::InvalidCode(_)
        ));

        // A different question from the one that was answered is still a question.
        assert!(matches!(
            refused(asks_again, false, true),
            Error::TwoFactorRequired(_)
        ));
        assert!(matches!(
            refused(new_device, true, false),
            Error::DeviceVerificationRequired
        ));

        // And a server that is in trouble is not a wrong code.
        assert!(matches!(
            login_error(StatusCode::BAD_GATEWAY, "<html>oops</html>", true, false),
            Error::Server(_)
        ));
    }

    #[test]
    fn a_token_reply_is_read_in_either_spelling() {
        let pascal = r#"{"access_token":"a","expires_in":3600,"refresh_token":"r","Key":"2.k",
            "PrivateKey":"2.p","Kdf":1,"KdfIterations":3,"KdfMemory":64,"KdfParallelism":4}"#;
        let token = parse_token(pascal).unwrap();
        assert_eq!(token.protected_user_key.as_deref(), Some("2.k"));
        assert_eq!(
            token.kdf,
            Some(KdfParams::Argon2id {
                iterations: 3,
                memory_mib: 64,
                parallelism: 4
            })
        );

        let camel =
            r#"{"access_token":"a","key":"2.k","privateKey":"2.p","kdf":0,"kdfIterations":600000}"#;
        let token = parse_token(camel).unwrap();
        assert_eq!(token.protected_private_key.as_deref(), Some("2.p"));
        assert_eq!(token.kdf, Some(KdfParams::Pbkdf2 { iterations: 600000 }));

        // A refresh reply carries no keys and no KDF.
        let refresh = parse_token(r#"{"access_token":"a","expires_in":3600}"#).unwrap();
        assert!(refresh.protected_user_key.is_none() && refresh.kdf.is_none());
    }
}
