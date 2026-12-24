//! HTTP client for the Bitwarden/Vaultwarden API.
//!
//! Because the API is not formally specified, request and response shapes here follow official
//! Bitwarden clients and Vaultwarden.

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

/// OAuth client ID sent at login. Servers only accept official client IDs; our `User-Agent`
/// header identifies NativeWarden.
const CLIENT_ID: &str = "desktop";

/// Bitwarden client version reported in request headers. Servers use this to determine client
/// capabilities (for example, whether to include SSH key items in sync responses).
const CLIENT_VERSION: &str = "2026.6.0";

/// Resolved endpoints for a Bitwarden or Vaultwarden server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerUrls {
    /// Normalized base URL provided by the user.
    pub base: String,
    /// API endpoint URL.
    pub api: String,
    /// Identity (authentication) endpoint URL.
    pub identity: String,
}

impl ServerUrls {
    /// Default hosted Bitwarden server URL when no server is specified.
    pub const DEFAULT: &'static str = "https://vault.bitwarden.com";

    /// Resolves API and identity endpoints from a user-supplied server address.
    ///
    /// Hosted Bitwarden (`bitwarden.com` and `bitwarden.eu`) uses dedicated subdomains for API
    /// and identity; self-hosted servers (including Vaultwarden) serve both under one base URL.
    pub fn from_base(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidInput("server address cannot be empty".into()));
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
                Error::InvalidInput(format!("\"{input}\" is not a valid server address"))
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
    /// Returns `true` if connecting to this server would transmit credentials and tokens over
    /// unencrypted HTTP to a non-loopback host.
    pub fn is_unencrypted(&self) -> bool {
        let Ok(url) = Url::parse(&self.identity) else {
            return false;
        };
        // Strip brackets around IPv6 literals.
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

/// Successful response from the OAuth token endpoint.
pub(crate) struct Token {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: u64,
    /// User key wrapped with the master key (present after password login, absent on refresh).
    pub protected_user_key: Option<String>,
    /// Account RSA private key wrapped with the user key.
    pub protected_private_key: Option<String>,
    pub kdf: Option<KdfParams>,
}

/// Outcome of an authenticated API request.
pub(crate) enum Authorized<T> {
    Data(T),
    /// Access token was rejected (HTTP 401); caller should refresh and retry.
    Unauthorized,
}

/// Authenticated API calls.
pub(crate) enum Call<'a> {
    /// Download the full encrypted vault.
    Sync,
    /// Fetch server configuration and version metadata.
    Config,
    /// Fetch a single item by ID.
    Item(&'a str),
    /// Create a new item in the user's personal vault.
    CreateItem(&'a Value),
    /// Update an existing item by ID.
    UpdateItem(&'a str, &'a Value),
    /// Soft-delete an item to the trash.
    TrashItem(&'a str),
    /// Restore a trashed item.
    RestoreItem(&'a str),
    /// Permanently delete an item.
    DeleteItem(&'a str),
    /// Request the download URL for an item attachment.
    Attachment(&'a str, &'a str),
    /// Register a new attachment on an item (the file payload is uploaded in a follow-up step).
    CreateAttachment(&'a str, &'a Value),
    /// Upload an attachment directly to the Bitwarden/Vaultwarden server.
    UploadAttachment {
        /// Item ID.
        item: &'a str,
        /// Attachment ID assigned by the server.
        attachment: &'a str,
        /// Multipart form containing the encrypted file.
        form: &'a FileForm,
    },
    /// Delete an attachment from an item.
    DeleteAttachment(&'a str, &'a str),
    /// Create a new folder.
    CreateFolder(&'a Value),
    /// Rename a folder by ID.
    UpdateFolder(&'a str, &'a Value),
    /// Delete a folder by ID (its items are kept unfiled).
    DeleteFolder(&'a str),
    /// Fetch a single Send by ID.
    Send(&'a str),
    /// Create a text Send.
    CreateSend(&'a Value),
    /// Register a file Send (the encrypted file is uploaded in a follow-up step).
    CreateFileSend(&'a Value),
    /// Upload a file Send's payload directly to the server.
    UploadSendFile {
        /// Send ID.
        send: &'a str,
        /// File ID assigned by the server.
        file: &'a str,
        /// Multipart form containing the encrypted file.
        form: &'a FileForm,
    },
    /// Update an existing Send by ID.
    UpdateSend(&'a str, &'a Value),
    /// Remove password protection from a Send.
    RemoveSendPassword(&'a str),
    /// Permanently delete a Send.
    DeleteSend(&'a str),
}

/// Timeout for file uploads and downloads (1 hour; standard API calls use 60 seconds).
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Maximum response body size for standard API calls (256 MiB) to bound memory usage.
const MOST_OF_A_REPLY: u64 = 256 * 1024 * 1024;

pub(crate) struct Api {
    /// Client for Bitwarden API and identity requests. Disables redirects so a malicious server
    /// cannot redirect login credentials or bearer tokens to a third-party host.
    http: reqwest::Client,
    /// Client for external file downloads from server-provided pre-signed URLs. Follows up to
    /// 5 redirects without sending auth tokens.
    files: reqwest::Client,
    /// Enforce HTTPS on file downloads when the API server itself uses HTTPS; see [`Api::download`].
    files_encrypted_only: bool,
    urls: ServerUrls,
    device: Device,
}

impl Api {
    pub(crate) fn new(urls: ServerUrls, device: Device) -> Result<Self> {
        // Install rustls's ring provider once per process (ignore if already installed).
        // rustls deprecates its ring provider for lacking post-quantum key exchange; ring is
        // still what this crate is built and tested with, so it is kept on purpose.
        #[allow(deprecated)]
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

        let client = |follows: reqwest::redirect::Policy, encrypted_only: bool| {
            reqwest::Client::builder()
                .user_agent(concat!("nativewarden/", env!("CARGO_PKG_VERSION")))
                .default_headers(headers.clone())
                .connect_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(60))
                .redirect(follows)
                .https_only(encrypted_only)
                .build()
                .map_err(|error| {
                    Error::Network(format!("could not initialize HTTP client: {error}"))
                })
        };
        // If the server itself uses HTTPS, require HTTPS for all attachment download URLs and
        // any redirects from them.
        let files_encrypted_only =
            Url::parse(&urls.api).is_ok_and(|address| address.scheme() == "https");
        Ok(Self {
            // The API client allows HTTP when explicitly configured by the user (e.g., localhost).
            http: client(reqwest::redirect::Policy::none(), false)?,
            files: client(reqwest::redirect::Policy::limited(5), files_encrypted_only)?,
            files_encrypted_only,
            urls,
            device,
        })
    }

    /// Queries the server for the account's key derivation parameters.
    ///
    /// Servers also return default parameters for unknown emails to prevent account enumeration.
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
            .ok_or_else(|| Error::Server("server did not return key derivation settings".into()))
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
    /// Rejection means the server invalidated the session (for example, after a master password
    /// change or remote session deauthorization).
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

    /// Requests an emailed two-step login code.
    ///
    /// Starting with client version 2025.5, servers no longer auto-send email codes even when
    /// email is the only enabled provider, so clients must request one explicitly.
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

    /// Executes an authenticated API call with the given bearer token.
    pub(crate) async fn call(
        &self,
        access_token: &str,
        call: &Call<'_>,
    ) -> Result<Authorized<Value>> {
        let request = match call {
            Call::Sync => self.http.get(format!("{}/sync", self.urls.api)),
            Call::Config => self.http.get(format!("{}/config", self.urls.api)),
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
            Call::CreateAttachment(item, attachment) => self
                .http
                .post(self.item_url(item, "/attachment/v2"))
                .json(attachment),
            Call::UploadAttachment {
                item,
                attachment,
                form,
            } => self
                .http
                .post(self.item_url(item, &format!("/attachment/{}", id_only(attachment))))
                .header(reqwest::header::CONTENT_TYPE, &form.content_type)
                .timeout(TRANSFER_TIMEOUT)
                // Cheap ref-counted clone so the upload can retry after a token refresh.
                .body(form.body.clone()),
            Call::DeleteAttachment(item, attachment) => self
                .http
                .delete(self.item_url(item, &format!("/attachment/{}", id_only(attachment)))),
            Call::CreateFolder(folder) => self
                .http
                .post(format!("{}/folders", self.urls.api))
                .json(folder),
            Call::UpdateFolder(id, folder) => self.http.put(self.folder_url(id)).json(folder),
            Call::DeleteFolder(id) => self.http.delete(self.folder_url(id)),
            Call::Send(id) => self.http.get(self.send_url(id, "")),
            Call::CreateSend(send) => self
                .http
                .post(format!("{}/sends", self.urls.api))
                .json(send),
            Call::CreateFileSend(send) => self
                .http
                .post(format!("{}/sends/file/v2", self.urls.api))
                .json(send),
            Call::UploadSendFile { send, file, form } => self
                .http
                .post(self.send_url(send, &format!("/file/{}", id_only(file))))
                .header(reqwest::header::CONTENT_TYPE, &form.content_type)
                .timeout(TRANSFER_TIMEOUT)
                // Cheap ref-counted clone so the upload can retry after a token refresh.
                .body(form.body.clone()),
            Call::UpdateSend(id, send) => self.http.put(self.send_url(id, "")).json(send),
            Call::RemoveSendPassword(id) => self.http.put(self.send_url(id, "/remove-password")),
            Call::DeleteSend(id) => self.http.delete(self.send_url(id, "")),
        };
        self.authorized(request, access_token).await
    }

    /// Uploads a Send file or attachment directly to external Azure Blob Storage using the
    /// pre-signed URL returned by hosted Bitwarden (no bearer token needed).
    pub(crate) async fn upload_to_storage(&self, url: &str, contents: Vec<u8>) -> Result<()> {
        let parsed = Url::parse(url)
            .ok()
            .filter(|url| url.scheme() == "https")
            .ok_or_else(|| Error::Server("server returned an invalid upload URL".into()))?;
        let mut request = self
            .http
            .put(parsed.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .timeout(TRANSFER_TIMEOUT);
        if let Some((_, version)) = parsed.query_pairs().find(|(name, _)| name == "sv") {
            request = request.header("x-ms-version", version.into_owned());
        }
        let response = request.body(contents).send().await.map_err(network_error)?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::Server(format!(
                "file upload failed (HTTP {})",
                status.as_u16()
            )));
        }
        Ok(())
    }

    fn send_url(&self, id: &str, suffix: &str) -> String {
        format!("{}/sends/{}{suffix}", self.urls.api, id_only(id))
    }

    /// Downloads an encrypted attachment from a server-provided pre-signed URL (no bearer token),
    /// enforcing a maximum size of `most` bytes.
    ///
    /// When the API server uses HTTPS, the download URL and any redirects must also use HTTPS so
    /// the pre-signed URL cannot be intercepted or tampered with in transit. Plain HTTP servers
    /// (such as local test servers) may return HTTP download URLs.
    pub(crate) async fn download(&self, url: &str, most: u64) -> Result<Vec<u8>> {
        let encrypted = Url::parse(url).is_ok_and(|address| address.scheme() == "https");
        if self.files_encrypted_only && !encrypted {
            return Err(Error::Server(
                "server returned an insecure (non-HTTPS) attachment download URL for an HTTPS \
                 server; download refused"
                    .into(),
            ));
        }
        let response = self
            .files
            .get(url)
            .timeout(TRANSFER_TIMEOUT)
            .send()
            .await
            .map_err(network_error)?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::Server(format!(
                "attachment download failed (HTTP {})",
                status.as_u16()
            )));
        }
        body(response, most).await
    }

    fn item_url(&self, id: &str, suffix: &str) -> String {
        // Restrict server-supplied IDs to safe URL path characters.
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

    /// Sends an authenticated request and parses the JSON response (empty 2xx bodies return `null`).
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

/// Sanitizes an ID for interpolation into a URL path segment.
fn id_only(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect()
}

/// Single-part `multipart/form-data` payload for uploading an encrypted file.
///
/// Built manually to keep dependencies minimal and allow zero-copy retries via `bytes::Bytes`.
pub(crate) struct FileForm {
    content_type: String,
    body: bytes::Bytes,
}

impl FileForm {
    /// Builds a single-part form containing `contents` under `field` and `file_name`.
    pub(crate) fn new(field: &str, file_name: &str, contents: &[u8]) -> Self {
        let boundary = format!(
            "nativewarden-{}",
            data_encoding::HEXLOWER.encode(&crate::crypto::random_block()[..16])
        );
        // Escape quotes/backslashes and strip CR/LF inside Content-Disposition parameters.
        let quoted = |text: &str| -> String {
            text.chars()
                .filter(|c| !matches!(c, '\r' | '\n'))
                .flat_map(|c| match c {
                    '"' | '\\' => vec!['\\', c],
                    c => vec![c],
                })
                .collect()
        };
        let head = format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n",
            quoted(field),
            quoted(file_name)
        );
        let tail = format!("\r\n--{boundary}--\r\n");
        let mut body = Vec::with_capacity(head.len() + contents.len() + tail.len());
        body.extend_from_slice(head.as_bytes());
        body.extend_from_slice(contents);
        body.extend_from_slice(tail.as_bytes());
        Self {
            content_type: format!("multipart/form-data; boundary={boundary}"),
            body: body.into(),
        }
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
                    "account uses Argon2id, but the server omitted its memory or parallelism settings".into(),
                )),
            },
            other => Err(Error::Unsupported(format!(
                "unsupported key derivation method: {other}"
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

/// Parsed error payload from a Bitwarden or Vaultwarden HTTP error response.
///
/// Servers report errors in several locations and casings (`message`/`Message`, nested
/// `ErrorModel`, and `validationErrors`). When validation errors are present, the top-level
/// message is typically a generic `"The model state is invalid."`, so field-level validation
/// messages are preferred. Parsing is infallible and extracts whatever fields are present.
#[derive(Default)]
struct ErrorBody {
    error: Option<String>,
    error_description: Option<String>,
    message: Option<String>,
    /// Message inside `ErrorModel` / `errorModel`, commonly returned by login endpoints.
    model_message: Option<String>,
    /// Deduplicated per-field validation error messages.
    validation: Vec<String>,
    two_factor_providers: Option<HashMap<String, Value>>,
}

impl ErrorBody {
    fn parse(body: &str) -> Self {
        let body: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        // Look up a key across both camelCase and PascalCase spellings.
        fn named<'a>(holder: &'a Value, names: &[&str]) -> Option<&'a Value> {
            names.iter().find_map(|name| holder.get(name))
        }
        let text = |holder: &Value, names: &[&str]| {
            named(holder, names)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let model = named(&body, &["ErrorModel", "errorModel"]);

        let mut validation: Vec<String> = Vec::new();
        let mut note = |reason: &Value| {
            if let Some(reason) = reason.as_str().map(str::trim)
                && !reason.is_empty()
                && !validation.iter().any(|known| known == reason)
            {
                validation.push(reason.to_owned());
            }
        };
        for holder in [Some(&body), model].into_iter().flatten() {
            let Some(Value::Object(parts)) =
                named(holder, &["validationErrors", "ValidationErrors"])
            else {
                continue;
            };
            for reasons in parts.values() {
                match reasons {
                    Value::Array(reasons) => reasons.iter().for_each(&mut note),
                    reason => note(reason),
                }
            }
        }

        Self {
            error: text(&body, &["error"]),
            error_description: text(&body, &["error_description"]),
            message: text(&body, &["message", "Message"]),
            model_message: model.and_then(|model| text(model, &["Message", "message"])),
            validation,
            two_factor_providers: named(&body, &["TwoFactorProviders2", "twoFactorProviders2"])
                .and_then(Value::as_object)
                .map(|providers| providers.clone().into_iter().collect()),
        }
    }

    /// Returns the most specific human-readable error message from the response, preferring
    /// validation errors over general messages.
    fn text(&self) -> Option<String> {
        if !self.validation.is_empty() {
            return Some(self.validation.join(" "));
        }
        [
            self.model_message.as_deref(),
            self.message.as_deref(),
            self.error_description.as_deref(),
            self.error.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find(|text| !text.trim().is_empty())
        .map(str::to_owned)
    }
}

/// Classifies a login failure response. The token endpoint returns HTTP 400 for credentials,
/// two-step challenges, device verification, and invalid codes; we distinguish them using the
/// response body and whether the request already included a verification code.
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
    // Challenges are only issued after the password was accepted. If a request that already
    // carried a code is rejected or re-challenged for the same step, treat it as an invalid code.
    // A different challenge (e.g., 2FA after device verification) stays a challenge.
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

/// Classifies a login failure from the response body alone.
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
    // Bitwarden's identity server puts `invalid_username_or_password` in `error_description` for
    // every refusal it gives no description of its own, and the actual reason in `ErrorModel`.
    // It only means wrong credentials when the response says nothing more specific.
    if text.contains("invalid_username_or_password")
        || text.contains("username or password is incorrect")
    {
        return Error::InvalidCredentials;
    }
    Error::Server(server_message(status, body))
}

fn server_message(status: StatusCode, body: &str) -> String {
    match ErrorBody::parse(body).text() {
        Some(text) => format!("{text} (HTTP {})", status.as_u16()),
        // Rate limiting is often returned by a reverse proxy or CDN without a JSON error body.
        None if status == StatusCode::TOO_MANY_REQUESTS => {
            "too many requests; please try again later (HTTP 429)".to_owned()
        }
        // Redirects are intentionally not followed; see `Api::http`.
        None if status.is_redirection() => format!(
            "server redirected the request, which is not allowed; check your server URL (HTTP {})",
            status.as_u16()
        ),
        None => format!("HTTP {status}"),
    }
}

async fn read(response: reqwest::Response) -> Result<(StatusCode, String)> {
    let status = response.status();
    let body = body(response, MOST_OF_A_REPLY).await?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// Streams a response body up to `most` bytes, checking both `Content-Length` and the actual
/// byte count received.
async fn body(mut response: reqwest::Response, most: u64) -> Result<Vec<u8>> {
    let too_long = || {
        Error::Server(format!(
            "response exceeded maximum allowed size ({} MB)",
            most / (1024 * 1024)
        ))
    };
    if response
        .content_length()
        .is_some_and(|length| length > most)
    {
        return Err(too_long());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        if (body.len() + chunk.len()) as u64 > most {
            return Err(too_long());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn network_error(error: reqwest::Error) -> Error {
    // Strip the URL to avoid noisy messages and leaking tokens, while keeping the error cause chain.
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
    Error::Server(format!("server returned an unreadable response: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_file_is_not_fetched_in_the_clear_for_a_server_that_is_not() {
        let api = |server: &str| {
            Api::new(
                ServerUrls::from_base(server).unwrap(),
                Device::new("a-device".into()),
            )
            .unwrap()
        };
        // Refused before making any network request.
        let refused = api("https://vault.example")
            .download("http://files.example/an-attachment?token=secret", 1024)
            .await;
        assert!(
            matches!(&refused, Err(Error::Server(why)) if why.contains("non-HTTPS")),
            "{:?}",
            refused.map(|bytes| bytes.len())
        );
        // Malformed URLs are refused as well.
        assert!(matches!(
            api("https://vault.example")
                .download("files.example/x", 1024)
                .await,
            Err(Error::Server(_))
        ));
        // An HTTP server allows HTTP download URLs (fails here only because port 9 refuses).
        let tried = api("http://127.0.0.1:9")
            .download("http://127.0.0.1:9/x", 1024)
            .await;
        assert!(
            matches!(tried, Err(Error::Network(_))),
            "expected network attempt"
        );
    }

    #[test]
    fn what_the_server_would_not_take_is_said_and_not_only_that_something_was_wrong() {
        let refused = StatusCode::BAD_REQUEST;

        // Hosted Bitwarden validation error: prefer the specific field error over the generic message.
        let too_long = r#"{"message":"The model state is invalid.","validationErrors":{"Text.Text":
            ["The field Text exceeds the maximum encrypted value length of 1000 characters."]},
            "exceptionMessage":null,"exceptionStackTrace":null,"innerExceptionMessage":null,
            "object":"error"}"#;
        assert_eq!(
            server_message(refused, too_long),
            "The field Text exceeds the maximum encrypted value length of 1000 characters. (HTTP 400)"
        );

        // Multiple fields and duplicate messages are deduplicated; generic message is omitted.
        let several = r#"{"message":"The model state is invalid.","validationErrors":{
            "Name":["The Name field is required."],
            "DeletionDate":["The deletion date is too far away.","The Name field is required."],
            "Notes":[]},"object":"error"}"#;
        assert_eq!(
            server_message(refused, several),
            "The deletion date is too far away. The Name field is required. (HTTP 400)"
        );

        // PascalCase field names.
        let capitals = r#"{"Message":"The model state is invalid.","ValidationErrors":
            {"":["The folder is not yours."]},"Object":"error"}"#;
        assert_eq!(
            server_message(refused, capitals),
            "The folder is not yours. (HTTP 400)"
        );

        // Vaultwarden repeats the same error string across every field.
        let vaultwarden = r#"{"message":"Send size can't be negative","error":"",
            "error_description":"","validationErrors":{"":["Send size can't be negative"]},
            "errorModel":{"message":"Send size can't be negative","object":"error"},
            "exceptionMessage":null,"object":"error"}"#;
        assert_eq!(
            server_message(refused, vaultwarden),
            "Send size can't be negative (HTTP 400)"
        );

        // Without validation errors, fall back to the top-level message.
        for plain in [
            r#"{"message":"Resource not found.","validationErrors":null,"object":"error"}"#,
            r#"{"message":"Resource not found.","validationErrors":{},"object":"error"}"#,
            r#"{"message":"Resource not found.","validationErrors":{"Id":[]},"object":"error"}"#,
            r#"{"message":"Resource not found.","validationErrors":{"Id":["", "  "]}}"#,
            r#"{"message":"Resource not found.","validationErrors":"not a list","object":"error"}"#,
            r#"{"message":"Resource not found.","validationErrors":{"Id":7,"Name":[null,3,{}]}}"#,
            r#"{"message":"Resource not found.","Message":"Something else"}"#,
        ] {
            assert_eq!(
                server_message(StatusCode::NOT_FOUND, plain),
                "Resource not found. (HTTP 404)",
                "{plain}"
            );
        }
        // Single string validation error (not wrapped in an array).
        assert_eq!(
            server_message(
                refused,
                r#"{"message":"No.","validationErrors":{"Id":"It is taken."}}"#
            ),
            "It is taken. (HTTP 400)"
        );

        // Non-JSON bodies fall back to HTTP status text, with a friendly message for HTTP 429.
        for body in [
            "",
            "<html>Bad gateway</html>",
            "[]",
            "7",
            "null",
            r#"{"message":7}"#,
        ] {
            assert_eq!(
                server_message(StatusCode::BAD_GATEWAY, body),
                "HTTP 502 Bad Gateway",
                "{body}"
            );
        }
        assert_eq!(
            server_message(StatusCode::TOO_MANY_REQUESTS, "<html>slow down</html>"),
            "too many requests; please try again later (HTTP 429)"
        );
        assert_eq!(
            server_message(StatusCode::TOO_MANY_REQUESTS, r#"{"message":"Slow down."}"#),
            "Slow down. (HTTP 429)"
        );
    }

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
    fn a_refusal_for_another_reason_is_not_reported_as_a_wrong_password() {
        let refused = |body: &str| login_error(StatusCode::BAD_REQUEST, body, false, false);

        // Hosted Bitwarden's default description, with the actual reason in `ErrorModel`.
        for reason in [
            "Legacy encryption without a userkey is no longer supported. To recover your account, \
             please contact support",
            "No two-step providers enabled.",
        ] {
            let body = serde_json::json!({
                "error": "invalid_grant",
                "error_description": "invalid_username_or_password",
                "ErrorModel": { "Message": reason, "Object": "error" },
            });
            assert!(matches!(
                refused(&body.to_string()),
                Error::Server(message) if message.contains(reason)
            ));
        }

        // The same description with no reason beside it can only mean the credentials.
        for body in [
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#,
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password",
                "ErrorModel":{"Message":"","Object":"error"}}"#,
        ] {
            assert!(matches!(refused(body), Error::InvalidCredentials));
        }

        // Bitwarden's network protection answers with a bare message.
        let unusual_traffic = r#"{"message":"Traffic from your network looks unusual."}"#;
        assert!(matches!(
            refused(unusual_traffic),
            Error::Server(message) if message.contains("looks unusual")
        ));
    }

    #[test]
    fn a_refused_code_is_told_apart_from_a_refused_password() {
        let refused = |body: &str, two_factor: bool, device: bool| {
            login_error(StatusCode::BAD_REQUEST, body, two_factor, device)
        };

        // Vaultwarden error for an invalid TOTP code (without a code sent, treated as Server error).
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

        // Hosted Bitwarden reuses `invalid_username_or_password` for a wrong 2FA/device code.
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

        // Server re-issuing the same challenge after a code was submitted indicates a bad code.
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

        // A different challenge than the one just answered stays a challenge.
        assert!(matches!(
            refused(asks_again, false, true),
            Error::TwoFactorRequired(_)
        ));
        assert!(matches!(
            refused(new_device, true, false),
            Error::DeviceVerificationRequired
        ));

        // Server 5xx errors are not misclassified as invalid codes.
        assert!(matches!(
            login_error(StatusCode::BAD_GATEWAY, "<html>oops</html>", true, false),
            Error::Server(_)
        ));
    }

    #[test]
    fn a_file_is_uploaded_as_a_form_with_one_part() {
        let name = "2.aXY=|Y2lwaGVy/dGV4dA+=|bWFj";
        let contents = b"\x02\x00\xff\r\n--not the boundary\r\n";
        let form = FileForm::new("data", name, contents);
        let boundary = form
            .content_type
            .strip_prefix("multipart/form-data; boundary=")
            .expect("expected multipart boundary");
        assert_eq!(boundary.len(), "nativewarden-".len() + 32);

        let head = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; \
             filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let tail = format!("\r\n--{boundary}--\r\n");
        assert!(form.body.starts_with(head.as_bytes()));
        assert!(form.body.ends_with(tail.as_bytes()));
        assert_eq!(
            &form.body[head.len()..form.body.len() - tail.len()],
            contents
        );

        // Each form uses a fresh random boundary, and special characters in filenames are escaped.
        assert_ne!(
            FileForm::new("data", name, contents).content_type,
            form.content_type
        );
        let form = FileForm::new("data", "a\"b\\c\r\nd", b"");
        let body = String::from_utf8(form.body.to_vec()).unwrap();
        assert!(body.contains(r#"filename="a\"b\\cd""#), "{body}");
    }

    #[test]
    fn ids_are_kept_to_what_an_id_can_contain() {
        assert_eq!(
            id_only("0b7c4d1e-a2f3-4c5d-8e9f-001122334455"),
            "0b7c4d1e-a2f3-4c5d-8e9f-001122334455"
        );
        assert_eq!(id_only("../admin?x=1#y"), "adminx1y");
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
