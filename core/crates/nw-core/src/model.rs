//! The vault as the server sends it, the decrypted views the shells see, and item lookup.

use std::{borrow::Cow, collections::HashMap};

use data_encoding::BASE64;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    crypto::{ItemCrypto, KeyRing},
    error::{Error, Result},
    store::unix_seconds,
    totp,
    write::Property,
};

// ---------------------------------------------------------------------------------------------
// Wire format: the parts of a sync response that this client reads. Text fields are still
// encrypted here. Unknown fields are ignored, and the raw response is what gets cached on disk,
// so nothing the server sent is lost.
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SyncData {
    pub profile: Profile,
    #[serde(default, deserialize_with = "null_as_default")]
    pub folders: Vec<Folder>,
    /// Kept as raw JSON so that one item this client cannot parse does not hide all the others.
    #[serde(default, deserialize_with = "null_as_default")]
    pub ciphers: Vec<serde_json::Value>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub collections: Vec<Collection>,
    /// The account's Sends, as raw JSON for the same reason. See the `send` module.
    #[serde(default, deserialize_with = "null_as_default")]
    pub sends: Vec<serde_json::Value>,
    /// The domains that count as one another when a login is looked for: the account's own
    /// groups and the server's. Kept as it came: see [`crate::autofill::Equivalents`].
    #[serde(default)]
    pub domains: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Profile {
    pub id: Option<String>,
    pub key: Option<String>,
    pub private_key: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub organizations: Vec<ProfileOrganization>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProfileOrganization {
    pub id: String,
    pub name: Option<String>,
    pub key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Folder {
    pub id: String,
    pub name: Option<String>,
}

/// A collection: what an organisation sorts its items into. Its name is encrypted with the
/// organisation's key.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Collection {
    pub id: String,
    pub organization_id: Option<String>,
    pub name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Cipher {
    pub id: String,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: u32,
    /// The item's own key, wrapped with the user or organisation key. Newer clients create one
    /// per item; older items have none and are encrypted with the user or organisation key.
    pub key: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub favorite: bool,
    /// Not zero if the item asks for the master password again before its secrets are
    /// shown.
    #[serde(default, deserialize_with = "null_as_default")]
    pub reprompt: u32,
    /// The collections the item is in, for an item that an organisation owns.
    #[serde(default, deserialize_with = "null_as_default")]
    pub collection_ids: Vec<String>,
    pub deleted_date: Option<String>,
    pub creation_date: Option<String>,
    pub revision_date: Option<String>,
    /// In the newer format, the whole of the item's contents sealed as one blob: a string
    /// holding JSON. Some servers also use this field for an unrelated copy of the fields, as
    /// an object, which is ignored.
    pub data: Option<serde_json::Value>,
    /// Files attached to the item. Their names are encrypted with the item's key in both
    /// formats; their contents are fetched separately.
    #[serde(default, deserialize_with = "null_as_default")]
    pub attachments: Vec<Attachment>,
    /// In the older format, the item's contents, each text field encrypted on its own.
    #[serde(flatten)]
    pub contents: Contents,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Attachment {
    pub id: Option<String>,
    pub file_name: Option<String>,
    /// The attachment's own key, wrapped with the item's key. Absent on old attachments.
    pub key: Option<String>,
    /// The size in bytes. Servers send it as a string or as a number.
    pub size: Option<serde_json::Value>,
}

/// What decides where a login is offered to be filled in, beyond what its outline says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FillFacts {
    /// How each of the outline's addresses is matched, in their order.
    pub matches: Vec<UriMatch>,
    pub has_password: bool,
    /// Whether the login has an authenticator key, which makes one-time codes.
    pub has_code: bool,
    /// Whether the item asks for the master password again before it gives anything.
    pub reprompt: bool,
}

/// What an item holds. In the older format every text here is an encrypted string and this is
/// read straight from the item. In the newer format it is what comes out of the sealed blob,
/// already plain.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Contents {
    pub name: Option<String>,
    pub notes: Option<String>,
    pub login: Option<Login>,
    pub card: Option<Card>,
    pub identity: Option<Identity>,
    pub ssh_key: Option<SshKey>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: Vec<Field>,
    /// The passwords the item had before, newest first.
    #[serde(default, deserialize_with = "null_as_default")]
    pub password_history: Vec<PastPassword>,
}

/// A password an item had before.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PastPassword {
    pub password: Option<String>,
    /// When it was replaced.
    pub last_used_date: Option<String>,
}

/// The envelope a newer-format item keeps in its `data` field.
#[derive(Deserialize)]
struct SealedBlob {
    format_version: u32,
    wrapped_cek: String,
    envelope: String,
}

/// The contents of a version 1 blob. The type-specific part is a map tagged with the item type,
/// for example `{"type": "login", "username": ...}`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlobV1 {
    name: Option<String>,
    notes: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    type_data: serde_json::Map<String, serde_json::Value>,
    #[serde(default, deserialize_with = "null_as_default")]
    fields: Vec<Field>,
    #[serde(default, deserialize_with = "null_as_default")]
    password_history: Vec<PastPassword>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Login {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub uris: Vec<LoginUri>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LoginUri {
    pub uri: Option<String>,
    /// A hash of the address, encrypted like it. See [`Cipher::keeps_address`].
    pub uri_checksum: Option<String>,
    /// How the address is matched. Kept as whatever was sent: see [`UriMatch::from_wire`].
    #[serde(rename = "match", default)]
    pub matching: Option<serde_json::Value>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Card {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Identity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshKey {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    // The older format calls this `keyFingerprint` and the blob calls it `fingerprint`.
    #[serde(alias = "fingerprint")]
    pub key_fingerprint: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Field {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "null_as_default")]
    pub kind: u32,
    /// For a field that stands for one of the item's own, which one. Kept as whatever was
    /// sent, and read as a number where it is one.
    #[serde(default)]
    pub linked_id: Option<serde_json::Value>,
}

/// Treats an explicit JSON `null` the same as a missing field.
pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// ---------------------------------------------------------------------------------------------
// Views: what a shell is given. These are plain data and cross the agent socket as JSON.
// ---------------------------------------------------------------------------------------------

/// What kind of vault item this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// A username and password, usually for a website.
    Login,
    /// Free text.
    SecureNote,
    /// A payment card.
    Card,
    /// Personal details.
    Identity,
    /// An SSH key pair.
    SshKey,
    /// A type this client does not know.
    Other,
}

impl ItemKind {
    fn from_wire(kind: u32) -> Self {
        match kind {
            1 => ItemKind::Login,
            2 => ItemKind::SecureNote,
            3 => ItemKind::Card,
            4 => ItemKind::Identity,
            5 => ItemKind::SshKey,
            _ => ItemKind::Other,
        }
    }

    /// The kind's number in the Bitwarden protocol, for the kinds this client makes.
    pub(crate) fn wire(self) -> Option<u32> {
        match self {
            ItemKind::Login => Some(1),
            ItemKind::SecureNote => Some(2),
            ItemKind::Card => Some(3),
            ItemKind::Identity => Some(4),
            ItemKind::SshKey => Some(5),
            ItemKind::Other => None,
        }
    }
}

/// How one of a login's addresses is compared with the address of a page, when it is
/// decided whether the login is for that page: which this client decides when it offers
/// logins to fill in, by the rules in `autofill`. It is also shown, set, and sent back as
/// it came.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UriMatch {
    /// However the user has said addresses are matched when nothing else is said.
    #[default]
    Default,
    /// The registrable domain is the same: `example.com` for `login.example.com`.
    Domain,
    /// The host and the port are the same.
    Host,
    /// The page's address begins with this one.
    StartsWith,
    /// The addresses are the same.
    Exact,
    /// This is a regular expression that the page's address matches.
    RegularExpression,
    /// Never: the address is kept for reference only.
    Never,
}

impl UriMatch {
    /// The number in the Bitwarden protocol. The default is the absence of one.
    pub fn wire(self) -> Option<u32> {
        match self {
            UriMatch::Default => None,
            UriMatch::Domain => Some(0),
            UriMatch::Host => Some(1),
            UriMatch::StartsWith => Some(2),
            UriMatch::Exact => Some(3),
            UriMatch::RegularExpression => Some(4),
            UriMatch::Never => Some(5),
        }
    }

    /// The way of matching with this number in the Bitwarden protocol.
    pub fn from_wire_id(id: u32) -> Option<Self> {
        [
            UriMatch::Domain,
            UriMatch::Host,
            UriMatch::StartsWith,
            UriMatch::Exact,
            UriMatch::RegularExpression,
            UriMatch::Never,
        ]
        .into_iter()
        .find(|matching| matching.wire() == Some(id))
    }

    /// What an item says about one of its addresses. Anything that is not one of the numbers
    /// reads as the default, which is what a client that did not know the number would do.
    pub(crate) fn from_wire(value: Option<&serde_json::Value>) -> Self {
        value
            .and_then(serde_json::Value::as_u64)
            .and_then(|id| u32::try_from(id).ok())
            .and_then(Self::from_wire_id)
            .unwrap_or_default()
    }
}

/// The non-secret outline of an item: enough to list it and to find it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    /// The item's id on the server.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// What kind of item it is.
    #[serde(rename = "type")]
    pub kind: ItemKind,
    /// The login's username, for logins that have one.
    pub username: Option<String>,
    /// The name of the folder the item is in.
    pub folder: Option<String>,
    /// The name of the organisation that owns the item.
    pub organization: Option<String>,
    /// The login's addresses.
    pub uris: Vec<String>,
    /// Whether the item is marked as a favourite.
    pub favorite: bool,
    /// Whether the item is in the trash.
    pub trashed: bool,
    /// The ids of the collections the item is in.
    #[serde(default)]
    pub collection_ids: Vec<String>,
}

impl ItemSummary {
    /// Whether `needle`, which is in lower case, is somewhere in the name, the username or
    /// the addresses, whatever their case. Nothing is in all of them.
    pub(crate) fn mentions(&self, needle: &str) -> bool {
        needle.is_empty()
            || self.name.to_lowercase().contains(needle)
            || self
                .username
                .as_ref()
                .is_some_and(|username| username.to_lowercase().contains(needle))
            || self
                .uris
                .iter()
                .any(|uri| uri.to_lowercase().contains(needle))
    }
}

/// A fully decrypted item. It holds secrets, so it deliberately has no `Debug` implementation.
#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    /// The item's id on the server.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// What kind of item it is.
    #[serde(rename = "type")]
    pub kind: ItemKind,
    /// The name of the folder the item is in.
    pub folder: Option<String>,
    /// The name of the organisation that owns the item.
    pub organization: Option<String>,
    /// Whether the item is marked as a favourite.
    pub favorite: bool,
    /// Whether the item is in the trash.
    pub trashed: bool,
    /// The item's notes.
    pub notes: Option<String>,
    /// Present for logins.
    pub login: Option<LoginView>,
    /// Present for cards.
    pub card: Option<CardView>,
    /// Present for identities.
    pub identity: Option<IdentityView>,
    /// Present for SSH keys.
    pub ssh_key: Option<SshKeyView>,
    /// The item's custom fields, in order.
    pub fields: Vec<FieldView>,
    /// The files attached to the item.
    #[serde(default)]
    pub attachments: Vec<AttachmentView>,
    /// When the item was made, in seconds since the epoch, if the server said.
    #[serde(default)]
    pub created: Option<u64>,
    /// When the item was last changed, in seconds since the epoch, if the server said.
    #[serde(default)]
    pub revised: Option<u64>,
    /// Whether the item asks for the master password again before its secrets are shown.
    /// The command line does not ask: see the README.
    #[serde(default)]
    pub reprompt: bool,
    /// The passwords the item had before, newest first.
    #[serde(default)]
    pub password_history: Vec<PastPasswordView>,
    /// The names of the collections the item is in.
    #[serde(default)]
    pub collections: Vec<String>,
}

/// A password an item had before.
#[derive(Clone, Serialize, Deserialize)]
pub struct PastPasswordView {
    /// The password.
    pub password: String,
    /// When it was replaced, in seconds since the epoch, if that was recorded.
    pub last_used: Option<u64>,
}

/// A collection of an organisation, as a shell lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionView {
    /// The collection's id on the server.
    pub id: String,
    /// The collection's name. A `/` in it nests it under another, by convention.
    pub name: String,
    /// The name of the organisation it belongs to.
    pub organization: Option<String>,
}

/// A file attached to an item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentView {
    /// The attachment's id on the server.
    pub id: String,
    /// The file's name.
    pub file_name: String,
    /// The size of the encrypted file in bytes, if the server said.
    pub size: Option<u64>,
}

/// The login part of an item.
#[derive(Clone, Serialize, Deserialize)]
pub struct LoginView {
    /// The username.
    pub username: Option<String>,
    /// The password.
    pub password: Option<String>,
    /// The authenticator key as stored: a base32 secret or an `otpauth://` or `steam://` URI.
    pub totp: Option<String>,
    /// The addresses the login is for.
    pub uris: Vec<String>,
    /// How each of the addresses is matched, in the same order.
    #[serde(default)]
    pub uri_matches: Vec<UriMatch>,
}

/// The card part of an item.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct CardView {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

/// The identity part of an item.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct IdentityView {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

/// The SSH key part of an item.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct SshKeyView {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
}

/// One custom field.
#[derive(Clone, Serialize, Deserialize)]
pub struct FieldView {
    /// The field's label.
    pub name: String,
    /// The field's value.
    pub value: Option<String>,
    /// How the field is meant to be shown.
    #[serde(rename = "type")]
    pub kind: FieldKind,
    /// For a field that stands for one of the item's own, the number the protocol knows
    /// that one by.
    #[serde(default)]
    pub linked_id: Option<u32>,
}

/// How a custom field is meant to be shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    /// Plain text.
    Text,
    /// Text that should be concealed.
    Hidden,
    /// `true` or `false`.
    Boolean,
    /// A reference to one of the item's built-in fields.
    Linked,
}

/// A second factor that an account can require at login.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TwoFactorProvider {
    /// A code from an authenticator app.
    Authenticator,
    /// A code sent by email.
    Email,
    /// Duo.
    Duo,
    /// A YubiKey one-time password.
    Yubikey,
    /// Duo, configured by an organisation.
    OrganizationDuo,
    /// A passkey or security key.
    WebAuthn,
    /// A provider this client does not know, by its number in the protocol.
    Other(u32),
}

impl TwoFactorProvider {
    /// The provider's number in the Bitwarden protocol.
    pub fn wire_id(self) -> u32 {
        match self {
            TwoFactorProvider::Authenticator => 0,
            TwoFactorProvider::Email => 1,
            TwoFactorProvider::Duo => 2,
            TwoFactorProvider::Yubikey => 3,
            TwoFactorProvider::OrganizationDuo => 6,
            TwoFactorProvider::WebAuthn => 7,
            TwoFactorProvider::Other(id) => id,
        }
    }

    /// The provider with this number in the Bitwarden protocol.
    pub fn from_wire_id(id: u32) -> Self {
        match id {
            0 => TwoFactorProvider::Authenticator,
            1 => TwoFactorProvider::Email,
            2 => TwoFactorProvider::Duo,
            3 => TwoFactorProvider::Yubikey,
            6 => TwoFactorProvider::OrganizationDuo,
            7 => TwoFactorProvider::WebAuthn,
            other => TwoFactorProvider::Other(other),
        }
    }

    /// Whether this client can complete a login with this provider. The supported ones are those
    /// where the user types a code; the others need a browser or a hardware protocol.
    pub fn is_supported(self) -> bool {
        matches!(
            self,
            TwoFactorProvider::Authenticator
                | TwoFactorProvider::Email
                | TwoFactorProvider::Yubikey
        )
    }

    /// Which of an account's methods to show where the second step of a login is asked for:
    /// the ones this client can complete a login with or, if the account has none of those,
    /// all of them, so that whoever is logging in sees why it goes no further. In the order
    /// the server gave them.
    pub fn offered(account_has: &[TwoFactorProvider]) -> Vec<TwoFactorProvider> {
        let usable: Vec<_> = account_has
            .iter()
            .copied()
            .filter(|provider| provider.is_supported())
            .collect();
        if usable.is_empty() {
            account_has.to_vec()
        } else {
            usable
        }
    }

    /// The methods a login can go on with, for a client that has nowhere to show the others:
    /// the ones [`TwoFactorProvider::offered`] gives if any of them can be used, and an
    /// error that says why not otherwise.
    pub fn usable(account_has: &[TwoFactorProvider]) -> Result<Vec<TwoFactorProvider>> {
        let offered = Self::offered(account_has);
        if offered.iter().any(|provider| provider.is_supported()) {
            Ok(offered)
        } else {
            Err(Error::Unsupported(
                "the account's two-step login methods all need a browser or a security key, \
                 which this client cannot use yet"
                    .into(),
            ))
        }
    }
}

/// The user's answer to a two-step login challenge.
#[derive(Clone, Serialize, Deserialize)]
pub struct TwoFactorAnswer {
    /// Which provider the code is for.
    pub provider: TwoFactorProvider,
    /// The code the user entered.
    pub code: String,
}

// ---------------------------------------------------------------------------------------------
// Decryption
// ---------------------------------------------------------------------------------------------

/// Names that items refer to by id.
#[derive(Default)]
pub(crate) struct Directory {
    pub folders: HashMap<String, String>,
    pub organizations: HashMap<String, String>,
    /// The collections by id.
    pub collections: HashMap<String, CollectionView>,
}

impl Directory {
    /// The id of the folder with exactly this name.
    pub(crate) fn folder_id(&self, name: &str) -> Result<String> {
        let mut matching = self
            .folders
            .iter()
            .filter(|(_, folder)| folder.as_str() == name);
        match (matching.next(), matching.next()) {
            (Some((id, _)), None) => Ok(id.clone()),
            (None, _) => Err(Error::NotFound(format!("folder {name}"))),
            (Some(_), Some(_)) => Err(Error::InvalidInput(format!(
                "more than one folder is named \"{name}\""
            ))),
        }
    }

    /// Decrypts folder names and collects organisation names. A folder whose name cannot be
    /// decrypted is left out, which only costs its items their folder label.
    pub(crate) fn build(data: &SyncData, keys: &KeyRing) -> Self {
        let mut directory = Directory::default();
        for folder in &data.folders {
            let name = keys
                .for_item(None, None)
                .and_then(|decryptor| decryptor.optional(folder.name.as_deref()));
            if let Ok(Some(name)) = name {
                directory.folders.insert(folder.id.clone(), name);
            }
        }
        for organization in &data.profile.organizations {
            if let Some(name) = &organization.name {
                directory
                    .organizations
                    .insert(organization.id.clone(), name.clone());
            }
        }
        // A collection's name is under its organisation's key. One that does not decrypt
        // is left out, which costs its items a place to be found in and nothing else.
        for collection in &data.collections {
            let organization = collection.organization_id.as_deref();
            let name = organization
                .and_then(|id| Uuid::parse_str(id).ok())
                .and_then(|id| keys.for_item(Some(id), None).ok())
                .and_then(|crypto| crypto.optional(collection.name.as_deref()).ok().flatten());
            if let Some(name) = name {
                directory.collections.insert(
                    collection.id.clone(),
                    CollectionView {
                        id: collection.id.clone(),
                        name,
                        organization: organization
                            .and_then(|id| directory.organizations.get(id).cloned()),
                    },
                );
            }
        }
        directory
    }
}

impl Cipher {
    fn organization(&self) -> Result<Option<Uuid>> {
        self.organization_id
            .as_deref()
            .map(|id| {
                Uuid::parse_str(id)
                    .map_err(|_| Error::Crypto("an item has a malformed organisation id".into()))
            })
            .transpose()
    }

    fn base_summary(&self, name: String, directory: &Directory) -> ItemSummary {
        ItemSummary {
            id: self.id.clone(),
            name,
            kind: ItemKind::from_wire(self.kind),
            username: None,
            folder: self
                .folder_id
                .as_ref()
                .and_then(|id| directory.folders.get(id).cloned()),
            organization: self
                .organization_id
                .as_ref()
                .and_then(|id| directory.organizations.get(id).cloned()),
            uris: Vec::new(),
            favorite: self.favorite,
            trashed: self.deleted_date.is_some(),
            // Only the collections that could be read: the others are nowhere to be found.
            collection_ids: self
                .collection_ids
                .iter()
                .filter(|id| directory.collections.contains_key(*id))
                .cloned()
                .collect(),
        }
    }

    /// The key context for this item's fields: the owner's key, or the item's own key if it
    /// has one.
    pub(crate) fn crypto<'a>(&self, keys: &'a KeyRing) -> Result<ItemCrypto<'a>> {
        keys.for_item(self.organization()?, self.key.as_deref())
    }

    /// Checks that `fresh`, a copy of this item that the server has only just sent, is kept
    /// under the same keys as this one, which is the copy that was read and shown.
    ///
    /// What a change adds to an item is encrypted under the keys the fresh copy names: its
    /// organisation's, or its own. Nobody has read that copy, and an organisation's key is
    /// whatever was encrypted to this account's public key, which the server has. So a
    /// server could answer with a copy that names an organisation whose key it made itself,
    /// and read whatever is then written. The copy that was shown is another matter: it
    /// decrypted, so whoever wrote it knew its keys and what was in it. A change is
    /// therefore only made to a fresh copy that says the same about its keys as that one.
    /// An item that really was moved or re-keyed elsewhere in the meantime is refused too,
    /// and is as it should be again after a sync.
    pub(crate) fn check_same_keys(&self, fresh: &Cipher) -> Result<()> {
        let same_owner = match (&self.organization_id, &fresh.organization_id) {
            (None, None) => true,
            (Some(one), Some(other)) => one.eq_ignore_ascii_case(other),
            _ => false,
        };
        if self.id.eq_ignore_ascii_case(&fresh.id) && same_owner && self.key == fresh.key {
            Ok(())
        } else {
            Err(Error::Server(
                "the item it sent is not kept under the keys it was read with, so nothing \
                 was changed; sync, look at the item again, and then change it"
                    .into(),
            ))
        }
    }

    /// Whether the item is in the newer format, with its contents sealed as one blob.
    pub(crate) fn is_sealed(&self) -> bool {
        self.sealed_blob().is_some()
    }

    /// The sealed blob, if this item is in the newer format.
    ///
    /// The `data` field alone does not say. Bitwarden's service also sends a string there for
    /// items in the older format: a redundant copy of their fields, as JSON. Only a string
    /// that parses as a blob's envelope is one.
    fn sealed_blob(&self) -> Option<SealedBlob> {
        let text = self.data.as_ref()?.as_str()?;
        serde_json::from_str(text).ok()
    }

    /// Gets at the item's contents, whichever format it is in.
    ///
    /// For the older format this decrypts nothing yet: it returns the encrypted contents and a
    /// reader that decrypts one field at a time. For the newer format there is no such choice,
    /// because everything is sealed together, so the contents come back already plain.
    fn open<'a>(&'a self, keys: &'a KeyRing) -> Result<(Cow<'a, Contents>, Reader<'a>)> {
        let decryptor = keys.for_item(self.organization()?, self.key.as_deref())?;
        let Some(sealed) = self.sealed_blob() else {
            return Ok((Cow::Borrowed(&self.contents), Reader::Encrypted(decryptor)));
        };
        if sealed.format_version != 1 {
            return Err(Error::Unsupported(format!(
                "an item uses blob format {}",
                sealed.format_version
            )));
        }
        let unreadable =
            |_| Error::Crypto("an item's sealed contents are not in the expected shape".into());
        let blob: BlobV1 =
            serde_json::from_value(decryptor.open_blob(&sealed.wrapped_cek, &sealed.envelope)?)
                .map_err(unreadable)?;

        let mut contents = Contents {
            name: blob.name,
            notes: blob.notes,
            fields: blob.fields,
            password_history: blob.password_history,
            ..Contents::default()
        };
        let kind = blob
            .type_data
            .get("type")
            .and_then(|kind| kind.as_str())
            .unwrap_or_default()
            .to_owned();
        let data = serde_json::Value::Object(blob.type_data);
        match kind.as_str() {
            "login" => contents.login = Some(serde_json::from_value(data).map_err(unreadable)?),
            "card" => contents.card = Some(serde_json::from_value(data).map_err(unreadable)?),
            "identity" => {
                contents.identity = Some(serde_json::from_value(data).map_err(unreadable)?);
            }
            "sshKey" => contents.ssh_key = Some(serde_json::from_value(data).map_err(unreadable)?),
            // Notes have no type-specific fields, and newer types are shown by name and notes.
            _ => {}
        }
        Ok((Cow::Owned(contents), Reader::Plain))
    }

    /// Decrypts only what is needed to list and find the item.
    ///
    /// For an item in the older format, no secret is decrypted. An item in the newer format is
    /// sealed as a whole, so it is opened and everything but the outline is dropped again.
    #[cfg(test)]
    pub(crate) fn summary(&self, keys: &KeyRing, directory: &Directory) -> Result<ItemSummary> {
        Ok(self.outline(keys, directory)?.0)
    }

    /// The outline, and for a login what decides where it is offered to be filled in. No
    /// more is decrypted for that than for the outline: it is how each address is matched,
    /// and whether there is a password and an authenticator key at all.
    pub(crate) fn outline(
        &self,
        keys: &KeyRing,
        directory: &Directory,
    ) -> Result<(ItemSummary, Option<FillFacts>)> {
        let (contents, mut reader) = self.open(keys)?;
        let mut matches = Vec::new();
        let summary = self.summarize(&contents, &mut reader, directory, &mut matches)?;
        let facts = contents.login.as_ref().map(|login| FillFacts {
            matches,
            has_password: login.password.as_deref().is_some_and(|it| !it.is_empty()),
            has_code: login.totp.as_deref().is_some_and(|it| !it.is_empty()),
            reprompt: self.reprompt != 0,
        });
        Ok((summary, facts))
    }

    /// `matches` is given how each of the addresses in the outline is matched, in their
    /// order: the addresses that have a value.
    fn summarize(
        &self,
        contents: &Contents,
        reader: &mut Reader<'_>,
        directory: &Directory,
        matches: &mut Vec<UriMatch>,
    ) -> Result<ItemSummary> {
        let name = reader
            .optional(contents.name.as_deref())?
            .unwrap_or_default();
        let mut summary = self.base_summary(name, directory);
        if let Some(login) = &contents.login {
            summary.username = reader.optional(login.username.as_deref())?;
            for uri in &login.uris {
                if let Some(address) = reader.optional(uri.uri.as_deref())?
                    && self.keeps_address(&address, uri, reader)
                {
                    summary.uris.push(address);
                    matches.push(UriMatch::from_wire(uri.matching.as_ref()));
                }
            }
        }
        Ok(summary)
    }

    /// Whether an address that decrypted is really one of the item's addresses.
    ///
    /// Each field of an item in the older format is encrypted on its own, and nothing in a
    /// field says which field it is. So a server could put the item's password where an
    /// address belongs, and a client would show it as one, look for it in a search, and ask
    /// the server for its icon by name. Bitwarden's clients therefore keep, beside each
    /// address, a hash of it that is encrypted as well, and drop an address whose hash is
    /// missing or is another's: a server can move a field, but cannot make the hash of one
    /// it cannot read. As they do, this is asked only of an item with a key of its own,
    /// which is every item made since the hash came in; an item older than that has no
    /// hashes, and its addresses are taken as they are. An item sealed as one blob has
    /// nothing in it that could be moved.
    fn keeps_address(&self, address: &str, uri: &LoginUri, reader: &mut Reader<'_>) -> bool {
        if self.key.is_none() || matches!(reader, Reader::Plain) {
            return true;
        }
        // A hash that cannot be read is no hash, and is not a reason to lose the item.
        let Ok(Some(kept)) = reader.optional(uri.uri_checksum.as_deref()) else {
            return false;
        };
        BASE64
            .decode(kept.as_bytes())
            .is_ok_and(|kept| kept == Sha256::digest(address.as_bytes()).as_slice())
    }

    /// Decrypts the whole item.
    pub(crate) fn item(&self, keys: &KeyRing, directory: &Directory) -> Result<Item> {
        let (contents, mut reader) = self.open(keys)?;
        // One for each address the outline lists, which are those that have a value.
        let mut uri_matches = Vec::new();
        let summary = self.summarize(&contents, &mut reader, directory, &mut uri_matches)?;
        let d = &mut reader;

        let login = match &contents.login {
            Some(login) => Some(LoginView {
                username: summary.username.clone(),
                password: d.optional(login.password.as_deref())?,
                totp: d.optional(login.totp.as_deref())?,
                uris: summary.uris.clone(),
                uri_matches,
            }),
            None => None,
        };
        let card = match &contents.card {
            Some(card) => Some(CardView {
                cardholder_name: d.optional(card.cardholder_name.as_deref())?,
                brand: d.optional(card.brand.as_deref())?,
                number: d.optional(card.number.as_deref())?,
                exp_month: d.optional(card.exp_month.as_deref())?,
                exp_year: d.optional(card.exp_year.as_deref())?,
                code: d.optional(card.code.as_deref())?,
            }),
            None => None,
        };
        let identity = match &contents.identity {
            Some(identity) => Some(IdentityView {
                title: d.optional(identity.title.as_deref())?,
                first_name: d.optional(identity.first_name.as_deref())?,
                middle_name: d.optional(identity.middle_name.as_deref())?,
                last_name: d.optional(identity.last_name.as_deref())?,
                address1: d.optional(identity.address1.as_deref())?,
                address2: d.optional(identity.address2.as_deref())?,
                address3: d.optional(identity.address3.as_deref())?,
                city: d.optional(identity.city.as_deref())?,
                state: d.optional(identity.state.as_deref())?,
                postal_code: d.optional(identity.postal_code.as_deref())?,
                country: d.optional(identity.country.as_deref())?,
                company: d.optional(identity.company.as_deref())?,
                email: d.optional(identity.email.as_deref())?,
                phone: d.optional(identity.phone.as_deref())?,
                ssn: d.optional(identity.ssn.as_deref())?,
                username: d.optional(identity.username.as_deref())?,
                passport_number: d.optional(identity.passport_number.as_deref())?,
                license_number: d.optional(identity.license_number.as_deref())?,
            }),
            None => None,
        };
        let ssh_key = match &contents.ssh_key {
            Some(key) => Some(SshKeyView {
                private_key: d.optional(key.private_key.as_deref())?,
                public_key: d.optional(key.public_key.as_deref())?,
                fingerprint: d.optional(key.key_fingerprint.as_deref())?,
            }),
            None => None,
        };
        let mut fields = Vec::with_capacity(contents.fields.len());
        for field in &contents.fields {
            fields.push(FieldView {
                name: d.optional(field.name.as_deref())?.unwrap_or_default(),
                value: d.optional(field.value.as_deref())?,
                kind: match field.kind {
                    1 => FieldKind::Hidden,
                    2 => FieldKind::Boolean,
                    3 => FieldKind::Linked,
                    _ => FieldKind::Text,
                },
                linked_id: field
                    .linked_id
                    .as_ref()
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|id| u32::try_from(id).ok()),
            });
        }
        // A past password that does not decrypt is left out: it must not hide the item.
        let mut password_history = Vec::with_capacity(contents.password_history.len());
        for past in &contents.password_history {
            if let Ok(Some(password)) = d.optional(past.password.as_deref()) {
                password_history.push(PastPasswordView {
                    password,
                    last_used: past.last_used_date.as_deref().and_then(unix_seconds),
                });
            }
        }
        let collections = summary
            .collection_ids
            .iter()
            .filter_map(|id| directory.collections.get(id))
            .map(|collection| collection.name.clone())
            .collect();

        Ok(Item {
            id: summary.id,
            name: summary.name,
            kind: summary.kind,
            folder: summary.folder,
            organization: summary.organization,
            favorite: summary.favorite,
            trashed: summary.trashed,
            notes: d.optional(contents.notes.as_deref())?,
            login,
            card,
            identity,
            ssh_key,
            fields,
            attachments: self.attachment_views(keys)?,
            created: self.creation_date.as_deref().and_then(unix_seconds),
            revised: self.revision_date.as_deref().and_then(unix_seconds),
            reprompt: self.reprompt != 0,
            password_history,
            collections,
        })
    }

    /// The item's attachments with their names decrypted.
    pub(crate) fn attachment_views(&self, keys: &KeyRing) -> Result<Vec<AttachmentView>> {
        if self.attachments.is_empty() {
            return Ok(Vec::new());
        }
        let crypto = self.crypto(keys)?;
        let mut views = Vec::with_capacity(self.attachments.len());
        for attachment in &self.attachments {
            views.push(AttachmentView {
                id: attachment.id.clone().unwrap_or_default(),
                file_name: crypto
                    .optional(attachment.file_name.as_deref())?
                    .unwrap_or_default(),
                size: attachment.size.as_ref().and_then(|size| match size {
                    serde_json::Value::String(text) => text.parse().ok(),
                    other => other.as_u64(),
                }),
            });
        }
        Ok(views)
    }

    /// Finds one attachment by its id or by its exact file name.
    pub(crate) fn attachment(
        &self,
        which: &str,
        keys: &KeyRing,
    ) -> Result<(&Attachment, AttachmentView)> {
        let views = self.attachment_views(keys)?;
        let by_id = views.iter().position(|view| view.id == which);
        let named: Vec<usize> = views
            .iter()
            .enumerate()
            .filter(|(_, view)| view.file_name == which)
            .map(|(index, _)| index)
            .collect();
        let index = match (by_id, named.as_slice()) {
            (Some(index), _) => index,
            (None, [index]) => *index,
            (None, []) => return Err(Error::NoSuchField(format!("attachment named \"{which}\""))),
            (None, _) => {
                return Err(Error::InvalidInput(format!(
                    "more than one attachment is named \"{which}\"; use its id"
                )));
            }
        };
        Ok((&self.attachments[index], views[index].clone()))
    }
}

/// Reads the text fields of an item's contents: decrypting each one for the older format, or
/// passing it through when the contents came out of a blob already plain.
enum Reader<'a> {
    Encrypted(ItemCrypto<'a>),
    Plain,
}

impl Reader<'_> {
    /// Reads a field that may be absent. An empty string counts as absent.
    fn optional(&mut self, value: Option<&str>) -> Result<Option<String>> {
        match self {
            Reader::Encrypted(decryptor) => decryptor.optional(value),
            Reader::Plain => Ok(value.filter(|text| !text.is_empty()).map(str::to_owned)),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Lookup
// ---------------------------------------------------------------------------------------------

/// What to look for when a shell asks for one item.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemQuery {
    /// An item id, an item name, or the host of one of a login's addresses.
    pub text: String,
    /// Only consider logins with exactly this username.
    pub username: Option<String>,
    /// Only consider items in the folder with exactly this name.
    pub folder: Option<String>,
    /// Look among the items in the trash instead of the ones outside it.
    #[serde(default)]
    pub in_trash: bool,
}

/// Finds the one item a query refers to.
///
/// A lookup is meant to be safe to script against, so it never guesses: anything short of
/// exactly one match is an error. The tiers are tried in order and the first one with any match
/// decides: the item id, then the name compared exactly, then the name ignoring case, then the
/// host of a login address. Items in the trash are only matched when the query asks for them,
/// and then nothing else is.
pub(crate) fn resolve(query: &ItemQuery, summaries: &[ItemSummary]) -> Result<usize> {
    let text = query.text.trim();
    if text.is_empty() {
        return Err(Error::InvalidInput("the item to look for is empty".into()));
    }

    let candidates: Vec<usize> = summaries
        .iter()
        .enumerate()
        .filter(|(_, item)| item.trashed == query.in_trash)
        .filter(|(_, item)| {
            query
                .username
                .as_ref()
                .is_none_or(|username| item.username.as_ref() == Some(username))
        })
        .filter(|(_, item)| {
            query
                .folder
                .as_ref()
                .is_none_or(|folder| item.folder.as_ref() == Some(folder))
        })
        .map(|(index, _)| index)
        .collect();

    let lowered = text.to_lowercase();
    let wanted_host = host_of(text);
    let tiers: [&dyn Fn(&ItemSummary) -> bool; 4] = [
        &|item| item.id.eq_ignore_ascii_case(text),
        &|item| item.name == text,
        &|item| item.name.to_lowercase() == lowered,
        &|item| {
            wanted_host.as_ref().is_some_and(|wanted| {
                item.uris
                    .iter()
                    .any(|uri| host_of(uri).as_ref() == Some(wanted))
            })
        },
    ];

    for tier in tiers {
        let matches: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&index| tier(&summaries[index]))
            .collect();
        match matches.as_slice() {
            [] => continue,
            [only] => return Ok(*only),
            many => {
                return Err(Error::Ambiguous {
                    query: text.to_owned(),
                    candidates: many.iter().map(|&index| summaries[index].clone()).collect(),
                });
            }
        }
    }
    Err(Error::NotFound(text.to_owned()))
}

/// The lower-cased host of something that looks like a web address, with or without a scheme.
pub(crate) fn host_of(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || text.contains(char::is_whitespace) {
        return None;
    }
    let with_scheme = if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    let url = reqwest::Url::parse(&with_scheme).ok()?;
    let host = url.host_str()?.to_lowercase();
    // A bare word such as an item name parses as a host too; only dotted names and addresses
    // typed with a scheme count as hosts.
    (host.contains('.') || text.contains("://")).then_some(host)
}

/// Which single value of an item a shell wants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldSelector {
    /// The login's password.
    Password,
    /// The login's username.
    Username,
    /// The current code from the login's authenticator key.
    Totp,
    /// What is called the code of whatever the item is: a login's current authenticator
    /// code, or a card's security code.
    Code,
    /// The login's first address.
    Uri,
    /// The item's notes.
    Notes,
    /// A custom field, or a built-in field of a card, identity or SSH key, by name.
    Named(String),
}

impl FieldSelector {
    /// Interprets a field name as a user would type it.
    pub fn parse(name: &str) -> Self {
        match normalize(name).as_str() {
            "password" => FieldSelector::Password,
            "username" => FieldSelector::Username,
            "totp" => FieldSelector::Totp,
            "code" => FieldSelector::Code,
            "uri" | "url" => FieldSelector::Uri,
            "notes" | "note" => FieldSelector::Notes,
            _ => FieldSelector::Named(name.to_owned()),
        }
    }
}

impl Item {
    /// What the item has for one of the texts a card or an identity is made of.
    pub(crate) fn part(&self, property: Property) -> Option<&str> {
        let (card, identity) = (self.card.as_ref(), self.identity.as_ref());
        match property {
            Property::CardholderName => card?.cardholder_name.as_deref(),
            Property::CardBrand => card?.brand.as_deref(),
            Property::CardNumber => card?.number.as_deref(),
            Property::CardExpiryMonth => card?.exp_month.as_deref(),
            Property::CardExpiryYear => card?.exp_year.as_deref(),
            Property::CardSecurityCode => card?.code.as_deref(),
            Property::IdentityTitle => identity?.title.as_deref(),
            Property::IdentityFirstName => identity?.first_name.as_deref(),
            Property::IdentityMiddleName => identity?.middle_name.as_deref(),
            Property::IdentityLastName => identity?.last_name.as_deref(),
            Property::IdentityUsername => identity?.username.as_deref(),
            Property::IdentityCompany => identity?.company.as_deref(),
            Property::IdentitySsn => identity?.ssn.as_deref(),
            Property::IdentityPassportNumber => identity?.passport_number.as_deref(),
            Property::IdentityLicenseNumber => identity?.license_number.as_deref(),
            Property::IdentityEmail => identity?.email.as_deref(),
            Property::IdentityPhone => identity?.phone.as_deref(),
            Property::IdentityAddress1 => identity?.address1.as_deref(),
            Property::IdentityAddress2 => identity?.address2.as_deref(),
            Property::IdentityAddress3 => identity?.address3.as_deref(),
            Property::IdentityCity => identity?.city.as_deref(),
            Property::IdentityState => identity?.state.as_deref(),
            Property::IdentityPostalCode => identity?.postal_code.as_deref(),
            Property::IdentityCountry => identity?.country.as_deref(),
        }
    }

    /// Extracts one value. `unix_time` is the moment authenticator codes are computed for.
    pub fn field(&self, selector: &FieldSelector, unix_time: u64) -> Result<String> {
        let missing = |what: &str| Error::NoSuchField(what.to_owned());
        let login = self.login.as_ref();
        match selector {
            FieldSelector::Password => login
                .and_then(|login| login.password.clone())
                .ok_or_else(|| missing("password")),
            // A login's, or the one an identity has: an item is one or the other.
            FieldSelector::Username => login
                .and_then(|login| login.username.clone())
                .or_else(|| self.part(Property::IdentityUsername).map(str::to_owned))
                .ok_or_else(|| missing("username")),
            FieldSelector::Uri => login
                .and_then(|login| login.uris.first().cloned())
                .ok_or_else(|| missing("address")),
            FieldSelector::Notes => self.notes.clone().ok_or_else(|| missing("notes")),
            FieldSelector::Totp => {
                let key = login
                    .and_then(|login| login.totp.as_deref())
                    .ok_or_else(|| missing("authenticator key"))?;
                totp::code(key, unix_time)
            }
            // A card's code is the one printed on it. Anything else that has a code has an
            // authenticator's.
            FieldSelector::Code => match self.part(Property::CardSecurityCode) {
                Some(code) => Ok(code.to_owned()),
                None => self.field(&FieldSelector::Totp, unix_time),
            },
            FieldSelector::Named(name) => self
                .named_field(name)
                .ok_or_else(|| Error::NoSuchField(format!("field named \"{name}\""))),
        }
    }

    /// Custom fields win over built-in ones, and an exact name wins over a case-insensitive one.
    fn named_field(&self, name: &str) -> Option<String> {
        let custom = |matches: &dyn Fn(&str) -> bool| {
            self.fields
                .iter()
                .find(|field| matches(&field.name))
                .map(|field| field.value.clone().unwrap_or_default())
        };
        if let Some(value) = custom(&|candidate| candidate == name) {
            return Some(value);
        }
        let lowered = name.to_lowercase();
        if let Some(value) = custom(&|candidate| candidate.to_lowercase() == lowered) {
            return Some(value);
        }

        // A part of a card or an identity, by any of the names it is set by.
        if let Some(value) = Property::named(name).and_then(|property| self.part(property)) {
            return Some(value.to_owned());
        }
        let key = normalize(name);
        if let Some(ssh_key) = &self.ssh_key {
            let value = match key.as_str() {
                "privatekey" => &ssh_key.private_key,
                "publickey" => &ssh_key.public_key,
                "fingerprint" => &ssh_key.fingerprint,
                _ => &None,
            };
            if value.is_some() {
                return value.clone();
            }
        }
        None
    }
}

/// Lower-cases a field name and drops the separators people vary: `exp-month`, `Exp Month` and
/// `exp_month` all become `expmonth`.
pub(crate) fn normalize(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(id: &str, name: &str) -> ItemSummary {
        ItemSummary {
            id: id.into(),
            name: name.into(),
            kind: ItemKind::Login,
            username: None,
            folder: None,
            organization: None,
            uris: Vec::new(),
            favorite: false,
            trashed: false,
            collection_ids: Vec::new(),
        }
    }

    fn query(text: &str) -> ItemQuery {
        ItemQuery {
            text: text.into(),
            ..ItemQuery::default()
        }
    }

    #[test]
    fn an_exact_name_beats_a_case_insensitive_one() {
        let items = [summary("1", "GitHub"), summary("2", "github")];
        assert_eq!(resolve(&query("github"), &items).unwrap(), 1);
        assert_eq!(resolve(&query("GitHub"), &items).unwrap(), 0);
        // Neither is an exact match for this spelling, so both match ignoring case.
        assert!(matches!(
            resolve(&query("GITHUB"), &items),
            Err(Error::Ambiguous { candidates, .. }) if candidates.len() == 2
        ));
    }

    #[test]
    fn it_never_matches_part_of_a_name() {
        let items = [summary("1", "GitHub work")];
        assert!(matches!(
            resolve(&query("GitHub"), &items),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn filters_narrow_an_ambiguous_name() {
        let mut work = summary("1", "GitHub");
        work.username = Some("work@example.com".into());
        work.folder = Some("Work".into());
        let mut home = summary("2", "GitHub");
        home.username = Some("me@example.com".into());
        let items = [work, home];

        assert!(matches!(
            resolve(&query("GitHub"), &items),
            Err(Error::Ambiguous { .. })
        ));
        let by_user = ItemQuery {
            username: Some("me@example.com".into()),
            ..query("GitHub")
        };
        assert_eq!(resolve(&by_user, &items).unwrap(), 1);
        let by_folder = ItemQuery {
            folder: Some("Work".into()),
            ..query("GitHub")
        };
        assert_eq!(resolve(&by_folder, &items).unwrap(), 0);
    }

    #[test]
    fn an_id_matches_and_trashed_items_do_not() {
        let mut trashed = summary("aaaa", "Old");
        trashed.trashed = true;
        let items = [trashed, summary("bbbb", "New")];
        assert_eq!(resolve(&query("BBBB"), &items).unwrap(), 1);
        assert!(matches!(
            resolve(&query("Old"), &items),
            Err(Error::NotFound(_))
        ));
        assert!(matches!(
            resolve(&query("aaaa"), &items),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn a_host_matches_a_login_address_when_no_name_does() {
        let mut item = summary("1", "Code hosting");
        item.uris = vec!["https://GitHub.com/login".into(), "example.org".into()];
        let items = [item, summary("2", "Other")];
        assert_eq!(resolve(&query("github.com"), &items).unwrap(), 0);
        assert_eq!(resolve(&query("https://github.com/"), &items).unwrap(), 0);
        assert_eq!(resolve(&query("example.org"), &items).unwrap(), 0);
        // A subdomain is a different host.
        assert!(resolve(&query("gist.github.com"), &items).is_err());
    }

    #[test]
    fn field_names_are_forgiving_about_case_and_separators() {
        assert_eq!(FieldSelector::parse("Password"), FieldSelector::Password);
        assert_eq!(FieldSelector::parse("TOTP"), FieldSelector::Totp);
        assert_eq!(FieldSelector::parse("url"), FieldSelector::Uri);
        assert_eq!(
            FieldSelector::parse("API key"),
            FieldSelector::Named("API key".into())
        );
    }

    #[test]
    fn a_change_is_only_made_to_a_copy_under_the_keys_the_item_was_read_with() {
        let cipher = |owner: Option<&str>, key: Option<&str>, id: &str| -> Cipher {
            serde_json::from_value(serde_json::json!({
                "id": id, "type": 1, "organizationId": owner, "key": key,
            }))
            .unwrap()
        };
        const ORGANIZATION: &str = "0e8f7a8c-5c0b-4d4e-9a44-b1a700c2a1f0";
        let own = cipher(None, Some("2.one|two|three"), "a1");
        let shared = cipher(Some(ORGANIZATION), None, "a1");

        // The same item, as it was read. Ids are written in either case.
        own.check_same_keys(&cipher(None, Some("2.one|two|three"), "A1"))
            .unwrap();
        shared
            .check_same_keys(&cipher(Some(&ORGANIZATION.to_uppercase()), None, "a1"))
            .unwrap();

        // A copy that names an organisation the item was not in, which is how a server would
        // have what is written encrypted under a key of its own making.
        let refused = |read: &Cipher, fresh: Cipher| match read.check_same_keys(&fresh) {
            Err(Error::Server(why)) => assert!(why.contains("nothing was changed"), "{why}"),
            _ => panic!("a copy under other keys was accepted"),
        };
        refused(
            &own,
            cipher(Some(ORGANIZATION), Some("2.one|two|three"), "a1"),
        );
        refused(&shared, cipher(None, None, "a1"));
        refused(
            &shared,
            cipher(Some("11111111-2222-4333-8444-555555555555"), None, "a1"),
        );
        // Another key of its own, one where there was none, none where there was one.
        refused(&own, cipher(None, Some("2.other|two|three"), "a1"));
        refused(
            &shared,
            cipher(Some(ORGANIZATION), Some("2.one|two|three"), "a1"),
        );
        refused(&own, cipher(None, None, "a1"));
        // Another item altogether.
        refused(&own, cipher(None, Some("2.one|two|three"), "b2"));
    }

    #[test]
    fn the_methods_offered_for_the_second_step_are_the_ones_that_can_be_used() {
        use TwoFactorProvider::*;
        assert_eq!(
            TwoFactorProvider::offered(&[Authenticator, Email, WebAuthn, Duo]),
            [Authenticator, Email]
        );
        assert_eq!(TwoFactorProvider::offered(&[Yubikey]), [Yubikey]);
        // An account with none that can be used: they are shown all the same, so that
        // whoever is logging in sees why this goes no further.
        assert_eq!(
            TwoFactorProvider::offered(&[WebAuthn, Duo]),
            [WebAuthn, Duo]
        );
        assert_eq!(TwoFactorProvider::offered(&[]), []);
        // A client with nowhere to show them says so instead.
        assert_eq!(
            TwoFactorProvider::usable(&[WebAuthn, Email]).unwrap(),
            [Email]
        );
        for none in [&[WebAuthn, Duo][..], &[]] {
            assert!(matches!(
                TwoFactorProvider::usable(none),
                Err(Error::Unsupported(_))
            ));
        }
    }
}
