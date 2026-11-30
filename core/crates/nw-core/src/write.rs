//! Building the requests that change the vault.
//!
//! Changing an item means sending the server the whole item again, and whatever is left out is
//! lost. A client that only knows some of an item's fields would therefore quietly delete the
//! rest: passkeys, password history, anything a newer client added. So an edit here never
//! rebuilds an item from this client's own model. It takes the item exactly as the server
//! described it, replaces only the values being changed, and sends everything else back
//! untouched, including fields this client has never heard of.

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    crypto::ItemCrypto,
    error::{Error, Result},
    model::{FieldKind, ItemKind, UriMatch},
};

/// How many old passwords an item remembers. This is the limit Bitwarden's clients keep to.
const MAX_PASSWORD_HISTORY: usize = 5;

/// What a server says about an item that is not part of the item, and that an update must not
/// carry. `data` is an older, redundant copy of the item's fields: Bitwarden's service sends it
/// as a string of JSON and Vaultwarden as an object. `attachments` are managed through their
/// own requests.
const NOT_PART_OF_AN_UPDATE: &[&str] = &[
    "id",
    "object",
    "revisionDate",
    "creationDate",
    "deletedDate",
    "edit",
    "viewPassword",
    "permissions",
    "organizationUseTotp",
    "collectionIds",
    "attachments",
    "data",
    "localData",
];

/// A custom field to add to an item or to change on it.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldInput {
    /// The field's label. An existing field with exactly this label is the one that changes.
    pub name: String,
    /// The field's new value. For a checkbox, `true` or `false`.
    pub value: String,
    /// Whether the value should be concealed. `None` keeps an existing field as it is and makes
    /// a new one plain text.
    pub hidden: Option<bool>,
    /// What kind of field it is to be, where `hidden` does not say enough: a checkbox, or a
    /// field that stands for one of the item's own. `None` leaves it to `hidden`.
    #[serde(default)]
    pub kind: Option<FieldKind>,
    /// For a field that stands for one of the item's own, the number the protocol knows
    /// that one by.
    #[serde(default)]
    pub linked_id: Option<u32>,
}

impl FieldInput {
    /// The kind's number in the protocol, if this says what kind the field is to be.
    fn wire_kind(&self) -> Option<u8> {
        match (self.kind, self.hidden) {
            (Some(FieldKind::Text), _) => Some(0),
            (Some(FieldKind::Hidden), _) => Some(1),
            (Some(FieldKind::Boolean), _) => Some(2),
            (Some(FieldKind::Linked), _) => Some(3),
            (None, Some(hidden)) => Some(u8::from(hidden)),
            (None, None) => None,
        }
    }

    /// Puts what this says into a field as the protocol stores one. A field that stands for
    /// another has no value of its own.
    fn write_into(&self, stored: &mut Map<String, Value>, crypto: &ItemCrypto<'_>) -> Result<()> {
        let kind = self.wire_kind();
        if let Some(kind) = kind {
            stored.insert("type".into(), json!(kind));
        }
        let is_linked = stored.get("type").and_then(Value::as_u64) == Some(3);
        if is_linked {
            stored.insert("value".into(), Value::Null);
            if kind.is_some() {
                stored.insert("linkedId".into(), json!(self.linked_id));
            }
            return Ok(());
        }
        // A value that has not changed is sent back as it came.
        let current = stored.get("value").and_then(Value::as_str);
        if crypto.optional(current)?.unwrap_or_default() != self.value
            || !stored.contains_key("value")
        {
            stored.insert("value".into(), json!(crypto.encrypt(&self.value)?));
        }
        if kind.is_some() {
            stored.insert("linkedId".into(), Value::Null);
        }
        Ok(())
    }
}

/// One of a login's addresses, and how it is matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UriInput {
    /// The address.
    pub uri: String,
    /// How it is compared with the address of a page.
    #[serde(default)]
    pub matching: UriMatch,
}

impl From<&str> for UriInput {
    /// The address, matched however the user's default says.
    fn from(uri: &str) -> Self {
        Self {
            uri: uri.to_owned(),
            matching: UriMatch::Default,
        }
    }
}

/// One of the texts a card or an identity is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Property {
    CardholderName,
    CardBrand,
    CardNumber,
    /// The month as a number from 1 to 12, without a leading zero.
    CardExpiryMonth,
    CardExpiryYear,
    CardSecurityCode,
    IdentityTitle,
    IdentityFirstName,
    IdentityMiddleName,
    IdentityLastName,
    IdentityUsername,
    IdentityCompany,
    IdentitySsn,
    IdentityPassportNumber,
    IdentityLicenseNumber,
    IdentityEmail,
    IdentityPhone,
    IdentityAddress1,
    IdentityAddress2,
    IdentityAddress3,
    IdentityCity,
    IdentityState,
    IdentityPostalCode,
    IdentityCountry,
}

impl Property {
    /// Every one of them: a card's, then an identity's.
    pub const ALL: [Property; 24] = [
        Property::CardholderName,
        Property::CardBrand,
        Property::CardNumber,
        Property::CardExpiryMonth,
        Property::CardExpiryYear,
        Property::CardSecurityCode,
        Property::IdentityTitle,
        Property::IdentityFirstName,
        Property::IdentityMiddleName,
        Property::IdentityLastName,
        Property::IdentityUsername,
        Property::IdentityCompany,
        Property::IdentitySsn,
        Property::IdentityPassportNumber,
        Property::IdentityLicenseNumber,
        Property::IdentityEmail,
        Property::IdentityPhone,
        Property::IdentityAddress1,
        Property::IdentityAddress2,
        Property::IdentityAddress3,
        Property::IdentityCity,
        Property::IdentityState,
        Property::IdentityPostalCode,
        Property::IdentityCountry,
    ];

    /// The kind of item that has it.
    pub fn kind(self) -> ItemKind {
        if (self as usize) < Property::IdentityTitle as usize {
            ItemKind::Card
        } else {
            ItemKind::Identity
        }
    }

    /// What the protocol calls it, inside the part of the item that its kind has.
    fn key(self) -> &'static str {
        self.entry().1
    }

    /// What it is called where it is typed, as on a command line.
    pub fn name(self) -> &'static str {
        self.names()[0]
    }

    /// Every name it goes by where it is typed, the one that is listed first.
    pub fn names(self) -> &'static [&'static str] {
        self.entry().2
    }

    /// The part that goes by `name`, as someone would type it: in either case, with
    /// hyphens, underscores or spaces between its words or with none.
    pub fn named(name: &str) -> Option<Property> {
        let wanted = crate::model::normalize(name);
        PARTS
            .iter()
            .find(|(_, _, names)| {
                names
                    .iter()
                    .any(|known| crate::model::normalize(known) == wanted)
            })
            .map(|(property, _, _)| *property)
    }

    fn entry(self) -> &'static (Property, &'static str, &'static [&'static str]) {
        &PARTS[self as usize]
    }
}

/// Each part with what the protocol calls it and what it goes by where it is typed: the
/// first of the names is the one that is listed, and the others are taken as well. This is
/// the one place that says so. What is written to an item and what is read out of one both
/// go by it, so a part that was set under a name is read back under the same name.
///
/// In the order of [`Property`], which [`Property::entry`] relies on and a test holds it to.
const PARTS: [(Property, &str, &[&str]); 24] = [
    (
        Property::CardholderName,
        "cardholderName",
        &["cardholder", "cardholder-name"],
    ),
    (Property::CardBrand, "brand", &["brand"]),
    (Property::CardNumber, "number", &["number"]),
    (Property::CardExpiryMonth, "expMonth", &["exp-month"]),
    (Property::CardExpiryYear, "expYear", &["exp-year"]),
    (
        Property::CardSecurityCode,
        "code",
        &["code", "cvv", "security-code"],
    ),
    (Property::IdentityTitle, "title", &["title"]),
    (Property::IdentityFirstName, "firstName", &["first-name"]),
    (Property::IdentityMiddleName, "middleName", &["middle-name"]),
    (Property::IdentityLastName, "lastName", &["last-name"]),
    (
        Property::IdentityUsername,
        "username",
        &["username", "identity-username"],
    ),
    (Property::IdentityCompany, "company", &["company"]),
    (Property::IdentitySsn, "ssn", &["ssn"]),
    (
        Property::IdentityPassportNumber,
        "passportNumber",
        &["passport", "passport-number"],
    ),
    (
        Property::IdentityLicenseNumber,
        "licenseNumber",
        &["license", "license-number"],
    ),
    (Property::IdentityEmail, "email", &["email"]),
    (Property::IdentityPhone, "phone", &["phone"]),
    (Property::IdentityAddress1, "address1", &["address1"]),
    (Property::IdentityAddress2, "address2", &["address2"]),
    (Property::IdentityAddress3, "address3", &["address3"]),
    (Property::IdentityCity, "city", &["city"]),
    (Property::IdentityState, "state", &["state"]),
    (Property::IdentityPostalCode, "postalCode", &["postal-code"]),
    (Property::IdentityCountry, "country", &["country"]),
];

/// An SSH key as an item keeps it. The three belong together: see `nw_crypto::ssh`, which is
/// where they come from.
#[derive(Clone, Serialize, Deserialize)]
pub struct SshKeyInput {
    /// The private key, in OpenSSH's format.
    pub private_key: String,
    /// The public key.
    pub public_key: String,
    /// The public key's fingerprint.
    pub fingerprint: String,
}

/// An item to create, of any kind this client makes.
#[derive(Clone, Serialize, Deserialize)]
pub struct NewItem {
    /// What kind of item it is to be.
    pub kind: ItemKind,
    /// The item's name.
    pub name: String,
    /// The item's notes. For a secure note, this is the note.
    pub notes: Option<String>,
    /// The name of the folder to put the item in. The folder must exist.
    pub folder: Option<String>,
    /// Whether to mark the item as a favourite.
    pub favorite: bool,
    /// Custom fields.
    pub fields: Vec<FieldInput>,
    /// A login's username.
    pub username: Option<String>,
    /// A login's password.
    pub password: Option<String>,
    /// A login's authenticator key: a base32 secret or an `otpauth://` URI.
    pub totp: Option<String>,
    /// Whether the item is to ask for the master password again before its secrets are
    /// shown.
    #[serde(default)]
    pub reprompt: bool,
    /// The addresses a login is for.
    pub uris: Vec<UriInput>,
    /// What a card or an identity is made of. Each has to be one the kind has.
    pub properties: Vec<(Property, String)>,
    /// The key of an SSH key item. One that is given none is made a new one.
    pub ssh_key: Option<SshKeyInput>,
}

impl NewItem {
    /// An item of this kind with this name and nothing else.
    pub fn named(kind: ItemKind, name: &str) -> Self {
        Self {
            kind,
            name: name.to_owned(),
            notes: None,
            folder: None,
            favorite: false,
            fields: Vec::new(),
            username: None,
            password: None,
            totp: None,
            reprompt: false,
            uris: Vec::new(),
            properties: Vec::new(),
            ssh_key: None,
        }
    }
}

impl From<NewLogin> for NewItem {
    fn from(login: NewLogin) -> Self {
        Self {
            notes: login.notes,
            folder: login.folder,
            favorite: login.favorite,
            fields: login.fields,
            username: login.username,
            password: login.password,
            totp: login.totp,
            uris: login.uris.iter().map(|uri| uri.as_str().into()).collect(),
            ..Self::named(ItemKind::Login, &login.name)
        }
    }
}

/// A login to create.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct NewLogin {
    /// The item's name.
    pub name: String,
    /// The username.
    pub username: Option<String>,
    /// The password.
    pub password: Option<String>,
    /// The authenticator key: a base32 secret or an `otpauth://` URI.
    pub totp: Option<String>,
    /// The addresses the login is for.
    pub uris: Vec<String>,
    /// The item's notes.
    pub notes: Option<String>,
    /// The name of the folder to put the item in. The folder must exist.
    pub folder: Option<String>,
    /// Whether to mark the item as a favourite.
    pub favorite: bool,
    /// Custom fields.
    pub fields: Vec<FieldInput>,
}

/// One change to make to an existing item. A `None` clears the value.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// Rename the item.
    Name(String),
    /// Set or clear the login's username.
    Username(Option<String>),
    /// Set or clear the login's password. The old one goes into the item's password history.
    Password(Option<String>),
    /// Set or clear the login's authenticator key.
    Totp(Option<String>),
    /// Set or clear the item's notes.
    Notes(Option<String>),
    /// Add an address to the login, unless it is already there.
    AddUri(String),
    /// Remove an address from the login.
    RemoveUri(String),
    /// Move the item to the folder with this name, or out of any folder.
    Folder(Option<String>),
    /// Mark or unmark the item as a favourite.
    Favorite(bool),
    /// Add a custom field or change the value of an existing one.
    SetField(FieldInput),
    /// Remove the custom field with this label.
    RemoveField(String),
    /// Make the login's addresses exactly these, in this order, each matched as it says. An
    /// address that is already there keeps whatever else is stored with it.
    Uris(Vec<UriInput>),
    /// Make the item's custom fields exactly these, in this order. A field whose label is
    /// already there is that field with a new value, and the rest of what is stored with it
    /// is kept. A custom field of a kind this client does not know is left as it is and
    /// where it is.
    Fields(Vec<FieldInput>),
    /// Say whether the item asks for the master password again before its secrets are
    /// shown.
    Reprompt(bool),
    /// Set or clear one of the texts a card or an identity is made of.
    Set(Property, Option<String>),
    /// Replace the key of an SSH key item.
    SshKey(SshKeyInput),
}

/// The oldest server that keeps the key of an item that has one of its own, by the version
/// it says it is: the one Bitwarden's clients go by, for the same question.
const KEEPS_ITEM_KEYS_FROM: (u64, u64, u64) = (2024, 2, 0);

/// Whether a server keeps the key of an item that has one of its own, going by what it says
/// about itself: `config` is its answer to being asked.
///
/// An item with a key of its own has every field encrypted under that key, and the key
/// under the user's. A server from before there was such a thing takes the item, leaves
/// the key out, and what it then holds can never be read. So an item is given a key only
/// where the server is known to keep it, and a server that does not say what it is, or
/// says something that is no version, is taken for one that does not.
pub(crate) fn keeps_item_keys(config: &Value) -> bool {
    let Some(version) = config.get("version").and_then(Value::as_str) else {
        return false;
    };
    // The three numbers it starts with, whatever follows them.
    let mut numbers = version
        .split(|character: char| !character.is_ascii_digit())
        .map(str::parse::<u64>);
    match (numbers.next(), numbers.next(), numbers.next()) {
        (Some(Ok(year)), Some(Ok(month)), Some(Ok(patch))) => {
            (year, month, patch) >= KEEPS_ITEM_KEYS_FROM
        }
        _ => false,
    }
}

/// Builds the request that creates an item in the user's own vault, under a key of its own:
/// see [`keeps_item_keys`] for when. `crypto` must be for the user's key.
///
/// With its own key an item's fields are bound to it: none of them can be moved to another
/// item, and an address is kept with a hash that says it is an address and that one, which
/// a reader then insists on. See `Cipher::keeps_address`.
pub(crate) fn new_item_with_its_own_key(
    new: &NewItem,
    crypto: &ItemCrypto<'_>,
    folder_id: Option<&str>,
    user_id: &str,
) -> Result<Value> {
    let (wrapped_key, own) = crypto.new_item_key()?;
    let mut item = new_item(new, &own, folder_id, user_id)?;
    item.as_object_mut()
        .ok_or_else(unexpected_shape)?
        .insert("key".into(), json!(wrapped_key));
    Ok(item)
}

/// Builds the request that creates an item in the user's own vault, with no key of its own:
/// its fields are encrypted under `crypto`'s key, which must be the user's. Every client
/// and every server reads such an item. It is how an item is made for a server that would
/// not keep its key: see [`keeps_item_keys`].
pub(crate) fn new_item(
    new: &NewItem,
    crypto: &ItemCrypto<'_>,
    folder_id: Option<&str>,
    user_id: &str,
) -> Result<Value> {
    let kind = new.kind.wire().ok_or_else(|| {
        Error::InvalidInput("an item of a kind this client does not know cannot be made".into())
    })?;
    let mut fields = Vec::with_capacity(new.fields.len());
    for field in &new.fields {
        fields.push(field_entry(field, crypto)?);
    }
    let mut item = json!({
        "type": kind,
        "name": crypto.encrypt(usable_name(&new.name)?)?,
        "notes": optional(new.notes.as_deref(), crypto)?,
        "favorite": new.favorite,
        "reprompt": u8::from(new.reprompt),
        "folderId": folder_id,
        "organizationId": null,
        "key": null,
        "encryptedFor": user_id,
        "fields": fields,
    });

    let is_login = new.kind == ItemKind::Login;
    let has_login_parts = new.username.is_some()
        || new.password.is_some()
        || new.totp.is_some()
        || !new.uris.is_empty();
    if !is_login && has_login_parts {
        return Err(only(ItemKind::Login));
    }
    if new.ssh_key.is_some() && new.kind != ItemKind::SshKey {
        return Err(only(ItemKind::SshKey));
    }
    let part = match new.kind {
        ItemKind::Login => {
            let mut uris = Vec::with_capacity(new.uris.len());
            for (index, uri) in new.uris.iter().enumerate() {
                // An address is listed once, however often it was given: not again if it
                // was among those given before it.
                if !new.uris[..index]
                    .iter()
                    .any(|earlier| earlier.uri == uri.uri)
                {
                    uris.push(uri_entry(uri, crypto)?);
                }
            }
            json!({
                "username": optional(new.username.as_deref(), crypto)?,
                "password": optional(new.password.as_deref(), crypto)?,
                "totp": optional(new.totp.as_deref(), crypto)?,
                "uris": uris,
            })
        }
        // A note is its notes; the part only says that it is the one kind of note there is.
        ItemKind::SecureNote => json!({ "type": 0 }),
        ItemKind::Card | ItemKind::Identity => {
            let mut part = Map::new();
            for property in Property::ALL {
                if property.kind() == new.kind {
                    part.insert(property.key().into(), Value::Null);
                }
            }
            Value::Object(part)
        }
        // An SSH key item has to have a key: the one it is given, or a new one.
        ItemKind::SshKey => match &new.ssh_key {
            Some(key) => ssh_key_entry(key, crypto)?,
            None => ssh_key_entry(&crate::crypto::generate_ssh_key()?, crypto)?,
        },
        ItemKind::Other => return Err(unexpected_shape()),
    };
    let object = item.as_object_mut().ok_or_else(unexpected_shape)?;
    object.insert(section(new.kind).into(), part);
    for (property, value) in &new.properties {
        let value = optional(Some(value), crypto)?;
        section_of(object, property.kind())?.insert(property.key().into(), value);
    }
    Ok(item)
}

/// Builds the request that updates an item.
///
/// `item` is the item as the server last described it, in the older format where each field is
/// encrypted on its own, and `crypto` is for that item's key. The caller refuses sealed items.
/// `folder_id` turns a folder's name into its id. `now` is the current time as the server
/// writes times.
pub(crate) fn edited(
    mut item: Value,
    changes: &[Change],
    crypto: &ItemCrypto<'_>,
    folder_id: &dyn Fn(&str) -> Result<String>,
    user_id: &str,
    now: &str,
) -> Result<Value> {
    let object = item.as_object_mut().ok_or_else(unexpected_shape)?;
    if object.get("edit") == Some(&Value::Bool(false)) {
        return Err(Error::InvalidInput(
            "you do not have permission to change this item".into(),
        ));
    }

    for change in changes {
        apply(object, change, crypto, folder_id, now)?;
    }

    // The server refuses the update if the item changed since this revision, which is what
    // stops two clients from silently overwriting each other.
    let revision = object.get("revisionDate").cloned().unwrap_or(Value::Null);
    for name in NOT_PART_OF_AN_UPDATE {
        object.remove(*name);
    }
    object.insert("lastKnownRevisionDate".into(), revision);
    object.insert("encryptedFor".into(), json!(user_id));
    Ok(item)
}

fn apply(
    object: &mut Map<String, Value>,
    change: &Change,
    crypto: &ItemCrypto<'_>,
    folder_id: &dyn Fn(&str) -> Result<String>,
    now: &str,
) -> Result<()> {
    match change {
        Change::Name(name) => {
            object.insert("name".into(), json!(crypto.encrypt(usable_name(name)?)?));
        }
        Change::Notes(notes) => {
            object.insert("notes".into(), optional(notes.as_deref(), crypto)?);
        }
        Change::Favorite(favorite) => {
            object.insert("favorite".into(), json!(favorite));
        }
        Change::Reprompt(reprompt) => {
            object.insert("reprompt".into(), json!(u8::from(*reprompt)));
        }
        Change::Folder(folder) => {
            let id = match folder {
                Some(name) => json!(folder_id(name)?),
                None => Value::Null,
            };
            object.insert("folderId".into(), id);
        }
        Change::Username(username) => {
            let value = optional(username.as_deref(), crypto)?;
            login(object)?.insert("username".into(), value);
        }
        Change::Totp(totp) => {
            let value = optional(totp.as_deref(), crypto)?;
            login(object)?.insert("totp".into(), value);
        }
        Change::Set(property, value) => {
            let value = optional(value.as_deref(), crypto)?;
            section_of(object, property.kind())?.insert(property.key().into(), value);
        }
        Change::SshKey(key) => {
            let entry = ssh_key_entry(key, crypto)?;
            let stored = section_of(object, ItemKind::SshKey)?;
            // What else is stored with the key stays; the three that make it are replaced.
            if let Value::Object(entry) = entry {
                stored.extend(entry);
            }
        }
        Change::Password(password) => change_password(object, password.as_deref(), crypto, now)?,
        Change::AddUri(uri) => {
            let uris = list(login(object)?, "uris")?;
            if position(uris, "uri", uri, crypto)?.is_none() {
                uris.push(uri_entry(&uri.as_str().into(), crypto)?);
            }
        }
        Change::RemoveUri(uri) => {
            let uris = list(login(object)?, "uris")?;
            match position(uris, "uri", uri, crypto)? {
                Some(index) => {
                    uris.remove(index);
                }
                None => return Err(Error::NoSuchField(format!("address \"{uri}\""))),
            }
        }
        Change::SetField(field) => {
            let fields = list(object, "fields")?;
            match position(fields, "name", &field.name, crypto)? {
                Some(index) => {
                    let existing = fields[index].as_object_mut().ok_or_else(unexpected_shape)?;
                    field.write_into(existing, crypto)?;
                }
                None => fields.push(field_entry(field, crypto)?),
            }
        }
        Change::RemoveField(name) => {
            let fields = list(object, "fields")?;
            match position(fields, "name", name, crypto)? {
                Some(index) => {
                    fields.remove(index);
                }
                None => return Err(Error::NoSuchField(format!("field named \"{name}\""))),
            }
        }
        Change::Uris(wanted) => {
            let uris = list(login(object)?, "uris")?;
            let mut existing = std::mem::take(uris);
            let mut replaced: Vec<Value> = Vec::with_capacity(wanted.len());
            for uri in wanted {
                // An address is listed once, however often it was asked for.
                if position(&replaced, "uri", &uri.uri, crypto)?.is_some() {
                    continue;
                }
                replaced.push(match position(&existing, "uri", &uri.uri, crypto)? {
                    Some(index) => {
                        let mut entry = existing.remove(index);
                        entry
                            .as_object_mut()
                            .ok_or_else(unexpected_shape)?
                            .insert("match".into(), json!(uri.matching.wire()));
                        entry
                    }
                    None => uri_entry(uri, crypto)?,
                });
            }
            *uris = replaced;
        }
        Change::Fields(wanted) => {
            let fields = list(object, "fields")?;
            let existing = std::mem::take(fields);
            // The fields this change is about, each to be used once.
            let mut reusable: Vec<Option<Value>> = existing
                .iter()
                .filter(|entry| is_of_a_known_kind(entry))
                .cloned()
                .map(Some)
                .collect();
            let mut built = Vec::with_capacity(wanted.len());
            for field in wanted {
                let mut found = None;
                for slot in &mut reusable {
                    let name = slot
                        .as_ref()
                        .and_then(|entry| entry.get("name"))
                        .and_then(Value::as_str);
                    if slot.is_some() && crypto.optional(name)?.as_deref() == Some(&field.name) {
                        found = slot.take();
                        break;
                    }
                }
                built.push(match found {
                    Some(mut entry) => {
                        let stored = entry.as_object_mut().ok_or_else(unexpected_shape)?;
                        field.write_into(stored, crypto)?;
                        entry
                    }
                    None => field_entry(field, crypto)?,
                });
            }
            // They go where fields of their kind were, and after everything else once those
            // places run out.
            let mut built = built.into_iter();
            let mut replaced = Vec::with_capacity(existing.len());
            for entry in existing {
                if !is_of_a_known_kind(&entry) {
                    replaced.push(entry);
                } else if let Some(next) = built.next() {
                    replaced.push(next);
                }
            }
            replaced.extend(built);
            *fields = replaced;
        }
    }
    Ok(())
}

/// Whether a custom field is of a kind this client knows: text, shown or concealed, a
/// checkbox, or a link to one of the item's own fields.
fn is_of_a_known_kind(field: &Value) -> bool {
    matches!(field.get("type").and_then(Value::as_u64), Some(0..=3))
}

/// Replaces the password the way Bitwarden's clients do: the old one moves to the front of the
/// item's history, which keeps the newest few, and the time of the change is recorded.
fn change_password(
    object: &mut Map<String, Value>,
    new: Option<&str>,
    crypto: &ItemCrypto<'_>,
    now: &str,
) -> Result<()> {
    let new = new.filter(|password| !password.is_empty());
    let stored = login(object)?
        .get("password")
        .cloned()
        .unwrap_or(Value::Null);
    let old = crypto.optional(stored.as_str())?;
    if old.as_deref() == new {
        return Ok(());
    }

    let replacement = optional(new, crypto)?;
    let login = login(object)?;
    login.insert("password".into(), replacement);
    login.insert("passwordRevisionDate".into(), json!(now));
    if old.is_some() {
        // The old password is already encrypted with this item's key, so it moves as it is.
        let history = list(object, "passwordHistory")?;
        history.insert(0, json!({ "password": stored, "lastUsedDate": now }));
        history.truncate(MAX_PASSWORD_HISTORY);
    }
    Ok(())
}

/// The login part of an item, created if the item is a login that has none yet.
fn login(object: &mut Map<String, Value>) -> Result<&mut Map<String, Value>> {
    section_of(object, ItemKind::Login)
}

/// What the protocol calls the part of an item that only its kind has.
fn section(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::SecureNote => "secureNote",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
        ItemKind::SshKey => "sshKey",
        ItemKind::Other => "",
    }
}

/// Why something that only one kind of item has cannot be given to an item of another.
fn only(kind: ItemKind) -> Error {
    Error::InvalidInput(
        match kind {
            ItemKind::Login => {
                "only a login has a username, a password, an authenticator key and addresses"
            }
            ItemKind::Card => "only a card has a number, a holder, a date and a security code",
            ItemKind::Identity => "only an identity has a name, an address and the like",
            ItemKind::SshKey => "only an SSH key item has a key",
            ItemKind::SecureNote | ItemKind::Other => "the item has no such part",
        }
        .into(),
    )
}

/// The part of an item that only its kind has, created if the item is of that kind and has
/// none yet.
fn section_of(object: &mut Map<String, Value>, kind: ItemKind) -> Result<&mut Map<String, Value>> {
    let is_of_kind = object
        .get("type")
        .and_then(Value::as_u64)
        .is_some_and(|wire| kind.wire().map(u64::from) == Some(wire));
    if !is_of_kind {
        return Err(only(kind));
    }
    let part = object.entry(section(kind)).or_insert(Value::Null);
    if part.is_null() {
        *part = json!({});
    }
    part.as_object_mut().ok_or_else(unexpected_shape)
}

/// The list under `name`, created if it is missing or null.
fn list<'a>(object: &'a mut Map<String, Value>, name: &str) -> Result<&'a mut Vec<Value>> {
    let list = object.entry(name).or_insert(Value::Null);
    if list.is_null() {
        *list = json!([]);
    }
    list.as_array_mut().ok_or_else(unexpected_shape)
}

/// Finds the entry of `list` whose encrypted `key` decrypts to exactly `wanted`.
fn position(
    list: &[Value],
    key: &str,
    wanted: &str,
    crypto: &ItemCrypto<'_>,
) -> Result<Option<usize>> {
    for (index, entry) in list.iter().enumerate() {
        let stored = entry.get(key).and_then(Value::as_str);
        if crypto.optional(stored)?.as_deref() == Some(wanted) {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

/// An address as it is stored, with the checksum that Bitwarden's clients use to check that the
/// address was not swapped for another: a client that finds the checksum missing or wrong
/// discards the address, as this one does when it reads an item. See `Cipher::keeps_address`.
fn uri_entry(uri: &UriInput, crypto: &ItemCrypto<'_>) -> Result<Value> {
    let UriInput { uri, matching } = uri;
    if uri.trim().is_empty() {
        return Err(Error::InvalidInput("an address cannot be empty".into()));
    }
    let checksum = BASE64.encode(&Sha256::digest(uri.as_bytes()));
    Ok(json!({
        "uri": crypto.encrypt(uri)?,
        "match": matching.wire(),
        "uriChecksum": crypto.encrypt(&checksum)?,
    }))
}

fn ssh_key_entry(key: &SshKeyInput, crypto: &ItemCrypto<'_>) -> Result<Value> {
    if key.private_key.trim().is_empty() || key.public_key.trim().is_empty() {
        return Err(Error::InvalidInput("an SSH key item needs a key".into()));
    }
    Ok(json!({
        "privateKey": crypto.encrypt(&key.private_key)?,
        "publicKey": crypto.encrypt(&key.public_key)?,
        "keyFingerprint": crypto.encrypt(&key.fingerprint)?,
    }))
}

fn field_entry(field: &FieldInput, crypto: &ItemCrypto<'_>) -> Result<Value> {
    if field.name.is_empty() {
        return Err(Error::InvalidInput("a field needs a name".into()));
    }
    let mut entry = Map::new();
    entry.insert("type".into(), json!(field.wire_kind().unwrap_or(0)));
    entry.insert("name".into(), json!(crypto.encrypt(&field.name)?));
    entry.insert("linkedId".into(), json!(field.linked_id));
    field.write_into(&mut entry, crypto)?;
    Ok(Value::Object(entry))
}

/// Encrypts a value, or gives `null` for a missing or empty one.
fn optional(value: Option<&str>, crypto: &ItemCrypto<'_>) -> Result<Value> {
    match value.filter(|value| !value.is_empty()) {
        Some(value) => Ok(json!(crypto.encrypt(value)?)),
        None => Ok(Value::Null),
    }
}

fn usable_name(name: &str) -> Result<&str> {
    if name.trim().is_empty() {
        return Err(Error::InvalidInput("an item needs a name".into()));
    }
    Ok(name)
}

fn unexpected_shape() -> Error {
    Error::Server("the server described the item in a shape this client does not expect".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_gets_a_key_of_its_own_only_from_a_server_known_to_keep_one() {
        let says = |version: &str| keeps_item_keys(&json!({ "version": version }));
        // From the version Bitwarden's clients go by, and whatever follows its numbers.
        assert!(says("2024.2.0"));
        assert!(says("2024.2.1"));
        assert!(says("2024.10.0"));
        assert!(says("2026.6.0"));
        assert!(says("2025.1.3-beta"));
        // Not before it.
        assert!(!says("2024.1.9"));
        assert!(!says("2023.12.1"));
        // And not from a server that says nothing, or nothing that is a version: an item
        // whose key is not kept can never be read again.
        for unclear in [
            "",
            "latest",
            "2024",
            "2024.2",
            "v2026.6.0x",
            "two.three.four",
        ] {
            assert!(!says(unclear), "{unclear}");
        }
        assert!(!keeps_item_keys(&json!({})));
        assert!(!keeps_item_keys(&json!({ "version": 2026 })));
        assert!(!keeps_item_keys(&json!(null)));
    }

    #[test]
    fn the_table_of_parts_is_in_the_order_of_the_parts() {
        for (index, property) in Property::ALL.into_iter().enumerate() {
            assert_eq!(property as usize, index);
            assert_eq!(PARTS[index].0, property);
            assert_eq!(property.name(), property.names()[0]);
        }
    }

    #[test]
    fn a_part_is_found_by_each_of_its_names_however_it_is_typed() {
        for property in Property::ALL {
            for name in property.names() {
                assert_eq!(Property::named(name), Some(property), "{name}");
                let shouted = name.to_uppercase().replace('-', "_");
                assert_eq!(Property::named(&shouted), Some(property), "{shouted}");
                let spaced = name.replace('-', " ");
                assert_eq!(Property::named(&spaced), Some(property), "{spaced}");
            }
        }
        assert_eq!(Property::named("colour"), None);
        assert_eq!(Property::named(""), None);
    }

    #[test]
    fn no_name_is_the_name_of_two_parts() {
        let mut names: Vec<String> = Property::ALL
            .iter()
            .flat_map(|property| property.names())
            .map(|name| crate::model::normalize(name))
            .collect();
        let all = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), all);
    }
}
