//! The draft: an item as it is being edited, and the fields it is edited through.

use super::{FieldGroup, FieldRole, detail::linkable};
use crate::{
    crypto::read_ssh_key,
    model::{FieldKind, Item, ItemKind, UriMatch},
    send::SendKind,
    write::{FieldInput, Property, SshKeyInput, UriInput},
};

#[cfg(doc)]
use super::{App, View};

/// What a field of an item being edited is edited with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// A line of text.
    Text,
    /// A line of text that is concealed while it is typed.
    Secret,
    /// Text of as many lines as it takes.
    Lines,
    /// The same, out of sight until it is asked for.
    SecretLines,
    /// One of [`DraftField::choices`], or nothing unless [`DraftField::required`].
    Choice,
    /// A yes or a no, which the value has as `true` or `false`.
    YesOrNo,
    /// A file, chosen from those on the machine: the value is its path.
    File,
    /// Nothing: the value follows from something else, and is only shown.
    Shown,
}

/// Fields of an item being edited that go together under one heading.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftGroup {
    /// The heading.
    pub group: FieldGroup,
    /// Where its fields are in [`Draft::fields`], in order. None for a group that is there
    /// for its first field to be added to.
    pub fields: Vec<usize>,
    /// The kinds of field that can be added to it, in the order to offer them: an address
    /// to the websites, and to the custom fields one of text, one that is a checkbox, and
    /// one that stands for another where the item has fields to stand for. Empty for a
    /// group that nothing is added to. Fields of a group that can be added to can be taken
    /// away too.
    pub adds: Vec<FieldRole>,
}

/// Something the core can make in place of a field's value: see [`DraftField::makes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Makes {
    /// A password, as the settings say one is made: [`App::generate_draft_password`].
    Password,
    /// An SSH key, with what follows from it: [`App::generate_draft_ssh_key`].
    SshKey,
}

/// Something an item has besides its fields, which not everything that is edited has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftPart {
    /// A folder it is filed in.
    Folder,
    /// Being a favourite.
    Favorite,
    /// Asking for the master password again.
    Reprompt,
}

/// One field of an item that is being edited.
#[derive(Clone, PartialEq, Eq)]
pub struct DraftField {
    /// What the field is. For an authenticator this is the key, not a code made from it.
    pub role: FieldRole,
    /// A custom field's own name. Empty for the others.
    pub label: String,
    /// The value as it stands, secret or not.
    pub value: String,
    /// Whether the value is one to conceal while it is typed.
    pub concealed: bool,
    /// For an address, how it is matched.
    pub matching: UriMatch,
    /// What the value can be, for a field that is one of a few things: a card's brand, the
    /// month it expires in, a person's title. Empty for a field that takes any text. The
    /// value is one of these or empty.
    pub choices: Vec<String>,
    /// Whether the value follows from another field and is only shown: the public key and
    /// the fingerprint of an SSH key, which follow from the private key.
    pub fixed: bool,
    /// For a field that is one of a few things, whether one of them has to be chosen: when
    /// a Send that does not exist yet is to go. Elsewhere nothing can be chosen too.
    pub required: bool,
}

impl DraftField {
    fn new(role: FieldRole, value: Option<&str>, concealed: bool) -> Self {
        let value = value.unwrap_or_default().to_owned();
        Self {
            role,
            label: String::new(),
            choices: choices(role, &value),
            value,
            concealed,
            matching: UriMatch::Default,
            fixed: matches!(role, FieldRole::SshPublicKey | FieldRole::SshFingerprint),
            required: false,
        }
    }

    /// What the field is edited with.
    pub fn control(&self) -> Control {
        match self.role {
            FieldRole::Notes | FieldRole::SendText => Control::Lines,
            FieldRole::SshPrivateKey => Control::SecretLines,
            FieldRole::SendFile if !self.fixed => Control::File,
            FieldRole::SendHideEmail | FieldRole::SendDisabled | FieldRole::CustomBoolean => {
                Control::YesOrNo
            }
            _ if self.fixed => Control::Shown,
            _ if !self.choices.is_empty() => Control::Choice,
            _ if self.concealed => Control::Secret,
            _ => Control::Text,
        }
    }

    /// What the core can make in place of the value, if anything: a login's password, and
    /// the key of an SSH key item. A shell offers that beside the field, and goes by this
    /// and not by what the field is.
    pub fn makes(&self) -> Option<Makes> {
        match self.role {
            FieldRole::Password => Some(Makes::Password),
            FieldRole::SshPrivateKey => Some(Makes::SshKey),
            _ => None,
        }
    }

    /// Whether how the value is matched is chosen along with it: for an address of a
    /// login, with [`App::set_draft_matching`].
    pub fn chooses_matching(&self) -> bool {
        self.role == FieldRole::Uri
    }

    /// Whether the field has a name of its own, which is edited along with its value: the
    /// fields the user added.
    pub fn named(&self) -> bool {
        self.role.group() == FieldGroup::Custom
    }

    /// Whether it is for the user to say if the value is concealed: of a custom field that
    /// is text, and of the text a Send shares.
    pub fn conceals(&self) -> bool {
        matches!(self.role, FieldRole::Custom | FieldRole::SendText)
    }
}

/// The brands of card Bitwarden's clients know by name.
const CARD_BRANDS: [&str; 10] = [
    "Visa",
    "Mastercard",
    "Amex",
    "Discover",
    "Diners Club",
    "JCB",
    "Maestro",
    "UnionPay",
    "RuPay",
    "Other",
];

/// The titles Bitwarden's clients offer.
pub(super) const TITLES: [&str; 5] = ["Mr", "Mrs", "Ms", "Mx", "Dr"];

/// What a field can be, if it is one of a few things. Whatever an item already has stays
/// one of them, so that opening the editor on an item never changes it.
fn choices(role: FieldRole, current: &str) -> Vec<String> {
    let mut choices: Vec<String> = match role {
        FieldRole::CardBrand => CARD_BRANDS
            .iter()
            .map(|brand| (*brand).to_owned())
            .collect(),
        FieldRole::CardExpiryMonth => (1..=12).map(|month| month.to_string()).collect(),
        FieldRole::IdentityTitle => TITLES.iter().map(|title| (*title).to_owned()).collect(),
        _ => return Vec::new(),
    };
    if !current.is_empty() && !choices.iter().any(|choice| choice == current) {
        choices.push(current.to_owned());
    }
    choices
}

/// The texts a card and an identity are made of, in the order to show them: what each is as
/// a field, what it is in the item, and whether it is concealed.
pub(super) const PROPERTIES: [(FieldRole, Property, bool); 24] = [
    (FieldRole::CardholderName, Property::CardholderName, false),
    (FieldRole::CardBrand, Property::CardBrand, false),
    (FieldRole::CardNumber, Property::CardNumber, true),
    (FieldRole::CardExpiryMonth, Property::CardExpiryMonth, false),
    (FieldRole::CardExpiryYear, Property::CardExpiryYear, false),
    (
        FieldRole::CardSecurityCode,
        Property::CardSecurityCode,
        true,
    ),
    (FieldRole::IdentityTitle, Property::IdentityTitle, false),
    (
        FieldRole::IdentityFirstName,
        Property::IdentityFirstName,
        false,
    ),
    (
        FieldRole::IdentityMiddleName,
        Property::IdentityMiddleName,
        false,
    ),
    (
        FieldRole::IdentityLastName,
        Property::IdentityLastName,
        false,
    ),
    (
        FieldRole::IdentityUsername,
        Property::IdentityUsername,
        false,
    ),
    (FieldRole::IdentityCompany, Property::IdentityCompany, false),
    (FieldRole::IdentitySsn, Property::IdentitySsn, true),
    (
        FieldRole::IdentityPassportNumber,
        Property::IdentityPassportNumber,
        true,
    ),
    (
        FieldRole::IdentityLicenseNumber,
        Property::IdentityLicenseNumber,
        true,
    ),
    (FieldRole::IdentityEmail, Property::IdentityEmail, false),
    (FieldRole::IdentityPhone, Property::IdentityPhone, false),
    (
        FieldRole::IdentityAddress1,
        Property::IdentityAddress1,
        false,
    ),
    (
        FieldRole::IdentityAddress2,
        Property::IdentityAddress2,
        false,
    ),
    (
        FieldRole::IdentityAddress3,
        Property::IdentityAddress3,
        false,
    ),
    (FieldRole::IdentityCity, Property::IdentityCity, false),
    (FieldRole::IdentityState, Property::IdentityState, false),
    (
        FieldRole::IdentityPostalCode,
        Property::IdentityPostalCode,
        false,
    ),
    (FieldRole::IdentityCountry, Property::IdentityCountry, false),
];

/// An item as it is being edited.
///
/// It holds the item's secrets, which is why it has no `Debug` and is not part of the
/// [`View`]. A shell fetches it with [`App::draft`], when an editor opens and whenever
/// [`View::draft_revision`] says its rows have changed, and lets go of it again at once.
#[derive(Clone, PartialEq, Eq)]
pub struct Draft {
    /// What kind of item it is.
    pub kind: ItemKind,
    /// The item's name.
    pub name: String,
    /// The folder the item is in, by name.
    pub folder: Option<String>,
    /// Whether the item is a favourite.
    pub favorite: bool,
    /// The fields that can be edited, in the order to show them: first what the item's kind
    /// has, then for any item its custom fields and its notes. A field with no value is
    /// there all the same, to be given one.
    pub fields: Vec<DraftField>,
    /// The folders there are to choose from.
    pub folders: Vec<String>,
    /// Why the private key that was typed or pasted into an SSH key item cannot be used.
    pub(super) ssh_problem: Option<String>,
    /// For a Send, which kind of Send it is. `None` for an item of the vault.
    pub send: Option<SendKind>,
    /// Whether the item asks for the master password again before its secrets are shown.
    pub reprompt: bool,
}

impl Draft {
    /// Whether what is being edited has this besides its fields. An item of the vault has
    /// all of them. A Send has none: it is not filed, is nobody's favourite, and whoever has
    /// its link has it, master password or no.
    pub fn has(&self, _part: DraftPart) -> bool {
        self.send.is_none()
    }

    /// The fields as the groups they are edited in, in the order to show them: fields that
    /// follow one another under the same heading, and a group for the addresses and one
    /// for the custom fields even while there are none, where one could be added.
    pub fn groups(&self) -> Vec<DraftGroup> {
        let mut groups: Vec<DraftGroup> = Vec::new();
        for (index, field) in self.fields.iter().enumerate() {
            let group = field.role.group();
            match groups.last_mut() {
                Some(last) if last.group == group => last.fields.push(index),
                _ => groups.push(DraftGroup {
                    group,
                    fields: vec![index],
                    adds: Vec::new(),
                }),
            }
        }
        let mut addable =
            |group: FieldGroup, role: FieldRole, place: fn(&[DraftGroup]) -> usize| {
                if !self.can_add(role) {
                    return;
                }
                match groups.iter_mut().find(|found| found.group == group) {
                    Some(found) => found.adds.push(role),
                    None => {
                        let position = place(&groups).min(groups.len());
                        groups.insert(
                            position,
                            DraftGroup {
                                group,
                                fields: Vec::new(),
                                adds: vec![role],
                            },
                        );
                    }
                }
            };
        // The addresses go after what else a login has, which comes first.
        addable(FieldGroup::Websites, FieldRole::Uri, |groups| {
            usize::from(
                groups
                    .first()
                    .is_some_and(|first| first.group == FieldGroup::Main),
            )
        });
        // The custom fields go where the first of them would: before the notes.
        for role in [
            FieldRole::Custom,
            FieldRole::CustomBoolean,
            FieldRole::CustomLinked,
        ] {
            addable(FieldGroup::Custom, role, |groups| {
                groups
                    .iter()
                    .position(|found| found.group == FieldGroup::Notes)
                    .unwrap_or(groups.len())
            });
        }
        groups
    }

    /// Whether another field of this kind can be added: an address to a login, and a
    /// custom field to anything.
    pub fn can_add(&self, role: FieldRole) -> bool {
        match role {
            FieldRole::Uri => self.kind == ItemKind::Login,
            FieldRole::Custom | FieldRole::CustomBoolean => self.send.is_none(),
            // Only where there is something to stand for.
            FieldRole::CustomLinked => self.send.is_none() && !linkable(self.kind).is_empty(),
            _ => false,
        }
    }

    /// Whether the field at this position can be taken away again: an address or a custom
    /// field. The others can only be emptied.
    pub fn can_remove(&self, index: usize) -> bool {
        self.fields
            .get(index)
            .is_some_and(|field| field.role == FieldRole::Uri || is_custom(field.role))
    }

    /// The draft of an existing item. For an item of a kind this client does not know, that
    /// is its name, its custom fields and its notes.
    pub(super) fn of(item: &Item, folders: Vec<String>) -> Self {
        let mut fields = Vec::new();
        match item.kind {
            ItemKind::Login => {
                let login = item.login.as_ref();
                let part = |part: fn(&crate::model::LoginView) -> &Option<String>| {
                    login.and_then(|login| part(login).as_deref())
                };
                fields.extend([
                    DraftField::new(FieldRole::Username, part(|login| &login.username), false),
                    DraftField::new(FieldRole::Password, part(|login| &login.password), true),
                    DraftField::new(FieldRole::Totp, part(|login| &login.totp), true),
                ]);
                let uris = login.map(|login| login.uris.as_slice()).unwrap_or_default();
                for (index, uri) in uris.iter().enumerate() {
                    let matching = login.and_then(|login| login.uri_matches.get(index));
                    fields.push(DraftField {
                        matching: matching.copied().unwrap_or_default(),
                        ..DraftField::new(FieldRole::Uri, Some(uri), false)
                    });
                }
                if uris.is_empty() {
                    // A place to type the first one.
                    fields.push(DraftField::new(FieldRole::Uri, None, false));
                }
            }
            ItemKind::Card | ItemKind::Identity => {
                for (role, property, concealed) in PROPERTIES {
                    if property.kind() == item.kind {
                        fields.push(DraftField::new(role, item.part(property), concealed));
                    }
                }
            }
            ItemKind::SshKey => {
                let key = item.ssh_key.as_ref();
                fields.extend([
                    DraftField::new(
                        FieldRole::SshPrivateKey,
                        key.and_then(|key| key.private_key.as_deref()),
                        true,
                    ),
                    DraftField::new(
                        FieldRole::SshPublicKey,
                        key.and_then(|key| key.public_key.as_deref()),
                        false,
                    ),
                    DraftField::new(
                        FieldRole::SshFingerprint,
                        key.and_then(|key| key.fingerprint.as_deref()),
                        false,
                    ),
                ]);
            }
            ItemKind::SecureNote | ItemKind::Other => {}
        }
        for field in &item.fields {
            let made = match field.kind {
                FieldKind::Text | FieldKind::Hidden => DraftField::new(
                    FieldRole::Custom,
                    field.value.as_deref(),
                    field.kind == FieldKind::Hidden,
                ),
                FieldKind::Boolean => {
                    custom_field(FieldRole::CustomBoolean, item.kind, field.value.as_deref())
                }
                FieldKind::Linked => {
                    let stands_for = field.linked_id.map(|id| id.to_string());
                    custom_field(FieldRole::CustomLinked, item.kind, stands_for.as_deref())
                }
            };
            fields.push(DraftField {
                label: field.name.clone(),
                ..made
            });
        }
        fields.push(DraftField::new(
            FieldRole::Notes,
            item.notes.as_deref(),
            false,
        ));
        Self {
            kind: item.kind,
            name: item.name.clone(),
            folder: item.folder.clone(),
            favorite: item.favorite,
            fields,
            folders,
            ssh_problem: None,
            send: None,
            reprompt: item.reprompt,
        }
    }

    /// The draft of an item that does not exist yet: every field its kind has, and nothing
    /// in any of them, except that an SSH key item starts with the key it is given.
    pub(super) fn new(kind: ItemKind, folders: Vec<String>, ssh_key: Option<SshKeyInput>) -> Self {
        let blank = Item {
            id: String::new(),
            name: String::new(),
            kind,
            folder: None,
            organization: None,
            favorite: false,
            trashed: false,
            notes: None,
            login: None,
            card: None,
            identity: None,
            ssh_key: ssh_key.map(|key| crate::model::SshKeyView {
                private_key: Some(key.private_key),
                public_key: Some(key.public_key),
                fingerprint: Some(key.fingerprint),
            }),
            fields: Vec::new(),
            attachments: Vec::new(),
            created: None,
            revised: None,
            reprompt: false,
            password_history: Vec::new(),
            collections: Vec::new(),
        };
        Self::of(&blank, folders)
    }

    /// Adds an empty field after the last one of its kind. Returns whether it did.
    pub(super) fn add(&mut self, role: FieldRole) -> bool {
        if !self.can_add(role) {
            return false;
        }
        let position = match role {
            // Addresses follow the login's own fields.
            FieldRole::Uri => self
                .fields
                .iter()
                .rposition(|field| {
                    matches!(
                        field.role,
                        FieldRole::Username
                            | FieldRole::Password
                            | FieldRole::Totp
                            | FieldRole::Uri
                    )
                })
                .map_or(0, |last| last + 1),
            // Custom fields come last but for the notes.
            _ => self
                .fields
                .iter()
                .position(|field| field.role == FieldRole::Notes)
                .unwrap_or(self.fields.len()),
        };
        let added = match role {
            FieldRole::CustomBoolean | FieldRole::CustomLinked => {
                custom_field(role, self.kind, None)
            }
            _ => DraftField::new(role, None, false),
        };
        self.fields.insert(position, added);
        true
    }

    /// The value of the one field there is of a kind, if it has one.
    pub(super) fn value(&self, role: FieldRole) -> Option<String> {
        self.fields
            .iter()
            .find(|field| field.role == role)
            .map(|field| field.value.clone())
            .filter(|value| !value.is_empty())
    }

    /// The addresses that have been filled in, each once, with how each is matched.
    pub(super) fn uris(&self) -> Vec<UriInput> {
        let mut uris: Vec<UriInput> = Vec::new();
        for field in &self.fields {
            let uri = field.value.trim();
            if field.role == FieldRole::Uri && !uri.is_empty() && !uris.iter().any(|u| u.uri == uri)
            {
                uris.push(UriInput {
                    uri: uri.to_owned(),
                    matching: field.matching,
                });
            }
        }
        uris
    }

    /// The custom fields that have been filled in, as they are to be stored. A row of text
    /// with nothing in it is one the user added and left; a checkbox or a link always says
    /// something, so those count once they have a name.
    pub(super) fn custom_fields(&self) -> Vec<FieldInput> {
        self.fields
            .iter()
            .filter(|field| is_custom(field.role))
            .filter(|field| {
                let is_text = field.role == FieldRole::Custom;
                !(field.label.trim().is_empty() && (field.value.is_empty() || !is_text))
            })
            .map(|field| match field.role {
                FieldRole::CustomBoolean => FieldInput {
                    name: field.label.clone(),
                    value: field.value.clone(),
                    kind: Some(FieldKind::Boolean),
                    ..FieldInput::default()
                },
                FieldRole::CustomLinked => FieldInput {
                    name: field.label.clone(),
                    kind: Some(FieldKind::Linked),
                    linked_id: field.value.parse().ok(),
                    ..FieldInput::default()
                },
                _ => FieldInput {
                    name: field.label.clone(),
                    value: field.value.clone(),
                    hidden: Some(field.concealed),
                    ..FieldInput::default()
                },
            })
            .collect()
    }

    /// What a card or an identity is made of, as far as it has been filled in.
    pub(super) fn properties(&self) -> Vec<(Property, String)> {
        PROPERTIES
            .iter()
            .filter(|(_, property, _)| property.kind() == self.kind)
            .filter_map(|(role, property, _)| Some((*property, self.value(*role)?)))
            .collect()
    }

    /// The key of an SSH key item, if the private key is one that can be used.
    pub(super) fn ssh_key(&self) -> Option<SshKeyInput> {
        let private_key = self.value(FieldRole::SshPrivateKey)?;
        Some(SshKeyInput {
            // As a file holding a key ends, which is how OpenSSH wants to read it back.
            private_key: format!("{}\n", private_key.trim()),
            public_key: self.value(FieldRole::SshPublicKey)?,
            fingerprint: self.value(FieldRole::SshFingerprint)?,
        })
    }

    /// Replaces the key of an SSH key item, all three parts of it.
    pub(super) fn set_ssh_key(&mut self, key: SshKeyInput) {
        for (role, value) in [
            (FieldRole::SshPrivateKey, key.private_key),
            (FieldRole::SshPublicKey, key.public_key),
            (FieldRole::SshFingerprint, key.fingerprint),
        ] {
            if let Some(field) = self.fields.iter_mut().find(|field| field.role == role) {
                field.value = value;
            }
        }
        self.ssh_problem = None;
    }

    /// Works out the public key and the fingerprint again from the private key as it now
    /// stands, or why there are none. Returns whether what a shell shows of them changed.
    pub(super) fn follow_private_key(&mut self) -> bool {
        let private_key = self.value(FieldRole::SshPrivateKey).unwrap_or_default();
        let (public_key, fingerprint, problem) = if private_key.trim().is_empty() {
            let problem = "an SSH key item needs a private key".to_owned();
            (String::new(), String::new(), Some(problem))
        } else {
            match read_ssh_key(&private_key) {
                Ok(key) => (key.public_key, key.fingerprint, None),
                Err(error) => (String::new(), String::new(), Some(error.to_string())),
            }
        };
        let mut changed = false;
        for (role, value) in [
            (FieldRole::SshPublicKey, public_key),
            (FieldRole::SshFingerprint, fingerprint),
        ] {
            if let Some(field) = self.fields.iter_mut().find(|field| field.role == role)
                && field.value != value
            {
                field.value = value;
                changed = true;
            }
        }
        self.ssh_problem = problem;
        changed
    }

    /// What keeps the draft from being saved, if anything does.
    pub(super) fn problem(&self) -> Option<String> {
        if self.name.trim().is_empty() {
            Some("an item needs a name".into())
        } else if self
            .custom_fields()
            .iter()
            .any(|field| field.name.trim().is_empty())
        {
            Some("a field needs a name".into())
        } else if self
            .custom_fields()
            .iter()
            .any(|field| field.kind == Some(FieldKind::Linked) && field.linked_id.is_none())
        {
            Some("a linked field has to say which field it stands for".into())
        } else {
            self.ssh_problem.clone()
        }
    }
}

/// Whether a field is one the user defined, of whichever kind.
pub(super) fn is_custom(role: FieldRole) -> bool {
    matches!(
        role,
        FieldRole::Custom | FieldRole::CustomBoolean | FieldRole::CustomLinked
    )
}

/// A custom field that is one of a few things: a checkbox, which is `true` or `false`, or a
/// stand-in for one of the item's own fields, by that field's number. Whatever an item
/// already has stays one of the choices.
fn custom_field(role: FieldRole, kind: ItemKind, value: Option<&str>) -> DraftField {
    let (mut choices, fallback) = match role {
        FieldRole::CustomBoolean => (vec!["false".to_owned(), "true".to_owned()], "false"),
        _ => (linkable(kind), ""),
    };
    let value = value.filter(|value| !value.is_empty()).unwrap_or(fallback);
    if !value.is_empty() && !choices.iter().any(|choice| choice == value) {
        choices.push(value.to_owned());
    }
    DraftField {
        choices,
        ..DraftField::new(role, Some(value), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::{login_item, rows};

    #[test]
    fn a_draft_says_which_groups_its_fields_are_edited_in() {
        let shape = |draft: &Draft| -> Vec<(FieldGroup, usize, bool)> {
            draft
                .groups()
                .into_iter()
                .map(|group| (group.group, group.fields.len(), !group.adds.is_empty()))
                .collect()
        };
        use FieldGroup::{Custom, Main, Notes, Websites};

        // A new login: what it is, a first address to fill in, a place for custom fields
        // though there are none, and the notes.
        let login = Draft::new(ItemKind::Login, Vec::new(), None);
        // What can be added to each group, in the order to offer it: an address to the
        // websites, and to the custom fields each of the kinds there are, the one that
        // stands for another among them because a login has fields to stand for.
        let adds: Vec<Vec<FieldRole>> =
            login.groups().into_iter().map(|group| group.adds).collect();
        assert_eq!(
            adds,
            [
                vec![],
                vec![FieldRole::Uri],
                vec![
                    FieldRole::Custom,
                    FieldRole::CustomBoolean,
                    FieldRole::CustomLinked
                ],
                vec![],
            ]
        );
        // A note has nothing for a field to stand for.
        let note = Draft::new(ItemKind::SecureNote, Vec::new(), None);
        assert!(
            note.groups()
                .iter()
                .any(|group| group.adds == [FieldRole::Custom, FieldRole::CustomBoolean])
        );
        // What the core can make for a field, and whose matching is chosen with it.
        let made: Vec<Option<Makes>> = login.fields.iter().map(DraftField::makes).collect();
        assert_eq!(made[..3], [None, Some(Makes::Password), None]);
        let matched: Vec<bool> = login
            .fields
            .iter()
            .map(DraftField::chooses_matching)
            .collect();
        assert_eq!(matched, [false, false, false, true, false]);
        let key = Draft::new(ItemKind::SshKey, Vec::new(), None);
        assert_eq!(
            key.fields
                .iter()
                .filter_map(DraftField::makes)
                .collect::<Vec<_>>(),
            [Makes::SshKey]
        );
        assert_eq!(
            shape(&login),
            [
                (Main, 3, false),
                (Websites, 1, true),
                (Custom, 0, true),
                (Notes, 1, false)
            ]
        );
        // Every field is in one group, and in the order of the fields.
        let placed: Vec<usize> = login
            .groups()
            .into_iter()
            .flat_map(|group| group.fields)
            .collect();
        assert_eq!(placed, (0..login.fields.len()).collect::<Vec<_>>());

        // A note has nothing first of all, and no addresses.
        let note = Draft::new(ItemKind::SecureNote, Vec::new(), None);
        assert_eq!(shape(&note), [(Custom, 0, true), (Notes, 1, false)]);

        // A login that has lost its last address keeps the place for one, after what else
        // it has.
        let mut bare = login.clone();
        bare.fields.retain(|field| field.role != FieldRole::Uri);
        assert_eq!(
            shape(&bare),
            [
                (Main, 3, false),
                (Websites, 0, true),
                (Custom, 0, true),
                (Notes, 1, false)
            ]
        );
    }

    #[test]
    fn a_draft_has_every_field_that_can_be_edited_whether_or_not_it_has_a_value() {
        let draft = Draft::of(&login_item(), vec!["Work".into()]);
        assert_eq!(draft.name, "GitHub");
        assert_eq!(draft.folder.as_deref(), Some("Work"));
        assert!(draft.favorite);
        assert_eq!(
            rows(&draft),
            [
                (FieldRole::Username, "", "octocat", false),
                (FieldRole::Password, "", "hunter2", true),
                // The key the codes are made from, not a code.
                (
                    FieldRole::Totp,
                    "",
                    "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                    true
                ),
                (FieldRole::Uri, "", "https://github.com", false),
                (FieldRole::Uri, "", "https://gist.github.com", false),
                (FieldRole::Custom, "Plan", "free", false),
                (FieldRole::Custom, "PIN", "1234", true),
                (FieldRole::Notes, "", "a note", false),
            ]
        );

        // A login with nothing in it still has a place for each thing, and one for a first
        // address.
        let mut bare = login_item();
        bare.notes = None;
        bare.fields.clear();
        bare.login = None;
        assert_eq!(
            rows(&Draft::of(&bare, Vec::new())),
            [
                (FieldRole::Username, "", "", false),
                (FieldRole::Password, "", "", true),
                (FieldRole::Totp, "", "", true),
                (FieldRole::Uri, "", "", false),
                (FieldRole::Notes, "", "", false),
            ]
        );
        assert_eq!(
            rows(&Draft::new(ItemKind::Login, Vec::new(), None)),
            rows(&Draft::of(&bare, Vec::new()))
        );

        // Anything else has its custom fields and its notes.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        let draft = Draft::of(&note, Vec::new());
        assert_eq!(
            rows(&draft),
            [
                (FieldRole::Custom, "Plan", "free", false),
                (FieldRole::Custom, "PIN", "1234", true),
                (FieldRole::Notes, "", "a note", false),
            ]
        );
        assert!(!draft.can_add(FieldRole::Uri));
        assert!(draft.can_add(FieldRole::Custom));
        assert!(draft.can_add(FieldRole::CustomBoolean));
        // A note has no field of its own for a custom field to stand for.
        assert!(!draft.can_add(FieldRole::CustomLinked));
        assert!(!draft.can_add(FieldRole::Password));
    }

    #[test]
    fn fields_are_added_after_the_last_of_their_kind_and_only_those_can_go_again() {
        let mut draft = Draft::of(&login_item(), Vec::new());
        assert!(draft.add(FieldRole::Uri));
        assert!(draft.add(FieldRole::Custom));
        assert!(!draft.add(FieldRole::Username));
        assert!(!draft.add(FieldRole::Notes));
        let roles: Vec<FieldRole> = draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Notes,
            ]
        );
        assert_eq!(draft.fields[5].value, "", "the new address is the last one");
        assert_eq!(draft.fields[8].label, "", "the new field is the last one");
        let removable: Vec<usize> = (0..draft.fields.len() + 1)
            .filter(|&index| draft.can_remove(index))
            .collect();
        assert_eq!(removable, [3, 4, 5, 6, 7, 8]);

        // Where there are none of a kind yet, the first goes where they would be.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        note.fields.clear();
        let mut draft = Draft::of(&note, Vec::new());
        assert!(draft.add(FieldRole::Custom));
        let roles: Vec<FieldRole> = draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(roles, [FieldRole::Custom, FieldRole::Notes]);
    }
}
