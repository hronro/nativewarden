//! The item being looked at: its fields, their values for when one is asked for, and the
//! master password where an item wants it again first.

use std::sync::Arc;

use super::{Activity, App, Asking, Command, draft::PROPERTIES, sends};
use crate::{
    error::{Error, Result},
    icons::icon_host,
    model::{AttachmentView, FieldKind, Item, ItemKind, UriMatch},
    send::SendKind,
    store::unix_now,
    totp,
};

#[cfg(doc)]
use super::{Problem, Row, View};

/// What a field of an item is. A shell uses this to pick a label in the user's language and to
/// decide how to present the value; only custom fields carry a label of their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum FieldRole {
    Username,
    Password,
    /// An authenticator code. Revealing it gives the current code, not the key behind it.
    Totp,
    Uri,
    Notes,
    CardholderName,
    CardBrand,
    CardNumber,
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
    SshPublicKey,
    SshFingerprint,
    SshPrivateKey,
    /// A field the user defined, whose label is its own name.
    Custom,
    /// A field the user defined that is a checkbox. Its value is `true` or `false`.
    CustomBoolean,
    /// The text a Send shares. Concealed if it was shared to be shown only on request.
    SendText,
    /// The file a Send shares: its name, and while a new Send is edited, its path.
    SendFile,
    /// The link a Send is opened with. Always concealed: revealing it gives the link.
    SendLink,
    /// When a Send is deleted. Shown as seconds since the epoch; edited as one of a few
    /// lengths of time from now, in seconds, where none means to leave it as it is.
    SendDeletion,
    /// When a Send stops working, the same way. Where it is edited, `never` is a choice.
    SendExpiration,
    /// How many times a Send has been opened.
    SendAccessCount,
    /// How many times a Send can be opened at most.
    SendMaxAccessCount,
    /// Shown, as `true`, for a Send that needs a password. Edited as the password to give
    /// a Send that has none.
    SendPassword,
    /// Whether a Send keeps its owner's email address from whoever opens it: `true` or
    /// `false`.
    SendHideEmail,
    /// Whether a Send has been switched off: `true` or `false`.
    SendDisabled,
    /// A field the user defined that stands for one of the item's own, such as its
    /// username. Its value is the number the protocol knows that field by: see
    /// [`linked_role`].
    CustomLinked,
}

/// The fields of an item that a custom field can stand for, by the numbers the protocol
/// knows them by, for each kind of item that has any.
const LINKABLE: [(u32, FieldRole); 20] = [
    (100, FieldRole::Username),
    (101, FieldRole::Password),
    (300, FieldRole::CardholderName),
    (301, FieldRole::CardExpiryMonth),
    (302, FieldRole::CardExpiryYear),
    (303, FieldRole::CardSecurityCode),
    (304, FieldRole::CardBrand),
    (305, FieldRole::CardNumber),
    (400, FieldRole::IdentityTitle),
    (401, FieldRole::IdentityMiddleName),
    (402, FieldRole::IdentityAddress1),
    (405, FieldRole::IdentityCity),
    (406, FieldRole::IdentityState),
    (407, FieldRole::IdentityPostalCode),
    (408, FieldRole::IdentityCountry),
    (409, FieldRole::IdentityCompany),
    (410, FieldRole::IdentityEmail),
    (411, FieldRole::IdentityPhone),
    (416, FieldRole::IdentityFirstName),
    (417, FieldRole::IdentityLastName),
];

/// Which of an item's own fields a custom field stands for, by the number the protocol
/// knows it by. `None` for a number this client has no field for.
pub fn linked_role(linked_id: u32) -> Option<FieldRole> {
    LINKABLE
        .iter()
        .find(|(id, _)| *id == linked_id)
        .map(|(_, role)| *role)
}

/// The numbers of the fields a custom field of an item of this kind can stand for.
pub(super) fn linkable(kind: ItemKind) -> Vec<String> {
    let range = match kind {
        ItemKind::Login => 100..200,
        ItemKind::Card => 300..400,
        ItemKind::Identity => 400..500,
        _ => return Vec::new(),
    };
    LINKABLE
        .iter()
        .filter(|(id, _)| range.contains(id))
        .map(|(id, _)| id.to_string())
        .collect()
}

/// What a field's value is, so that a shell knows how to put it. A value is always carried as
/// text; this says what the text is, so that no shell has to know it field by field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ValueKind {
    /// Text, shown as it is.
    #[default]
    Text,
    /// A yes or a no: the text is `true` or `false`.
    YesOrNo,
    /// A moment: the text is seconds since the epoch.
    Moment,
    /// A number of times.
    Count,
    /// A month of the year, by its number from 1 to 12.
    Month,
    /// Another of the item's own fields, which this one stands for, by that one's number:
    /// [`linked_role`] says which it is.
    StandsFor,
}

impl FieldRole {
    /// What the value of a field of this kind is, where an item is looked at.
    fn value_kind(self) -> ValueKind {
        match self {
            FieldRole::CustomBoolean
            | FieldRole::SendPassword
            | FieldRole::SendHideEmail
            | FieldRole::SendDisabled => ValueKind::YesOrNo,
            FieldRole::SendDeletion | FieldRole::SendExpiration => ValueKind::Moment,
            FieldRole::SendAccessCount | FieldRole::SendMaxAccessCount => ValueKind::Count,
            FieldRole::CardExpiryMonth => ValueKind::Month,
            FieldRole::CustomLinked => ValueKind::StandsFor,
            _ => ValueKind::Text,
        }
    }
}

/// One field of the item being looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailField {
    /// What the field is.
    pub role: FieldRole,
    /// The field's own name, for custom fields of every kind. Empty for the others.
    pub label: String,
    /// The value, unless it is concealed. A concealed value is fetched with [`App::reveal`].
    pub value: Option<String>,
    /// What the value is: text, a yes or a no, a moment, and so on.
    pub kind: ValueKind,
    /// Whether the value is a secret that should stay hidden until the user asks to see it.
    pub concealed: bool,
    /// Whether the field is something to copy. A password is, and so is a username. A
    /// checkbox is not, nor a field that only stands for another, nor what a Send says
    /// about itself: copying those would put `true`, a number or a count of seconds on the
    /// clipboard.
    pub copies: bool,
    /// For an address that a browser can open, what to open: the address itself, with
    /// `https://` in front if it names no scheme. `None` for everything else, an address
    /// that is not a website's included: what an item says its address is, is data, and a
    /// shell opens nothing but what is given here.
    pub opens: Option<String>,
    /// For an address, how it is matched. The default for everything else.
    pub matching: UriMatch,
}

impl Detail {
    /// Where the field is that a command copies, among [`Detail::fields`]: the username,
    /// the password, the code or the link of a Send, whichever the command is for, and the
    /// first of them if there are several. `None` for a command that copies nothing, and
    /// for an item without the field. A shell that has such a command, in a menu or on a
    /// key, asks here which field it is about, and does not look for it by what it is.
    pub fn field_of(&self, command: super::Command) -> Option<usize> {
        use super::Command;
        let role = match command {
            Command::CopyUsername => FieldRole::Username,
            Command::CopyPassword => FieldRole::Password,
            Command::CopyCode => FieldRole::Totp,
            Command::CopySendLink => FieldRole::SendLink,
            _ => return None,
        };
        self.fields.iter().position(|field| field.role == role)
    }
}

impl DetailField {
    /// Whether the value reads better with every character as wide as the next: one of a
    /// kind that is typed or compared character by character, and any that is concealed,
    /// which is read off character by character once it is shown.
    pub fn fixed_width(&self) -> bool {
        self.role.fixed_width() || self.concealed
    }
}

/// The item being looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detail {
    /// The item's id.
    pub id: String,
    /// The item's name.
    pub name: String,
    /// What kind of item it is.
    pub kind: ItemKind,
    /// Whether the item is marked as a favourite.
    pub favorite: bool,
    /// The name of the folder the item is in.
    pub folder: Option<String>,
    /// The name of the organisation that owns the item.
    pub organization: Option<String>,
    /// Whether the item is in the trash, where it can be restored or deleted and nothing else.
    pub trashed: bool,
    /// The item's fields that have a value, in the order to show them.
    pub fields: Vec<DetailField>,
    /// The host whose icon stands for the item. See [`Row::icon`].
    pub icon: Option<String>,
    /// The files attached to the item, which [`App::save_attachment`] saves by position.
    pub attachments: Vec<AttachmentView>,
    /// When the item was made, in seconds since the epoch, if that is known.
    pub created: Option<u64>,
    /// When the item was last changed.
    pub revised: Option<u64>,
    /// For a Send, which kind of Send it is. `None` for an item of the vault. A Send has
    /// no trash: it is deleted outright, with [`App::delete_selected`].
    pub send: Option<SendKind>,
    /// The names of the collections the item is in, for one an organisation owns.
    pub collections: Vec<String>,
    /// Whether the item asks for the master password before anything concealed in it is
    /// shown, copied or edited, and has not been given it yet. A shell asks the user, and
    /// passes the answer to [`App::confirm_password`]; until then the item's secrets are
    /// refused.
    pub needs_password: bool,
    /// When each of the passwords the item had before was replaced, newest first, as far
    /// as that was recorded. A password itself is fetched with [`App::past_password`].
    pub password_history: Vec<Option<u64>>,
}

/// The heading that a field is shown and edited under. Fields that follow one another
/// under the same heading make one group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldGroup {
    /// None: what an item is first of all.
    Main,
    /// The addresses a login is for.
    Websites,
    /// The numbers of an identity's papers.
    Identification,
    /// How to reach an identity.
    Contact,
    /// Where an identity lives.
    Address,
    /// The fields the user added.
    Custom,
    /// The notes.
    Notes,
    /// How a Send is shared: its link, how long it lasts, who may open it.
    Sharing,
}

impl FieldRole {
    /// The heading that fields of this kind go under.
    pub fn group(self) -> FieldGroup {
        use FieldRole::*;
        match self {
            Uri => FieldGroup::Websites,
            IdentitySsn | IdentityPassportNumber | IdentityLicenseNumber => {
                FieldGroup::Identification
            }
            IdentityEmail | IdentityPhone => FieldGroup::Contact,
            IdentityAddress1 | IdentityAddress2 | IdentityAddress3 | IdentityCity
            | IdentityState | IdentityPostalCode | IdentityCountry => FieldGroup::Address,
            Custom | CustomBoolean | CustomLinked => FieldGroup::Custom,
            Notes => FieldGroup::Notes,
            SendLink | SendDeletion | SendExpiration | SendAccessCount | SendMaxAccessCount
            | SendPassword | SendHideEmail | SendDisabled => FieldGroup::Sharing,
            Username | Password | Totp | CardholderName | CardBrand | CardNumber
            | CardExpiryMonth | CardExpiryYear | CardSecurityCode | IdentityTitle
            | IdentityFirstName | IdentityMiddleName | IdentityLastName | IdentityUsername
            | IdentityCompany | SshPublicKey | SshFingerprint | SshPrivateKey | SendText
            | SendFile => FieldGroup::Main,
        }
    }

    /// Whether values of this kind are typed or compared character by character, and so
    /// read better with every character as wide as the next.
    pub fn fixed_width(self) -> bool {
        matches!(
            self,
            FieldRole::Password
                | FieldRole::Totp
                | FieldRole::CardNumber
                | FieldRole::CardSecurityCode
                | FieldRole::SshPublicKey
                | FieldRole::SshFingerprint
                | FieldRole::SshPrivateKey
        )
    }
}

/// What is wanted of the selected item: something it has, and what is to be done with
/// that, or something to be done to the item itself. A shell says this when its user asks
/// for it, with [`App::ready_for`], and does it when the core says it can be had: at once,
/// or with [`App::take_granted`] after the master password, for an item that asks for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    /// The value of one of its fields shown, by the field's position in [`Detail::fields`].
    ShowField(usize),
    /// The value of one of its fields copied.
    CopyField(usize),
    /// One of the passwords it had before shown, by its position in
    /// [`Detail::password_history`].
    ShowPastPassword(usize),
    /// One of the passwords it had before copied.
    CopyPastPassword(usize),
    /// One of the files attached to it saved somewhere, by its position in
    /// [`Detail::attachments`].
    SaveAttachment(usize),
    /// One of the files attached to it taken off it.
    RemoveAttachment(usize),
    /// The editor, which shows every secret the item has.
    Editor,
    /// The item moved to the trash.
    Trash,
    /// The item deleted for good.
    Delete,
}

/// The master password being asked for again, by an item that wants it before what it
/// keeps is had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordAsk {
    /// The name of the item it is asked for.
    pub item_name: String,
    /// Whether the password that was last given was not the master password.
    pub wrong: bool,
    /// Whether one that was given is being checked, which takes as long as unlocking:
    /// there is nothing to ask until it has been.
    pub checking: bool,
}

/// An authenticator code and how long it is good for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpCode {
    /// The code.
    pub code: String,
    /// How many seconds remain before a new code replaces it.
    pub seconds_left: u64,
    /// How many seconds a code lasts in all, which is what `seconds_left` is a part of:
    /// thirty for nearly every key, and whatever the key says for the rest.
    pub period: u64,
}

impl App {
    /// Whether an item asks for the master password and has not been given it.
    fn needs_password(&self, item: &Item) -> bool {
        item.reprompt && self.ui().verified.as_deref() != Some(item.id.as_str())
    }

    /// Refuses, for an item that asks for the master password and has not been given it.
    pub(super) fn check_password_given(&self, item: &Item) -> Result<()> {
        if self.needs_password(item) {
            return Err(Error::InvalidInput(
                "this item asks for the master password first".into(),
            ));
        }
        Ok(())
    }

    /// The same for the selected item, going by what the view says of it.
    pub(super) fn check_password_given_for_selected(&self) -> Result<()> {
        let needs_password = self
            .ui()
            .view
            .detail
            .as_ref()
            .is_some_and(|detail| detail.needs_password);
        if needs_password {
            return Err(Error::InvalidInput(
                "this item asks for the master password first".into(),
            ));
        }
        Ok(())
    }

    /// Says that something is wanted of the selected item, and returns whether it can be
    /// had now. A shell says this before it shows, copies or saves anything of an item,
    /// whatever it is, and before it changes the item or throws it away: which of those an
    /// item keeps back is said here and nowhere else. Where this returns true, the shell
    /// does what was wanted.
    ///
    /// It cannot be had when the item asks for the master password again, the thing is one
    /// it keeps for after that, and the password has not been given. The core then asks for
    /// it, which the view shows as [`View::password_ask`], and remembers what was wanted.
    /// Once the password has been given, [`App::take_granted`] hands that back, and the
    /// shell does it then. If the ask ends any other way, declined or by the item being
    /// left, what was wanted is forgotten: a shell keeps nothing of it.
    pub fn ready_for(&self, wanted: Wanted) -> bool {
        self.core.note_use();
        {
            let mut ui = self.ui();
            let view = ui.view.clone();
            let Some(detail) = view.detail.as_ref().filter(|detail| detail.needs_password) else {
                return true;
            };
            let kept = match wanted {
                // What is concealed, and a code, which is as good as the key it is made
                // from for as long as it lasts. The rest is on screen as it is.
                Wanted::ShowField(index) | Wanted::CopyField(index) => detail
                    .fields
                    .get(index)
                    .is_some_and(|field| field.concealed || field.role == FieldRole::Totp),
                Wanted::ShowPastPassword(_)
                | Wanted::CopyPastPassword(_)
                | Wanted::SaveAttachment(_)
                | Wanted::RemoveAttachment(_) => true,
                // Not asked for when the item cannot be edited anyway: the core says why
                // when it is tried.
                Wanted::Editor => view.can.has(Command::Edit),
                // An item that is kept behind the master password is not thrown away
                // without it either: whoever finds the vault open could not read what it
                // keeps, and is not to be able to lose it for its owner. Nor is this asked
                // for when it cannot be done anyway.
                Wanted::Trash => view.can.has(Command::MoveToTrash),
                Wanted::Delete => view.can.has(Command::Delete),
            };
            if !kept {
                return true;
            }
            // Asked once. What else is wanted meanwhile waits for the same answer, and is
            // what is had when it comes: the last thing that was asked for.
            match ui.asking.as_mut() {
                Some(asking) => asking.wanted = wanted,
                None => {
                    ui.asking = Some(Asking {
                        item: detail.id.clone(),
                        wrong: false,
                        checking: false,
                        wanted,
                    });
                }
            }
        }
        self.refresh();
        false
    }

    /// Hands back what was wanted of the selected item when the master password was asked
    /// for, now that it has been given, for the shell to do. It is handed back once, and
    /// only while the item it was wanted of is the one being looked at. A shell asks after
    /// every change to the view; there is nothing to take unless the password was given.
    pub fn take_granted(&self) -> Option<Wanted> {
        let mut ui = self.ui();
        let granted = ui.granted.take()?;
        (ui.selected.is_some() && ui.verified == ui.selected).then_some(granted)
    }

    /// Checks the master password that was given in answer to [`View::password_ask`]. While
    /// it is checked the activity is [`Activity::Verifying`]. If it is right, the ask is
    /// over, [`Detail::needs_password`] is no longer set, until another item is selected
    /// or the vault is locked, and what was wanted is there for [`App::take_granted`]. If
    /// it is wrong, it is asked for again, and the ask says so: that is not a [`Problem`].
    pub fn confirm_password(self: &Arc<Self>, password: &str) {
        let item = {
            let mut ui = self.ui();
            match ui.asking.as_mut().filter(|asking| !asking.checking) {
                Some(asking) => {
                    asking.checking = true;
                    Some(asking.item.clone())
                }
                None => None,
            }
        };
        let Some(item) = item else {
            return self.fail(&Error::InvalidInput(
                "the master password is not being asked for".into(),
            ));
        };
        let password = zeroize::Zeroizing::new(password.to_owned());
        self.run(Activity::Verifying, move |app: Arc<App>| async move {
            let checked = app.core.verify_password(&password).await;
            let mut ui = app.ui();
            // Only if it is still asked for the item it was given for: the ask may have
            // been declined meanwhile, or the item left.
            let asked = ui.asking.as_ref().is_some_and(|asking| asking.item == item);
            if !asked {
                return Ok(());
            }
            match checked {
                Ok(()) => {
                    // What was wanted can be had now: the shell takes it and does it.
                    ui.granted = ui.asking.take().map(|asking| asking.wanted);
                    ui.verified = Some(item);
                    Ok(())
                }
                Err(Error::WrongPassword) => {
                    if let Some(asking) = ui.asking.as_mut() {
                        asking.wrong = true;
                        asking.checking = false;
                    }
                    Ok(())
                }
                Err(error) => {
                    ui.asking = None;
                    Err(error)
                }
            }
        });
    }

    /// Ends the asking for the master password without one: whoever was asked would not
    /// say. What was wanted of the item is not had, and is forgotten.
    pub fn decline_password(&self) {
        self.ui().asking = None;
        self.refresh();
    }

    /// One of the passwords an item had before, by its position in
    /// [`Detail::password_history`].
    pub fn past_password(&self, item_id: &str, index: usize) -> Result<String> {
        self.core.note_use();
        let item = self.core.peek_item(item_id)?;
        self.check_password_given(&item)?;
        item.password_history
            .into_iter()
            .nth(index)
            .map(|past| past.password)
            .ok_or_else(|| Error::NoSuchField(format!("past password number {index}")))
    }

    /// The value of one field of an item, concealed or not, by its position in
    /// [`Detail::fields`]. For an authenticator field this is the current code.
    pub fn reveal(&self, item_id: &str, field: usize) -> Result<String> {
        self.core.note_use();
        let no_such_field = || Error::NoSuchField(format!("field number {field}"));
        let shown = self.ui().view.detail.clone();
        if shown.is_some_and(|detail| detail.id == item_id && detail.send.is_some()) {
            let send = self.core.get_send(item_id)?;
            let found = sends::fields_of(&send).into_iter().nth(field);
            let found = found.ok_or_else(no_such_field)?;
            return match found.role {
                FieldRole::SendLink => self.core.send_link(&send.id),
                _ => Ok(found.secret),
            };
        }
        let item = self.core.peek_item(item_id)?;
        self.check_password_given(&item)?;
        let (role, value) = fields_of(&item)
            .into_iter()
            .nth(field)
            .map(|field| (field.role, field.secret))
            .ok_or_else(|| Error::NoSuchField(format!("field number {field}")))?;
        match role {
            FieldRole::Totp => totp::code(&value, unix_now()),
            _ => Ok(value),
        }
    }

    /// The current authenticator code of a login, and how long it stays valid.
    ///
    /// Unlike [`App::reveal`], this does not count as use of the vault. A shell that shows a
    /// code asks again each time one runs out, for as long as the item is on screen, and that
    /// must not keep a vault open that nobody is sitting in front of.
    pub fn totp(&self, item_id: &str) -> Result<TotpCode> {
        let item = self.core.peek_item(item_id)?;
        // A code is as good as the key it is made from, for as long as it lasts.
        self.check_password_given(&item)?;
        let key = item
            .login
            .as_ref()
            .and_then(|login| login.totp.as_deref())
            .ok_or_else(|| Error::NoSuchField("authenticator key".into()))?;
        let now = unix_now();
        Ok(TotpCode {
            code: totp::code(key, now)?,
            seconds_left: totp::seconds_left(key, now)?,
            period: totp::period(key)?,
        })
    }
}

/// A field with its value, secret or not. Only [`detail_of`] and [`App::reveal`] see these.
pub(super) struct FullField {
    pub(super) role: FieldRole,
    pub(super) label: String,
    pub(super) secret: String,
    pub(super) concealed: bool,
    pub(super) matching: UriMatch,
}

impl FullField {
    /// The field as it is shown: what it is and how it is treated, with its value left out
    /// if that is concealed.
    pub(super) fn shown(self) -> DetailField {
        let kind = self.role.value_kind();
        DetailField {
            role: self.role,
            label: self.label,
            kind,
            copies: kind == ValueKind::Text || kind == ValueKind::Month,
            opens: (self.role == FieldRole::Uri)
                .then(|| crate::autofill::web_address(&self.secret))
                .flatten(),
            value: (!self.concealed).then_some(self.secret),
            concealed: self.concealed,
            matching: self.matching,
        }
    }
}

/// The fields of an item that have a value, in display order: what the item is for first, then
/// its custom fields, then its notes.
fn fields_of(item: &Item) -> Vec<FullField> {
    /// Adds a field that has a value, and none for one that has not.
    fn add(fields: &mut Vec<FullField>, role: FieldRole, value: Option<&str>, concealed: bool) {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            fields.push(FullField {
                role,
                label: String::new(),
                secret: value.to_owned(),
                concealed,
                matching: UriMatch::Default,
            });
        }
    }
    let mut fields = Vec::new();

    if let Some(login) = &item.login {
        add(
            &mut fields,
            FieldRole::Username,
            login.username.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::Password,
            login.password.as_deref(),
            true,
        );
        add(&mut fields, FieldRole::Totp, login.totp.as_deref(), true);
        for (index, uri) in login.uris.iter().enumerate() {
            let before = fields.len();
            add(&mut fields, FieldRole::Uri, Some(uri), false);
            if let Some(field) = fields.get_mut(before) {
                field.matching = login.uri_matches.get(index).copied().unwrap_or_default();
            }
        }
    }
    for (role, property, concealed) in PROPERTIES {
        add(&mut fields, role, item.part(property), concealed);
    }
    if let Some(key) = &item.ssh_key {
        add(
            &mut fields,
            FieldRole::SshPublicKey,
            key.public_key.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::SshFingerprint,
            key.fingerprint.as_deref(),
            false,
        );
        add(
            &mut fields,
            FieldRole::SshPrivateKey,
            key.private_key.as_deref(),
            true,
        );
    }
    for field in &item.fields {
        let stands_for = field.linked_id.map(|id| id.to_string());
        fields.push(FullField {
            role: match field.kind {
                FieldKind::Boolean => FieldRole::CustomBoolean,
                FieldKind::Linked => FieldRole::CustomLinked,
                _ => FieldRole::Custom,
            },
            label: field.name.clone(),
            // A field that stands for another says which, by that one's number.
            secret: match field.kind {
                FieldKind::Linked => stands_for.unwrap_or_default(),
                _ => field.value.clone().unwrap_or_default(),
            },
            concealed: field.kind == FieldKind::Hidden,
            matching: UriMatch::Default,
        });
    }
    add(&mut fields, FieldRole::Notes, item.notes.as_deref(), false);
    fields
}

/// The view of an item: its fields, with the concealed values left out.
pub(super) fn detail_of(item: &Item, shows_icons: bool, needs_password: bool) -> Detail {
    let uris = item.login.as_ref().map(|login| login.uris.as_slice());
    Detail {
        id: item.id.clone(),
        name: item.name.clone(),
        kind: item.kind,
        favorite: item.favorite,
        folder: item.folder.clone(),
        organization: item.organization.clone(),
        trashed: item.trashed,
        fields: fields_of(item).into_iter().map(FullField::shown).collect(),
        icon: icon_host(uris.unwrap_or_default()).filter(|_| shows_icons),
        attachments: item.attachments.clone(),
        created: item.created,
        revised: item.revised,
        send: None,
        collections: item.collections.clone(),
        needs_password,
        password_history: item
            .password_history
            .iter()
            .map(|past| past.last_used)
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::login_item;
    use crate::model::FieldView;

    #[test]
    fn a_detail_lists_the_fields_in_order_and_carries_no_secret() {
        let detail = detail_of(&login_item(), true, false);
        let roles: Vec<FieldRole> = detail.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::Username,
                FieldRole::Password,
                FieldRole::Totp,
                FieldRole::Uri,
                FieldRole::Uri,
                FieldRole::Custom,
                FieldRole::Custom,
                FieldRole::Notes,
            ]
        );
        assert_eq!(detail.fields[0].value.as_deref(), Some("octocat"));
        assert_eq!(detail.fields[5].label, "Plan");
        assert_eq!(detail.fields[5].value.as_deref(), Some("free"));
        // The password, the authenticator key and the hidden field are marked and withheld.
        for index in [1, 2, 6] {
            assert!(detail.fields[index].concealed);
            assert_eq!(detail.fields[index].value, None);
        }
        let everything = format!("{detail:?}");
        for secret in ["hunter2", "GEZDGNBV", "1234"] {
            assert!(!everything.contains(secret), "the view leaks {secret}");
        }
        // The commands that copy a field say which field they are about, by where it is.
        use crate::app::Command;
        assert_eq!(detail.field_of(Command::CopyUsername), Some(0));
        assert_eq!(detail.field_of(Command::CopyPassword), Some(1));
        assert_eq!(detail.field_of(Command::CopyCode), Some(2));
        assert_eq!(detail.field_of(Command::CopySendLink), None);
        assert_eq!(detail.field_of(Command::Sync), None);
        // What is typed or compared character by character is set with every character as
        // wide as the next, and so is whatever is concealed, the hidden field included.
        let fixed: Vec<bool> = detail.fields.iter().map(DetailField::fixed_width).collect();
        assert_eq!(fixed, [false, true, true, false, false, false, true, false]);
    }

    #[test]
    fn a_shown_field_says_what_its_value_is_and_what_is_done_with_it() {
        let mut item = login_item();
        item.fields.push(FieldView {
            name: "Remember me".into(),
            value: Some("true".into()),
            kind: FieldKind::Boolean,
            linked_id: None,
        });
        item.fields.push(FieldView {
            name: "Login name".into(),
            value: None,
            kind: FieldKind::Linked,
            linked_id: Some(100),
        });
        let login = item.login.as_mut().unwrap();
        login.uris = vec![
            "https://github.com/login".into(),
            "github.com".into(),
            "androidapp://com.github.android".into(),
        ];
        login.uri_matches = vec![UriMatch::Default; 3];
        let detail = detail_of(&item, true, false);
        let field = |role: FieldRole| {
            detail
                .fields
                .iter()
                .find(|field| field.role == role)
                .unwrap_or_else(|| panic!("no {role:?}"))
        };

        // Text is text, and is what a click copies.
        let username = field(FieldRole::Username);
        assert_eq!(username.kind, ValueKind::Text);
        assert!(username.copies && username.opens.is_none());
        assert!(field(FieldRole::Password).copies);
        assert!(field(FieldRole::Totp).copies);

        // A checkbox is a yes or a no, and a field that stands for another says which by
        // that one's number. Each has the name it was given. Neither is something to copy:
        // what would be copied is `true`, or a number.
        let checkbox = field(FieldRole::CustomBoolean);
        assert_eq!(checkbox.kind, ValueKind::YesOrNo);
        assert_eq!(checkbox.label, "Remember me");
        assert_eq!(checkbox.value.as_deref(), Some("true"));
        assert!(!checkbox.copies);
        let stand_in = field(FieldRole::CustomLinked);
        assert_eq!(stand_in.kind, ValueKind::StandsFor);
        assert_eq!(stand_in.label, "Login name");
        assert_eq!(stand_in.value.as_deref(), Some("100"));
        assert_eq!(linked_role(100), Some(FieldRole::Username));
        assert!(!stand_in.copies);

        // An address says what a browser is to open for it, if anything is.
        let opens: Vec<Option<&str>> = detail
            .fields
            .iter()
            .filter(|field| field.role == FieldRole::Uri)
            .map(|field| field.opens.as_deref())
            .collect();
        assert_eq!(
            opens,
            [
                Some("https://github.com/login"),
                Some("https://github.com"),
                None
            ]
        );
    }

    #[test]
    fn empty_fields_are_left_out() {
        let mut item = login_item();
        item.notes = None;
        item.fields.clear();
        let login = item.login.as_mut().unwrap();
        login.password = Some(String::new());
        login.totp = None;
        login.uris.clear();
        let detail = detail_of(&item, true, false);
        assert_eq!(detail.fields.len(), 1);
        assert_eq!(detail.fields[0].role, FieldRole::Username);
    }
}
