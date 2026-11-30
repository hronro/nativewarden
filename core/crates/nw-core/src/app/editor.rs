//! The editor: what an item being edited was and is to become, and the commands that drive it.

use std::sync::Arc;

use super::{
    Activity, App, Draft, FieldRole, Problem, Scope, by_id,
    draft::{PROPERTIES, is_custom},
    sends,
};
use crate::{
    crypto::generate_ssh_key,
    error::{Error, Result},
    generator::generate_password,
    model::{ItemKind, UriMatch},
    send::SendKind,
    store::unix_now,
    write::{Change, NewItem},
};

#[cfg(doc)]
use super::DraftField;

/// What the editor is open on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Editing {
    /// The selected item.
    Item,
    /// An item that does not exist yet.
    NewItem,
}

/// An item being edited: what it was, and what it is to become.
#[derive(Clone)]
pub(super) struct Editor {
    /// The item being changed, or `None` for one that does not exist yet.
    pub(super) item_id: Option<String>,
    original: Draft,
    draft: Draft,
}

impl Editor {
    /// What has to be done to the item to make it what the draft says. For a new item,
    /// what has been filled in.
    fn changes(&self) -> Vec<Change> {
        let (old, new) = (&self.original, &self.draft);
        let mut changes = Vec::new();
        if new.name != old.name {
            changes.push(Change::Name(new.name.clone()));
        }
        // What only a login has, each set to a value or cleared.
        type Single = fn(Option<String>) -> Change;
        let singles: [(FieldRole, Single); 3] = [
            (FieldRole::Username, Change::Username),
            (FieldRole::Password, Change::Password),
            (FieldRole::Totp, Change::Totp),
        ];
        for (role, change) in singles {
            if new.value(role) != old.value(role) {
                changes.push(change(new.value(role)));
            }
        }
        if new.uris() != old.uris() {
            changes.push(Change::Uris(new.uris()));
        }
        // What a card or an identity is made of. A draft of another kind has none of these.
        for (role, property, _) in PROPERTIES {
            if new.value(role) != old.value(role) {
                changes.push(Change::Set(property, new.value(role)));
            }
        }
        // A private key that cannot be used is no change to make, and keeps the draft from
        // being saved: see `Draft::problem`.
        if new.value(FieldRole::SshPrivateKey) != old.value(FieldRole::SshPrivateKey)
            && let Some(key) = new.ssh_key()
        {
            changes.push(Change::SshKey(key));
        }
        if new.custom_fields() != old.custom_fields() {
            changes.push(Change::Fields(new.custom_fields()));
        }
        if new.reprompt != old.reprompt {
            changes.push(Change::Reprompt(new.reprompt));
        }
        if new.value(FieldRole::Notes) != old.value(FieldRole::Notes) {
            changes.push(Change::Notes(new.value(FieldRole::Notes)));
        }
        if new.folder != old.folder {
            changes.push(Change::Folder(new.folder.clone()));
        }
        if new.favorite != old.favorite {
            changes.push(Change::Favorite(new.favorite));
        }
        changes
    }

    pub(super) fn is_changed(&self) -> bool {
        match (self.draft.send, &self.item_id) {
            // Anything typed into a Send that is not there yet would be lost with it.
            (Some(_), None) => self.draft != self.original,
            (Some(_), Some(_)) => !sends::changes(&self.original, &self.draft, 0).is_empty(),
            (None, _) => !self.changes().is_empty(),
        }
    }

    /// What keeps the draft from being saved, if anything does.
    fn problem(&self) -> Option<String> {
        match self.draft.send {
            Some(_) => sends::problem(&self.draft, self.item_id.is_none()),
            None => self.draft.problem(),
        }
    }

    pub(super) fn can_save(&self) -> bool {
        self.problem().is_none() && self.is_changed()
    }

    /// The draft as an item to create.
    fn new_item(&self) -> NewItem {
        let draft = &self.draft;
        NewItem {
            notes: draft.value(FieldRole::Notes),
            folder: draft.folder.clone(),
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            fields: draft.custom_fields(),
            username: draft.value(FieldRole::Username),
            password: draft.value(FieldRole::Password),
            totp: draft.value(FieldRole::Totp),
            uris: draft.uris(),
            properties: draft.properties(),
            ssh_key: draft.ssh_key(),
            ..NewItem::named(draft.kind, &draft.name)
        }
    }
}

impl App {
    /// Opens the editor on an item of this kind that does not exist yet.
    ///
    /// The item starts out where the list is looking, so that it is there when it has been
    /// saved: in the folder being shown, or as a favourite among the favourites. From the
    /// trash, or from among items of another kind, the list goes back to showing
    /// everything. An SSH key item starts with a newly made key, which can be replaced
    /// with one the user already has.
    pub fn new_item(&self, kind: ItemKind) {
        let scope = self.ui().scope.clone();
        let editor = self.core.check_writable().and_then(|()| {
            let ssh_key = match kind {
                ItemKind::SshKey => Some(generate_ssh_key()?),
                ItemKind::Other => {
                    return Err(Error::InvalidInput(
                        "an item of a kind this client does not know cannot be made".into(),
                    ));
                }
                _ => None,
            };
            let mut draft = Draft::new(kind, self.core.peek_folders()?, ssh_key);
            match scope {
                Scope::Folder(name) if draft.folders.contains(&name) => draft.folder = Some(name),
                Scope::Favorites => draft.favorite = true,
                _ => {}
            }
            Ok(Editor {
                item_id: None,
                original: draft.clone(),
                draft,
            })
        });
        self.open_editor(editor);
    }

    /// Opens the editor on a Send of this kind that does not exist yet, and the list on the
    /// Sends, which is where it will be.
    pub fn new_send(&self, kind: SendKind) {
        let editor = self.core.check_writable().and_then(|()| {
            let draft = sends::new_draft(kind)?;
            Ok(Editor {
                item_id: None,
                original: draft.clone(),
                draft,
            })
        });
        self.open_editor(editor);
    }

    /// Opens the editor on the selected item, or on the selected Send.
    pub fn edit_selected(&self) {
        let (selected, scope) = {
            let ui = self.ui();
            (ui.selected.clone(), ui.scope.clone())
        };
        let editor = self.core.check_writable().and_then(|()| {
            let id = selected.ok_or_else(|| Error::InvalidInput("no item is selected".into()))?;
            if scope == Scope::Sends {
                let send = self.core.get_send(&id)?;
                let draft = sends::draft_of(&send);
                return Ok(Editor {
                    item_id: Some(send.id),
                    original: draft.clone(),
                    draft,
                });
            }
            let item = self.core.peek_item(&id)?;
            if item.trashed {
                return Err(Error::InvalidInput(
                    "an item in the trash has to be restored before it can be changed".into(),
                ));
            }
            // The editor shows every secret the item has.
            self.check_password_given(&item)?;
            let draft = Draft::of(&item, self.core.peek_folders()?);
            Ok(Editor {
                item_id: Some(id),
                original: draft.clone(),
                draft,
            })
        });
        self.open_editor(editor);
    }

    fn open_editor(&self, editor: Result<Editor>) {
        self.core.note_use();
        {
            let mut ui = self.ui();
            match editor {
                // One thing is edited at a time.
                Ok(_) if ui.editor.is_some() => {}
                Ok(editor) => {
                    if editor.item_id.is_none() {
                        let is_send = editor.draft.send.is_some();
                        let stays = match &ui.scope {
                            Scope::All | Scope::Favorites | Scope::Folder(_) | Scope::NoFolder => {
                                !is_send
                            }
                            Scope::Kind(kind) => !is_send && *kind == editor.draft.kind,
                            Scope::Sends => is_send,
                            // What is made here is the user's own, and in no collection.
                            Scope::Trash | Scope::Collection(_) => false,
                        };
                        if !stays {
                            ui.scope = if is_send { Scope::Sends } else { Scope::All };
                        }
                        ui.selected = None;
                    }
                    ui.editor = Some(editor);
                    ui.draft_revision += 1;
                    ui.problem = None;
                }
                Err(error) => ui.problem = Some(Problem::from(&error)),
            }
        }
        self.refresh();
    }

    /// The item being edited, as it stands, secrets included. `None` if the editor is not
    /// open.
    pub fn draft(&self) -> Option<Draft> {
        self.ui().editor.as_ref().map(|editor| editor.draft.clone())
    }

    /// Sets the name of the item being edited.
    pub fn set_draft_name(&self, name: &str) {
        self.edit_draft(|draft| {
            draft.name = name.to_owned();
            false
        });
    }

    /// Sets the value of a field of the item being edited, by the field's position in
    /// [`Draft::fields`].
    ///
    /// A field that is one of a few things takes one of [`DraftField::choices`] or nothing,
    /// and a field that follows from another takes nothing at all. Setting the private key
    /// of an SSH key item works out its public key and fingerprint again.
    pub fn set_draft_value(&self, field: usize, value: &str) {
        self.edit_draft(|draft| {
            let Some(field) = draft.fields.get_mut(field) else {
                return false;
            };
            let is_a_choice = field.choices.is_empty()
                || value.is_empty()
                || field.choices.iter().any(|choice| choice == value);
            if field.fixed || !is_a_choice {
                return false;
            }
            field.value = value.to_owned();
            field.role == FieldRole::SshPrivateKey && draft.follow_private_key()
        });
    }

    /// Says how an address of the login being edited is matched.
    pub fn set_draft_matching(&self, field: usize, matching: UriMatch) {
        self.edit_draft(|draft| {
            if let Some(field) = draft.fields.get_mut(field)
                && field.role == FieldRole::Uri
            {
                field.matching = matching;
            }
            false
        });
    }

    /// Replaces the key of the SSH key item being edited with a newly made one.
    pub fn generate_draft_ssh_key(&self) {
        match generate_ssh_key() {
            Ok(key) => self.edit_draft(|draft| {
                let is_ssh_key = draft.kind == ItemKind::SshKey;
                if is_ssh_key {
                    draft.set_ssh_key(key);
                }
                is_ssh_key
            }),
            Err(error) => self.fail(&error),
        }
    }

    /// Sets the name of a custom field of the item being edited.
    pub fn set_draft_label(&self, field: usize, label: &str) {
        self.edit_draft(|draft| {
            if let Some(field) = draft.fields.get_mut(field)
                && is_custom(field.role)
            {
                field.label = label.to_owned();
            }
            false
        });
    }

    /// Says whether the value of a custom field of the item being edited is to be
    /// concealed.
    pub fn set_draft_concealed(&self, field: usize, concealed: bool) {
        self.edit_draft(|draft| match draft.fields.get_mut(field) {
            Some(field) if field.role == FieldRole::Custom && field.concealed != concealed => {
                field.concealed = concealed;
                true
            }
            // Whether a Send's text is shown at once to whoever opens it. The text is typed
            // in the open either way, so nothing about its row changes.
            Some(field) if field.role == FieldRole::SendText => {
                field.concealed = concealed;
                false
            }
            _ => false,
        });
    }

    /// Adds an empty field of this kind to the item being edited, after the last one of its
    /// kind, if [`Draft::can_add`] says there can be one.
    pub fn add_draft_field(&self, role: FieldRole) {
        self.edit_draft(|draft| draft.add(role));
    }

    /// Takes a field of the item being edited away, if [`Draft::can_remove`] says it can go.
    pub fn remove_draft_field(&self, field: usize) {
        self.edit_draft(|draft| {
            let can_remove = draft.can_remove(field);
            if can_remove {
                draft.fields.remove(field);
            }
            can_remove
        });
    }

    /// Puts the item being edited into the folder with this name, which has to be one of
    /// [`Draft::folders`], or into none.
    pub fn set_draft_folder(&self, folder: Option<&str>) {
        self.edit_draft(|draft| {
            match folder {
                None => draft.folder = None,
                Some(name) if draft.folders.iter().any(|folder| folder == name) => {
                    draft.folder = Some(name.to_owned());
                }
                Some(_) => {}
            }
            false
        });
    }

    /// Says whether the item being edited is to ask for the master password again before
    /// its secrets are shown.
    pub fn set_draft_reprompt(&self, reprompt: bool) {
        self.edit_draft(|draft| {
            if draft.send.is_none() {
                draft.reprompt = reprompt;
            }
            false
        });
    }

    /// Says whether the item being edited is a favourite.
    pub fn set_draft_favorite(&self, favorite: bool) {
        self.edit_draft(|draft| {
            draft.favorite = favorite;
            false
        });
    }

    /// Replaces the password of the login being edited with a newly generated one.
    pub fn generate_draft_password(&self) {
        match generate_password(&self.core.settings().generator) {
            Ok(password) => self.edit_draft(|draft| {
                let field = draft
                    .fields
                    .iter_mut()
                    .find(|field| field.role == FieldRole::Password);
                match field {
                    Some(field) => {
                        field.value = password;
                        true
                    }
                    None => false,
                }
            }),
            Err(error) => self.fail(&error),
        }
    }

    /// Changes the draft. `change` says whether a shell has to fetch the draft again to
    /// show what was done.
    fn edit_draft(&self, change: impl FnOnce(&mut Draft) -> bool) {
        // Typing into an editor is use of the vault if anything is.
        self.core.note_use();
        {
            let mut ui = self.ui();
            // What is being saved is what was there when saving began.
            if ui.activity == Activity::Saving {
                return;
            }
            let Some(editor) = ui.editor.as_mut() else {
                return;
            };
            if change(&mut editor.draft) {
                ui.draft_revision += 1;
            }
        }
        self.refresh_editor();
    }

    /// Starts saving the item being edited. When it has been saved the editor closes and the
    /// item is the selected one; if it cannot be, the editor stays open over a [`Problem`].
    pub fn save(self: &Arc<Self>) {
        let Some(editor) = self.ui().editor.clone() else {
            return self.fail(&Error::InvalidInput("nothing is being edited".into()));
        };
        if let Some(problem) = editor.problem() {
            return self.fail(&Error::InvalidInput(problem));
        }
        self.run(Activity::Saving, move |app: Arc<App>| async move {
            let saved = if editor.draft.send.is_some() {
                let now = unix_now();
                match &editor.item_id {
                    Some(id) => {
                        let changes = sends::changes(&editor.original, &editor.draft, now);
                        app.core.edit_send(id, changes).await?.id
                    }
                    None => {
                        let new = sends::new_send(&editor.draft, now)?;
                        app.core.create_send(new).await?.id
                    }
                }
            } else {
                match &editor.item_id {
                    Some(id) => app.core.edit(&by_id(id, false), editor.changes()).await?.id,
                    None => app.core.create_item(editor.new_item()).await?.id,
                }
            };
            let mut ui = app.ui();
            ui.editor = None;
            ui.selected = Some(saved);
            Ok(())
        });
    }

    /// Closes the editor. If something was changed in it and not saved, that would be lost,
    /// and is asked about first: the view then has the question as
    /// [`View::confirm`](super::View::confirm), and a yes to it closes the editor.
    pub fn cancel_edit(&self) {
        let would_lose = {
            let ui = self.ui();
            if ui.activity == Activity::Saving {
                return;
            }
            ui.editor.as_ref().is_some_and(Editor::is_changed)
        };
        if would_lose {
            self.ask_to(super::Confirming::DiscardEdits);
        } else {
            self.close_editor();
        }
    }

    /// Closes the editor and forgets what was in it.
    pub(super) fn close_editor(&self) {
        {
            let mut ui = self.ui();
            if ui.activity == Activity::Saving {
                return;
            }
            ui.editor = None;
            ui.problem = None;
        }
        self.refresh();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{
        DraftField,
        detail::detail_of,
        draft::TITLES,
        linked_role,
        tests::{login_item, rows},
    };
    use crate::model::{FieldKind, FieldView, Item};
    use crate::write::{Property, SshKeyInput, UriInput};

    fn editor_on(item: &Item) -> Editor {
        let draft = Draft::of(item, vec!["Personal".into(), "Work".into()]);
        Editor {
            item_id: Some(item.id.clone()),
            original: draft.clone(),
            draft,
        }
    }

    /// The field of a draft with this role, the first if there are several.
    fn field(draft: &mut Draft, role: FieldRole) -> &mut DraftField {
        draft
            .fields
            .iter_mut()
            .find(|field| field.role == role)
            .expect("the draft has such a field")
    }

    /// What a change is, without what it carries, which may be secret and is not printed.
    fn kinds(changes: &[Change]) -> Vec<&'static str> {
        changes
            .iter()
            .map(|change| match change {
                Change::Name(_) => "name",
                Change::Username(_) => "username",
                Change::Password(_) => "password",
                Change::Totp(_) => "totp",
                Change::Notes(_) => "notes",
                Change::AddUri(_) => "add uri",
                Change::RemoveUri(_) => "remove uri",
                Change::Folder(_) => "folder",
                Change::Favorite(_) => "favorite",
                Change::SetField(_) => "set field",
                Change::RemoveField(_) => "remove field",
                Change::Uris(_) => "uris",
                Change::Fields(_) => "fields",
                Change::Set(..) => "set",
                Change::SshKey(_) => "ssh key",
                Change::Reprompt(_) => "reprompt",
            })
            .collect()
    }

    #[test]
    fn a_custom_field_can_be_text_a_checkbox_or_a_stand_in_for_one_of_the_items_own() {
        let mut item = login_item();
        item.fields.push(FieldView {
            name: "Remember".into(),
            value: Some("true".into()),
            kind: FieldKind::Boolean,
            linked_id: None,
        });
        item.fields.push(FieldView {
            name: "Same as".into(),
            value: None,
            kind: FieldKind::Linked,
            linked_id: Some(101),
        });
        // On show, a link says which field it stands for by that field's number.
        let detail = detail_of(&item, true, false);
        let shown: Vec<(FieldRole, &str, Option<&str>)> = detail
            .fields
            .iter()
            .filter(|field| is_custom(field.role))
            .map(|field| (field.role, field.label.as_str(), field.value.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                (FieldRole::Custom, "Plan", Some("free")),
                (FieldRole::Custom, "PIN", None),
                (FieldRole::CustomBoolean, "Remember", Some("true")),
                (FieldRole::CustomLinked, "Same as", Some("101")),
            ]
        );
        assert_eq!(linked_role(101), Some(FieldRole::Password));
        assert_eq!(linked_role(300), Some(FieldRole::CardholderName));
        assert_eq!(linked_role(999), None);

        let mut editor = editor_on(&item);
        assert!(
            editor.changes().is_empty(),
            "opening the editor changes nothing"
        );
        let checkbox = editor.draft.fields.len() - 3;
        let link = checkbox + 1;
        assert_eq!(editor.draft.fields[checkbox].role, FieldRole::CustomBoolean);
        assert_eq!(editor.draft.fields[checkbox].choices, ["false", "true"]);
        assert_eq!(editor.draft.fields[link].role, FieldRole::CustomLinked);
        // A login's own fields that can be stood for: its username and its password.
        assert_eq!(editor.draft.fields[link].choices, ["100", "101"]);
        assert!(editor.draft.can_remove(checkbox) && editor.draft.can_remove(link));
        assert!(editor.draft.can_add(FieldRole::CustomLinked));

        editor.draft.fields[checkbox].value = "false".into();
        editor.draft.fields[link].value = "100".into();
        let changes = editor.changes();
        let [Change::Fields(fields)] = changes.as_slice() else {
            panic!("one change, to the fields");
        };
        // Every custom field is named, of whatever kind, so that none is lost.
        let named: Vec<(&str, Option<FieldKind>, &str, Option<u32>)> = fields
            .iter()
            .map(|field| {
                (
                    field.name.as_str(),
                    field.kind,
                    field.value.as_str(),
                    field.linked_id,
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("Plan", None, "free", None),
                ("PIN", None, "1234", None),
                ("Remember", Some(FieldKind::Boolean), "false", None),
                ("Same as", Some(FieldKind::Linked), "", Some(100)),
            ]
        );

        // New ones start as a box that is not ticked and a link that stands for nothing
        // yet, which has to be said before the item can be saved.
        assert!(editor.draft.add(FieldRole::CustomBoolean));
        assert!(editor.draft.add(FieldRole::CustomLinked));
        let added = editor.draft.fields.len() - 3;
        assert_eq!(editor.draft.fields[added].value, "false");
        assert_eq!(editor.draft.fields[added + 1].value, "");
        // Neither has a name yet, so neither counts.
        assert_eq!(editor.draft.custom_fields().len(), 4);
        editor.draft.fields[added].label = "Agreed".into();
        editor.draft.fields[added + 1].label = "User".into();
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("which field it stands for")
        );
        editor.draft.fields[added + 1].value = "100".into();
        assert_eq!(editor.draft.problem(), None);
        assert_eq!(editor.draft.custom_fields().len(), 6);

        // An item that asks for the master password again says so, and that can be changed.
        let mut editor = editor_on(&login_item());
        assert!(!editor.draft.reprompt);
        editor.draft.reprompt = true;
        assert_eq!(kinds(&editor.changes()), ["reprompt"]);
        assert!(editor.new_item().reprompt);
    }

    #[test]
    fn what_is_saved_is_what_was_changed_and_nothing_else() {
        let item = login_item();
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty());
        assert!(!editor.is_changed());
        assert!(!editor.can_save(), "there is nothing to save yet");

        // Rows that were added and left empty are not changes.
        editor.draft.add(FieldRole::Uri);
        editor.draft.add(FieldRole::Custom);
        assert!(editor.changes().is_empty());

        // One thing changed is one change.
        field(&mut editor.draft, FieldRole::Password).value = "correct horse".into();
        assert_eq!(kinds(&editor.changes()), ["password"]);
        assert!(editor.can_save());
        // Changed back, it is no change.
        field(&mut editor.draft, FieldRole::Password).value = "hunter2".into();
        assert!(!editor.is_changed());

        // Everything at once, in the order the changes are made.
        let draft = &mut editor.draft;
        draft.name = "GitHub (work)".into();
        field(draft, FieldRole::Username).value.clear();
        field(draft, FieldRole::Password).value = "correct horse".into();
        field(draft, FieldRole::Totp).value.clear();
        field(draft, FieldRole::Uri).value = "  https://github.com/login ".into();
        field(draft, FieldRole::Custom).value = "pro".into();
        field(draft, FieldRole::Notes).value = "another note".into();
        draft.folder = None;
        draft.favorite = false;
        let changes = editor.changes();
        assert_eq!(
            kinds(&changes),
            [
                "name", "username", "password", "totp", "uris", "fields", "notes", "folder",
                "favorite"
            ]
        );
        for change in &changes {
            match change {
                Change::Name(name) => assert_eq!(name, "GitHub (work)"),
                // Emptied is cleared.
                Change::Username(username) => assert_eq!(*username, None),
                Change::Password(password) => {
                    assert_eq!(password.as_deref(), Some("correct horse"))
                }
                Change::Totp(totp) => assert_eq!(*totp, None),
                // The addresses as they now are, in order, tidied, without the empty row.
                Change::Uris(uris) => {
                    // How each is matched goes with it.
                    assert_eq!(
                        uris,
                        &[
                            UriInput::from("https://github.com/login"),
                            UriInput {
                                uri: "https://gist.github.com".into(),
                                matching: UriMatch::Host,
                            },
                        ]
                    );
                }
                // The fields as they now are, each said to be concealed or not.
                Change::Fields(fields) => {
                    let fields: Vec<(&str, &str, Option<bool>)> = fields
                        .iter()
                        .map(|field| (field.name.as_str(), field.value.as_str(), field.hidden))
                        .collect();
                    assert_eq!(
                        fields,
                        [("Plan", "pro", Some(false)), ("PIN", "1234", Some(true))]
                    );
                }
                Change::Notes(notes) => assert_eq!(notes.as_deref(), Some("another note")),
                Change::Folder(folder) => assert_eq!(*folder, None),
                Change::Favorite(favorite) => assert!(!favorite),
                _ => unreachable!(),
            }
        }

        // An address written twice is one address, and one removed is gone.
        let mut editor = editor_on(&item);
        editor.draft.add(FieldRole::Uri);
        editor.draft.fields[5].value = "https://github.com".into();
        assert!(editor.changes().is_empty());
        editor.draft.fields.remove(4);
        let changes = editor.changes();
        let [Change::Uris(uris)] = changes.as_slice() else {
            panic!("one change, to the addresses");
        };
        assert_eq!(uris, &[UriInput::from("https://github.com")]);

        // A custom field can be renamed, concealed and removed.
        let mut editor = editor_on(&item);
        editor.draft.fields[5].label = "Tier".into();
        editor.draft.fields[5].concealed = true;
        editor.draft.fields.remove(6);
        let changes = editor.changes();
        let [Change::Fields(fields)] = changes.as_slice() else {
            panic!("one change, to the fields");
        };
        assert_eq!(fields.len(), 1);
        assert_eq!(
            (fields[0].name.as_str(), fields[0].hidden),
            ("Tier", Some(true))
        );

        // An item that is not a login is never asked to change what only a login has.
        let mut note = login_item();
        note.kind = ItemKind::SecureNote;
        note.login = None;
        let mut editor = editor_on(&note);
        field(&mut editor.draft, FieldRole::Notes).value.clear();
        assert_eq!(kinds(&editor.changes()), ["notes"]);
    }

    #[test]
    fn a_draft_that_is_missing_something_cannot_be_saved() {
        let mut editor = editor_on(&login_item());
        editor.draft.name = "   ".into();
        assert!(editor.is_changed());
        assert_eq!(
            editor.draft.problem().as_deref(),
            Some("an item needs a name")
        );
        assert!(!editor.can_save());
        editor.draft.name = "GitHub".into();

        // A custom field with a value and no name. With neither, it is a row left empty.
        editor.draft.add(FieldRole::Custom);
        let added = editor.draft.fields.len() - 2;
        editor.draft.fields[added].value = "a value".into();
        assert_eq!(
            editor.draft.problem().as_deref(),
            Some("a field needs a name")
        );
        assert!(!editor.can_save());
        editor.draft.fields[added].label = "A name".into();
        assert_eq!(editor.draft.problem(), None);
        assert!(editor.can_save());
    }

    #[test]
    fn a_new_login_is_made_of_what_was_filled_in() {
        let draft = Draft::new(ItemKind::Login, vec!["Work".into()], None);
        let mut editor = Editor {
            item_id: None,
            original: draft.clone(),
            draft,
        };
        assert!(!editor.is_changed());
        assert!(!editor.can_save(), "a login needs a name at the least");

        editor.draft.name = "Example".into();
        assert!(editor.can_save());
        let new = editor.new_item();
        assert_eq!(new.name, "Example");
        assert!(new.username.is_none() && new.password.is_none() && new.totp.is_none());
        assert!(new.uris.is_empty() && new.fields.is_empty() && new.notes.is_none());
        assert!(new.folder.is_none() && !new.favorite);

        let draft = &mut editor.draft;
        field(draft, FieldRole::Username).value = "someone".into();
        field(draft, FieldRole::Password).value = "correct horse".into();
        field(draft, FieldRole::Uri).value = "https://example.com".into();
        draft.add(FieldRole::Uri);
        draft.add(FieldRole::Custom);
        let added = draft.fields.len() - 2;
        draft.fields[added].label = "PIN".into();
        draft.fields[added].value = "1234".into();
        draft.fields[added].concealed = true;
        field(draft, FieldRole::Notes).value = "a note".into();
        draft.folder = Some("Work".into());
        draft.favorite = true;
        let new = editor.new_item();
        assert_eq!(new.username.as_deref(), Some("someone"));
        assert_eq!(new.password.as_deref(), Some("correct horse"));
        assert_eq!(new.kind, ItemKind::Login);
        assert_eq!(new.uris, [UriInput::from("https://example.com")]);
        assert!(new.properties.is_empty() && new.ssh_key.is_none());
        assert_eq!(new.fields.len(), 1);
        assert_eq!(new.fields[0].name, "PIN");
        assert_eq!(new.fields[0].hidden, Some(true));
        assert_eq!(new.notes.as_deref(), Some("a note"));
        assert_eq!(new.folder.as_deref(), Some("Work"));
        assert!(new.favorite);
    }

    /// An item of a kind with nothing in it, as [`Draft::new`] starts from.
    fn editor_on_new(kind: ItemKind, ssh_key: Option<SshKeyInput>) -> Editor {
        let draft = Draft::new(kind, vec!["Work".into()], ssh_key);
        Editor {
            item_id: None,
            original: draft.clone(),
            draft,
        }
    }

    #[test]
    fn a_card_and_an_identity_are_edited_field_by_field() {
        let mut editor = editor_on_new(ItemKind::Card, None);
        let roles: Vec<FieldRole> = editor.draft.fields.iter().map(|field| field.role).collect();
        assert_eq!(
            roles,
            [
                FieldRole::CardholderName,
                FieldRole::CardBrand,
                FieldRole::CardNumber,
                FieldRole::CardExpiryMonth,
                FieldRole::CardExpiryYear,
                FieldRole::CardSecurityCode,
                FieldRole::Notes,
            ]
        );
        // The number and the security code are typed concealed, as they are shown.
        let concealed: Vec<bool> = editor
            .draft
            .fields
            .iter()
            .map(|field| field.concealed)
            .collect();
        assert_eq!(concealed, [false, false, true, false, false, true, false]);
        // A brand and a month are one of a few things.
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardBrand).choices.len(),
            10
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardExpiryMonth).choices,
            [
                "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"
            ]
        );
        assert!(
            field(&mut editor.draft, FieldRole::CardNumber)
                .choices
                .is_empty()
        );
        assert!(!editor.draft.can_add(FieldRole::Uri) && editor.draft.can_add(FieldRole::Custom));

        editor.draft.name = "Visa".into();
        field(&mut editor.draft, FieldRole::CardNumber).value = "4111111111111111".into();
        field(&mut editor.draft, FieldRole::CardBrand).value = "Visa".into();
        field(&mut editor.draft, FieldRole::CardExpiryMonth).value = "7".into();
        let new = editor.new_item();
        assert_eq!(new.kind, ItemKind::Card);
        assert_eq!(
            new.properties,
            [
                (Property::CardBrand, "Visa".to_owned()),
                (Property::CardNumber, "4111111111111111".to_owned()),
                (Property::CardExpiryMonth, "7".to_owned()),
            ]
        );
        assert!(new.username.is_none() && new.uris.is_empty() && new.ssh_key.is_none());

        // An existing card: a change to one of its parts is a change to that part alone, and
        // what it has stays choosable even if no client offers it.
        let mut item = login_item();
        item.kind = ItemKind::Card;
        item.login = None;
        item.card = Some(crate::model::CardView {
            cardholder_name: Some("A. Holder".into()),
            brand: Some("Some Bank".into()),
            number: Some("4111111111111111".into()),
            exp_month: Some("07".into()),
            exp_year: Some("2030".into()),
            code: Some("123".into()),
        });
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty());
        let brand = field(&mut editor.draft, FieldRole::CardBrand);
        assert_eq!(brand.choices.last().map(String::as_str), Some("Some Bank"));
        assert_eq!(brand.choices.len(), 11);
        assert_eq!(
            field(&mut editor.draft, FieldRole::CardExpiryMonth)
                .choices
                .last()
                .map(String::as_str),
            Some("07")
        );
        field(&mut editor.draft, FieldRole::CardExpiryYear).value = "2031".into();
        field(&mut editor.draft, FieldRole::CardSecurityCode)
            .value
            .clear();
        let changes = editor.changes();
        assert_eq!(kinds(&changes), ["set", "set"]);
        assert!(matches!(
            &changes[0],
            Change::Set(Property::CardExpiryYear, Some(year)) if year == "2031"
        ));
        assert!(matches!(
            &changes[1],
            Change::Set(Property::CardSecurityCode, None)
        ));
        // The detail shows it in the same order as the editor.
        let shown: Vec<FieldRole> = detail_of(&item, true, false)
            .fields
            .iter()
            .map(|f| f.role)
            .collect();
        assert_eq!(&shown[..6], &roles[..6]);

        // An identity has eighteen parts, its numbers concealed, and a title to choose.
        let mut editor = editor_on_new(ItemKind::Identity, None);
        assert_eq!(editor.draft.fields.len(), 19);
        assert_eq!(
            editor
                .draft
                .fields
                .iter()
                .filter(|field| field.concealed)
                .count(),
            3
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::IdentityTitle).choices,
            TITLES
        );
        editor.draft.name = "Me".into();
        field(&mut editor.draft, FieldRole::IdentityFirstName).value = "Ada".into();
        field(&mut editor.draft, FieldRole::IdentityCountry).value = "GB".into();
        assert_eq!(
            editor.new_item().properties,
            [
                (Property::IdentityFirstName, "Ada".to_owned()),
                (Property::IdentityCountry, "GB".to_owned()),
            ]
        );

        // A note is its name and its notes.
        let editor = editor_on_new(ItemKind::SecureNote, None);
        assert_eq!(rows(&editor.draft), [(FieldRole::Notes, "", "", false)]);
    }

    #[test]
    fn the_key_of_an_ssh_key_item_is_made_or_pasted_and_the_rest_follows() {
        let made = generate_ssh_key().unwrap();
        let mut editor = editor_on_new(ItemKind::SshKey, Some(made.clone()));
        let roles: Vec<(FieldRole, bool, bool)> = editor
            .draft
            .fields
            .iter()
            .map(|field| (field.role, field.concealed, field.fixed))
            .collect();
        assert_eq!(
            roles,
            [
                (FieldRole::SshPrivateKey, true, false),
                (FieldRole::SshPublicKey, false, true),
                (FieldRole::SshFingerprint, false, true),
                (FieldRole::Notes, false, false),
            ]
        );
        // The key it starts with is not a change, and it needs a name like anything else.
        assert!(!editor.is_changed() && !editor.can_save());
        editor.draft.name = "Server".into();
        assert!(editor.can_save());
        let new = editor.new_item();
        let key = new.ssh_key.expect("the key it was given");
        assert_eq!(key.public_key, made.public_key);
        assert_eq!(key.fingerprint, made.fingerprint);
        assert_eq!(key.private_key, made.private_key);

        // Another key pasted over it: the public key and the fingerprint follow.
        let other = generate_ssh_key().unwrap();
        field(&mut editor.draft, FieldRole::SshPrivateKey).value =
            format!("  {}  ", other.private_key);
        assert!(
            editor.draft.follow_private_key(),
            "what is shown has changed"
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::SshPublicKey).value,
            other.public_key
        );
        assert_eq!(
            field(&mut editor.draft, FieldRole::SshFingerprint).value,
            other.fingerprint
        );
        assert!(
            !editor.draft.follow_private_key(),
            "and does not change again"
        );
        let key = editor.new_item().ssh_key.expect("the pasted key");
        assert_eq!(
            key.private_key, other.private_key,
            "tidied to how a key file ends"
        );

        // Something that is no key: nothing follows, and the draft says why it cannot be
        // saved.
        field(&mut editor.draft, FieldRole::SshPrivateKey).value = "hunter2".into();
        assert!(editor.draft.follow_private_key());
        assert_eq!(field(&mut editor.draft, FieldRole::SshPublicKey).value, "");
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("not a private key")
        );
        assert!(!editor.can_save());
        field(&mut editor.draft, FieldRole::SshPrivateKey)
            .value
            .clear();
        assert!(!editor.draft.follow_private_key());
        assert!(
            editor
                .draft
                .problem()
                .unwrap()
                .contains("needs a private key")
        );

        // An existing item is left alone until its key is touched, even one whose key this
        // client could not have read; replacing the key is one change.
        let mut item = login_item();
        item.kind = ItemKind::SshKey;
        item.login = None;
        item.ssh_key = Some(crate::model::SshKeyView {
            private_key: Some("in a format from elsewhere".into()),
            public_key: Some("ssh-ed25519 AAAA".into()),
            fingerprint: Some("SHA256:abc".into()),
        });
        let mut editor = editor_on(&item);
        assert!(editor.changes().is_empty() && editor.draft.problem().is_none());
        editor.draft.name = "Renamed".into();
        assert_eq!(kinds(&editor.changes()), ["name"]);
        editor.draft.set_ssh_key(made.clone());
        assert_eq!(kinds(&editor.changes()), ["name", "ssh key"]);
    }
}
