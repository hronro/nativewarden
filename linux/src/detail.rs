//! The selected item: its fields, attachments, and earlier passwords.
//!
//! The core lists the fields in order and says of each what it is, whether it is concealed,
//! whether it can be copied, and what address it opens. A concealed value is not in the view at
//! all: it is fetched when the person asks to see or copy it, after the core has agreed to that
//! with [`App::ready_for`](nw_core::App::ready_for), which is where a master password reprompt
//! comes in.

use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::Rc,
    sync::Arc,
};

use adw::prelude::*;
use gtk::{gio, glib};
use nw_core::{
    Command, DetailField, FieldGroup, FieldRole, UriMatch, ValueKind, View, Wanted, grouped_code,
    save_name,
};
use zeroize::Zeroizing;

use crate::{
    icons,
    shell::Shell,
    ui::{self, weakly},
    vault::{icon_tile, show_icon},
    words,
};

/// What a concealed value shows as.
const DOTS: &str = "••••••••••";

/// The row of one field, with what changes on it after it is built.
struct FieldRow {
    row: adw::ActionRow,
    /// What the field is called, as text.
    title: String,
    /// The button that shows or hides a concealed value.
    reveal: Option<gtk::Button>,
    /// How long the verification code is still good for, for a login's authenticator key:
    /// as a ring that empties, and in seconds.
    time_left: Option<(ui::Ring, gtk::Label)>,
    revealed: Cell<bool>,
}

/// The row of one earlier password.
struct PastRow {
    row: adw::ActionRow,
    /// When the password was replaced, which is what the row is called.
    title: String,
    /// The button that shows the password or hides it again.
    reveal: gtk::Button,
    revealed: Cell<bool>,
}

/// The pane that shows the selected item.
pub struct Detail {
    /// The pane's top widget.
    pub root: gtk::ScrolledWindow,
    shell: Rc<Shell>,
    toasts: adw::ToastOverlay,
    content: gtk::Box,
    /// The item shown, as the core last described it.
    shown: RefCell<Option<Arc<nw_core::Detail>>>,
    revision: Cell<Option<u64>>,
    /// The fields' rows, in the core's order.
    rows: RefCell<Vec<FieldRow>>,
    /// The rows of the earlier passwords, newest first.
    past: RefCell<Vec<PastRow>>,
    /// The timer that keeps a verification code current, while one is shown.
    ticking: RefCell<Option<glib::SourceId>>,
    /// The icon beside the item's name, which may arrive after the item is shown.
    icon: adw::Bin,
}

impl Detail {
    /// Builds the pane, empty until the core has an item selected. Word of what was copied
    /// goes to `toasts`.
    pub fn new(shell: &Rc<Shell>, toasts: &adw::ToastOverlay) -> Rc<Self> {
        let content = gtk::Box::new(gtk::Orientation::Vertical, 18);
        let detail = Rc::new(Self {
            root: ui::column(&content, 640),
            shell: shell.clone(),
            toasts: toasts.clone(),
            content,
            shown: RefCell::default(),
            revision: Cell::new(None),
            rows: RefCell::default(),
            past: RefCell::default(),
            ticking: RefCell::default(),
            icon: icon_tile(),
        });
        detail.icon.set_widget_name("item.icon");
        // A file dropped on the item is attached to it, where the core allows attaching.
        let drop = gtk::DropTarget::new(
            gtk::gdk::FileList::static_type(),
            gtk::gdk::DragAction::COPY,
        );
        drop.connect_drop(weakly!(&detail, else false => move |me, _, dropped, _, _| {
            let file = dropped
                .get::<gtk::gdk::FileList>()
                .ok()
                .and_then(|files| files.files().first().and_then(|file| file.path()));
            match file {
                Some(path) if me.shell.view().can.has(Command::AttachFile) => {
                    me.attach_file(path);
                    true
                }
                _ => false,
            }
        }));
        detail.root.add_controller(drop);
        detail.root.set_widget_name("item");
        detail
    }

    /// Shows the selected item as the core has it.
    pub fn render(self: &Rc<Self>, view: &View) {
        if self.revision.get() == Some(view.detail_revision) {
            return;
        }
        self.revision.set(Some(view.detail_revision));
        self.shown.replace(view.detail.clone());
        self.rebuild(view);
    }

    /// Shows the icon of the item's website if the core has it by now, or the symbol for
    /// the item's kind.
    pub fn show_icon(&self) {
        if let Some(detail) = self.shown.borrow().as_deref() {
            show_icon(
                &self.icon,
                &self.shell,
                detail.icon.as_deref(),
                icons::kind_icon(detail.kind, detail.send),
                48,
            );
        }
    }

    /// Does `wanted` if the core agrees to it now. If the item asks for the master password
    /// first, the core asks, and the window does `wanted` once it is given.
    pub fn want(self: &Rc<Self>, wanted: Wanted) {
        if self.shell.app().ready_for(wanted) {
            self.perform(wanted);
        }
    }

    /// Does what the copy `command` copies, for the commands of the menu and the keyboard.
    pub fn copy_for(self: &Rc<Self>, command: Command) {
        let field = self
            .shown
            .borrow()
            .as_ref()
            .and_then(|detail| detail.field_of(command));
        if let Some(field) = field {
            self.want(Wanted::CopyField(field));
        }
    }

    /// Does `wanted`, which the core has agreed to.
    pub fn perform(self: &Rc<Self>, wanted: Wanted) {
        let app = self.shell.app();
        match wanted {
            Wanted::ShowField(field) => self.toggle_field(field),
            Wanted::CopyField(field) => self.copy_field(field),
            Wanted::ShowPastPassword(index) => self.toggle_past_password(index),
            Wanted::CopyPastPassword(index) => self.copy_past_password(index),
            Wanted::SaveAttachment(index) => self.save_attachment(index),
            Wanted::RemoveAttachment(index) => app.remove_attachment(index),
            Wanted::Editor => app.edit_selected(),
            Wanted::Trash => app.trash_selected(),
            Wanted::Delete => app.delete_selected(),
            Wanted::TypeIntoApp => self.shell.type_selected(),
        }
    }

    fn rebuild(self: &Rc<Self>, view: &View) {
        while let Some(child) = self.content.first_child() {
            self.content.remove(&child);
        }
        self.rows.borrow_mut().clear();
        self.past.borrow_mut().clear();
        let Some(detail) = view.detail.as_deref() else {
            self.stop_ticking();
            return;
        };

        self.content.append(&self.heading(detail));
        if detail.trashed {
            let note = ui::paragraph("This item is in the trash.");
            note.add_css_class("dim-label");
            self.content.append(&note);
        }

        let mut group: Option<(FieldGroup, adw::PreferencesGroup)> = None;
        for (index, field) in detail.fields.iter().enumerate() {
            let belongs = field.role.group();
            if group.as_ref().map(|(current, _)| *current) != Some(belongs) {
                let next = adw::PreferencesGroup::new();
                if let Some(title) = words::group_title(belongs) {
                    next.set_title(title);
                }
                self.content.append(&next);
                group = Some((belongs, next));
            }
            let row = self.field_row(detail, index, field);
            if let Some((_, group)) = &group {
                group.add(&row.row);
            }
            self.rows.borrow_mut().push(row);
        }

        if !detail.attachments.is_empty() {
            self.content
                .append(&self.attachments(detail, view.offers.has(Command::RemoveAttachment)));
        }
        if !detail.password_history.is_empty() {
            self.content.append(&self.password_history(detail));
        }
        if !detail.collections.is_empty() {
            let group = adw::PreferencesGroup::builder()
                .title("Collections")
                .build();
            for collection in &detail.collections {
                group.add(&property_row(collection, ""));
            }
            self.content.append(&group);
        }
        if let Some(dates) = dates(detail) {
            let label = ui::paragraph(&dates);
            label.add_css_class("caption");
            label.add_css_class("dim-label");
            self.content.append(&label);
        }

        let shows_code = detail
            .fields
            .iter()
            .any(|field| field.role == FieldRole::Totp);
        if shows_code && !detail.needs_password {
            self.tick();
            self.start_ticking();
        } else {
            self.stop_ticking();
        }
    }

    /// The item's icon and name, with its kind and where it is kept under it.
    fn heading(&self, detail: &nw_core::Detail) -> gtk::Box {
        if let Some(parent) = self.icon.parent().and_downcast::<gtk::Box>() {
            parent.remove(&self.icon);
        }
        self.show_icon();
        let name = ui::paragraph(&detail.name);
        name.add_css_class("title-2");
        name.set_selectable(true);
        name.set_widget_name("item.name");
        let mut about = vec![words::kind_label(detail.kind, detail.send).to_owned()];
        about.extend(detail.folder.clone());
        about.extend(detail.organization.clone());
        let about = ui::paragraph(&about.join(" · "));
        about.add_css_class("dim-label");
        about.set_widget_name("item.about");
        let texts = gtk::Box::new(gtk::Orientation::Vertical, 2);
        texts.set_valign(gtk::Align::Center);
        texts.append(&name);
        texts.append(&about);
        let heading = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        heading.append(&self.icon);
        heading.append(&texts);
        heading
    }

    fn field_row(
        self: &Rc<Self>,
        detail: &nw_core::Detail,
        index: usize,
        field: &DetailField,
    ) -> FieldRow {
        let mut title = if field.label.is_empty() {
            words::field_label(field.role).to_owned()
        } else {
            field.label.clone()
        };
        if field.role == FieldRole::Uri && field.matching != UriMatch::Default {
            title = format!("{title} ({})", words::uri_match_label(field.matching));
        }
        let row = property_row(&title, &shown_value(field));
        row.set_widget_name(&format!("item.field.{index}"));
        if field.fixed_width() {
            row.add_css_class("exact");
        }
        // A concealed value is never selectable: what is selected can be copied without asking.
        row.set_subtitle_selectable(!field.concealed);

        let is_code = field.role == FieldRole::Totp;
        let time_left = is_code.then(|| {
            let ring = ui::Ring::new();
            ring.area.add_css_class("dim-label");
            ring.area
                .set_widget_name(&format!("item.field.{index}.ring"));
            ring.area
                .set_tooltip_text(Some("Time until the code changes"));
            let seconds = gtk::Label::new(None);
            seconds.add_css_class("numeric");
            seconds.add_css_class("dim-label");
            seconds.set_valign(gtk::Align::Center);
            row.add_suffix(&seconds);
            row.add_suffix(&ring.area);
            (ring, seconds)
        });
        // A code that is shown is always the current one, so only one that waits for the
        // master password has something to reveal.
        let reveals = field.concealed && (!is_code || detail.needs_password);
        let reveal = reveals.then(|| {
            let button = ui::icon_button("view-reveal-symbolic", "Show");
            button.set_widget_name(&format!("item.field.{index}.reveal"));
            button.connect_clicked(weakly!(self => move |me, _| me.want(Wanted::ShowField(index))));
            row.add_suffix(&button);
            button
        });
        if field.copies {
            let button = ui::icon_button("edit-copy-symbolic", "Copy");
            button.set_widget_name(&format!("item.field.{index}.copy"));
            button.connect_clicked(weakly!(self => move |me, _| me.want(Wanted::CopyField(index))));
            row.add_suffix(&button);
        }
        if let Some(address) = field.opens.clone() {
            let button = ui::icon_button("web-browser-symbolic", "Open in Browser");
            button.set_widget_name(&format!("item.field.{index}.open"));
            button.connect_clicked(weakly!(self => move |me, _| me.open(&address)));
            row.add_suffix(&button);
        }
        FieldRow {
            row,
            title,
            reveal,
            time_left,
            revealed: Cell::new(false),
        }
    }

    fn attachments(
        self: &Rc<Self>,
        detail: &nw_core::Detail,
        removes: bool,
    ) -> adw::PreferencesGroup {
        let group = adw::PreferencesGroup::builder()
            .title("Attachments")
            .build();
        for (index, file) in detail.attachments.iter().enumerate() {
            let size = file
                .size
                .map(|size| glib::format_size(size).to_string())
                .unwrap_or_default();
            let row = ui::plain_row(&file.file_name, &size);
            row.set_widget_name(&format!("item.attachment.{index}"));
            row.add_prefix(&gtk::Image::from_icon_name("mail-attachment-symbolic"));
            let save = ui::icon_button("document-save-symbolic", "Save As…");
            save.set_widget_name(&format!("item.attachment.{index}.save"));
            save.set_action_name(Some("win.save-attachments"));
            save.connect_clicked(
                weakly!(self => move |me, _| me.want(Wanted::SaveAttachment(index))),
            );
            row.add_suffix(&save);
            if removes {
                let remove = ui::icon_button("user-trash-symbolic", "Remove");
                remove.set_widget_name(&format!("item.attachment.{index}.remove"));
                remove.set_action_name(Some("win.remove-attachments"));
                remove.connect_clicked(
                    weakly!(self => move |me, _| me.want(Wanted::RemoveAttachment(index))),
                );
                row.add_suffix(&remove);
            }
            group.add(&row);
        }
        group
    }

    fn password_history(self: &Rc<Self>, detail: &nw_core::Detail) -> adw::PreferencesGroup {
        let history = adw::ExpanderRow::builder()
            .title("Password History")
            .subtitle(match detail.password_history.len() {
                1 => "1 earlier password".to_owned(),
                count => format!("{count} earlier passwords"),
            })
            .build();
        history.set_widget_name("item.history");
        for (index, changed) in detail.password_history.iter().enumerate() {
            let when = changed.map_or_else(
                || "Date Unknown".to_owned(),
                |changed| words::moment_label(&changed.to_string()),
            );
            let row = property_row(&when, DOTS);
            row.add_css_class("exact");
            row.set_subtitle_selectable(false);
            row.set_widget_name(&format!("item.history.{index}"));
            let reveal = ui::icon_button("view-reveal-symbolic", "Show");
            reveal.set_widget_name(&format!("item.history.{index}.reveal"));
            reveal.connect_clicked(
                weakly!(self => move |me, _| me.want(Wanted::ShowPastPassword(index))),
            );
            row.add_suffix(&reveal);
            let copy = ui::icon_button("edit-copy-symbolic", "Copy");
            copy.set_widget_name(&format!("item.history.{index}.copy"));
            copy.connect_clicked(
                weakly!(self => move |me, _| me.want(Wanted::CopyPastPassword(index))),
            );
            row.add_suffix(&copy);
            history.add_row(&row);
            self.past.borrow_mut().push(PastRow {
                row,
                title: when,
                reveal,
                revealed: Cell::new(false),
            });
        }
        let group = adw::PreferencesGroup::new();
        group.add(&history);
        group
    }

    /// The ID of the item shown and its field at `index`.
    fn field(&self, index: usize) -> Option<(String, DetailField)> {
        let shown = self.shown.borrow();
        let detail = shown.as_ref()?;
        Some((detail.id.clone(), detail.fields.get(index)?.clone()))
    }

    /// Shows a concealed field, or hides it again.
    fn toggle_field(&self, index: usize) {
        let Some((item, field)) = self.field(index) else {
            return;
        };
        if field.role == FieldRole::Totp {
            // Once the master password is given the code shows by itself.
            return self.tick();
        }
        let rows = self.rows.borrow();
        let Some(row) = rows.get(index) else {
            return;
        };
        let reveals = !row.revealed.get();
        if reveals {
            let value = match self.shell.app().reveal(&item, index) {
                Ok(value) => Zeroizing::new(value),
                Err(error) => return self.say(&error.to_string()),
            };
            show_secret(
                &row.row,
                &row.title,
                Some(&value),
                tells_characters_apart(&field),
            );
        } else {
            show_secret(&row.row, &row.title, None, false);
        }
        row.revealed.set(reveals);
        if let Some(button) = &row.reveal {
            show_revealing(button, reveals);
        }
    }

    fn copy_field(&self, index: usize) {
        let Some((item, field)) = self.field(index) else {
            return;
        };
        // What the view does not carry is fetched: a concealed value, and the code that
        // stands for an authenticator key.
        let fetched = field.concealed || field.role == FieldRole::Totp;
        let value = match field.value.clone().filter(|_| !fetched) {
            Some(value) => Zeroizing::new(value),
            None => match self.shell.app().reveal(&item, index) {
                Ok(value) => Zeroizing::new(value),
                Err(error) => return self.say(&error.to_string()),
            },
        };
        let label = if field.label.is_empty() {
            words::field_label(field.role)
        } else {
            &field.label
        };
        self.copy(&value, field.concealed, label);
    }

    fn toggle_past_password(&self, index: usize) {
        let Some(item) = self.shown.borrow().as_ref().map(|detail| detail.id.clone()) else {
            return;
        };
        let past = self.past.borrow();
        let Some(past) = past.get(index) else {
            return;
        };
        let reveals = !past.revealed.get();
        if reveals {
            let value = match self.shell.app().past_password(&item, index) {
                Ok(value) => Zeroizing::new(value),
                Err(error) => return self.say(&error.to_string()),
            };
            show_secret(&past.row, &past.title, Some(&value), true);
        } else {
            show_secret(&past.row, &past.title, None, false);
        }
        past.revealed.set(reveals);
        show_revealing(&past.reveal, reveals);
    }

    fn copy_past_password(&self, index: usize) {
        let Some(item) = self.shown.borrow().as_ref().map(|detail| detail.id.clone()) else {
            return;
        };
        match self.shell.app().past_password(&item, index) {
            Ok(password) => self.copy(&Zeroizing::new(password), true, "Password"),
            Err(error) => self.say(&error.to_string()),
        }
    }

    /// Puts `value` on the clipboard and says so.
    fn copy(&self, value: &str, secret: bool, label: &str) {
        let clear_after = self.shell.app().clear_clipboard_secs();
        self.shell.clipboard.copy(value, secret, clear_after);
        self.say(&format!("{label} copied"));
    }

    fn say(&self, words: &str) {
        // The words may name a field the person named, which is not markup either.
        let toast = adw::Toast::new("");
        toast.set_use_markup(false);
        toast.set_title(words);
        self.toasts.add_toast(toast);
    }

    fn open(&self, address: &str) {
        let window = self.root.root().and_downcast::<gtk::Window>();
        gtk::UriLauncher::new(address).launch(window.as_ref(), gio::Cancellable::NONE, |_| {});
    }

    /// Asks where to save an attachment, then has the core download it there.
    fn save_attachment(self: &Rc<Self>, index: usize) {
        let Some(name) = self.shown.borrow().as_ref().and_then(|detail| {
            let file = detail.attachments.get(index)?;
            Some(
                save_name(&file.file_name)
                    .unwrap_or("attachment")
                    .to_owned(),
            )
        }) else {
            return;
        };
        let window = self.root.root().and_downcast::<gtk::Window>();
        let dialog = gtk::FileDialog::builder()
            .title("Save Attachment")
            .initial_name(name)
            .build();
        dialog.save(
            window.as_ref(),
            gio::Cancellable::NONE,
            weakly!(self => move |me, chosen| {
                if let Some(path) = chosen.ok().and_then(|file: gio::File| file.path()) {
                    me.shell.app().save_attachment(index, &path);
                }
            }),
        );
    }

    /// Asks which file to attach to the selected item, then has the core upload it.
    pub fn attach(self: &Rc<Self>) {
        let window = self.root.root().and_downcast::<gtk::Window>();
        let dialog = gtk::FileDialog::builder().title("Attach File").build();
        dialog.open(
            window.as_ref(),
            gio::Cancellable::NONE,
            weakly!(self => move |me, chosen| {
                if let Some(path) = chosen.ok().and_then(|file: gio::File| file.path()) {
                    me.attach_file(path);
                }
            }),
        );
    }

    /// Has the core attach the file at `path` to the selected item.
    pub fn attach_file(&self, path: PathBuf) {
        self.shell.app().attach_file(&path);
    }

    /// Shows the current verification code and how long it is still good for.
    fn tick(&self) {
        let Some((item, index)) = self.shown.borrow().as_ref().and_then(|detail| {
            let index = detail.field_of(Command::CopyCode)?;
            Some((detail.id.clone(), index))
        }) else {
            return;
        };
        let rows = self.rows.borrow();
        let Some(row) = rows.get(index) else {
            return;
        };
        match self.shell.app().totp(&item) {
            Ok(code) => {
                row.row.set_subtitle(&grouped_code(&code.code));
                if let Some((ring, seconds)) = &row.time_left {
                    ring.set(code.seconds_left as f64 / code.period.max(1) as f64);
                    seconds.set_label(&code.seconds_left.to_string());
                    seconds.set_tooltip_text(Some("Seconds until the code changes"));
                    // A code about to change is not worth starting to type.
                    let ending = code.seconds_left <= 5;
                    for widget in [ring.area.upcast_ref::<gtk::Widget>(), seconds.upcast_ref()] {
                        if ending {
                            widget.remove_css_class("dim-label");
                            widget.add_css_class("error");
                        } else {
                            widget.remove_css_class("error");
                            widget.add_css_class("dim-label");
                        }
                    }
                }
            }
            Err(_) => row.row.set_subtitle(DOTS),
        }
    }

    fn start_ticking(self: &Rc<Self>) {
        if self.ticking.borrow().is_some() {
            return;
        }
        let timer = glib::timeout_add_seconds_local(
            1,
            weakly!(self, else glib::ControlFlow::Break => move |me| {
                me.tick();
                glib::ControlFlow::Continue
            }),
        );
        self.ticking.replace(Some(timer));
    }

    fn stop_ticking(&self) {
        if let Some(timer) = self.ticking.take() {
            timer.remove();
        }
    }
}

impl Drop for Detail {
    fn drop(&mut self) {
        self.stop_ticking();
    }
}

/// Has the button that shows a secret say what it does next: hide it, once it is shown.
fn show_revealing(button: &gtk::Button, revealed: bool) {
    button.set_icon_name(if revealed {
        "view-conceal-symbolic"
    } else {
        "view-reveal-symbolic"
    });
    button.set_tooltip_text(Some(if revealed { "Hide" } else { "Show" }));
}

/// Shows a secret in its row, or hides it again behind dots when `secret` is `None`.
///
/// With `in_color`, its digits and its punctuation are told from its letters by color, which
/// takes markup. The row otherwise reads nothing as markup, so the switch is made while the
/// row holds only text that reads the same either way.
fn show_secret(row: &adw::ActionRow, title: &str, secret: Option<&str>, in_color: bool) {
    match secret.filter(|_| in_color) {
        Some(secret) => {
            row.set_title(&glib::markup_escape_text(title));
            row.set_use_markup(true);
            row.set_subtitle(&ui::secret_markup(secret));
        }
        None => {
            row.set_subtitle(DOTS);
            row.set_use_markup(false);
            row.set_title(title);
            if let Some(secret) = secret {
                row.set_subtitle(secret);
            }
        }
    }
}

/// Whether a field's revealed value is shown with its kinds of character in different
/// colors: a secret of one line, where one character taken for another matters. A key of
/// many lines, or text someone wrote, would only be harder to read.
fn tells_characters_apart(field: &DetailField) -> bool {
    field.concealed
        && !matches!(
            field.role,
            FieldRole::SshPrivateKey | FieldRole::SendText | FieldRole::SendLink
        )
}

/// A row that shows a value under what it is called, as read-only details are shown.
fn property_row(title: &str, value: &str) -> adw::ActionRow {
    let row = ui::plain_row(title, value);
    row.set_subtitle_selectable(true);
    row.add_css_class("property");
    row
}

/// What a field shows before anything is revealed, said the way its kind of value is.
fn shown_value(field: &DetailField) -> String {
    let Some(value) = field.value.as_deref() else {
        return DOTS.to_owned();
    };
    match field.kind {
        ValueKind::Text => value.to_owned(),
        ValueKind::YesOrNo => words::yes_or_no(value).to_owned(),
        ValueKind::Moment => words::moment_label(value),
        ValueKind::Count => value.to_owned(),
        ValueKind::Month => words::month_label(value),
        ValueKind::StandsFor => words::linked_label(value),
    }
}

/// When the item was created and last changed, as far as the core knows.
fn dates(detail: &nw_core::Detail) -> Option<String> {
    let said = |what: &str, when: Option<u64>| {
        when.map(|when| format!("{what} {}", words::moment_label(&when.to_string())))
    };
    let dates: Vec<String> = [
        said("Created", detail.created),
        said("Changed", detail.revised),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!dates.is_empty()).then(|| dates.join(" · "))
}
