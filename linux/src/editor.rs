//! The editor for an item or a Send.
//!
//! The draft being edited lives in the core, which says which control edits each field, how
//! the fields are grouped, where fields can be added or removed, and whether the draft can be
//! saved. The form here is built from that description and sends each change straight back.
//!
//! The core says when the draft changed by its own doing: a password was generated, a key was
//! read from a QR code, a field was added. If the fields are still the same ones, the form
//! takes the new values in place, so that the cursor stays where the person is typing; only a
//! draft with other fields is built anew. What the person types never rebuilds anything: the
//! core keeps a typed value as it was typed, so a control only ever differs from the draft
//! where the core wrote the value.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use adw::prelude::*;
use gtk::{gio, glib};
use nw_core::{App, Control, Draft, DraftField, DraftPart, Editing, FieldRole, Makes, View};

use crate::{
    generator::GeneratorOptions,
    scan::{self, Captured},
    shell::Shell,
    ui::{self, weakly},
    words,
};

/// The control that holds one field's value.
enum Holder {
    /// A line of text, plain or masked.
    Line(adw::EntryRow),
    /// Several lines of text.
    Lines(gtk::TextView),
    /// One of the choices the core allows, which are kept beside the row in the order listed.
    Choice(adw::ComboRow, Vec<String>),
    /// Yes or no.
    Switch(adw::SwitchRow),
    /// A value that is shown and not typed: a chosen file's name, or what the core derives.
    Shown(adw::ActionRow),
}

/// The controls of one field: its value, and for the fields that have them its own name,
/// whether it is hidden, and how its address is matched.
struct FieldControls {
    holder: Holder,
    label: Option<adw::EntryRow>,
    hides: Option<adw::SwitchRow>,
    matching: Option<gtk::DropDown>,
    /// What a generated password is made of, beside the button that generates one. It is
    /// kept for as long as the form is, as it follows the core by itself.
    _options: Option<Rc<GeneratorOptions>>,
}

/// The form as it was built, to be given new values or to be told apart from another.
struct Built {
    /// What decides which controls the form has. A draft with the same shape gets its values
    /// put into this form; any other gets a form of its own.
    shape: Vec<String>,
    name: adw::EntryRow,
    fields: Vec<FieldControls>,
    folder: Option<adw::ComboRow>,
    favorite: Option<adw::SwitchRow>,
    reprompt: Option<adw::SwitchRow>,
}

/// The pane that edits the core's draft.
pub struct Editor {
    /// The pane's top widget.
    pub root: gtk::Box,
    shell: Rc<Shell>,
    /// Says what kept the draft from being saved.
    problem: adw::Banner,
    content: gtk::Box,
    /// The draft revision the form shows.
    revision: Cell<Option<u64>>,
    /// What the pane is called while the form is open, such as "New Card".
    title: RefCell<String>,
    built: RefCell<Option<Built>>,
    /// Set while the form is given the core's values, so that its signals are not taken for
    /// the person's typing.
    updating: Rc<Cell<bool>>,
}

impl Editor {
    /// Builds the pane, empty until the core has a draft open.
    pub fn new(shell: &Rc<Shell>) -> Rc<Self> {
        let problem = adw::Banner::new("");
        // A problem may quote what a server said, which is text and not markup.
        problem.set_use_markup(false);
        problem.set_widget_name("editor.problem");
        let content = gtk::Box::new(gtk::Orientation::Vertical, 18);
        let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
        root.append(&problem);
        root.append(&ui::column(&content, 640));
        Rc::new(Self {
            root,
            shell: shell.clone(),
            problem,
            content,
            revision: Cell::new(None),
            title: RefCell::default(),
            built: RefCell::default(),
            updating: Rc::new(Cell::new(false)),
        })
    }

    /// What the pane is called while the form is open.
    pub fn title(&self) -> String {
        self.title.borrow().clone()
    }

    /// Shows the draft as the core has it.
    pub fn render(self: &Rc<Self>, view: &View) {
        if view.editing.is_none() {
            // A closed editor keeps nothing of the draft, which held the item's secrets.
            if self.revision.take().is_some() {
                self.clear();
            }
            self.problem.set_revealed(false);
            return;
        }
        let problem = view.problem.as_ref().map(words::problem_text);
        self.problem
            .set_title(problem.as_deref().unwrap_or_default());
        self.problem.set_revealed(problem.is_some());
        if self.revision.get() == Some(view.draft_revision) {
            return;
        }
        self.revision.set(Some(view.draft_revision));
        let Some(draft) = self.shell.app().draft() else {
            return self.clear();
        };
        let kind = words::kind_label(draft.kind, draft.send);
        self.title.replace(match view.editing {
            Some(Editing::Item) => format!("Edit {kind}"),
            _ => format!("New {kind}"),
        });
        let shape = shape_of(&draft);
        let same = self
            .built
            .borrow()
            .as_ref()
            .is_some_and(|built| built.shape == shape);
        if same {
            self.take_values(&draft);
        } else {
            self.clear();
            let built = self.build(&draft, shape);
            self.built.replace(Some(built));
        }
    }

    fn clear(&self) {
        self.built.take();
        while let Some(child) = self.content.first_child() {
            self.content.remove(&child);
        }
    }

    /// Puts the draft's values into the form that is there. A control that already says what
    /// the draft says is left alone, cursor and all.
    fn take_values(&self, draft: &Draft) {
        let built = self.built.borrow();
        let Some(built) = built.as_ref() else {
            return;
        };
        self.updating.set(true);
        set_line(&built.name, &draft.name);
        for (field, controls) in draft.fields.iter().zip(&built.fields) {
            match &controls.holder {
                Holder::Line(row) => set_line(row, &field.value),
                Holder::Lines(text) => {
                    let buffer = text.buffer();
                    let (start, end) = buffer.bounds();
                    if buffer.text(&start, &end, false) != field.value {
                        buffer.set_text(&field.value);
                    }
                }
                Holder::Choice(row, values) => {
                    if let Some(chosen) = values.iter().position(|value| *value == field.value) {
                        row.set_selected(chosen as u32);
                    }
                }
                Holder::Switch(row) => row.set_active(field.value == "true"),
                Holder::Shown(row) => row.set_subtitle(&shown_value(field)),
            }
            if let Some(label) = &controls.label {
                set_line(label, &field.label);
            }
            if let Some(hides) = &controls.hides {
                hides.set_active(field.concealed);
            }
            if let Some(matching) = &controls.matching
                && let Some(chosen) = words::URI_MATCHES
                    .iter()
                    .position(|matching| *matching == field.matching)
            {
                matching.set_selected(chosen as u32);
            }
        }
        if let Some(folder) = &built.folder {
            folder.set_selected(folder_position(draft) as u32);
        }
        if let Some(favorite) = &built.favorite {
            favorite.set_active(draft.favorite);
        }
        if let Some(reprompt) = &built.reprompt {
            reprompt.set_active(draft.reprompt);
        }
        self.updating.set(false);
    }

    fn build(self: &Rc<Self>, draft: &Draft, shape: Vec<String>) -> Built {
        let app = self.shell.app().clone();
        let name = adw::EntryRow::builder()
            .title("Name")
            .text(&draft.name)
            .build();
        name.set_widget_name("editor.name");
        name.connect_changed(self.sends(move |app, row: &adw::EntryRow| {
            app.set_draft_name(&row.text());
        }));
        let naming = adw::PreferencesGroup::new();
        naming.add(&name);
        self.content.append(&naming);

        let mut fields: Vec<Option<FieldControls>> = draft.fields.iter().map(|_| None).collect();
        for section in draft.groups() {
            let group = adw::PreferencesGroup::new();
            if let Some(title) = words::group_title(section.group) {
                group.set_title(title);
            }
            for index in &section.fields {
                if let Some(field) = draft.fields.get(*index) {
                    let (rows, controls) = self.field_rows(draft, *index, field);
                    for row in rows {
                        group.add(&row);
                    }
                    fields[*index] = Some(controls);
                }
            }
            for role in &section.adds {
                let role = *role;
                let add = adw::ActionRow::builder()
                    .title(words::add_label(role))
                    .activatable(true)
                    .build();
                add.set_widget_name(&format!("editor.add.{role:?}"));
                add.add_prefix(&gtk::Image::from_icon_name("list-add-symbolic"));
                add.connect_activated({
                    let app = app.clone();
                    move |_| app.add_draft_field(role)
                });
                group.add(&add);
            }
            self.content.append(&group);
        }

        let keeping = adw::PreferencesGroup::new();
        let folder = draft.has(DraftPart::Folder).then(|| {
            let mut names = vec!["No Folder"];
            names.extend(draft.folders.iter().map(String::as_str));
            let folder = adw::ComboRow::builder()
                .title("Folder")
                .model(&gtk::StringList::new(&names))
                .build();
            folder.set_widget_name("editor.folder");
            folder.set_selected(folder_position(draft) as u32);
            let folders = draft.folders.clone();
            folder.connect_selected_notify(self.sends(move |app, row: &adw::ComboRow| {
                let chosen = (row.selected() as usize)
                    .checked_sub(1)
                    .and_then(|position| folders.get(position));
                app.set_draft_folder(chosen.map(String::as_str));
            }));
            keeping.add(&folder);
            folder
        });
        let favorite = draft.has(DraftPart::Favorite).then(|| {
            let favorite = adw::SwitchRow::builder()
                .title("Favorite")
                .active(draft.favorite)
                .build();
            favorite.set_widget_name("editor.favorite");
            favorite.connect_active_notify(self.sends(|app, row: &adw::SwitchRow| {
                app.set_draft_favorite(row.is_active());
            }));
            keeping.add(&favorite);
            favorite
        });
        let reprompt = draft.has(DraftPart::Reprompt).then(|| {
            let reprompt = adw::SwitchRow::builder()
                .title("Ask for the Master Password Again")
                .subtitle("Before this item's secrets are shown, copied, filled, or changed.")
                .active(draft.reprompt)
                .build();
            reprompt.set_widget_name("editor.reprompt");
            reprompt.connect_active_notify(self.sends(|app, row: &adw::SwitchRow| {
                app.set_draft_reprompt(row.is_active());
            }));
            keeping.add(&reprompt);
            reprompt
        });
        self.content.append(&keeping);

        Built {
            shape,
            name,
            // Every field belongs to one of the core's groups.
            fields: fields.into_iter().flatten().collect(),
            folder,
            favorite,
            reprompt,
        }
    }

    /// A handler for a control's signal that sends what the person did to the core, and does
    /// nothing while the form itself is writing to the control.
    fn sends<W: 'static>(&self, send: impl Fn(&Arc<App>, &W) + 'static) -> impl Fn(&W) + 'static {
        let app = self.shell.app().clone();
        let updating = self.updating.clone();
        move |widget| {
            if !updating.get() {
                send(&app, widget);
            }
        }
    }

    /// The rows that edit one field: its value, and for the fields that have them its own
    /// name and whether it is hidden.
    fn field_rows(
        self: &Rc<Self>,
        draft: &Draft,
        index: usize,
        field: &DraftField,
    ) -> (Vec<gtk::Widget>, FieldControls) {
        let app = self.shell.app().clone();
        let mut rows: Vec<gtk::Widget> = Vec::new();
        let label = field.named().then(|| {
            let label = adw::EntryRow::builder()
                .title("Field Name")
                .text(&field.label)
                .build();
            label.set_widget_name(&format!("editor.field.{index}.name"));
            label.connect_changed(self.sends(move |app, row: &adw::EntryRow| {
                app.set_draft_label(index, &row.text());
            }));
            rows.push(label.clone().upcast());
            label
        });
        let title = words::editing_label(field.role);
        let mut matching = None;
        let mut options = None;
        let (value, holder): (gtk::Widget, Holder) = match field.control() {
            Control::Text => {
                let row = adw::EntryRow::builder()
                    .title(title)
                    .text(&field.value)
                    .build();
                row.set_editable(!field.fixed);
                row.connect_changed(self.sends(move |app, row: &adw::EntryRow| {
                    app.set_draft_value(index, &row.text());
                }));
                if field.chooses_matching() {
                    let picker = self.matching_picker(index, field);
                    row.add_suffix(&picker);
                    matching = Some(picker);
                }
                (row.clone().upcast(), Holder::Line(row))
            }
            Control::Secret => {
                let row = adw::PasswordEntryRow::builder()
                    .title(title)
                    .text(&field.value)
                    .build();
                row.connect_changed(self.sends(move |app, row: &adw::PasswordEntryRow| {
                    app.set_draft_value(index, &row.text());
                }));
                if field.makes() == Some(Makes::Password) {
                    let generate = ui::icon_button("view-refresh-symbolic", "Generate Password");
                    generate.set_widget_name(&format!("editor.field.{index}.generate"));
                    generate.connect_clicked({
                        let app = app.clone();
                        move |_| app.generate_draft_password()
                    });
                    row.add_suffix(&generate);
                    // What a generated password is made of is set right here, with the
                    // options the Password Generator has. Changing them changes the next
                    // password generated, not the one in the field.
                    let made_of = GeneratorOptions::new(&self.shell, "Generated Passwords");
                    made_of.group.set_size_request(340, -1);
                    made_of.group.set_margin_top(12);
                    made_of.group.set_margin_bottom(12);
                    made_of.group.set_margin_start(12);
                    made_of.group.set_margin_end(12);
                    let button = gtk::MenuButton::builder()
                        .icon_name("emblem-system-symbolic")
                        .tooltip_text("Password Options")
                        .valign(gtk::Align::Center)
                        .popover(&gtk::Popover::builder().child(&made_of.group).build())
                        .build();
                    button.add_css_class("flat");
                    button.update_property(&[gtk::accessible::Property::Label("Password Options")]);
                    button.set_widget_name(&format!("editor.field.{index}.options"));
                    row.add_suffix(&button);
                    options = Some(made_of);
                }
                if field.scans() {
                    row.add_suffix(&self.scan_button(index));
                }
                let row = row.upcast::<adw::EntryRow>();
                (row.clone().upcast(), Holder::Line(row))
            }
            Control::Lines | Control::SecretLines => {
                let secret = field.control() == Control::SecretLines;
                let (row, text) = self.lines_row(index, field, title, secret);
                (row.upcast(), Holder::Lines(text))
            }
            Control::Choice => {
                // The core takes the empty value for "none" unless the field requires a choice.
                let mut values: Vec<String> = Vec::new();
                let mut labels: Vec<String> = Vec::new();
                if !field.required {
                    values.push(String::new());
                    labels.push(words::no_choice_label(field.role).to_owned());
                }
                for choice in &field.choices {
                    values.push(choice.clone());
                    labels.push(words::choice_label(field.role, choice));
                }
                let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
                let row = adw::ComboRow::builder()
                    .title(title)
                    .model(&gtk::StringList::new(&labels))
                    .build();
                if let Some(chosen) = values.iter().position(|value| *value == field.value) {
                    row.set_selected(chosen as u32);
                }
                let sent = values.clone();
                row.connect_selected_notify(self.sends(move |app, row: &adw::ComboRow| {
                    if let Some(value) = sent.get(row.selected() as usize) {
                        app.set_draft_value(index, value);
                    }
                }));
                (row.clone().upcast(), Holder::Choice(row, values))
            }
            Control::YesOrNo => {
                let row = adw::SwitchRow::builder()
                    .title(title)
                    .active(field.value == "true")
                    .build();
                row.connect_active_notify(self.sends(move |app, row: &adw::SwitchRow| {
                    app.set_draft_value(index, if row.is_active() { "true" } else { "false" });
                }));
                (row.clone().upcast(), Holder::Switch(row))
            }
            Control::File => {
                let row = ui::plain_row(title, &shown_value(field));
                row.add_css_class("property");
                let choose = gtk::Button::builder()
                    .label("Choose…")
                    .valign(gtk::Align::Center)
                    .build();
                choose.set_widget_name(&format!("editor.field.{index}.choose"));
                choose.connect_clicked({
                    let app = app.clone();
                    let shown = row.clone();
                    move |button| {
                        let window = button.root().and_downcast::<gtk::Window>();
                        let app = app.clone();
                        let shown = shown.clone();
                        gtk::FileDialog::builder()
                            .title("Choose File")
                            .build()
                            .open(window.as_ref(), gio::Cancellable::NONE, move |chosen| {
                                let Some(path) = chosen.ok().and_then(|file| file.path()) else {
                                    return;
                                };
                                app.set_draft_value(index, &path.to_string_lossy());
                                if let Some(name) = path.file_name() {
                                    shown.set_subtitle(&name.to_string_lossy());
                                }
                            });
                    }
                });
                row.add_suffix(&choose);
                (row.clone().upcast(), Holder::Shown(row))
            }
            Control::Shown => {
                let row = ui::plain_row(title, &field.value);
                row.set_subtitle_selectable(true);
                row.add_css_class("property");
                row.add_css_class("exact");
                (row.clone().upcast(), Holder::Shown(row))
            }
        };
        value.set_widget_name(&format!("editor.field.{index}"));
        if draft.can_remove(index) {
            let remove = ui::icon_button("user-trash-symbolic", "Remove");
            remove.set_widget_name(&format!("editor.field.{index}.remove"));
            remove.connect_clicked({
                let app = app.clone();
                move |_| app.remove_draft_field(index)
            });
            add_suffix(&value, &remove);
        }
        rows.push(value);
        let hides = field.conceals().then(|| {
            let hide = adw::SwitchRow::builder()
                .title(if field.role == FieldRole::SendText {
                    "Hide Text by Default"
                } else {
                    "Hide Value"
                })
                .active(field.concealed)
                .build();
            hide.set_widget_name(&format!("editor.field.{index}.hide"));
            hide.connect_active_notify(self.sends(move |app, row: &adw::SwitchRow| {
                app.set_draft_concealed(index, row.is_active());
            }));
            rows.push(hide.clone().upcast());
            hide
        });
        (
            rows,
            FieldControls {
                holder,
                label,
                hides,
                matching,
                _options: options,
            },
        )
    }

    /// The picker for how a website's address is matched to a page.
    fn matching_picker(&self, index: usize, field: &DraftField) -> gtk::DropDown {
        let labels: Vec<&str> = words::URI_MATCHES
            .iter()
            .map(|matching| words::uri_match_label(*matching))
            .collect();
        let picker = gtk::DropDown::from_strings(&labels);
        picker.set_valign(gtk::Align::Center);
        picker.set_tooltip_text(Some("How this address is matched when filling logins"));
        picker.set_widget_name(&format!("editor.field.{index}.matching"));
        let chosen = words::URI_MATCHES
            .iter()
            .position(|matching| *matching == field.matching)
            .unwrap_or(0);
        picker.set_selected(chosen as u32);
        picker.connect_selected_notify(self.sends(move |app, picker: &gtk::DropDown| {
            if let Some(matching) = words::URI_MATCHES.get(picker.selected() as usize) {
                app.set_draft_matching(index, *matching);
            }
        }));
        picker
    }

    /// The button that reads an authenticator key from a QR code: from a screenshot the
    /// desktop takes of an area the person selects, or from a picture the person copied.
    fn scan_button(self: &Rc<Self>, index: usize) -> gtk::MenuButton {
        let ways = gio::Menu::new();
        ways.append(Some("Select the QR Code on Screen…"), Some("scan.screen"));
        ways.append(Some("Use the Copied Picture"), Some("scan.clipboard"));
        let button = gtk::MenuButton::builder()
            .icon_name("camera-photo-symbolic")
            .tooltip_text("Scan QR Code")
            .menu_model(&ways)
            .valign(gtk::Align::Center)
            .build();
        button.add_css_class("flat");
        button.set_widget_name(&format!("editor.field.{index}.scan"));
        let actions = gio::SimpleActionGroup::new();
        let screen = gio::SimpleAction::new("screen", None);
        screen.connect_activate(weakly!(self => move |me, _, _| me.scan_screen()));
        actions.add_action(&screen);
        let clipboard = gio::SimpleAction::new("clipboard", None);
        clipboard.connect_activate(weakly!(self => move |me, _, _| {
            let editor = Rc::downgrade(&me);
            scan::from_clipboard(move |captured| {
                if let Some(me) = editor.upgrade() {
                    me.scanned(captured, "No Picture on the Clipboard", NO_COPIED_PICTURE);
                }
            });
        }));
        actions.add_action(&clipboard);
        button.insert_action_group("scan", Some(&actions));
        button
    }

    /// Has the desktop take a screenshot for the core to read. The app's own window is out
    /// of sight meanwhile, as it is likely to be covering the code.
    fn scan_screen(self: &Rc<Self>) {
        let window = self.root.root().and_downcast::<gtk::Window>();
        if let Some(window) = &window {
            // A window that was minimized comes back where it was, but only X11 lets an app
            // bring its own window back. Elsewhere the window is taken off the screen.
            if WidgetExt::display(window).backend().is_x11() {
                window.minimize();
            } else {
                window.set_visible(false);
            }
        }
        let editor = Rc::downgrade(self);
        // The desktop is asked once it has had a moment to take the window away.
        glib::timeout_add_local_once(Duration::from_millis(200), move || {
            scan::from_screen(move |captured| {
                if let Some(window) = &window {
                    window.present();
                }
                if let Some(me) = editor.upgrade() {
                    me.scanned(captured, "No Screenshot", NO_SCREENSHOT);
                }
            });
        });
    }

    /// Hands the core what was captured, for it to find the code in. Calling it off is not
    /// answered at all, and a desktop that has no picture to give is the app's to explain:
    /// the core is told only of what the person selected.
    fn scanned(&self, captured: Captured, unavailable: &str, advice: &str) {
        let app = self.shell.app();
        match captured {
            Captured::Picture(picture) => app.scan_draft_totp(Some(picture)),
            Captured::Unreadable => app.scan_draft_totp(None),
            Captured::Cancelled => {}
            Captured::Unavailable => {
                let dialog = adw::AlertDialog::new(Some(unavailable), Some(advice));
                dialog.add_response("close", "OK");
                dialog.set_widget_name("editor.scan.unavailable");
                dialog.present(Some(&self.root));
            }
        }
    }

    /// A row for text of several lines. A secret one, such as a private key, stays out of
    /// sight until the person asks to see it.
    fn lines_row(
        self: &Rc<Self>,
        index: usize,
        field: &DraftField,
        title: &str,
        secret: bool,
    ) -> (adw::PreferencesRow, gtk::TextView) {
        let app = self.shell.app().clone();
        let label = gtk::Label::builder()
            .label(title)
            .xalign(0.0)
            .hexpand(true)
            .build();
        label.add_css_class("caption");
        label.add_css_class("dim-label");
        let header = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        header.append(&label);

        let text = gtk::TextView::builder()
            .wrap_mode(gtk::WrapMode::WordChar)
            .accepts_tab(false)
            .top_margin(6)
            .bottom_margin(6)
            .build();
        text.set_widget_name(&format!("editor.field.{index}.text"));
        text.buffer().set_text(&field.value);
        text.set_editable(!field.fixed);
        if secret {
            text.add_css_class("exact");
        }
        text.buffer()
            .connect_changed(self.sends(move |app, buffer: &gtk::TextBuffer| {
                let (start, end) = buffer.bounds();
                app.set_draft_value(index, &buffer.text(&start, &end, false));
            }));
        let scrolled = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .min_content_height(96)
            .max_content_height(240)
            .propagate_natural_height(true)
            .child(&text)
            .build();
        let content = gtk::Box::new(gtk::Orientation::Vertical, 6);
        content.set_margin_top(8);
        content.set_margin_bottom(8);
        content.set_margin_start(12);
        content.set_margin_end(12);
        content.append(&header);

        if secret {
            let revealer = gtk::Revealer::builder().child(&scrolled).build();
            let show = gtk::ToggleButton::builder()
                .label("Show")
                .valign(gtk::Align::Center)
                .build();
            show.set_widget_name(&format!("editor.field.{index}.show"));
            show.connect_toggled({
                let revealer = revealer.clone();
                move |button| {
                    revealer.set_reveal_child(button.is_active());
                    button.set_label(if button.is_active() { "Hide" } else { "Show" });
                }
            });
            header.append(&show);
            if field.makes() == Some(Makes::SshKey) {
                // A key the person already has is taken from the clipboard as it is.
                let paste = gtk::Button::builder()
                    .label("Paste")
                    .tooltip_text("Use the private key on the clipboard")
                    .valign(gtk::Align::Center)
                    .build();
                paste.set_widget_name(&format!("editor.field.{index}.paste"));
                paste.connect_clicked({
                    let app = app.clone();
                    move |button| {
                        let app = app.clone();
                        button
                            .clipboard()
                            .read_text_async(gio::Cancellable::NONE, move |copied| {
                                if let Ok(Some(key)) = copied {
                                    app.set_draft_value(index, &key);
                                }
                            });
                    }
                });
                header.append(&paste);
                let generate = gtk::Button::builder()
                    .label("Generate New Key")
                    .valign(gtk::Align::Center)
                    .build();
                generate.set_widget_name(&format!("editor.field.{index}.generate"));
                generate.connect_clicked({
                    let app = app.clone();
                    move |_| app.generate_draft_ssh_key()
                });
                header.append(&generate);
            }
            content.append(&revealer);
        } else {
            content.append(&scrolled);
        }
        let row = adw::PreferencesRow::builder()
            .title(title)
            .activatable(false)
            .child(&content)
            .build();
        (row, text)
    }
}

/// What to do on a desktop that took no screenshot for the app.
const NO_SCREENSHOT: &str = "This desktop did not take a screenshot for NativeWarden. Take a \
picture of the QR code with the desktop’s own screenshot tool, copy it, and choose “Use the \
Copied Picture”.";

/// What to do when there is no picture to take from the clipboard.
const NO_COPIED_PICTURE: &str =
    "Copy a picture of the QR code, such as a screenshot of it, and try again.";

/// Puts `text` into a row unless it is there already.
fn set_line(row: &adw::EntryRow, text: &str) {
    if row.text() != text {
        row.set_text(text);
    }
}

/// Where the draft's folder is in the folder picker, whose first entry is "no folder".
fn folder_position(draft: &Draft) -> usize {
    draft
        .folder
        .as_ref()
        .and_then(|folder| draft.folders.iter().position(|name| name == folder))
        .map_or(0, |position| position + 1)
}

/// What a field that is shown and not typed says: the name of a chosen file, or the value.
fn shown_value(field: &DraftField) -> String {
    if field.control() != Control::File {
        return field.value.clone();
    }
    std::path::Path::new(&field.value).file_name().map_or_else(
        || "No File Chosen".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// What decides which controls a draft's form has: everything but the values themselves.
fn shape_of(draft: &Draft) -> Vec<String> {
    let mut shape = vec![format!(
        "{:?} {:?} {:?} {} {} {}",
        draft.kind,
        draft.send,
        draft.folders,
        draft.has(DraftPart::Folder),
        draft.has(DraftPart::Favorite),
        draft.has(DraftPart::Reprompt)
    )];
    for (index, field) in draft.fields.iter().enumerate() {
        shape.push(format!(
            "{:?} {:?} {:?} {} {} {} {} {} {} {:?} {}",
            field.role,
            field.control(),
            field.choices,
            field.named(),
            field.conceals(),
            field.chooses_matching(),
            field.fixed,
            field.required,
            draft.can_remove(index),
            field.makes(),
            field.scans()
        ));
    }
    for group in draft.groups() {
        shape.push(format!(
            "{:?} {:?} {:?}",
            group.group, group.fields, group.adds
        ));
    }
    shape
}

/// Adds `widget` at the end of `row`, whichever kind of row it is.
fn add_suffix(row: &gtk::Widget, widget: &impl IsA<gtk::Widget>) {
    if let Some(row) = row.downcast_ref::<adw::EntryRow>() {
        row.add_suffix(widget);
    } else if let Some(row) = row.downcast_ref::<adw::ActionRow>() {
        row.add_suffix(widget);
    } else if let Some(header) = row
        .first_child()
        .and_then(|content| content.first_child())
        .and_downcast::<gtk::Box>()
    {
        // A row of lines keeps its buttons beside its title.
        header.append(widget);
    }
}
