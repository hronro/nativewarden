//! The unlocked vault: the places in a sidebar, the items of the chosen place in a list, and
//! the selected item beside it.
//!
//! Which places there are, what is in the list and in what order, which item is selected, and
//! which commands apply are all the core's to say. The three panes follow GNOME's guidelines
//! for navigation: side by side in a wide window, one at a time in a narrow one.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use gtk::{gio, glib, pango};
use nw_core::{
    Command, Commands, Emptiness, PlaceSection, Row, SendKind, StatusLine, View, item_kinds,
};

use crate::{
    chrome::Chrome, detail::Detail, editor::Editor, icons, shell::Shell, ui::weakly, words,
};

/// The vault screen.
pub struct VaultPage {
    /// The screen's top widget: the sidebar, and beside it the list with the selected item.
    pub root: adw::NavigationSplitView,
    shell: Rc<Shell>,
    /// The list with the selected item beside it.
    inner: adw::NavigationSplitView,

    places: gtk::ListBox,
    /// The section of each place in the sidebar, by its row, for the headings between them.
    sections: Rc<RefCell<Vec<PlaceSection>>>,
    places_shown: Cell<Option<u64>>,

    list_page: adw::NavigationPage,
    search: gtk::SearchEntry,
    /// The search the field last sent to the core, or last took from it, to tell the core's
    /// own changes from what is being typed.
    searched: RefCell<String>,
    store: gio::ListStore,
    selection: gtk::SingleSelection,
    list: gtk::ListView,
    /// Shows the list, or what to say when it is empty.
    listing: gtk::Stack,
    nothing: adw::StatusPage,
    /// The sidebar and the list with their bars, between which the status line moves.
    sidebar: adw::ToolbarView,
    list_view: adw::ToolbarView,
    /// The status line: what the core is doing, a problem, or when the vault was last synced.
    status: gtk::Box,
    status_text: gtk::Label,
    status_busy: gtk::Spinner,
    /// Whether the status line is under the list, where it goes while the sidebar is folded
    /// away, and not under the sidebar.
    status_under_list: Cell<bool>,
    /// The revision of the items that the list shows.
    items_shown: Cell<Option<u64>>,
    /// The revisions of the website icons and of the settings that the icons shown are for.
    icons_shown: Cell<Option<(u64, u64)>>,

    item_page: adw::NavigationPage,
    item_bar: adw::HeaderBar,
    /// Shows the selected item, its editor, or that nothing is selected.
    pane: gtk::Stack,
    /// The selected item.
    pub detail: Rc<Detail>,
    /// The editor for the item being changed or created.
    pub editor: Rc<Editor>,
    edit: gtk::Button,
    favorite: gtk::Button,
    more: gtk::MenuButton,
    cancel: gtk::Button,
    save: gtk::Button,
    /// The commands the "more" menu was last built for.
    offered: Cell<Option<Commands>>,

    /// Set while the screen writes to its own controls, so that their signals are not taken
    /// for the person's choices.
    updating: Cell<bool>,
}

impl VaultPage {
    /// Builds the screen. `menu` is the window's menu button, for the sidebar's header bar.
    pub fn new(
        shell: &Rc<Shell>,
        chrome: Chrome,
        menu: &gtk::MenuButton,
        toasts: &adw::ToastOverlay,
    ) -> Rc<Self> {
        // The sidebar.
        let places = gtk::ListBox::new();
        places.add_css_class("navigation-sidebar");
        places.set_selection_mode(gtk::SelectionMode::Single);
        places.set_widget_name("vault.places");
        let sections: Rc<RefCell<Vec<PlaceSection>>> = Rc::default();
        places.set_header_func({
            let sections = sections.clone();
            move |row, before| {
                row.set_header(section_header(&sections.borrow(), row, before).as_ref())
            }
        });
        let sidebar_bar = chrome.header_bar();
        // Under the window manager's title bar the app's name is already there.
        sidebar_bar.set_show_title(chrome == Chrome::HeaderBar);
        sidebar_bar.pack_end(menu);
        let sidebar = adw::ToolbarView::new();
        sidebar.add_top_bar(&sidebar_bar);
        sidebar.set_content(Some(
            &gtk::ScrolledWindow::builder()
                .hscrollbar_policy(gtk::PolicyType::Never)
                .child(&places)
                .build(),
        ));
        let sidebar_page = adw::NavigationPage::builder()
            .title("NativeWarden")
            .child(&sidebar)
            .build();

        // The list.
        let store = gio::ListStore::new::<glib::BoxedAnyObject>();
        let selection = gtk::SingleSelection::new(Some(store.clone()));
        selection.set_autoselect(false);
        selection.set_can_unselect(true);
        let list = gtk::ListView::new(Some(selection.clone()), Some(row_factory(shell)));
        list.add_css_class("navigation-sidebar");
        list.set_widget_name("vault.items");
        let nothing = adw::StatusPage::new();
        nothing.add_css_class("compact");
        nothing.set_widget_name("vault.nothing");
        let listing = gtk::Stack::new();
        listing.add_named(
            &gtk::ScrolledWindow::builder()
                .hscrollbar_policy(gtk::PolicyType::Never)
                .child(&list)
                .build(),
            Some("items"),
        );
        listing.add_named(&nothing, Some("nothing"));

        let search = gtk::SearchEntry::builder()
            .placeholder_text("Search")
            .margin_start(8)
            .margin_end(8)
            .margin_bottom(6)
            .build();
        search.set_widget_name("vault.search");

        let new_item = gtk::MenuButton::builder()
            .icon_name("list-add-symbolic")
            .tooltip_text("New Item")
            .menu_model(&new_item_menu())
            .build();
        new_item.set_widget_name("vault.new");
        let list_bar = chrome.header_bar();
        list_bar.pack_start(&new_item);

        let status_busy = gtk::Spinner::new();
        let status_text = gtk::Label::builder()
            .ellipsize(pango::EllipsizeMode::End)
            .xalign(0.0)
            .hexpand(true)
            .build();
        status_text.add_css_class("caption");
        status_text.add_css_class("dim-label");
        status_text.set_widget_name("vault.status");
        let status = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        status.set_margin_start(12);
        status.set_margin_end(12);
        status.set_margin_top(6);
        status.set_margin_bottom(6);
        status.append(&status_busy);
        status.append(&status_text);

        let list_view = adw::ToolbarView::new();
        list_view.add_top_bar(&list_bar);
        list_view.add_top_bar(&search);
        list_view.set_content(Some(&listing));
        // The status line says how the whole vault is, not the list that is shown, so its
        // place is under the sidebar; see `place_status` for when that is out of sight.
        sidebar.add_bottom_bar(&status);
        let list_page = adw::NavigationPage::builder()
            .title("All Items")
            .child(&list_view)
            .build();

        // The selected item.
        let detail = Detail::new(shell, toasts);
        let editor = Editor::new(shell);
        let nothing_selected = adw::StatusPage::builder()
            .icon_name("dialog-password-symbolic")
            .title("No Item Selected")
            .description("Choose an item from the list to see it here.")
            .build();
        let pane = gtk::Stack::new();
        pane.add_named(&nothing_selected, Some("nothing"));
        pane.add_named(&detail.root, Some("detail"));
        pane.add_named(&editor.root, Some("editor"));

        let edit = gtk::Button::builder()
            .icon_name("document-edit-symbolic")
            .tooltip_text("Edit")
            .action_name("win.edit")
            .build();
        edit.set_widget_name("item.edit");
        let favorite = gtk::Button::builder()
            .icon_name("non-starred-symbolic")
            .action_name("win.favorite")
            .build();
        favorite.set_widget_name("item.favorite");
        let more = gtk::MenuButton::builder()
            .icon_name("view-more-symbolic")
            .tooltip_text("More Actions")
            .build();
        more.set_widget_name("item.more");
        let cancel = gtk::Button::builder()
            .label("Cancel")
            .action_name("win.cancel-edit")
            .build();
        cancel.set_widget_name("editor.cancel");
        let save = gtk::Button::builder()
            .label("Save")
            .action_name("win.save")
            .build();
        save.add_css_class("suggested-action");
        save.set_widget_name("editor.save");
        let item_bar = chrome.header_bar();
        item_bar.pack_start(&cancel);
        item_bar.pack_end(&save);
        item_bar.pack_end(&more);
        item_bar.pack_end(&favorite);
        item_bar.pack_end(&edit);
        let item_view = adw::ToolbarView::new();
        item_view.add_top_bar(&item_bar);
        item_view.set_content(Some(&pane));
        let item_page = adw::NavigationPage::builder()
            .title("NativeWarden")
            .child(&item_view)
            .build();

        let inner = adw::NavigationSplitView::new();
        inner.set_widget_name("vault.itemPanes");
        inner.set_sidebar(Some(&list_page));
        inner.set_content(Some(&item_page));
        inner.set_min_sidebar_width(260.0);
        inner.set_max_sidebar_width(380.0);
        inner.set_sidebar_width_fraction(0.38);
        let inner_page = adw::NavigationPage::builder()
            .title("Vault")
            .child(&inner)
            .build();

        let root = adw::NavigationSplitView::new();
        root.set_widget_name("vault.panes");
        root.set_sidebar(Some(&sidebar_page));
        root.set_content(Some(&inner_page));
        root.set_min_sidebar_width(200.0);
        root.set_max_sidebar_width(260.0);
        root.set_sidebar_width_fraction(0.2);

        let page = Rc::new(Self {
            root,
            shell: shell.clone(),
            inner,
            places,
            sections,
            places_shown: Cell::new(None),
            list_page,
            search,
            searched: RefCell::default(),
            store,
            selection,
            list,
            listing,
            nothing,
            sidebar,
            list_view,
            status,
            status_text,
            status_busy,
            status_under_list: Cell::new(false),
            items_shown: Cell::new(None),
            icons_shown: Cell::new(None),
            item_page,
            item_bar,
            pane,
            detail,
            editor,
            edit,
            favorite,
            more,
            cancel,
            save,
            offered: Cell::new(None),
            updating: Cell::new(false),
        });
        page.connect();
        page
    }

    fn connect(self: &Rc<Self>) {
        self.places
            .connect_row_selected(weakly!(self => move |me, _, row| {
                if let (false, Some(row)) = (me.updating.get(), row) {
                    me.shell.app().choose_place(row.index() as usize);
                }
            }));
        self.root
            .connect_collapsed_notify(weakly!(self => move |me, _| me.place_status()));
        // "Today" turns into "yesterday" with nothing else happening, so the line is said
        // again now and then for as long as the page is there.
        let later = Rc::downgrade(self);
        glib::timeout_add_seconds_local(60, move || match later.upgrade() {
            Some(me) => {
                me.show_status(&me.shell.view());
                glib::ControlFlow::Continue
            }
            None => glib::ControlFlow::Break,
        });
        // In a narrow window, choosing a place also moves on to its list, even when it is
        // the place already chosen.
        self.places
            .connect_row_activated(weakly!(self => move |me, _, _| me.root.set_show_content(true)));
        self.search
            .connect_search_changed(weakly!(self => move |me, entry| {
                if !me.updating.get() {
                    let text = entry.text();
                    me.searched.replace(text.to_string());
                    me.shell.app().set_search(&text);
                }
            }));
        self.selection
            .connect_selected_notify(weakly!(self => move |me, _| me.chosen()));
        // Going back from an item, in a narrow window, lets go of it, as Escape does in a
        // wide one. An editor asks before it closes.
        self.inner
            .connect_show_content_notify(weakly!(self => move |me, inner| {
                if me.updating.get() || inner.shows_content() {
                    return;
                }
                let view = me.shell.view();
                if view.editing.is_some() {
                    me.shell.app().cancel_edit();
                    // The editor stays until the core has closed it.
                    me.show_item_pane(&view);
                } else if view.detail.is_some() {
                    me.shell.app().select(None);
                }
            }));
    }

    /// Tells the core which item the person chose in the list.
    fn chosen(&self) {
        if self.updating.get() {
            return;
        }
        let chosen = self
            .selection
            .selected_item()
            .and_downcast::<glib::BoxedAnyObject>()
            .map(|item| item.borrow::<Row>().id.clone());
        self.shell.app().select(chosen.as_deref());
        // The core does not take a selection while an editor is open, and then says nothing,
        // so the list goes back to what the core has selected.
        let selected = self.shell.app().view();
        if selected.detail.as_ref().map(|detail| &detail.id) != chosen.as_ref() {
            self.select_in_list(&selected);
        }
    }

    /// Adds the points at which a narrowing window goes from three panes to two, and to one.
    pub fn adapt(&self, bin: &adw::BreakpointBin) {
        let narrower_than = |width: f64| {
            adw::Breakpoint::new(adw::BreakpointCondition::new_length(
                adw::BreakpointConditionLengthType::MaxWidth,
                width,
                adw::LengthUnit::Sp,
            ))
        };
        let two_panes = narrower_than(860.0);
        two_panes.add_setter(&self.root, "collapsed", Some(&true.to_value()));
        bin.add_breakpoint(two_panes);
        let one_pane = narrower_than(560.0);
        one_pane.add_setter(&self.root, "collapsed", Some(&true.to_value()));
        one_pane.add_setter(&self.inner, "collapsed", Some(&true.to_value()));
        bin.add_breakpoint(one_pane);
    }

    /// Puts the cursor in the search field.
    pub fn find(&self) {
        self.root.set_show_content(true);
        self.search.grab_focus();
    }

    /// Shows the vault as the core has it.
    pub fn render(&self, view: &View) {
        // The editor is drawn first: what its pane is called comes from the draft.
        self.detail.render(view);
        self.editor.render(view);
        self.updating.set(true);
        self.show_places(view);
        self.show_list(view);
        self.show_status(view);
        self.show_item_pane(view);
        self.updating.set(false);
    }

    fn show_places(&self, view: &View) {
        if self.places_shown.get() != Some(view.places_revision) {
            self.places_shown.set(Some(view.places_revision));
            *self.sections.borrow_mut() = view
                .places
                .iter()
                .map(|place| place.scope.section())
                .collect();
            self.places.remove_all();
            for place in view.places.iter() {
                self.places.append(&place_row(
                    icons::scope_icon(&place.scope),
                    &words::place_label(place),
                    place.count,
                ));
            }
        }
        let chosen = view
            .place
            .and_then(|place| self.places.row_at_index(place as i32));
        if self.places.selected_row() != chosen {
            self.places.select_row(chosen.as_ref());
        }
        self.places
            .set_sensitive(view.can.has(Command::ChoosePlace));
        let title = view
            .place
            .and_then(|place| view.places.get(place))
            .map_or_else(|| words::scope_label(&view.scope), words::place_label);
        self.list_page.set_title(&title);
    }

    fn show_list(&self, view: &View) {
        let icons = (view.icons_revision, view.settings_revision);
        let icons_were = self.icons_shown.replace(Some(icons));
        // Whether icons are shown at all is a setting, so a change of settings starts over.
        let settings_changed = icons_were.is_some_and(|(_, settings)| settings != icons.1);
        if settings_changed {
            self.shell.favicons.forget();
        }
        // The websites whose icon the core has fetched since it was last asked. Asking again
        // is what takes them in, so it is done before any row is drawn.
        let arrived = if icons_were.is_some_and(|(revision, _)| revision != icons.0) {
            self.shell.favicons.arrived(self.shell.app())
        } else {
            Vec::new()
        };
        if self.items_shown.get() != Some(view.items_revision) || settings_changed {
            self.items_shown.set(Some(view.items_revision));
            let rows: Vec<glib::BoxedAnyObject> = view
                .items
                .iter()
                .cloned()
                .map(glib::BoxedAnyObject::new)
                .collect();
            self.store.splice(0, self.store.n_items(), &rows);
            self.detail.show_icon();
        } else if !arrived.is_empty() {
            // Icons arrive one at a time while the list is being read. Only the rows of
            // the websites whose icon arrived are drawn again, each in its place, so the
            // list stays where it was scrolled to. A row is only drawn again for an entry
            // that is not the one it showed, so each gets a new one of the same item.
            for (position, row) in view.items.iter().enumerate() {
                if row.icon.as_ref().is_some_and(|host| arrived.contains(host)) {
                    let again = glib::BoxedAnyObject::new(row.clone());
                    self.store.splice(position as u32, 1, &[again]);
                }
            }
            self.detail.show_icon();
        }
        self.select_in_list(view);
        // The core takes no selection while an editor is open.
        self.list.set_sensitive(view.editing.is_none());

        // The field takes the core's search only when it is not what the field last sent:
        // the core emptied it, as when the vault locks. Typing over a search empties the
        // field for a moment before the new text is in, and the view that reports the empty
        // search arrives while the person is still typing; it must not write over that.
        if *self.searched.borrow() != view.search {
            self.searched.replace(view.search.clone());
            if self.search.text() != view.search {
                self.search.set_text(&view.search);
            }
        }
        match view.empty {
            None => self.listing.set_visible_child_name("items"),
            Some(emptiness) => {
                let (title, description) = match emptiness {
                    Emptiness::NothingThere => (words::empty_label(&view.scope), None),
                    Emptiness::NothingFound => {
                        ("No Results".to_owned(), Some("Try a different search."))
                    }
                };
                self.nothing.set_title(&title);
                self.nothing.set_description(description);
                self.listing.set_visible_child_name("nothing");
            }
        }
    }

    /// Selects in the list the item the core has selected, or none.
    fn select_in_list(&self, view: &View) {
        let was_updating = self.updating.replace(true);
        let position = view
            .detail
            .as_ref()
            .and_then(|detail| view.items.iter().position(|row| row.id == detail.id))
            .map_or(gtk::INVALID_LIST_POSITION, |position| position as u32);
        if self.selection.selected() != position {
            self.selection.set_selected(position);
        }
        self.updating.set(was_updating);
    }

    /// Puts the status line under the sidebar, or under the list while a narrow window has
    /// the sidebar folded away behind it: what is being done, and what went wrong, is said
    /// where the person is looking.
    fn place_status(&self) {
        let under_list = self.root.is_collapsed();
        if self.status_under_list.replace(under_list) == under_list {
            return;
        }
        let (from, to) = if under_list {
            (&self.sidebar, &self.list_view)
        } else {
            (&self.list_view, &self.sidebar)
        };
        from.remove(&self.status);
        to.add_bottom_bar(&self.status);
    }

    fn show_status(&self, view: &View) {
        // The line as it is shown, and in full for its tooltip.
        let said = |text: String| (text.clone(), text);
        let text = match view.status {
            StatusLine::Nothing => None,
            StatusLine::Busy => words::activity_label(view.activity)
                .map(str::to_owned)
                .map(said),
            StatusLine::Problem => view
                .problem
                .as_ref()
                .map(|problem| (words::problem_line(problem), words::problem_text(problem))),
            StatusLine::Synced => view.last_sync.map(words::synced_labels),
        };
        let (text, whole) = text.unzip();
        let busy = view.status == StatusLine::Busy;
        self.status_busy.set_visible(busy);
        self.status_busy.set_spinning(busy);
        if view.status == StatusLine::Problem {
            self.status_text.add_css_class("error");
            self.status_text.remove_css_class("dim-label");
        } else {
            self.status_text.remove_css_class("error");
            self.status_text.add_css_class("dim-label");
        }
        self.status_text
            .set_label(text.as_deref().unwrap_or_default());
        // The whole of a long problem is in its tooltip, and the date of a sync.
        self.status_text.set_tooltip_text(whole.as_deref());
        self.status.set_visible(text.is_some());
    }

    /// Shows the selected item, its editor, or that there is neither, with the buttons that
    /// go with each.
    fn show_item_pane(&self, view: &View) {
        let was_updating = self.updating.replace(true);
        let editing = view.editing.is_some();
        let detail = view.detail.as_deref();
        let pane = match (editing, detail) {
            (true, _) => "editor",
            (false, Some(_)) => "detail",
            (false, None) => "nothing",
        };
        if self.pane.visible_child_name().as_deref() != Some(pane) {
            self.pane.set_visible_child_name(pane);
        }
        self.inner.set_show_content(editing || detail.is_some());

        let title = match (editing, detail) {
            (true, _) => self.editor.title(),
            (false, Some(detail)) => detail.name.clone(),
            (false, None) => "NativeWarden".to_owned(),
        };
        self.item_page.set_title(&title);
        // With nothing selected there is nothing to name above the pane.
        self.item_bar.set_show_title(editing || detail.is_some());

        self.cancel.set_visible(editing);
        self.save.set_visible(editing);
        self.edit
            .set_visible(!editing && view.offers.has(Command::Edit));
        self.favorite
            .set_visible(!editing && view.offers.has(Command::ToggleFavorite));
        let is_favorite = detail.is_some_and(|detail| detail.favorite);
        self.favorite.set_icon_name(if is_favorite {
            "starred-symbolic"
        } else {
            "non-starred-symbolic"
        });
        self.favorite.set_tooltip_text(Some(if is_favorite {
            "Remove from Favorites"
        } else {
            "Add to Favorites"
        }));

        if self.offered.get() != Some(view.offers) {
            self.offered.set(Some(view.offers));
            self.more.set_menu_model(Some(&more_menu(view.offers)));
        }
        self.more
            .set_visible(!editing && detail.is_some() && has_more(view.offers));
        self.updating.set(was_updating);
    }
}

/// The heading above the first place of a section, or a line where a section has none.
fn section_header(
    sections: &[PlaceSection],
    row: &gtk::ListBoxRow,
    before: Option<&gtk::ListBoxRow>,
) -> Option<gtk::Widget> {
    let section = |row: &gtk::ListBoxRow| sections.get(row.index() as usize).copied();
    let here = section(row)?;
    let before = before.and_then(section)?;
    if here == before {
        return None;
    }
    match words::section_heading(here) {
        Some(heading) => {
            let label = gtk::Label::builder()
                .label(heading)
                .xalign(0.0)
                .margin_top(12)
                .margin_bottom(4)
                .margin_start(12)
                .build();
            label.add_css_class("caption-heading");
            label.add_css_class("dim-label");
            Some(label.upcast())
        }
        None => Some(
            gtk::Separator::builder()
                .margin_top(6)
                .margin_bottom(6)
                .build()
                .upcast(),
        ),
    }
}

/// A row of the sidebar: a place's symbol, its name, and how many items it holds.
fn place_row(icon: &str, name: &str, count: usize) -> gtk::ListBoxRow {
    let label = gtk::Label::builder()
        .label(name)
        .xalign(0.0)
        .hexpand(true)
        .ellipsize(pango::EllipsizeMode::End)
        .build();
    let counted = gtk::Label::new(Some(&count.to_string()));
    counted.add_css_class("dim-label");
    counted.add_css_class("numeric");
    counted.set_visible(count > 0);
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    content.append(&gtk::Image::from_icon_name(icon));
    content.append(&label);
    content.append(&counted);
    let row = gtk::ListBoxRow::builder().child(&content).build();
    row.set_tooltip_text(Some(name));
    row
}

/// Makes the rows of the item list: an icon, a name with a line under it, and a star for a
/// favorite.
fn row_factory(shell: &Rc<Shell>) -> gtk::SignalListItemFactory {
    let factory = gtk::SignalListItemFactory::new();
    factory.connect_setup(|_, item| {
        let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
            return;
        };
        let icon = icon_tile();
        let name = gtk::Label::builder()
            .xalign(0.0)
            .ellipsize(pango::EllipsizeMode::End)
            .build();
        let subtitle = gtk::Label::builder()
            .xalign(0.0)
            .ellipsize(pango::EllipsizeMode::End)
            .build();
        subtitle.add_css_class("caption");
        subtitle.add_css_class("dim-label");
        let texts = gtk::Box::new(gtk::Orientation::Vertical, 2);
        texts.set_valign(gtk::Align::Center);
        texts.set_hexpand(true);
        texts.append(&name);
        texts.append(&subtitle);
        let star = gtk::Image::from_icon_name("starred-symbolic");
        star.add_css_class("dim-label");
        let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        content.set_margin_top(4);
        content.set_margin_bottom(4);
        content.append(&icon);
        content.append(&texts);
        content.append(&star);
        item.set_child(Some(&content));
    });
    let shell = shell.clone();
    factory.connect_bind(move |_, item| {
        let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
            return;
        };
        let (Some(row), Some(content)) = (
            item.item().and_downcast::<glib::BoxedAnyObject>(),
            item.child(),
        ) else {
            return;
        };
        let row = row.borrow::<Row>();
        let icon = content.first_child().and_downcast::<adw::Bin>();
        let texts = icon.as_ref().and_then(|icon| icon.next_sibling());
        let name = texts
            .as_ref()
            .and_then(|texts| texts.first_child())
            .and_downcast::<gtk::Label>();
        let subtitle = name
            .as_ref()
            .and_then(|name| name.next_sibling())
            .and_downcast::<gtk::Label>();
        let star = content.last_child();
        let (Some(icon), Some(name), Some(subtitle), Some(star)) = (icon, name, subtitle, star)
        else {
            return;
        };
        show_icon(
            &icon,
            &shell,
            row.icon.as_deref(),
            icons::kind_icon(row.kind, row.send),
            32,
        );
        name.set_label(&row.name);
        subtitle.set_label(&row.subtitle);
        subtitle.set_visible(!row.subtitle.is_empty());
        star.set_visible(row.favorite);
    });
    factory
}

/// The square with rounded corners that an item's icon is shown in. Every item has the same
/// one, whether it shows a website's icon or the symbol for its kind; [`show_icon`] fills it.
pub fn icon_tile() -> adw::Bin {
    let tile = adw::Bin::new();
    tile.set_child(Some(&gtk::Image::new()));
    // What is in the square ends at its rounded corners, which a picture's own do not.
    tile.set_overflow(gtk::Overflow::Hidden);
    tile.add_css_class("item-icon");
    tile.set_halign(gtk::Align::Center);
    tile.set_valign(gtk::Align::Center);
    tile
}

/// Shows in `tile`, made `size` pixels square, the icon of the website at `host` if the core
/// has one, and `symbol` otherwise. A website's own icon fills the square; a symbol sits
/// smaller, in its middle.
pub fn show_icon(tile: &adw::Bin, shell: &Shell, host: Option<&str>, symbol: &str, size: i32) {
    let Some(image) = tile.child().and_downcast::<gtk::Image>() else {
        return;
    };
    tile.set_size_request(size, size);
    if size >= 48 {
        tile.add_css_class("large");
    }
    match host.and_then(|host| shell.favicons.of(shell.app(), host)) {
        Some(picture) => {
            image.set_paintable(Some(&picture));
            image.set_pixel_size(size);
        }
        None => {
            image.set_icon_name(Some(symbol));
            image.set_pixel_size(size / 2);
        }
    }
}

/// The word an action takes for a kind of item to create.
pub fn kind_word(kind: nw_core::ItemKind) -> &'static str {
    match kind {
        nw_core::ItemKind::Login => "login",
        nw_core::ItemKind::SecureNote => "note",
        nw_core::ItemKind::Card => "card",
        nw_core::ItemKind::Identity => "identity",
        nw_core::ItemKind::SshKey => "ssh-key",
        nw_core::ItemKind::Other => "other",
    }
}

/// The menu of what can be created: every kind of item the core lists, and the Sends.
fn new_item_menu() -> gio::Menu {
    let items = gio::Menu::new();
    for kind in item_kinds() {
        items.append(
            Some(words::kind_label(*kind, None)),
            Some(&format!("win.new-item::{}", kind_word(*kind))),
        );
    }
    let sends = gio::Menu::new();
    sends.append(
        Some(words::kind_label(
            nw_core::ItemKind::Other,
            Some(SendKind::Text),
        )),
        Some("win.new-send::text"),
    );
    sends.append(
        Some(words::kind_label(
            nw_core::ItemKind::Other,
            Some(SendKind::File),
        )),
        Some("win.new-send::file"),
    );
    let menu = gio::Menu::new();
    menu.append_section(None, &items);
    menu.append_section(None, &sends);
    menu
}

/// The commands of the "more" menu, in its three sections, with what each is called and the
/// action that does it.
const MORE: [&[(Command, &str, &str)]; 3] = [
    &[
        (Command::CopyUsername, "Copy Username", "win.copy-username"),
        (Command::CopyPassword, "Copy Password", "win.copy-password"),
        (Command::CopyCode, "Copy Verification Code", "win.copy-code"),
        (Command::CopySendLink, "Copy Link", "win.copy-send-link"),
    ],
    &[
        (
            Command::TypeIntoApp,
            "Type into Another App",
            "win.type-into-app",
        ),
        (Command::AttachFile, "Attach File…", "win.attach"),
        (
            Command::SetUpSsh,
            "Set Up SSH for This Key…",
            "win.ssh-setup",
        ),
        (
            Command::RemoveSendPassword,
            "Remove Password",
            "win.remove-send-password",
        ),
    ],
    &[
        (Command::MoveToTrash, "Move to Trash", "win.trash"),
        (Command::Restore, "Restore", "win.restore"),
        (Command::Delete, "Delete Permanently…", "win.delete"),
    ],
];

/// Whether any command of the "more" menu applies to the selected item.
fn has_more(offers: Commands) -> bool {
    MORE.iter()
        .flat_map(|section| section.iter())
        .any(|(command, _, _)| offers.has(*command))
}

/// The "more" menu for the commands that apply to the selected item.
fn more_menu(offers: Commands) -> gio::Menu {
    let menu = gio::Menu::new();
    for section in MORE {
        let part = gio::Menu::new();
        for (command, label, action) in section {
            if offers.has(*command) {
                part.append(Some(label), Some(action));
            }
        }
        if part.n_items() > 0 {
            menu.append_section(None, &part);
        }
    }
    menu
}
