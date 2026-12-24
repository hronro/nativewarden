//! The app's icon in the system tray, by which it stays within reach with no window open.
//!
//! Linux desktops share one protocol for tray icons, the status notifier item: the app puts an
//! object on the session bus that says what its icon is and offers a menu, and tells the tray's
//! watcher about it. KDE Plasma and most panels show such icons; GNOME shows them only with an
//! extension. Whether there is a tray at all is therefore something the app has to find out,
//! and it must not hide in one that is not there.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::{Rc, Weak},
};

use gtk::{gio, glib, prelude::*};

use crate::APP_ID;

const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
const ITEM: &str = "org.kde.StatusNotifierItem";
const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU: &str = "com.canonical.dbusmenu";
const MENU_PATH: &str = "/MenuBar";

/// What the two objects offer, as the bus wants it described.
const INTERFACES: &str = r#"<node>
  <interface name="org.kde.StatusNotifierItem">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconThemePath" type="s" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <method name="Activate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="SecondaryActivate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="ContextMenu">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Scroll">
      <arg name="delta" type="i" direction="in"/>
      <arg name="orientation" type="s" direction="in"/>
    </method>
    <signal name="NewStatus">
      <arg name="status" type="s"/>
    </signal>
  </interface>
  <interface name="com.canonical.dbusmenu">
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <method name="GetLayout">
      <arg name="parentId" type="i" direction="in"/>
      <arg name="recursionDepth" type="i" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="revision" type="u" direction="out"/>
      <arg name="layout" type="(ia{sv}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="properties" type="a(ia{sv})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg name="id" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg name="id" type="i" direction="in"/>
      <arg name="eventId" type="s" direction="in"/>
      <arg name="data" type="v" direction="in"/>
      <arg name="timestamp" type="u" direction="in"/>
    </method>
    <method name="EventGroup">
      <arg name="events" type="a(isvu)" direction="in"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <method name="AboutToShow">
      <arg name="id" type="i" direction="in"/>
      <arg name="needUpdate" type="b" direction="out"/>
    </method>
    <method name="AboutToShowGroup">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="updatesNeeded" type="ai" direction="out"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <signal name="LayoutUpdated">
      <arg name="revision" type="u"/>
      <arg name="parent" type="i"/>
    </signal>
  </interface>
</node>"#;

/// What the person asks for from the tray.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    /// Show the app's window.
    Open,
    /// Lock the vault.
    Lock,
    /// Quit the app.
    Quit,
}

/// The entries of the icon's menu, by the numbers the menu protocol knows them by. Zero is the
/// menu itself.
const OPEN: i32 = 1;
const LOCK: i32 = 2;
const DIVIDER: i32 = 3;
const QUIT: i32 = 4;
const ENTRIES: [i32; 4] = [OPEN, LOCK, DIVIDER, QUIT];

/// The app's tray icon. It is on the bus from the start and shown in the tray while
/// [`Tray::set_shown`] says so and a tray is there to show it.
pub struct Tray {
    bus: gio::DBusConnection,
    /// The bus name the icon goes by. Giving the name up is what takes the icon away.
    name: String,
    owned: RefCell<Option<gio::OwnerId>>,
    watching: RefCell<Option<gio::WatcherId>>,
    objects: RefCell<Vec<gio::RegistrationId>>,
    /// Whether a tray is there to show icons.
    has_tray: Cell<bool>,
    /// Whether the menu offers to lock the vault.
    can_lock: Cell<bool>,
    /// Counts the menu's changes, as the menu protocol asks.
    revision: Cell<u32>,
    act: Box<dyn Fn(TrayAction)>,
}

impl Tray {
    /// Puts the icon's objects on the session bus and starts watching for a tray. `act` is
    /// called with what the person asks for. Returns `None` where there is no session bus.
    pub fn new(act: impl Fn(TrayAction) + 'static) -> Option<Rc<Self>> {
        let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()?;
        let described = gio::DBusNodeInfo::for_xml(INTERFACES).ok()?;
        let item = described.lookup_interface(ITEM)?;
        let menu = described.lookup_interface(MENU)?;
        let tray = Rc::new_cyclic(|weak: &Weak<Self>| {
            let objects = [
                bus.register_object(ITEM_PATH, &item)
                    .method_call({
                        let weak = weak.clone();
                        move |_, _, _, _, method, _, invocation| {
                            // A click on the icon opens the window; the menu is the tray's
                            // to show, from the menu object.
                            if let (Some(tray), "Activate" | "SecondaryActivate") =
                                (weak.upgrade(), method)
                            {
                                (tray.act)(TrayAction::Open);
                            }
                            invocation.return_value(None);
                        }
                    })
                    .property({
                        let weak = weak.clone();
                        move |_, _, _, _, property| item_property(&weak, property)
                    })
                    .build(),
                bus.register_object(MENU_PATH, &menu)
                    .method_call({
                        let weak = weak.clone();
                        move |_, _, _, _, method, arguments, invocation| match weak.upgrade() {
                            Some(tray) => {
                                invocation.return_value(tray.menu_call(method, &arguments).as_ref())
                            }
                            None => invocation.return_value(None),
                        }
                    })
                    .property(|_, _, _, _, property| match property {
                        "Version" => 3u32.to_variant(),
                        "TextDirection" => "ltr".to_variant(),
                        "Status" => "normal".to_variant(),
                        _ => Vec::<String>::new().to_variant(),
                    })
                    .build(),
            ];
            Self {
                name: format!("{ITEM}-{}-1", std::process::id()),
                objects: RefCell::new(objects.into_iter().flatten().collect()),
                bus: bus.clone(),
                owned: RefCell::default(),
                watching: RefCell::default(),
                has_tray: Cell::new(false),
                can_lock: Cell::new(false),
                revision: Cell::new(1),
                act: Box::new(act),
            }
        });
        let watching = gio::bus_watch_name_on_connection(
            &tray.bus,
            WATCHER,
            gio::BusNameWatcherFlags::NONE,
            {
                let weak = Rc::downgrade(&tray);
                move |_, _, _| {
                    if let Some(tray) = weak.upgrade() {
                        tray.has_tray.set(true);
                        // A tray that starts after the app is told about the icon then.
                        tray.announce();
                    }
                }
            },
            {
                let weak = Rc::downgrade(&tray);
                move |_, _| {
                    if let Some(tray) = weak.upgrade() {
                        tray.has_tray.set(false);
                    }
                }
            },
        );
        tray.watching.replace(Some(watching));
        Some(tray)
    }

    /// Whether a tray is there to show the icon. Without one, an app with no window open
    /// would be out of reach.
    pub fn has_tray(&self) -> bool {
        self.has_tray.get()
    }

    /// Whether the icon is offered to the tray.
    pub fn is_shown(&self) -> bool {
        self.owned.borrow().is_some()
    }

    /// Offers the icon to the tray, or takes it away.
    pub fn set_shown(self: &Rc<Self>, shown: bool) {
        if shown == self.is_shown() {
            return;
        }
        if !shown {
            if let Some(owned) = self.owned.take() {
                gio::bus_unown_name(owned);
            }
            return;
        }
        let weak = Rc::downgrade(self);
        let owned = gio::bus_own_name_on_connection(
            &self.bus,
            &self.name,
            gio::BusNameOwnerFlags::NONE,
            move |_, _| {
                if let Some(tray) = weak.upgrade() {
                    tray.announce();
                }
            },
            |_, _| {},
        );
        self.owned.replace(Some(owned));
    }

    /// Says whether the menu offers to lock the vault, which it does while there is one open.
    pub fn set_can_lock(&self, can_lock: bool) {
        if self.can_lock.replace(can_lock) == can_lock {
            return;
        }
        self.revision.set(self.revision.get() + 1);
        // A tray that never hears this still asks for the menu each time it opens it.
        let _ = self.bus.emit_signal(
            None,
            MENU_PATH,
            MENU,
            "LayoutUpdated",
            Some(&(self.revision.get(), 0i32).to_variant()),
        );
    }

    /// Tells the tray's watcher about the icon, if the icon is offered and a tray is there.
    fn announce(&self) {
        if !self.is_shown() || !self.has_tray.get() {
            return;
        }
        self.bus.call(
            Some(WATCHER),
            WATCHER_PATH,
            WATCHER,
            "RegisterStatusNotifierItem",
            Some(&(self.name.as_str(),).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::Cancellable::NONE,
            |_| {},
        );
    }

    /// Answers a call to the menu object, with the reply's values if it has any.
    fn menu_call(&self, method: &str, arguments: &glib::Variant) -> Option<glib::Variant> {
        match method {
            "GetLayout" => {
                let entries: Vec<glib::Variant> = ENTRIES
                    .into_iter()
                    .map(|entry| {
                        (entry, self.entry(entry), Vec::<glib::Variant>::new()).to_variant()
                    })
                    .collect();
                let menu = HashMap::from([("children-display".to_owned(), "submenu".to_variant())]);
                Some((self.revision.get(), (0i32, menu, entries)).to_variant())
            }
            "GetGroupProperties" => {
                let asked: Vec<i32> = arguments.child_value(0).get().unwrap_or_default();
                let entries: Vec<(i32, HashMap<String, glib::Variant>)> = ENTRIES
                    .into_iter()
                    .filter(|entry| asked.is_empty() || asked.contains(entry))
                    .map(|entry| (entry, self.entry(entry)))
                    .collect();
                Some((entries,).to_variant())
            }
            "GetProperty" => {
                let entry: i32 = arguments.child_value(0).get().unwrap_or_default();
                let name: String = arguments.child_value(1).get().unwrap_or_default();
                let value = self
                    .entry(entry)
                    .remove(&name)
                    .unwrap_or_else(|| "".to_variant());
                Some((value,).to_variant())
            }
            "Event" => {
                let entry: i32 = arguments.child_value(0).get().unwrap_or_default();
                let event: String = arguments.child_value(1).get().unwrap_or_default();
                if event == "clicked" {
                    self.chosen(entry);
                }
                None
            }
            "EventGroup" => {
                for event in arguments.child_value(0).iter() {
                    let entry: i32 = event.child_value(0).get().unwrap_or_default();
                    let kind: String = event.child_value(1).get().unwrap_or_default();
                    if kind == "clicked" {
                        self.chosen(entry);
                    }
                }
                Some((Vec::<i32>::new(),).to_variant())
            }
            "AboutToShow" => Some((false,).to_variant()),
            "AboutToShowGroup" => Some((Vec::<i32>::new(), Vec::<i32>::new()).to_variant()),
            _ => None,
        }
    }

    /// What the menu protocol is told about one entry.
    fn entry(&self, entry: i32) -> HashMap<String, glib::Variant> {
        let labeled = |label: &str| ("label".to_owned(), label.to_variant());
        match entry {
            OPEN => HashMap::from([labeled("Open NativeWarden")]),
            LOCK => HashMap::from([
                labeled("Lock Vault"),
                ("enabled".to_owned(), self.can_lock.get().to_variant()),
            ]),
            DIVIDER => HashMap::from([("type".to_owned(), "separator".to_variant())]),
            QUIT => HashMap::from([labeled("Quit")]),
            _ => HashMap::new(),
        }
    }

    fn chosen(&self, entry: i32) {
        match entry {
            OPEN => (self.act)(TrayAction::Open),
            LOCK if self.can_lock.get() => (self.act)(TrayAction::Lock),
            QUIT => (self.act)(TrayAction::Quit),
            _ => {}
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        if let Some(owned) = self.owned.take() {
            gio::bus_unown_name(owned);
        }
        if let Some(watching) = self.watching.take() {
            gio::bus_unwatch_name(watching);
        }
        for object in self.objects.take() {
            let _ = self.bus.unregister_object(object);
        }
    }
}

/// What the icon's object says of itself.
fn item_property(tray: &Weak<Tray>, property: &str) -> glib::Variant {
    match property {
        "Category" => "ApplicationStatus".to_variant(),
        "Id" => APP_ID.to_variant(),
        "Title" => "NativeWarden".to_variant(),
        "Status" => "Active".to_variant(),
        // The icon is the app's own, from the icon theme it is installed in.
        "IconName" => APP_ID.to_variant(),
        "IconThemePath" => icon_theme_path().to_variant(),
        "ToolTip" => (
            "",
            Vec::<(i32, i32, Vec<u8>)>::new(),
            "NativeWarden",
            if tray.upgrade().is_some_and(|tray| tray.can_lock.get()) {
                "Unlocked"
            } else {
                ""
            },
        )
            .to_variant(),
        "ItemIsMenu" => false.to_variant(),
        _ => glib::variant::ObjectPath::try_from(MENU_PATH.to_owned())
            .map(|path| path.to_variant())
            .unwrap_or_else(|_| "".to_variant()),
    }
}

/// Where a tray finds the icon when the app is run from the source tree and its icon is not
/// installed; empty for an installed app, whose icon is in the system's theme.
fn icon_theme_path() -> &'static str {
    if cfg!(debug_assertions) {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../icons/linux")
    } else {
        ""
    }
}
