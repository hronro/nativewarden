//! Noticing that the person stepped away: the computer goes to sleep, or the session is locked.
//!
//! Whether that locks the vault is the core's setting. Hearing about it is this desktop's
//! mechanism: the login manager announces both on the system bus. Nothing here waits for the
//! login manager, so an app on a system without one starts no slower.
//!
//! Sleep is announced and then happens, at once unless someone has asked the login manager
//! to wait. An app that only listens may hear of it after waking up, with the vault's keys
//! having been in memory all the while, and in the picture of memory that hibernating writes
//! to disk. So the app asks to be waited for, locks when it hears, and only then lets the
//! computer go.

use std::{cell::RefCell, os::fd::OwnedFd, rc::Rc, sync::Arc};

use gtk::{gio, glib, prelude::*};
use nw_core::App;

const LOGIN: &str = "org.freedesktop.login1";
const LOGIN_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";

/// The login manager's announcements this app listens for. They stop when this is dropped.
pub struct Away {
    heard: Rc<RefCell<Vec<gio::SignalSubscription>>>,
    /// What keeps the computer from sleeping until this app has heard of it: the login
    /// manager waits for as long as this is open, up to a few seconds.
    _waited_for: Rc<RefCell<Option<OwnedFd>>>,
}

impl Away {
    /// Starts telling `app` when the computer is about to sleep and when this session is
    /// locked, as far as there is a login manager to hear it from.
    pub fn watch(app: &Arc<App>) -> Self {
        let heard: Rc<RefCell<Vec<gio::SignalSubscription>>> = Rc::default();
        let waited_for: Rc<RefCell<Option<OwnedFd>>> = Rc::default();
        let listening = Rc::downgrade(&heard);
        let holding = Rc::downgrade(&waited_for);
        let app = app.clone();
        gio::bus_get(
            gio::BusType::System,
            gio::Cancellable::NONE,
            move |connected| {
                let (Ok(bus), Some(heard)) = (connected, listening.upgrade()) else {
                    return;
                };
                ask_to_be_waited_for(&bus, &holding);
                heard.borrow_mut().push(bus.subscribe_to_signal(
                    Some(LOGIN),
                    Some(MANAGER),
                    Some("PrepareForSleep"),
                    Some(LOGIN_PATH),
                    None,
                    gio::DBusSignalFlags::NONE,
                    {
                        let app = app.clone();
                        let bus = bus.clone();
                        let holding = holding.clone();
                        move |signal| {
                            // The signal comes twice: with `true` before sleeping, and
                            // with `false` after.
                            if signal.parameters.child_value(0).get::<bool>() == Some(true) {
                                // The core has locked by the time this returns, if its
                                // setting says to. Then the computer may sleep.
                                app.note_away();
                                if let Some(holding) = holding.upgrade() {
                                    holding.take();
                                }
                            } else {
                                ask_to_be_waited_for(&bus, &holding);
                            }
                        }
                    },
                ));
                let listening = Rc::downgrade(&heard);
                find_session(&bus.clone(), move |session| {
                    if let Some(heard) = listening.upgrade() {
                        heard
                            .borrow_mut()
                            .extend(watch_session(&bus, &session, &app));
                    }
                });
            },
        );
        Self {
            heard,
            _waited_for: waited_for,
        }
    }

    /// Whether the login manager is being listened to by now, for the session as well as
    /// for the computer.
    pub fn hears_the_session(&self) -> bool {
        self.heard.borrow().len() > 1
    }
}

/// Asks the login manager to wait for this app before the computer sleeps, and keeps what
/// it hands back in `holding`: the wait lasts until that is closed. A login manager that does
/// not grant it leaves the app listening as before.
fn ask_to_be_waited_for(
    bus: &gio::DBusConnection,
    holding: &std::rc::Weak<RefCell<Option<OwnedFd>>>,
) {
    // What is held up, by whom, why, and how: delayed, not refused.
    let asked = (
        "sleep",
        "NativeWarden",
        "Locks the vault before the computer sleeps",
        "delay",
    )
        .to_variant();
    let holding = holding.clone();
    bus.call_with_unix_fd_list(
        Some(LOGIN),
        LOGIN_PATH,
        MANAGER,
        "Inhibit",
        Some(&asked),
        Some(glib::VariantTy::new("(h)").expect("a valid type")),
        gio::DBusCallFlags::NONE,
        -1,
        None::<&gio::UnixFDList>,
        gio::Cancellable::NONE,
        move |answered| {
            let Ok((answer, Some(handed))) = answered else {
                return;
            };
            let held = answer
                .child_value(0)
                .get::<glib::variant::Handle>()
                .and_then(|handle| handed.get(handle.0).ok());
            // One that arrives after the listening has stopped is closed again here.
            if let (Some(held), Some(holding)) = (held, holding.upgrade()) {
                holding.replace(Some(held));
            }
        },
    );
}

/// Listens for the session at `session` being locked.
fn watch_session(
    bus: &gio::DBusConnection,
    session: &str,
    app: &Arc<App>,
) -> [gio::SignalSubscription; 2] {
    [
        // Asked to lock, as by `loginctl lock-session` or the desktop's lock shortcut.
        bus.subscribe_to_signal(
            Some(LOGIN),
            Some(SESSION),
            Some("Lock"),
            Some(session),
            None,
            gio::DBusSignalFlags::NONE,
            {
                let app = app.clone();
                move |_| app.note_away()
            },
        ),
        // Locked, as the screen locker reports it once it has taken over the screen.
        bus.subscribe_to_signal(
            Some(LOGIN),
            Some("org.freedesktop.DBus.Properties"),
            Some("PropertiesChanged"),
            Some(session),
            Some(SESSION),
            gio::DBusSignalFlags::NONE,
            {
                let app = app.clone();
                move |signal| {
                    if says_locked(signal.parameters) {
                        app.note_away();
                    }
                }
            },
        ),
    ]
}

/// Finds the login manager's object for the session this app runs in, and hands it to
/// `found`. Where there is none to be found, `found` is not called.
fn find_session(bus: &gio::DBusConnection, found: impl FnOnce(String) + 'static) {
    // An app started by the desktop is in the session. One started by the user's service
    // manager is not: it goes by the session the environment names, or else by the one the
    // login manager takes to be the person's.
    let mut ways = vec![("GetSessionByPID", (std::process::id(),).to_variant())];
    if let Ok(id) = std::env::var("XDG_SESSION_ID") {
        ways.push(("GetSession", (id,).to_variant()));
    }
    ways.push(("GetSession", ("auto",).to_variant()));
    ways.reverse();
    ask_for_session(bus.clone(), ways, Box::new(found));
}

/// Asks the login manager in the last of `ways`, and in the one before it if that fails.
fn ask_for_session(
    bus: gio::DBusConnection,
    mut ways: Vec<(&'static str, glib::Variant)>,
    found: Box<dyn FnOnce(String)>,
) {
    let Some((method, argument)) = ways.pop() else {
        return;
    };
    bus.clone().call(
        Some(LOGIN),
        LOGIN_PATH,
        MANAGER,
        method,
        Some(&argument),
        glib::VariantTy::new("(o)").ok(),
        gio::DBusCallFlags::NONE,
        5_000,
        gio::Cancellable::NONE,
        move |answer| {
            let session = answer
                .ok()
                .and_then(|answer| answer.child_value(0).str().map(str::to_owned));
            match session {
                Some(session) => found(session),
                None => ask_for_session(bus, ways, found),
            }
        },
    );
}

/// Whether a change to the session's properties says that it is now locked.
fn says_locked(parameters: &glib::Variant) -> bool {
    // (interface, {property: value}, [invalidated])
    parameters
        .child_value(1)
        .get::<std::collections::HashMap<String, glib::Variant>>()
        .and_then(|changed| changed.get("LockedHint")?.get::<bool>())
        == Some(true)
}
