//! Auto-Type on Wayland, where the compositor offers what it takes.
//!
//! Wayland itself tells an app nothing about other apps' windows and lets it type into none.
//! Compositors built on wlroots, and niri and Hyprland with them, offer both as protocols of
//! their own: one that lists the windows with their titles and says which has the keyboard,
//! and one that gives an app a keyboard to type on. GNOME and KDE offer neither to apps, so
//! there is no Auto-Type there.
//!
//! No such compositor lets an app hear a keyboard shortcut while another app has the
//! keyboard. The person binds a key to `nativewarden --type` in the compositor instead.

use std::{
    cell::RefCell,
    fs::File,
    io::Write as _,
    os::{
        fd::{AsFd, AsRawFd},
        unix::net::UnixStream,
    },
    path::Path,
    rc::Rc,
    time::{Duration, Instant},
};

use gtk::glib;
use wayland_client::{
    Connection, Dispatch, EventQueue, QueueHandle, delegate_noop, event_created_child,
    protocol::{
        wl_registry::{self, WlRegistry},
        wl_seat::WlSeat,
    },
};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::{
    zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1,
    zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1,
};
use wayland_protocols_wlr::foreign_toplevel::v1::client::{
    zwlr_foreign_toplevel_handle_v1::{self, ZwlrForeignToplevelHandleV1},
    zwlr_foreign_toplevel_manager_v1::{self, ZwlrForeignToplevelManagerV1},
};

use super::{Desktop, Window, keys::Layout};

/// The format of the keyboard layouts that compositors take: XKB's, in text.
const XKB_TEXT: u32 = 1;
/// How long each key is given before the next one.
const BETWEEN_KEYS: Duration = Duration::from_millis(4);
/// How long the apps are given to see a keyboard that is new to them.
const BEFORE_KEYS: Duration = Duration::from_millis(40);

/// One window as the compositor describes it.
struct Toplevel {
    id: u64,
    handle: ZwlrForeignToplevelHandleV1,
    title: String,
    app: String,
    active: bool,
    /// What the compositor has said of the window since it last said that was all.
    next_title: Option<String>,
    next_app: Option<String>,
    next_active: Option<bool>,
}

/// What the compositor has told this connection.
#[derive(Default)]
struct Seen {
    seat: Option<WlSeat>,
    windows: Option<ZwlrForeignToplevelManagerV1>,
    keyboards: Option<ZwpVirtualKeyboardManagerV1>,
    toplevels: Vec<Toplevel>,
    /// How many windows have been listed, which numbers each of them.
    listed: u64,
    /// Set when the keyboard has gone to another window, until that has been passed on.
    moved: bool,
}

impl Dispatch<WlRegistry, ()> for Seen {
    fn event(
        seen: &mut Self,
        registry: &WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _: &Connection,
        queue: &QueueHandle<Self>,
    ) {
        let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        else {
            return;
        };
        match interface.as_str() {
            "wl_seat" if seen.seat.is_none() => {
                seen.seat = Some(registry.bind(name, 1, queue, ()));
            }
            "zwlr_foreign_toplevel_manager_v1" => {
                seen.windows = Some(registry.bind(name, version.min(3), queue, ()));
            }
            "zwp_virtual_keyboard_manager_v1" => {
                seen.keyboards = Some(registry.bind(name, 1, queue, ()));
            }
            _ => {}
        }
    }
}

impl Dispatch<ZwlrForeignToplevelManagerV1, ()> for Seen {
    fn event(
        seen: &mut Self,
        _: &ZwlrForeignToplevelManagerV1,
        event: zwlr_foreign_toplevel_manager_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zwlr_foreign_toplevel_manager_v1::Event::Toplevel { toplevel } = event {
            seen.listed += 1;
            seen.toplevels.push(Toplevel {
                id: seen.listed,
                handle: toplevel,
                title: String::new(),
                app: String::new(),
                active: false,
                next_title: None,
                next_app: None,
                next_active: None,
            });
        }
    }

    event_created_child!(Seen, ZwlrForeignToplevelManagerV1, [
        zwlr_foreign_toplevel_manager_v1::EVT_TOPLEVEL_OPCODE => (ZwlrForeignToplevelHandleV1, ()),
    ]);
}

impl Dispatch<ZwlrForeignToplevelHandleV1, ()> for Seen {
    fn event(
        seen: &mut Self,
        handle: &ZwlrForeignToplevelHandleV1,
        event: zwlr_foreign_toplevel_handle_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use zwlr_foreign_toplevel_handle_v1::{Event, State};
        let Some(place) = seen
            .toplevels
            .iter()
            .position(|toplevel| toplevel.handle == *handle)
        else {
            return;
        };
        let toplevel = &mut seen.toplevels[place];
        match event {
            Event::Title { title } => toplevel.next_title = Some(title),
            Event::AppId { app_id } => toplevel.next_app = Some(app_id),
            Event::State { state } => {
                // The states the window is in, as numbers of four bytes each.
                let active = state
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|state| u32::from_ne_bytes(*state) == State::Activated as u32);
                toplevel.next_active = Some(active);
            }
            // What was said of the window holds from here on, all at once.
            Event::Done => {
                if let Some(title) = toplevel.next_title.take() {
                    toplevel.title = title;
                }
                if let Some(app) = toplevel.next_app.take() {
                    toplevel.app = app;
                }
                if let Some(active) = toplevel.next_active.take()
                    && active != toplevel.active
                {
                    toplevel.active = active;
                    seen.moved = true;
                }
            }
            Event::Closed => {
                let gone = seen.toplevels.remove(place);
                seen.moved |= gone.active;
                gone.handle.destroy();
            }
            _ => {}
        }
    }
}

delegate_noop!(Seen: ignore WlSeat);
delegate_noop!(Seen: ZwpVirtualKeyboardManagerV1);
delegate_noop!(Seen: ZwpVirtualKeyboardV1);

/// A connection to a Wayland compositor that allows Auto-Type.
pub struct Wayland {
    connection: Connection,
    queue: RefCell<EventQueue<Seen>>,
    seen: RefCell<Seen>,
    /// Who is told when the keyboard goes to another window.
    heard: RefCell<Vec<Rc<dyn Fn()>>>,
    /// The main loop's watch on the connection.
    watch: RefCell<Option<glib::SourceId>>,
}

impl Wayland {
    /// Connects to the compositor at `socket`, or to the session's own. Returns `None` if
    /// there is none, or it does not offer what Auto-Type takes.
    pub fn connect(socket: Option<&Path>) -> Option<Rc<Self>> {
        let connection = match socket {
            Some(socket) => Connection::from_socket(UnixStream::connect(socket).ok()?).ok()?,
            None => Connection::connect_to_env().ok()?,
        };
        let mut queue = connection.new_event_queue::<Seen>();
        connection.display().get_registry(&queue.handle(), ());
        let mut seen = Seen::default();
        // What the compositor offers, and then the windows there are and what each is.
        queue.roundtrip(&mut seen).ok()?;
        if seen.seat.is_none() || seen.windows.is_none() || seen.keyboards.is_none() {
            return None;
        }
        queue.roundtrip(&mut seen).ok()?;
        queue.roundtrip(&mut seen).ok()?;
        seen.moved = false;

        let wayland = Rc::new(Self {
            connection,
            queue: RefCell::new(queue),
            seen: RefCell::new(seen),
            heard: RefCell::default(),
            watch: RefCell::default(),
        });
        let listening = Rc::downgrade(&wayland);
        let watch = glib_unix::unix_fd_add_local(
            wayland.connection.backend().poll_fd().as_raw_fd(),
            glib::IOCondition::IN | glib::IOCondition::HUP | glib::IOCondition::ERR,
            move |_, _| match listening.upgrade() {
                Some(wayland) if wayland.take_in() => glib::ControlFlow::Continue,
                Some(wayland) => {
                    // The compositor is gone. The watch ends with this.
                    wayland.watch.take();
                    glib::ControlFlow::Break
                }
                None => glib::ControlFlow::Break,
            },
        );
        wayland.watch.replace(Some(watch));
        Some(wayland)
    }

    /// Takes in what the compositor has sent, without waiting for more, and passes on what
    /// it means. Returns `false` once the connection is lost.
    fn take_in(&self) -> bool {
        let alive = {
            let mut queue = self.queue.borrow_mut();
            let mut seen = self.seen.borrow_mut();
            let read = match queue.prepare_read() {
                Some(reading) => reading.read().map(drop),
                None => Ok(()),
            };
            let lost = matches!(
                &read,
                Err(wayland_client::backend::WaylandError::Io(error))
                    if error.kind() != std::io::ErrorKind::WouldBlock
            ) || matches!(
                read,
                Err(wayland_client::backend::WaylandError::Protocol(_))
            );
            let dispatched = queue.dispatch_pending(&mut seen).is_ok();
            let _ = queue.flush();
            !lost && dispatched
        };
        self.tell();
        alive
    }

    /// Tells whoever listens that the keyboard has gone to another window, if it has.
    fn tell(&self) {
        if !std::mem::take(&mut self.seen.borrow_mut().moved) {
            return;
        }
        let heard: Vec<Rc<dyn Fn()>> = self.heard.borrow().clone();
        for heard in heard {
            heard();
        }
    }

    /// Whether a window with this app ID is one of the app's own.
    fn is_own(app: &str) -> bool {
        app == crate::APP_ID
            || app.starts_with(&format!("{}.", crate::APP_ID))
            || app == "nativewarden"
    }
}

impl Drop for Wayland {
    fn drop(&mut self) {
        if let Some(watch) = self.watch.take() {
            watch.remove();
        }
    }
}

impl Desktop for Wayland {
    fn focused(&self) -> Option<Window> {
        let seen = self.seen.borrow();
        let active = seen.toplevels.iter().find(|toplevel| toplevel.active)?;
        (!Self::is_own(&active.app)).then(|| Window {
            id: active.id,
            title: active.title.clone(),
            app: Some(active.app.clone()).filter(|app| !app.is_empty()),
        })
    }

    fn give_keyboard(&self, window: u64) {
        let seen = self.seen.borrow();
        let toplevel = seen.toplevels.iter().find(|toplevel| toplevel.id == window);
        if let (Some(toplevel), Some(seat)) = (toplevel, &seen.seat) {
            toplevel.handle.activate(seat);
        }
        let _ = self.connection.flush();
    }

    fn type_text(&self, text: &str) -> Result<(), String> {
        let layout = Layout::for_text(text).ok_or("the text has too many different characters")?;
        let keymap = layout.keymap();
        // The layout is handed over as a file. This one is only ever in memory.
        let memory = rustix::fs::memfd_create("nativewarden-keys", rustix::fs::MemfdFlags::CLOEXEC)
            .map_err(|error| error.to_string())?;
        let mut memory = File::from(memory);
        memory
            .write_all(keymap.as_bytes())
            .and_then(|()| memory.write_all(&[0]))
            .map_err(|error| error.to_string())?;
        {
            let mut queue = self.queue.borrow_mut();
            let mut seen = self.seen.borrow_mut();
            let (Some(keyboards), Some(seat)) = (&seen.keyboards, &seen.seat) else {
                return Err("the compositor offers no keyboard to type on".into());
            };
            let keyboard = keyboards.create_virtual_keyboard(seat, &queue.handle(), ());
            keyboard.keymap(XKB_TEXT, memory.as_fd(), keymap.len() as u32 + 1);
            // The compositor takes the keyboard and its layout in, and the apps are given a
            // moment to see them. Where this is the only keyboard there is, an app that has
            // not seen it yet would miss the first keys.
            queue
                .roundtrip(&mut seen)
                .map_err(|error| error.to_string())?;
            std::thread::sleep(BEFORE_KEYS);
            let began = Instant::now();
            for key in layout.keys(text) {
                let now = began.elapsed().as_millis() as u32;
                keyboard.key(now, key, 1);
                keyboard.key(now, key, 0);
                let _ = self.connection.flush();
                std::thread::sleep(BETWEEN_KEYS);
            }
            // The keyboard is put away once the compositor has taken every key.
            let taken = queue.roundtrip(&mut seen);
            keyboard.destroy();
            let _ = self.connection.flush();
            taken.map_err(|error| error.to_string())?;
        }
        self.tell();
        Ok(())
    }

    fn on_focus(&self, heard: Rc<dyn Fn()>) {
        self.heard.borrow_mut().push(heard);
    }
}
