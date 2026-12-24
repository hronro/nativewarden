//! A secret on an X server's clipboard, marked as one.
//!
//! On X11 the clipboard is whichever window says it has it, and that window answers each app
//! that asks what is on it, type by type. The app keeps a window of its own for that, never
//! shown, on a connection of its own, which GTK has no part in.

use std::{
    cell::{Cell, RefCell},
    os::fd::AsRawFd,
    rc::{Rc, Weak},
};

use gtk::glib;
use x11rb::{
    COPY_DEPTH_FROM_PARENT, COPY_FROM_PARENT, NONE,
    connection::{Connection as _, RequestConnection as _},
    protocol::{
        Event,
        xproto::{
            self, Atom, AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask, PropMode,
            SELECTION_NOTIFY_EVENT, SelectionNotifyEvent, SelectionRequestEvent, WindowClass,
        },
    },
    rust_connection::RustConnection,
    wrapper::ConnectionExt as _,
};
use zeroize::Zeroizing;

use super::{Marked, SECRET_HINT, SECRET_HINT_SAYS};

/// The names the server keeps things under.
struct Atoms {
    clipboard: Atom,
    /// The type by which an app asks which types there are.
    targets: Atom,
    /// The type by which an app asks since when the clipboard has held this.
    timestamp: Atom,
    utf8: Atom,
    text: Atom,
    plain_utf8: Atom,
    plain: Atom,
    hint: Atom,
    /// A property of the app's own window, written to in order to learn the server's time.
    clock: Atom,
}

/// A connection to an X server, with a window that can have the clipboard.
pub struct X11 {
    connection: RustConnection,
    window: xproto::Window,
    atoms: Atoms,
    /// The secret that is on the clipboard, and the server's time when it was put there,
    /// until something else is put there.
    held: RefCell<Option<(Zeroizing<String>, u32)>>,
    /// The main loop's watch on the connection, for as long as the server is there.
    watch: RefCell<Option<glib::SourceId>>,
    later: Weak<Self>,
    /// Set while the main loop has been asked to take in what the server sent.
    taking_in: Cell<bool>,
}

impl X11 {
    /// Connects to the server called `display`, or to the session's own. Returns `None` if
    /// there is none.
    pub fn connect(display: Option<&str>) -> Option<Rc<Self>> {
        let (connection, screen) = RustConnection::connect(display).ok()?;
        let root = connection.setup().roots.get(screen)?.root;
        let atom = |name: &str| -> Option<Atom> {
            Some(
                connection
                    .intern_atom(false, name.as_bytes())
                    .ok()?
                    .reply()
                    .ok()?
                    .atom,
            )
        };
        let atoms = Atoms {
            clipboard: atom("CLIPBOARD")?,
            targets: atom("TARGETS")?,
            timestamp: atom("TIMESTAMP")?,
            utf8: atom("UTF8_STRING")?,
            text: atom("TEXT")?,
            plain_utf8: atom("text/plain;charset=utf-8")?,
            plain: atom("text/plain")?,
            hint: atom(SECRET_HINT)?,
            clock: atom("_NATIVEWARDEN_CLOCK")?,
        };
        // A window that takes no input and is never shown: it is only there to be asked.
        let window = connection.generate_id().ok()?;
        connection
            .create_window(
                COPY_DEPTH_FROM_PARENT,
                window,
                root,
                -1,
                -1,
                1,
                1,
                0,
                WindowClass::INPUT_ONLY,
                COPY_FROM_PARENT,
                &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
            )
            .ok()?
            .check()
            .ok()?;
        let x11 = Rc::new_cyclic(|later| Self {
            connection,
            window,
            atoms,
            held: RefCell::default(),
            watch: RefCell::default(),
            later: later.clone(),
            taking_in: Cell::new(false),
        });
        let listening = Rc::downgrade(&x11);
        let watch = glib_unix::unix_fd_add_local(
            x11.connection.stream().as_raw_fd(),
            glib::IOCondition::IN | glib::IOCondition::HUP | glib::IOCondition::ERR,
            move |_, _| match listening.upgrade() {
                Some(x11) if x11.take_in() => glib::ControlFlow::Continue,
                Some(x11) => {
                    // The server is gone, and what was on its clipboard with it.
                    x11.watch.take();
                    x11.held.take();
                    glib::ControlFlow::Break
                }
                None => glib::ControlFlow::Break,
            },
        );
        x11.watch.replace(Some(watch));
        Some(x11)
    }

    /// Takes in what the server has sent, without waiting for more, and answers it. Returns
    /// `false` once the connection is lost.
    fn take_in(&self) -> bool {
        loop {
            match self.connection.poll_for_event() {
                Ok(Some(event)) => self.hear(event),
                Ok(None) => break true,
                Err(_) => break false,
            }
        }
    }

    /// Has the main loop take in what the server sent, soon. Waiting for the server's answer
    /// to a question also reads whatever it sent meanwhile, and the watch on the connection
    /// then has nothing left to wake up for.
    fn take_in_later(&self) {
        if self.taking_in.replace(true) {
            return;
        }
        let later = self.later.clone();
        glib::idle_add_local_once(move || {
            if let Some(x11) = later.upgrade() {
                x11.taking_in.set(false);
                x11.take_in();
            }
        });
    }

    fn hear(&self, event: Event) {
        match event {
            Event::SelectionRequest(asked) => self.answer(asked),
            Event::SelectionClear(cleared)
                if cleared.owner == self.window && cleared.selection == self.atoms.clipboard =>
            {
                // Something else is on the clipboard now.
                self.held.take();
            }
            _ => {}
        }
    }

    /// The server's time now. A clipboard is taken as of a time the server has named, which
    /// it only does when something happens: so something is made to happen to the app's own
    /// window.
    fn now(&self) -> Option<u32> {
        self.connection
            .change_property8(
                PropMode::APPEND,
                self.window,
                self.atoms.clock,
                AtomEnum::STRING,
                &[],
            )
            .ok()?;
        self.connection.flush().ok()?;
        loop {
            match self.connection.wait_for_event().ok()? {
                Event::PropertyNotify(changed)
                    if changed.window == self.window && changed.atom == self.atoms.clock =>
                {
                    return Some(changed.time);
                }
                other => self.hear(other),
            }
        }
    }

    /// Answers an app that asked what is on the clipboard, as one type.
    fn answer(&self, asked: SelectionRequestEvent) {
        // An app of the oldest kind names no place for the answer, and means the type's own.
        let place = if asked.property == NONE {
            asked.target
        } else {
            asked.property
        };
        let atoms = &self.atoms;
        let given = match &*self.held.borrow() {
            Some((text, since))
                if asked.owner == self.window && asked.selection == atoms.clipboard =>
            {
                let bytes = |kind: Atom, bytes: &[u8]| {
                    self.connection.change_property8(
                        PropMode::REPLACE,
                        asked.requestor,
                        place,
                        kind,
                        bytes,
                    )
                };
                let numbers = |kind: AtomEnum, numbers: &[u32]| {
                    self.connection.change_property32(
                        PropMode::REPLACE,
                        asked.requestor,
                        place,
                        kind,
                        numbers,
                    )
                };
                let string: Atom = AtomEnum::STRING.into();
                let written = match asked.target {
                    target if target == atoms.targets => numbers(
                        AtomEnum::ATOM,
                        &[
                            atoms.targets,
                            atoms.timestamp,
                            atoms.utf8,
                            atoms.plain_utf8,
                            atoms.plain,
                            string,
                            atoms.text,
                            atoms.hint,
                        ],
                    ),
                    target if target == atoms.timestamp => numbers(AtomEnum::INTEGER, &[*since]),
                    target if target == atoms.hint => bytes(atoms.hint, SECRET_HINT_SAYS),
                    // An app that leaves the encoding open is given the one every app reads.
                    target if target == atoms.utf8 || target == atoms.text => {
                        bytes(atoms.utf8, text.as_bytes())
                    }
                    target if target == atoms.plain_utf8 || target == atoms.plain => {
                        bytes(target, text.as_bytes())
                    }
                    target if target == string => bytes(string, &latin_1(text)),
                    _ => return self.tell(&asked, NONE),
                };
                written.is_ok()
            }
            _ => false,
        };
        self.tell(&asked, if given { place } else { NONE });
    }

    /// Tells the app that asked where its answer is, or with `NONE` that there is none.
    fn tell(&self, asked: &SelectionRequestEvent, place: Atom) {
        let told = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: asked.time,
            requestor: asked.requestor,
            selection: asked.selection,
            target: asked.target,
            property: place,
        };
        let _ = self
            .connection
            .send_event(false, asked.requestor, EventMask::NO_EVENT, told);
        let _ = self.connection.flush();
    }
}

/// `text` in the encoding of the oldest text type, with a question mark for each character
/// that it has none for.
fn latin_1(text: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        text.chars()
            .map(|character| u8::try_from(u32::from(character)).unwrap_or(b'?'))
            .collect(),
    )
}

impl Drop for X11 {
    fn drop(&mut self) {
        if let Some(watch) = self.watch.take() {
            watch.remove();
        }
    }
}

impl Marked for X11 {
    fn hold(&self, text: &str) -> bool {
        // An answer is one request to the server, which takes no more than so much. Nothing
        // longer is a secret someone copies; the caller puts it there in the usual way.
        if self.watch.borrow().is_none()
            || text.len() + 256 > self.connection.maximum_request_bytes()
        {
            return false;
        }
        let Some(since) = self.now() else {
            return false;
        };
        self.take_in_later();
        let clipboard = self.atoms.clipboard;
        let has = self
            .connection
            .set_selection_owner(self.window, clipboard, since)
            .ok()
            .and_then(|_| self.connection.get_selection_owner(clipboard).ok())
            .and_then(|asked| asked.reply().ok())
            .is_some_and(|answer| answer.owner == self.window);
        self.held
            .replace(has.then(|| (Zeroizing::new(text.to_owned()), since)));
        has
    }

    fn release(&self) {
        // One that something else has replaced is no longer held, and stays where it is.
        let Some((_, since)) = self.held.take() else {
            return;
        };
        let _ = self
            .connection
            .set_selection_owner(NONE, self.atoms.clipboard, since);
        let _ = self.connection.flush();
    }

    fn holds(&self) -> bool {
        self.held.borrow().is_some()
    }
}
