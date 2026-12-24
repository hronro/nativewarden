//! Auto-Type on X11.
//!
//! An X server tells any app which window has the keyboard, lets any app hand the keyboard to
//! a window, and has an extension, made for testing, that presses keys as a keyboard does. It
//! also lets an app hear a key combination wherever it is pressed, so here the shortcut that
//! starts Auto-Type is the app's own to listen for.
//!
//! The keys a server knows are the person's layout. To type a character whatever that layout
//! is, keys that the layout leaves unused are made to mean the characters being typed, pressed,
//! and then left as they were found.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    os::fd::AsRawFd,
    rc::{Rc, Weak},
    time::{Duration, Instant},
};

use gtk::glib;
use nw_core::Shortcut;
use x11rb::{
    CURRENT_TIME,
    connection::Connection as _,
    protocol::{
        Event,
        xproto::{
            self, Atom, AtomEnum, ChangeWindowAttributesAux, ClientMessageEvent,
            ConnectionExt as _, EventMask, GrabMode, InputFocus, KEY_PRESS_EVENT,
            KEY_RELEASE_EVENT, KeyButMask, ModMask,
        },
        xtest::ConnectionExt as _,
    },
    rust_connection::RustConnection,
};

use super::{Desktop, Window, keys};

/// How long a key combination's modifiers are given to be let go of before typing starts.
const LET_GO_WITHIN: Duration = Duration::from_millis(1500);
/// How long the apps are given to learn of keys that have a new meaning.
const TO_LEARN_KEYS: Duration = Duration::from_millis(50);
/// How long each key is given before the next one.
const BETWEEN_KEYS: Duration = Duration::from_millis(4);
/// How long the window is given to take in what was typed before the keys are put back.
const TO_TAKE_IN: Duration = Duration::from_millis(120);

/// The names the server and the window manager keep things under.
struct Atoms {
    active_window: Atom,
    window_manager: Atom,
    name: Atom,
    process: Atom,
    windows: Atom,
    state: Atom,
    above: Atom,
}

/// A key combination being listened for: the key, the modifiers held with it, and the place
/// of the shortcut it is among those asked for.
struct Heard {
    key: u8,
    held: ModMask,
    place: usize,
}

/// Who is told which of the shortcuts listened for was pressed, by its place among them.
type Pressed = Rc<dyn Fn(usize)>;

/// A connection to an X server that allows Auto-Type.
pub struct X11 {
    connection: RustConnection,
    root: xproto::Window,
    atoms: Atoms,
    listened: RefCell<Vec<Heard>>,
    pressed: RefCell<Option<Pressed>>,
    /// Who is told when the keyboard goes to another window.
    heard: RefCell<Vec<Rc<dyn Fn()>>>,
    /// The main loop's watch on the connection.
    watch: RefCell<Option<glib::SourceId>>,
    /// This connection, for what is left to the main loop to do later.
    later: Weak<X11>,
    /// Set while the main loop has been asked to take in what the server sent.
    taking_in: Cell<bool>,
}

/// The modifiers that make a key combination, as opposed to the locks that are merely on.
fn held_for_a_shortcut() -> KeyButMask {
    KeyButMask::SHIFT | KeyButMask::CONTROL | KeyButMask::MOD1 | KeyButMask::MOD4
}

impl X11 {
    /// Connects to the X server called `display`, or to the session's own. Returns `None` if
    /// there is none, or it cannot press keys for an app.
    pub fn connect(display: Option<&str>) -> Option<Rc<Self>> {
        let (connection, screen) = RustConnection::connect(display).ok()?;
        connection.xtest_get_version(2, 2).ok()?.reply().ok()?;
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
            active_window: atom("_NET_ACTIVE_WINDOW")?,
            window_manager: atom("_NET_SUPPORTING_WM_CHECK")?,
            name: atom("_NET_WM_NAME")?,
            process: atom("_NET_WM_PID")?,
            windows: atom("_NET_CLIENT_LIST")?,
            state: atom("_NET_WM_STATE")?,
            above: atom("_NET_WM_STATE_ABOVE")?,
        };
        // The window manager says which window is in front by a property of the root window.
        connection
            .change_window_attributes(
                root,
                &ChangeWindowAttributesAux::new()
                    .event_mask(EventMask::PROPERTY_CHANGE | EventMask::FOCUS_CHANGE),
            )
            .ok()?;
        connection.flush().ok()?;
        let x11 = Rc::new_cyclic(|later| Self {
            connection,
            root,
            atoms,
            listened: RefCell::default(),
            pressed: RefCell::default(),
            heard: RefCell::default(),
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
                    // The server is gone. The watch ends with this.
                    x11.watch.take();
                    glib::ControlFlow::Break
                }
                None => glib::ControlFlow::Break,
            },
        );
        x11.watch.replace(Some(watch));
        Some(x11)
    }

    /// Takes in what the server has sent, without waiting for more, and passes on what it
    /// means. Returns `false` once the connection is lost.
    fn take_in(&self) -> bool {
        let mut pressed = Vec::new();
        let mut moved = false;
        let alive = loop {
            match self.connection.poll_for_event() {
                Ok(Some(Event::KeyPress(key))) => {
                    let held = u16::from(key.state) & u16::from(held_for_a_shortcut());
                    let listened = self.listened.borrow();
                    let heard = listened
                        .iter()
                        .find(|heard| heard.key == key.detail && u16::from(heard.held) == held);
                    pressed.extend(heard.map(|heard| heard.place));
                }
                Ok(Some(Event::PropertyNotify(changed))) => {
                    moved |= changed.atom == self.atoms.active_window;
                }
                Ok(Some(Event::FocusIn(_) | Event::FocusOut(_))) => moved = true,
                Ok(Some(_)) => {}
                Ok(None) => break true,
                Err(_) => break false,
            }
        };
        // Whoever is told may ask the server something in turn, so nothing of this
        // connection's is held on to while they are.
        let listener = self.pressed.borrow().clone();
        if let Some(listener) = listener {
            for place in pressed {
                listener(place);
            }
        }
        if moved {
            let heard: Vec<Rc<dyn Fn()>> = self.heard.borrow().clone();
            for heard in heard {
                heard();
            }
        }
        alive
    }

    /// Has the main loop take in what the server sent, soon. Waiting for the server's answer
    /// to a question also reads whatever it announced meanwhile, and the watch on the
    /// connection then has nothing left to wake up for. So whatever asks the server
    /// something sees to it that what came with the answer is passed on as well. It is done
    /// from the main loop, as those who are told may ask the server something in turn.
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

    /// What `window` keeps under `property`, as the bytes it is.
    fn kept(&self, window: xproto::Window, property: impl Into<Atom>) -> Option<Vec<u8>> {
        let kept = self
            .connection
            .get_property(false, window, property, AtomEnum::ANY, 0, 4096)
            .ok()?
            .reply()
            .ok()?;
        (!kept.value.is_empty()).then_some(kept.value)
    }

    /// What `window` keeps under `property`, as the number it is.
    fn number(&self, window: xproto::Window, property: Atom) -> Option<u32> {
        let kept = self.kept(window, property)?;
        Some(u32::from_ne_bytes(kept.get(..4)?.try_into().ok()?))
    }

    /// Whether a window manager that follows the desktops' conventions is running. Without
    /// one, the server itself is asked which window has the keyboard, and told.
    fn has_window_manager(&self) -> bool {
        self.number(self.root, self.atoms.window_manager)
            .is_some_and(|window| window != 0)
    }

    /// Has the server answer everything asked of it so far, so that what follows comes after.
    fn settle(&self) {
        let _ = self
            .connection
            .get_input_focus()
            .map(|asked| asked.reply().is_ok());
    }

    fn press(&self, key: u8, down: bool) {
        let kind = if down {
            KEY_PRESS_EVENT
        } else {
            KEY_RELEASE_EVENT
        };
        let _ = self
            .connection
            .xtest_fake_input(kind, key, CURRENT_TIME, self.root, 0, 0, 0);
    }

    /// The modifiers held just now.
    fn held(&self) -> KeyButMask {
        self.connection
            .query_pointer(self.root)
            .ok()
            .and_then(|asked| asked.reply().ok())
            .map_or(KeyButMask::default(), |pointer| pointer.mask)
    }

    /// Sees to it that no modifier is held while typing: a held Control would make a command
    /// of every key. The person is given a moment to let go of the shortcut they pressed, and
    /// what is still held then is let go of for them.
    fn let_go_of_modifiers(&self) {
        let makes_commands = held_for_a_shortcut() | KeyButMask::MOD5;
        let began = Instant::now();
        while u16::from(self.held()) & u16::from(makes_commands) != 0 {
            if began.elapsed() < LET_GO_WITHIN {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            let (Some(modifiers), Some(down)) = (
                self.connection
                    .get_modifier_mapping()
                    .ok()
                    .and_then(|asked| asked.reply().ok()),
                self.connection
                    .query_keymap()
                    .ok()
                    .and_then(|asked| asked.reply().ok()),
            ) else {
                return;
            };
            let each = usize::from(modifiers.keycodes_per_modifier()).max(1);
            // The rows are Shift, Lock, Control, and Mod1 to Mod5. The locks are left alone.
            for (row, keys) in modifiers.keycodes.chunks(each).enumerate() {
                if matches!(row, 1 | 4 | 5) {
                    continue;
                }
                for key in keys.iter().copied().filter(|key| *key != 0) {
                    if down.keys[usize::from(key / 8)] & (1 << (key % 8)) != 0 {
                        self.press(key, false);
                    }
                }
            }
            self.settle();
            return;
        }
    }

    /// The key that sets Caps Lock, if Caps Lock is on. Typing with it on would turn the
    /// letters over.
    fn caps_lock_if_on(&self) -> Option<u8> {
        if u16::from(self.held()) & u16::from(KeyButMask::LOCK) == 0 {
            return None;
        }
        let modifiers = self.connection.get_modifier_mapping().ok()?.reply().ok()?;
        let each = usize::from(modifiers.keycodes_per_modifier()).max(1);
        modifiers
            .keycodes
            .chunks(each)
            .nth(1)?
            .iter()
            .copied()
            .find(|key| *key != 0)
    }

    fn toggle(&self, key: u8) {
        self.press(key, true);
        self.press(key, false);
        self.settle();
    }

    /// Types `symbols` on `spare`, keys that mean nothing in the person's layout: each is
    /// made to mean one of the symbols, pressed where that symbol comes, and unmade again.
    fn type_on(&self, symbols: &[u32], spare: &[u8], width: u8) {
        let mut rest = symbols;
        while !rest.is_empty() {
            // As much of the text as there are keys for its different symbols.
            let mut keys: HashMap<u32, u8> = HashMap::new();
            let mut fits = 0;
            for symbol in rest {
                if !keys.contains_key(symbol) {
                    let Some(key) = spare.get(keys.len()) else {
                        break;
                    };
                    keys.insert(*symbol, *key);
                }
                fits += 1;
            }
            let (now, later) = rest.split_at(fits);
            rest = later;
            for (symbol, key) in &keys {
                // The same symbol whatever is held with the key.
                let meaning = vec![*symbol; usize::from(width)];
                let _ = self
                    .connection
                    .change_keyboard_mapping(1, *key, width, &meaning);
            }
            self.settle();
            std::thread::sleep(TO_LEARN_KEYS);
            for symbol in now {
                let key = keys[symbol];
                self.press(key, true);
                self.press(key, false);
                let _ = self.connection.flush();
                std::thread::sleep(BETWEEN_KEYS);
            }
            self.settle();
            std::thread::sleep(TO_TAKE_IN);
            for key in keys.values() {
                let nothing = vec![0; usize::from(width)];
                let _ = self
                    .connection
                    .change_keyboard_mapping(1, *key, width, &nothing);
            }
            self.settle();
        }
    }

    fn stop_listening(&self) {
        for heard in self.listened.take() {
            for locks in lock_combinations() {
                let _ = self
                    .connection
                    .ungrab_key(heard.key, self.root, heard.held | locks);
            }
        }
        let _ = self.connection.flush();
    }
}

/// The locks that may be on while a shortcut is pressed. The server takes a combination
/// with a lock on for another combination, so each is listened for.
fn lock_combinations() -> [ModMask; 4] {
    [
        ModMask::default(),
        ModMask::LOCK,
        ModMask::M2,
        ModMask::LOCK | ModMask::M2,
    ]
}

impl Drop for X11 {
    fn drop(&mut self) {
        self.stop_listening();
        if let Some(watch) = self.watch.take() {
            watch.remove();
        }
    }
}

impl Desktop for X11 {
    fn focused(&self) -> Option<Window> {
        self.take_in_later();
        let window = if self.has_window_manager() {
            self.number(self.root, self.atoms.active_window)?
        } else {
            self.connection.get_input_focus().ok()?.reply().ok()?.focus
        };
        // Zero is no window, and one is whichever window the pointer is in.
        if window <= 1 || self.number(window, self.atoms.process) == Some(std::process::id()) {
            return None;
        }
        let title = self
            .kept(window, self.atoms.name)
            .or_else(|| self.kept(window, AtomEnum::WM_NAME))
            .map(|title| String::from_utf8_lossy(&title).into_owned())
            .unwrap_or_default();
        // The class is two names, each ended by a zero: the window's own and its app's.
        let app = self.kept(window, AtomEnum::WM_CLASS).and_then(|class| {
            class
                .split(|byte| *byte == 0)
                .rfind(|name| !name.is_empty())
                .map(|name| String::from_utf8_lossy(name).into_owned())
        });
        Some(Window {
            id: u64::from(window),
            title,
            app,
        })
    }

    fn give_keyboard(&self, window: u64) {
        self.take_in_later();
        let Ok(window) = xproto::Window::try_from(window) else {
            return;
        };
        if self.has_window_manager() {
            // Asked the way a taskbar asks, which window managers do not second-guess.
            let asked = ClientMessageEvent::new(
                32,
                window,
                self.atoms.active_window,
                [2, CURRENT_TIME, 0, 0, 0],
            );
            let _ = self.connection.send_event(
                false,
                self.root,
                EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                asked,
            );
        } else {
            let _ = self
                .connection
                .set_input_focus(InputFocus::PARENT, window, CURRENT_TIME);
        }
        let _ = self.connection.flush();
    }

    fn type_text(&self, text: &str) -> Result<(), String> {
        let setup = self.connection.setup();
        let (first, last) = (setup.min_keycode, setup.max_keycode);
        let layout = self
            .connection
            .get_keyboard_mapping(first, last - first + 1)
            .map_err(|error| error.to_string())?
            .reply()
            .map_err(|error| error.to_string())?;
        let width = layout.keysyms_per_keycode;
        let spare: Vec<u8> = layout
            .keysyms
            .chunks(usize::from(width).max(1))
            .zip(first..=last)
            .filter(|(means, _)| means.iter().all(|symbol| *symbol == 0))
            .map(|(_, key)| key)
            .collect();
        if spare.is_empty() || width == 0 {
            return Err("the keyboard layout leaves no key to type on".into());
        }
        let symbols: Vec<u32> = text
            .chars()
            .filter(|character| matches!(character, '\t' | '\n') || !character.is_control())
            .map(keys::symbol)
            .collect();
        self.let_go_of_modifiers();
        let caps_lock = self.caps_lock_if_on();
        if let Some(key) = caps_lock {
            self.toggle(key);
        }
        self.type_on(&symbols, &spare, width);
        if let Some(key) = caps_lock {
            self.toggle(key);
        }
        let _ = self.connection.flush();
        self.take_in_later();
        Ok(())
    }

    fn on_focus(&self, heard: Rc<dyn Fn()>) {
        self.heard.borrow_mut().push(heard);
    }

    fn keep_in_view(&self, title: &str) {
        self.take_in_later();
        // GTK has no say in this, so the window manager is asked on the window's behalf. The
        // window is found among those it manages by whose it is and what it is called.
        let Some(windows) = self.kept(self.root, self.atoms.windows) else {
            return;
        };
        let own = windows
            .as_chunks::<4>()
            .0
            .iter()
            .map(|window| u32::from_ne_bytes(*window))
            .find(|window| {
                self.number(*window, self.atoms.process) == Some(std::process::id())
                    && self
                        .kept(*window, self.atoms.name)
                        .is_some_and(|name| name == title.as_bytes())
            });
        if let Some(window) = own {
            // One is "add this state"; the last one says an app is asking, not a taskbar.
            let asked = ClientMessageEvent::new(
                32,
                window,
                self.atoms.state,
                [1, self.atoms.above, 0, 1, 0],
            );
            let _ = self.connection.send_event(
                false,
                self.root,
                EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                asked,
            );
            let _ = self.connection.flush();
        }
    }

    fn hears_shortcuts(&self) -> bool {
        true
    }

    fn listen(&self, shortcuts: &[Shortcut], pressed: Rc<dyn Fn(usize)>) -> bool {
        self.take_in_later();
        self.stop_listening();
        self.pressed.replace(Some(pressed));
        let setup = self.connection.setup();
        let (first, last) = (setup.min_keycode, setup.max_keycode);
        let Some(layout) = self
            .connection
            .get_keyboard_mapping(first, last - first + 1)
            .ok()
            .and_then(|asked| asked.reply().ok())
        else {
            return false;
        };
        let width = usize::from(layout.keysyms_per_keycode).max(1);
        let mut listens_for_the_first = false;
        for (place, shortcut) in shortcuts.iter().enumerate() {
            // The key that makes the shortcut's letter or digit when nothing is held with it.
            let symbol = keys::symbol(shortcut.key.to_ascii_lowercase());
            let Some(key) = layout
                .keysyms
                .chunks(width)
                .zip(first..=last)
                .find(|(means, _)| means.first() == Some(&symbol))
                .map(|(_, key)| key)
            else {
                continue;
            };
            let mut held = ModMask::default();
            for (is_held, modifier) in [
                (shortcut.shift, ModMask::SHIFT),
                (shortcut.control, ModMask::CONTROL),
                (shortcut.alt, ModMask::M1),
                (shortcut.meta, ModMask::M4),
            ] {
                if is_held {
                    held |= modifier;
                }
            }
            // Another app may be listening for the combination already, and then this fails.
            let listening = lock_combinations().into_iter().all(|locks| {
                self.connection
                    .grab_key(
                        false,
                        self.root,
                        held | locks,
                        key,
                        GrabMode::ASYNC,
                        GrabMode::ASYNC,
                    )
                    .is_ok_and(|asked| asked.check().is_ok())
            });
            listens_for_the_first |= listening && place == 0;
            self.listened.borrow_mut().push(Heard { key, held, place });
        }
        listens_for_the_first
    }
}
