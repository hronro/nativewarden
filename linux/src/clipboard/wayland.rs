//! A secret on a Wayland compositor's clipboard, marked as one.
//!
//! Compositors have a protocol by which an app puts something on the clipboard directly,
//! whichever window has the keyboard: the one clipboard managers themselves use. KDE, the
//! compositors built on wlroots, niri, Hyprland and COSMIC offer it, in one of two spellings;
//! GNOME does not. The app speaks it on a connection of its own, which GTK has no part in.

use std::{
    cell::RefCell,
    fs::File,
    io::Write as _,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::Path,
    rc::Rc,
};

use gtk::glib;
use wayland_client::{
    Connection, Dispatch, EventQueue, QueueHandle, delegate_noop, event_created_child,
    protocol::{
        wl_registry::{self, WlRegistry},
        wl_seat::WlSeat,
    },
};
use wayland_protocols::ext::data_control::v1::client::{
    ext_data_control_device_v1::{self, ExtDataControlDeviceV1},
    ext_data_control_manager_v1::ExtDataControlManagerV1,
    ext_data_control_offer_v1::ExtDataControlOfferV1,
    ext_data_control_source_v1::{self, ExtDataControlSourceV1},
};
use wayland_protocols_wlr::data_control::v1::client::{
    zwlr_data_control_device_v1::{self, ZwlrDataControlDeviceV1},
    zwlr_data_control_manager_v1::ZwlrDataControlManagerV1,
    zwlr_data_control_offer_v1::ZwlrDataControlOfferV1,
    zwlr_data_control_source_v1::{self, ZwlrDataControlSourceV1},
};
use zeroize::Zeroizing;

use super::{Marked, SECRET_HINT, SECRET_HINT_SAYS};

/// The types text is offered as: the ones apps ask for, old and new.
const TEXT_TYPES: [&str; 5] = [
    "text/plain;charset=utf-8",
    "text/plain",
    "UTF8_STRING",
    "STRING",
    "TEXT",
];

/// What puts things on the clipboard, in whichever spelling the compositor has.
enum Manager {
    Ext(ExtDataControlManagerV1),
    Wlr(ZwlrDataControlManagerV1),
}

/// The clipboard of the seat.
enum Device {
    Ext(ExtDataControlDeviceV1),
    Wlr(ZwlrDataControlDeviceV1),
}

/// Something this connection has put on the clipboard.
#[derive(PartialEq)]
enum Source {
    Ext(ExtDataControlSourceV1),
    Wlr(ZwlrDataControlSourceV1),
}

impl Source {
    fn destroy(&self) {
        match self {
            Self::Ext(source) => source.destroy(),
            Self::Wlr(source) => source.destroy(),
        }
    }
}

/// What the compositor has told this connection.
#[derive(Default)]
struct Seen {
    seat: Option<WlSeat>,
    ext: Option<ExtDataControlManagerV1>,
    wlr: Option<ZwlrDataControlManagerV1>,
    /// Set once the compositor has said that the seat's clipboard is no longer this
    /// connection's to use.
    finished: bool,
    /// The secret that is on the clipboard, until something else is put there.
    held: Option<(Source, Zeroizing<String>)>,
}

impl Seen {
    /// Writes what `source` holds to whoever asked for it as `kind`.
    fn give(&self, source: &Source, kind: &str, to: OwnedFd) {
        let Some((_, text)) = self.held.as_ref().filter(|(held, _)| held == source) else {
            // One that has been replaced since. The asker reads nothing.
            return;
        };
        let bytes = Zeroizing::new(if kind == SECRET_HINT {
            SECRET_HINT_SAYS.to_vec()
        } else {
            text.as_bytes().to_vec()
        });
        // Whoever asked reads at a pace of its own, which the main loop does not wait on.
        std::thread::spawn(move || {
            let _ = File::from(to).write_all(&bytes);
        });
    }

    /// Notes that `source` is no longer what the clipboard holds.
    fn replaced(&mut self, source: &Source) {
        if self.held.as_ref().is_some_and(|(held, _)| held == source) {
            self.held = None;
        }
        source.destroy();
    }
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
            name, interface, ..
        } = event
        else {
            return;
        };
        match interface.as_str() {
            "wl_seat" if seen.seat.is_none() => {
                seen.seat = Some(registry.bind(name, 1, queue, ()));
            }
            "ext_data_control_manager_v1" => {
                seen.ext = Some(registry.bind(name, 1, queue, ()));
            }
            "zwlr_data_control_manager_v1" => {
                seen.wlr = Some(registry.bind(name, 1, queue, ()));
            }
            _ => {}
        }
    }
}

delegate_noop!(Seen: ignore WlSeat);

/// The two spellings of the protocol say the same things, which are heard the same way.
macro_rules! spelling {
    ($spelling:ident, $manager:ty, $device:ident :: $Device:ty, $source:ident :: $Source:ty, $Offer:ty) => {
        delegate_noop!(Seen: $manager);
        delegate_noop!(Seen: ignore $Offer);

        impl Dispatch<$Device, ()> for Seen {
            fn event(
                seen: &mut Self,
                _: &$Device,
                event: $device::Event,
                (): &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
                match event {
                    // What others put on the clipboard is not read here, so each offer of
                    // it is let go of as soon as it is made.
                    $device::Event::Selection { id: Some(offer) }
                    | $device::Event::PrimarySelection { id: Some(offer) } => offer.destroy(),
                    $device::Event::Finished => seen.finished = true,
                    _ => {}
                }
            }

            event_created_child!(Seen, $Device, [
                $device::EVT_DATA_OFFER_OPCODE => ($Offer, ()),
            ]);
        }

        impl Dispatch<$Source, ()> for Seen {
            fn event(
                seen: &mut Self,
                source: &$Source,
                event: $source::Event,
                (): &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
                let source = Source::$spelling(source.clone());
                match event {
                    $source::Event::Send { mime_type, fd } => seen.give(&source, &mime_type, fd),
                    $source::Event::Cancelled => seen.replaced(&source),
                    _ => {}
                }
            }
        }
    };
}

spelling!(
    Ext,
    ExtDataControlManagerV1,
    ext_data_control_device_v1::ExtDataControlDeviceV1,
    ext_data_control_source_v1::ExtDataControlSourceV1,
    ExtDataControlOfferV1
);
spelling!(
    Wlr,
    ZwlrDataControlManagerV1,
    zwlr_data_control_device_v1::ZwlrDataControlDeviceV1,
    zwlr_data_control_source_v1::ZwlrDataControlSourceV1,
    ZwlrDataControlOfferV1
);

/// A connection to a Wayland compositor that lets an app put things on the clipboard directly.
pub struct Wayland {
    connection: Connection,
    queue: RefCell<EventQueue<Seen>>,
    seen: RefCell<Seen>,
    manager: Manager,
    device: Device,
    /// The main loop's watch on the connection, for as long as the compositor is there.
    watch: RefCell<Option<glib::SourceId>>,
}

impl Wayland {
    /// Connects to the compositor at `socket`, or to the session's own. Returns `None` if
    /// there is none, or it does not let an app put things on the clipboard this way.
    pub fn connect(socket: Option<&Path>) -> Option<Rc<Self>> {
        let connection = match socket {
            Some(socket) => Connection::from_socket(UnixStream::connect(socket).ok()?).ok()?,
            None => Connection::connect_to_env().ok()?,
        };
        let mut queue = connection.new_event_queue::<Seen>();
        let handle = queue.handle();
        connection.display().get_registry(&handle, ());
        let mut seen = Seen::default();
        queue.roundtrip(&mut seen).ok()?;
        let seat = seen.seat.clone()?;
        // The spelling that is to stay comes first where a compositor has both.
        let (manager, device) = if let Some(manager) = seen.ext.take() {
            let device = manager.get_data_device(&seat, &handle, ());
            (Manager::Ext(manager), Device::Ext(device))
        } else {
            let manager = seen.wlr.take()?;
            let device = manager.get_data_device(&seat, &handle, ());
            (Manager::Wlr(manager), Device::Wlr(device))
        };
        // What is on the clipboard now is offered first, and let go of.
        queue.roundtrip(&mut seen).ok()?;
        if seen.finished {
            return None;
        }

        let wayland = Rc::new(Self {
            connection,
            queue: RefCell::new(queue),
            seen: RefCell::new(seen),
            manager,
            device,
            watch: RefCell::default(),
        });
        let listening = Rc::downgrade(&wayland);
        let watch = glib_unix::unix_fd_add_local(
            wayland.connection.backend().poll_fd().as_raw_fd(),
            glib::IOCondition::IN | glib::IOCondition::HUP | glib::IOCondition::ERR,
            move |_, _| match listening.upgrade() {
                Some(wayland) if wayland.take_in() => glib::ControlFlow::Continue,
                Some(wayland) => {
                    // The compositor is gone, and what was on its clipboard with it.
                    wayland.watch.take();
                    wayland.seen.borrow_mut().held = None;
                    glib::ControlFlow::Break
                }
                None => glib::ControlFlow::Break,
            },
        );
        wayland.watch.replace(Some(watch));
        Some(wayland)
    }

    /// Takes in what the compositor has sent, without waiting for more, and answers it.
    /// Returns `false` once the connection is lost.
    fn take_in(&self) -> bool {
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
    }
}

impl Drop for Wayland {
    fn drop(&mut self) {
        if let Some(watch) = self.watch.take() {
            watch.remove();
        }
    }
}

impl Marked for Wayland {
    fn hold(&self, text: &str) -> bool {
        let mut seen = self.seen.borrow_mut();
        if seen.finished || self.watch.borrow().is_none() {
            return false;
        }
        let handle = self.queue.borrow().handle();
        let kinds = TEXT_TYPES.into_iter().chain([SECRET_HINT]);
        let source = match (&self.manager, &self.device) {
            (Manager::Ext(manager), Device::Ext(device)) => {
                let source = manager.create_data_source(&handle, ());
                kinds.for_each(|kind| source.offer(kind.to_owned()));
                device.set_selection(Some(&source));
                Source::Ext(source)
            }
            (Manager::Wlr(manager), Device::Wlr(device)) => {
                let source = manager.create_data_source(&handle, ());
                kinds.for_each(|kind| source.offer(kind.to_owned()));
                device.set_selection(Some(&source));
                Source::Wlr(source)
            }
            _ => return false,
        };
        let held = (source, Zeroizing::new(text.to_owned()));
        if let Some((replaced, _)) = seen.held.replace(held) {
            replaced.destroy();
        }
        if self.connection.flush().is_ok() {
            return true;
        }
        seen.held = None;
        false
    }

    fn release(&self) {
        // One that something else has replaced is no longer held, and stays where it is.
        let Some((source, _)) = self.seen.borrow_mut().held.take() else {
            return;
        };
        match &self.device {
            Device::Ext(device) => device.set_selection(None),
            Device::Wlr(device) => device.set_selection(None),
        }
        source.destroy();
        let _ = self.connection.flush();
    }

    fn holds(&self) -> bool {
        self.seen.borrow().held.is_some()
    }
}
