//! Getting a picture of a QR code, for the core to read an authenticator key from.
//!
//! A website that sets up two-step login shows the key as a QR code. Finding the code in a
//! picture and reading it is the core's work; getting the picture is this desktop's. There are
//! two ways: asking the desktop for a screenshot of an area the person selects, which goes
//! through the screenshot portal, and taking a picture the person has copied, for desktops
//! whose own screenshot tool is the better one.
//!
//! The picture shows a secret, so the file a portal leaves is removed once it has been read,
//! and the pixels are wiped once the core has them.

use std::{cell::RefCell, rc::Rc};

use gtk::{gdk, gio, glib, prelude::*};
use nw_core::Picture;
use zeroize::Zeroize;

const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";

/// How getting a picture went.
pub enum Captured {
    /// The picture.
    Picture(Picture),
    /// The person selected something, and it could not be captured or read as a picture.
    Unreadable,
    /// The person called it off.
    Cancelled,
    /// There is no picture to be had this way: the desktop took no screenshot for the app, or
    /// the clipboard holds no picture.
    Unavailable,
}

/// The picture the person last copied, such as a screenshot of the code.
pub fn from_clipboard(done: impl FnOnce(Captured) + 'static) {
    let Some(display) = gdk::Display::default() else {
        return done(Captured::Unavailable);
    };
    display
        .clipboard()
        .read_texture_async(gio::Cancellable::NONE, move |copied| {
            done(match copied {
                Ok(Some(texture)) => picture_of(&texture),
                _ => Captured::Unavailable,
            });
        });
}

/// A screenshot of an area of the screen that the person selects, taken by the desktop.
pub fn from_screen(done: impl FnOnce(Captured) + 'static) {
    let Ok(bus) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) else {
        return done(Captured::Unavailable);
    };
    // A portal answers a request on an object of its own, whose path follows from who asked
    // and a word of the asker's choosing. Listening there before asking misses no answer.
    let token = format!("nativewarden{}", glib::random_int());
    let asker = bus
        .unique_name()
        .map(|name| name.trim_start_matches(':').replace('.', "_"))
        .unwrap_or_default();
    let request = format!("{PORTAL_PATH}/request/{asker}/{token}");
    let done = Rc::new(RefCell::new(Some(done)));
    let listening: Rc<RefCell<Option<gio::SignalSubscription>>> = Rc::default();
    let answered = bus.subscribe_to_signal(
        Some(PORTAL),
        Some("org.freedesktop.portal.Request"),
        Some("Response"),
        Some(&request),
        None,
        gio::DBusSignalFlags::NONE,
        {
            let done = done.clone();
            let listening = listening.clone();
            move |answer| {
                listening.take();
                let Some(done) = done.take() else {
                    return;
                };
                // (response, results): zero is success, one is the person calling it off,
                // and anything else is the desktop not doing it.
                let response = answer.parameters.child_value(0).get::<u32>();
                let uri = glib::VariantDict::new(Some(&answer.parameters.child_value(1)))
                    .lookup::<String>("uri")
                    .ok()
                    .flatten();
                done(match (response, uri) {
                    (Some(0), Some(uri)) => picture_at(&uri),
                    (Some(0), None) => Captured::Unreadable,
                    (Some(1), _) => Captured::Cancelled,
                    _ => Captured::Unavailable,
                });
            }
        },
    );
    listening.replace(Some(answered));
    let options = glib::VariantDict::new(None);
    options.insert("handle_token", token.as_str());
    // The person is left to choose what is in the picture, where the desktop lets them.
    options.insert("interactive", true);
    // The window the request is made for goes unnamed: it is out of sight by now.
    let asked = glib::Variant::tuple_from_iter(["".to_variant(), options.end()]);
    bus.call(
        Some(PORTAL),
        PORTAL_PATH,
        "org.freedesktop.portal.Screenshot",
        "Screenshot",
        Some(&asked),
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
        move |called| {
            // A desktop without the portal says so here, and no answer will follow.
            if called.is_err() {
                listening.take();
                if let Some(done) = done.take() {
                    done(Captured::Unavailable);
                }
            }
        },
    );
}

/// Reads the screenshot a portal saved, and removes the file: it was made for this.
fn picture_at(uri: &str) -> Captured {
    let file = gio::File::for_uri(uri);
    let captured = match gdk::Texture::from_file(&file) {
        Ok(texture) => picture_of(&texture),
        Err(_) => Captured::Unreadable,
    };
    let _ = file.delete(gio::Cancellable::NONE);
    captured
}

/// The pixels of a picture as the core takes them, wiped here once it has them.
fn picture_of(texture: &gdk::Texture) -> Captured {
    let (width, height) = (texture.width() as usize, texture.height() as usize);
    let mut downloader = gdk::TextureDownloader::new(texture);
    downloader.set_format(gdk::MemoryFormat::B8g8r8a8);
    let (bytes, stride) = downloader.download_bytes();
    let mut pixels = bytes.to_vec();
    let picture = Picture::from_bgra(&pixels, width, height, stride);
    pixels.zeroize();
    picture.map_or(Captured::Unreadable, Captured::Picture)
}
