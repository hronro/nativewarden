//! The NativeWarden app for Linux: a GTK 4 and libadwaita shell over the Rust core.
//!
//! The core decides everything the app shows and does; see [`shell`] for how its state gets
//! here. What this crate adds is the window, its words and icons, and the desktop's own
//! mechanisms: the clipboard, the title bar, and hearing that the person stepped away.
//!
//! It goes through the core's presentation layer, [`nw_core::App`], which is where master
//! password reprompt and confirmations are enforced. `clippy.toml` keeps it from reaching the
//! core behind that.
#![cfg(target_os = "linux")]
#![warn(missing_docs)]
#![forbid(unsafe_code)]

pub mod application;
pub mod asks;
pub mod autostart;
pub mod autotype;
pub mod away;
pub mod chrome;
pub mod clipboard;
pub mod detail;
pub mod editor;
pub mod generator;
pub mod icons;
pub mod login;
pub mod offers;
pub mod preferences;
pub mod proxy;
pub mod scan;
pub mod settings;
pub mod shell;
pub mod tray;
pub mod typing;
pub mod ui;
pub mod unlock;
pub mod unlock_prompt;
pub mod vault;
pub mod window;
pub mod words;

pub use application::run;

/// The app's ID: the name of its desktop file, its icon, and its single instance on the
/// session bus.
pub const APP_ID: &str = "app.nativewarden";
