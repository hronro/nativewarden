//! Starting the app when the person logs in.
//!
//! Linux desktops share one mechanism for this: a desktop entry in the autostart folder of the
//! person's configuration. The entry starts the app with an argument that says so, since only
//! the app knows how it was launched and the core decides from that whether to open a window.

use std::{fs, io, path::PathBuf};

use gtk::glib;

use crate::APP_ID;

/// The argument the autostart entry launches the app with.
pub const AT_LOGIN: &str = "at-login";

/// Where the entry is kept.
fn entry() -> PathBuf {
    glib::user_config_dir()
        .join("autostart")
        .join(format!("{APP_ID}.desktop"))
}

/// Whether the app starts when the person logs in.
pub fn is_on() -> bool {
    entry().is_file()
}

/// Has the app start at login, or stop doing so.
pub fn set(on: bool) -> io::Result<()> {
    let entry = entry();
    if !on {
        return match fs::remove_file(&entry) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    }
    // The entry names this very program, wherever it is installed, since the session that
    // starts it may not have the same search path as a terminal.
    let program = std::env::current_exe()?;
    if let Some(folder) = entry.parent() {
        fs::create_dir_all(folder)?;
    }
    fs::write(
        &entry,
        format!(
            "[Desktop Entry]\nType=Application\nName=NativeWarden\nExec={} --{AT_LOGIN}\nIcon={APP_ID}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            quoted(&program.to_string_lossy())
        ),
    )
}

/// A program's path as the `Exec` key of a desktop entry takes it: quoted, with the characters
/// that mean something inside quotes or to the key itself escaped.
fn quoted(path: &str) -> String {
    let mut quoted = String::from("\"");
    for character in path.chars() {
        match character {
            '"' | '`' | '$' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            // A percent sign starts a field code in an `Exec` key unless it is doubled.
            '%' => quoted.push_str("%%"),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_path_is_quoted_the_way_a_desktop_entry_reads_it() {
        assert_eq!(quoted("/usr/bin/nativewarden"), "\"/usr/bin/nativewarden\"");
        assert_eq!(
            quoted("/home/a b/50%/it's \"here\"$"),
            "\"/home/a b/50%%/it's \\\"here\\\"\\$\""
        );
    }
}
