//! The keys that type a text, whatever keyboard layout the person has.
//!
//! A password must arrive as it is stored, and the keys that make a character differ from one
//! layout to the next. So nothing is typed on the person's own layout: the display server is
//! given keys that each make one character and nothing else, whichever modifier is held.

use std::fmt::Write as _;

use zeroize::Zeroizing;

/// The characters that every layout made here has a key for, in the order of their keys:
/// the two keys that are not characters, and all of printable ASCII.
///
/// A Wayland compositor shows a keyboard's layout to every app, so a layout made of only the
/// characters being typed would tell them all what a password is made of. Nearly every
/// password is made of these, and then the layout says nothing about it.
fn usual() -> impl Iterator<Item = char> {
    ['\t', '\n'].into_iter().chain(' '..='~')
}

/// The first key code of a layout. The codes below it are not keys.
const FIRST: u32 = 9;
/// The last key code a layout can have.
const LAST: u32 = 255;

/// Whether a key for `character` can be made. The control characters cannot, apart from the
/// two that are keys of their own.
fn is_typed(character: char) -> bool {
    matches!(character, '\t' | '\n') || !character.is_control()
}

/// The display server's number for the symbol that `character` is.
pub fn symbol(character: char) -> u32 {
    match character {
        '\t' => 0xff09,
        '\n' => 0xff0d,
        // Latin-1 has the numbers it had before Unicode; everything else is offset.
        ' '..='~' | '\u{a0}'..='\u{ff}' => character as u32,
        other => 0x0100_0000 | other as u32,
    }
}

/// A keyboard layout made for typing one text: each of its keys makes one character.
pub struct Layout {
    /// The characters the text has beside the usual ones, in the order of their keys.
    others: Vec<char>,
}

impl Layout {
    /// The layout that types `text`, or `None` if the text has more different characters
    /// than a keyboard has keys. Characters that no key can make are left out of the text.
    pub fn for_text(text: &str) -> Option<Self> {
        let mut others: Vec<char> = text
            .chars()
            .filter(|character| is_typed(*character) && !usual().any(|usual| usual == *character))
            .collect();
        others.sort_unstable();
        others.dedup();
        let keys = usual().count() + others.len();
        (keys as u32 <= LAST - FIRST + 1).then_some(Self { others })
    }

    /// The characters the layout has keys for, in the order of their keys.
    fn characters(&self) -> impl Iterator<Item = char> + '_ {
        usual().chain(self.others.iter().copied())
    }

    /// The key that makes `character`, by its code on a keyboard, which is eight less than
    /// the code the layout gives it. `None` for a character that is not typed.
    pub fn key(&self, character: char) -> Option<u32> {
        self.characters()
            .position(|has| has == character)
            .map(|place| FIRST + place as u32 - 8)
    }

    /// The keys that type `text`, in order.
    pub fn keys<'a>(&'a self, text: &'a str) -> impl Iterator<Item = u32> + 'a {
        text.chars().filter_map(|character| self.key(character))
    }

    /// The layout in the text format that Wayland compositors take. It names what the text
    /// has beside the usual characters, so it is wiped once it has been handed over.
    pub fn keymap(&self) -> Zeroizing<String> {
        let mut keymap = Zeroizing::new(String::from("xkb_keymap {\nxkb_keycodes \"nw\" {\n"));
        let _ = writeln!(keymap, "minimum = 8;\nmaximum = {LAST};");
        let count = self.characters().count();
        for place in 0..count {
            let _ = writeln!(keymap, "<K{place}> = {};", FIRST + place as u32);
        }
        // Every key has one level, so no modifier that happens to be held changes what it
        // makes. Nothing is taken from the layouts installed on the computer.
        keymap.push_str(
            "};\nxkb_types \"nw\" {\ntype \"ONE_LEVEL\" {\nmodifiers = none;\n\
             level_name[Level1] = \"Any\";\n};\n};\nxkb_compatibility \"nw\" {\n};\n\
             xkb_symbols \"nw\" {\n",
        );
        for (place, character) in self.characters().enumerate() {
            let _ = match character {
                '\t' => writeln!(
                    keymap,
                    "key <K{place}> {{ type = \"ONE_LEVEL\", [ Tab ] }};"
                ),
                '\n' => writeln!(
                    keymap,
                    "key <K{place}> {{ type = \"ONE_LEVEL\", [ Return ] }};"
                ),
                other => writeln!(
                    keymap,
                    "key <K{place}> {{ type = \"ONE_LEVEL\", [ U{:04X} ] }};",
                    other as u32
                ),
            };
        }
        keymap.push_str("};\n};\n");
        keymap
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write as _,
        process::{Command, Stdio},
    };

    use super::*;

    #[test]
    fn a_usual_password_is_typed_on_a_layout_that_says_nothing_about_it() {
        let plain = Layout::for_text("correct horse battery staple");
        let mixed = Layout::for_text("Tr0ub4dor&3 ~{}|\\\"'");
        let (plain, mixed) = (plain.unwrap(), mixed.unwrap());
        assert_eq!(*plain.keymap(), *mixed.keymap());
        assert_eq!(*plain.keymap(), *Layout::for_text("").unwrap().keymap());
    }

    #[test]
    fn every_character_has_a_key_of_its_own_and_is_typed_in_order() {
        let text = "aé\tß€\n😀a";
        let layout = Layout::for_text(text).unwrap();
        let keys: Vec<u32> = layout.keys(text).collect();
        assert_eq!(keys.len(), 8);
        assert_eq!(keys[0], keys[7], "the same character is the same key");
        let mut different = keys.clone();
        different.sort_unstable();
        different.dedup();
        assert_eq!(different.len(), 7);
        // Tab and Return are the keys they are on any keyboard, not characters.
        assert_eq!((keys[2], keys[5]), (1, 2));
        let keymap = layout.keymap();
        for symbol in [
            "[ Tab ]",
            "[ Return ]",
            "[ U0061 ]",
            "[ U00E9 ]",
            "[ U20AC ]",
            "[ U1F600 ]",
        ] {
            assert!(keymap.contains(symbol), "{symbol}");
        }
    }

    #[test]
    fn what_no_key_can_make_is_left_out() {
        let layout = Layout::for_text("a\u{7}b\u{9b}c\r\n").unwrap();
        assert_eq!(layout.keys("a\u{7}b\u{9b}c\r\n").count(), 4);
        // A keyboard has only so many keys.
        let many: String = ('\u{4e00}'..'\u{4f00}').collect();
        assert!(Layout::for_text(&many).is_none());
        let fits: String = ('\u{4e00}'..).take(150).collect();
        assert!(Layout::for_text(&fits).is_some());
    }

    #[test]
    fn a_symbol_is_numbered_the_way_display_servers_number_it() {
        assert_eq!(symbol('a'), 0x61);
        assert_eq!(symbol('é'), 0xe9);
        assert_eq!(symbol('€'), 0x0100_20ac);
        assert_eq!(symbol('😀'), 0x0101_f600);
        assert_eq!((symbol('\t'), symbol('\n')), (0xff09, 0xff0d));
    }

    /// The layout is in the format that compositors read, as the library they read it with
    /// sees for itself where its tools are installed.
    #[test]
    fn the_layout_is_one_that_compositors_accept() {
        let layout = Layout::for_text("pässwörd €😀").unwrap();
        let Ok(mut compiler) = Command::new("xkbcli")
            .args(["compile-keymap", "--from-xkb"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            eprintln!("skipped: there is no xkbcli on this machine");
            return;
        };
        compiler
            .stdin
            .take()
            .unwrap()
            .write_all(layout.keymap().as_bytes())
            .unwrap();
        let compiled = compiler.wait_with_output().unwrap();
        let (read, said) = (
            String::from_utf8_lossy(&compiled.stdout),
            String::from_utf8_lossy(&compiled.stderr),
        );
        // The tool prints the layout back as it understood it. That is what is looked at:
        // some versions of it report failure whatever they were given.
        assert!(!said.to_lowercase().contains("error"), "{said}");
        assert!(read.contains("xkb_symbols"), "nothing came back: {said}");
        // Each key came through with its symbol. A character beyond the first sixty-five
        // thousand is written with more zeros before it by some versions.
        for symbol in [
            "Tab",
            "Return",
            "U20AC",
            "1F600",
            "adiaeresis",
            "odiaeresis",
        ] {
            assert!(read.contains(symbol), "{symbol} is missing from:\n{read}");
        }
    }
}
