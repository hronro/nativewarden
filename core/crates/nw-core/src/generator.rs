//! Generating passwords.

use serde::{Deserialize, Serialize};

use crate::{
    crypto::random_block,
    error::{Error, Result},
};

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
/// The symbols Bitwarden's own generator uses, which most sites accept.
const SYMBOLS: &[u8] = b"!@#$%^&*";
/// Characters that are taken for one another when a password is read off a screen or a
/// piece of paper and typed in: the letters l, I and O and the digits 1 and 0. Bitwarden's
/// own generator leaves out the same ones.
const AMBIGUOUS: &[u8] = b"lIO10";

/// The longest password this generates. It also keeps every random choice below 256 options,
/// which is what lets one random byte decide it.
const MAX_LENGTH: usize = 128;

/// What a generated password is made of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordOptions {
    /// How many characters.
    pub length: usize,
    /// Include `a` to `z`.
    pub lowercase: bool,
    /// Include `A` to `Z`.
    pub uppercase: bool,
    /// Include `0` to `9`.
    pub digits: bool,
    /// Include `!@#$%^&*`.
    pub symbols: bool,
    /// Leave out the characters that are taken for one another: l, I, O, 1 and 0.
    #[serde(default)]
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

impl PasswordOptions {
    /// The kinds of character that were asked for, each as the characters it may be.
    fn kinds(&self) -> Vec<Vec<u8>> {
        [
            (self.lowercase, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(wanted, _)| *wanted)
        .map(|(_, characters)| {
            characters
                .iter()
                .copied()
                .filter(|character| !self.avoid_ambiguous || !AMBIGUOUS.contains(character))
                .collect()
        })
        .collect()
    }

    /// Says what is wrong with the options, if a password cannot be made from them.
    pub fn check(&self) -> Result<()> {
        let kinds = self.kinds().len();
        if kinds == 0 {
            return Err(Error::InvalidInput(
                "a password needs at least one kind of character".into(),
            ));
        }
        if self.length < kinds || self.length > MAX_LENGTH {
            return Err(Error::InvalidInput(format!(
                "a password with these kinds of character can be {kinds} to {MAX_LENGTH} characters long"
            )));
        }
        Ok(())
    }
}

/// Generates a password with at least one character from every kind that was asked for.
pub fn generate_password(options: &PasswordOptions) -> Result<String> {
    options.check()?;
    let kinds = options.kinds();

    let mut random = Random::new();
    let all: Vec<u8> = kinds.concat();
    // One character of each kind, the rest from all of them together, and then a shuffle so
    // that the guaranteed ones are not always at the front.
    let mut password: Vec<u8> = kinds
        .iter()
        .map(|kind| kind[random.below(kind.len())])
        .collect();
    while password.len() < options.length {
        password.push(all[random.below(all.len())]);
    }
    for last in (1..password.len()).rev() {
        password.swap(last, random.below(last + 1));
    }
    Ok(String::from_utf8(password).expect("every character is ASCII"))
}

/// A stream of secure random bytes, drawn from the operating system a block at a time.
struct Random {
    block: [u8; 32],
    used: usize,
}

impl Random {
    fn new() -> Self {
        Self {
            block: random_block(),
            used: 0,
        }
    }

    fn byte(&mut self) -> u8 {
        if self.used == self.block.len() {
            self.block = random_block();
            self.used = 0;
        }
        self.used += 1;
        self.block[self.used - 1]
    }

    /// A uniformly random number below `bound`, which must be between 1 and 256.
    ///
    /// Taking a byte modulo `bound` would favour the low numbers whenever 256 is not a multiple
    /// of `bound`, so bytes from the uneven tail are thrown away and drawn again.
    fn below(&mut self, bound: usize) -> usize {
        debug_assert!((1..=256).contains(&bound));
        let even_part = 256 - 256 % bound;
        loop {
            let byte = usize::from(self.byte());
            if byte < even_part {
                return byte % bound;
            }
        }
    }
}

/// The symbols a password is made with, for a shell to show where that is chosen.
pub fn symbols() -> &'static str {
    // Bytes of ASCII, every one.
    std::str::from_utf8(SYMBOLS).unwrap_or_default()
}

/// What is asked of one password, over what the settings say a password is made of: each
/// is as the settings have it unless it is said here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasswordWishes {
    /// How many characters.
    pub length: Option<usize>,
    /// Whether to use lower-case letters.
    pub lowercase: Option<bool>,
    /// Whether to use upper-case letters.
    pub uppercase: Option<bool>,
    /// Whether to use digits.
    pub digits: Option<bool>,
    /// Whether to use symbols.
    pub symbols: Option<bool>,
    /// Whether to leave out the characters that are taken for one another.
    pub avoid_ambiguous: Option<bool>,
}

impl PasswordOptions {
    /// These, with whatever `wishes` says otherwise.
    pub fn with(&self, wishes: &PasswordWishes) -> PasswordOptions {
        PasswordOptions {
            length: wishes.length.unwrap_or(self.length),
            lowercase: wishes.lowercase.unwrap_or(self.lowercase),
            uppercase: wishes.uppercase.unwrap_or(self.uppercase),
            digits: wishes.digits.unwrap_or(self.digits),
            symbols: wishes.symbols.unwrap_or(self.symbols),
            avoid_ambiguous: wishes.avoid_ambiguous.unwrap_or(self.avoid_ambiguous),
        }
    }
}

/// What a character of a password is, for a shell that shows the kinds apart, so that a zero
/// is not taken for an O nor a one for an l.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharacterKind {
    /// A letter, of any alphabet, or a space.
    Letter,
    /// A digit.
    Digit,
    /// Anything else: punctuation and symbols.
    Other,
}

/// Which of the three a character is. Every shell asks here, so that what is a digit in one
/// is a digit in the next.
pub fn character_kind(character: char) -> CharacterKind {
    if character.is_numeric() {
        CharacterKind::Digit
    } else if character.is_alphabetic() || character.is_whitespace() {
        CharacterKind::Letter
    } else {
        CharacterKind::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(password: &str, characters: &[u8]) -> bool {
        password.bytes().any(|byte| characters.contains(&byte))
    }

    #[test]
    fn the_default_has_every_kind_and_the_right_length() {
        for _ in 0..200 {
            let password = generate_password(&PasswordOptions::default()).unwrap();
            assert_eq!(password.len(), 20);
            for kind in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
                assert!(has(&password, kind), "{password}");
            }
        }
    }

    #[test]
    fn what_is_asked_of_one_password_goes_over_what_the_settings_say() {
        let settings = PasswordOptions {
            length: 33,
            symbols: false,
            avoid_ambiguous: true,
            ..PasswordOptions::default()
        };
        // Nothing asked: as the settings have it.
        assert_eq!(settings.with(&PasswordWishes::default()), settings);
        let asked = settings.with(&PasswordWishes {
            length: Some(12),
            digits: Some(false),
            symbols: Some(true),
            avoid_ambiguous: Some(false),
            ..PasswordWishes::default()
        });
        assert_eq!(
            asked,
            PasswordOptions {
                length: 12,
                lowercase: true,
                uppercase: true,
                digits: false,
                symbols: true,
                avoid_ambiguous: false,
            }
        );
    }

    #[test]
    fn characters_that_are_taken_for_one_another_can_be_left_out() {
        let options = PasswordOptions {
            length: 128,
            avoid_ambiguous: true,
            ..PasswordOptions::default()
        };
        for _ in 0..200 {
            let password = generate_password(&options).unwrap();
            assert!(!has(&password, AMBIGUOUS), "{password}");
            // Every kind is still there: each has plenty left.
            for kind in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
                assert!(has(&password, kind), "{password}");
            }
        }
        // Left in, they turn up, in a password this long as good as always.
        let with = PasswordOptions {
            length: 128,
            ..PasswordOptions::default()
        };
        assert!((0..50).any(|_| has(&generate_password(&with).unwrap(), AMBIGUOUS)));
    }

    #[test]
    fn options_that_no_password_can_be_made_from_are_said_to_be_that() {
        assert!(PasswordOptions::default().check().is_ok());
        let nothing = PasswordOptions {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordOptions::default()
        };
        assert!(matches!(nothing.check(), Err(Error::InvalidInput(_))));
        for length in [0, 3, 129] {
            let options = PasswordOptions {
                length,
                ..PasswordOptions::default()
            };
            assert!(
                matches!(options.check(), Err(Error::InvalidInput(_))),
                "{length}"
            );
        }
        // Options written down by an earlier version, or by hand, with parts left out.
        let partial: PasswordOptions =
            serde_json::from_str(r#"{"length": 32, "symbols": false}"#).unwrap();
        assert_eq!(
            partial,
            PasswordOptions {
                length: 32,
                symbols: false,
                ..PasswordOptions::default()
            }
        );
    }

    #[test]
    fn only_the_kinds_asked_for_appear() {
        let options = PasswordOptions {
            length: 64,
            uppercase: false,
            symbols: false,
            ..PasswordOptions::default()
        };
        for _ in 0..50 {
            let password = generate_password(&options).unwrap();
            assert_eq!(password.len(), 64);
            assert!(has(&password, LOWERCASE) && has(&password, DIGITS));
            assert!(
                !has(&password, UPPERCASE) && !has(&password, SYMBOLS),
                "{password}"
            );
        }
    }

    #[test]
    fn the_shortest_password_has_one_of_each_kind() {
        let options = PasswordOptions {
            length: 4,
            ..PasswordOptions::default()
        };
        let password = generate_password(&options).unwrap();
        for kind in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
            assert_eq!(
                password.bytes().filter(|byte| kind.contains(byte)).count(),
                1
            );
        }
    }

    #[test]
    fn impossible_requests_are_refused() {
        let none = PasswordOptions {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordOptions::default()
        };
        assert!(generate_password(&none).is_err());
        for length in [0, 3, MAX_LENGTH + 1] {
            let options = PasswordOptions {
                length,
                ..PasswordOptions::default()
            };
            assert!(generate_password(&options).is_err(), "length {length}");
        }
    }

    #[test]
    fn two_passwords_differ_and_every_character_gets_used() {
        assert_ne!(
            generate_password(&PasswordOptions::default()).unwrap(),
            generate_password(&PasswordOptions::default()).unwrap()
        );
        // Over many draws every allowed character should turn up; a biased or stuck generator
        // would leave gaps.
        let options = PasswordOptions {
            length: MAX_LENGTH,
            ..PasswordOptions::default()
        };
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            seen.extend(generate_password(&options).unwrap().bytes());
        }
        let expected = LOWERCASE.len() + UPPERCASE.len() + DIGITS.len() + SYMBOLS.len();
        assert_eq!(seen.len(), expected);
    }

    #[test]
    fn a_character_is_a_letter_a_digit_or_something_else() {
        for letter in ['a', 'Z', 'é', 'ß', 'я', ' '] {
            assert_eq!(character_kind(letter), CharacterKind::Letter, "{letter:?}");
        }
        for digit in ['0', '9', '٣'] {
            assert_eq!(character_kind(digit), CharacterKind::Digit, "{digit:?}");
        }
        for other in ['!', '@', '-', '_', '€', '.'] {
            assert_eq!(character_kind(other), CharacterKind::Other, "{other:?}");
        }
        // Whatever the generator makes a password of is one of the three it says it is.
        for symbol in SYMBOLS {
            assert_eq!(character_kind(*symbol as char), CharacterKind::Other);
        }
        for digit in DIGITS {
            assert_eq!(character_kind(*digit as char), CharacterKind::Digit);
        }
    }
}
