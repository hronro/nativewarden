//! Password generation.

use serde::{Deserialize, Serialize};

use crate::{
    crypto::random_block,
    error::{Error, Result},
};

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
/// Symbols used by Bitwarden's generator, widely accepted across websites.
const SYMBOLS: &[u8] = b"!@#$%^&*";
/// Visually ambiguous characters (`l`, `I`, `O`, `1`, `0`), matching Bitwarden's generator.
const AMBIGUOUS: &[u8] = b"lIO10";

/// Maximum generated password length. Also keeps every random index bound below 256 so each draw
/// needs only a single byte.
const MAX_LENGTH: usize = 128;

/// Options controlling password generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordOptions {
    /// Total password length.
    pub length: usize,
    /// Include lowercase letters (`a`–`z`).
    pub lowercase: bool,
    /// Include uppercase letters (`A`–`Z`).
    pub uppercase: bool,
    /// Include digits (`0`–`9`).
    pub digits: bool,
    /// Include symbols (`!@#$%^&*`).
    pub symbols: bool,
    /// Exclude visually ambiguous characters (`l`, `I`, `O`, `1`, `0`).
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
    /// Returns the enabled character sets after filtering out ambiguous characters if requested.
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

    /// Validates that these options can produce a password.
    pub fn check(&self) -> Result<()> {
        let kinds = self.kinds().len();
        if kinds == 0 {
            return Err(Error::InvalidInput(
                "password must include at least one character set".into(),
            ));
        }
        if self.length < kinds || self.length > MAX_LENGTH {
            return Err(Error::InvalidInput(format!(
                "password length must be between {kinds} and {MAX_LENGTH} characters"
            )));
        }
        Ok(())
    }
}

/// Generates a random password containing at least one character from every enabled set.
pub fn generate_password(options: &PasswordOptions) -> Result<String> {
    options.check()?;
    let kinds = options.kinds();

    let mut random = Random::new();
    let all: Vec<u8> = kinds.concat();
    // Pick one character from each required set, fill the rest from the combined pool, then
    // Fisher-Yates shuffle so guaranteed characters are distributed uniformly.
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
    Ok(String::from_utf8(password).expect("generated password is valid ASCII"))
}

/// Buffered CSPRNG stream drawing 32-byte blocks from the OS.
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

    /// Returns a uniform random integer in `0..bound` (`1 <= bound <= 256`) using rejection
    /// sampling to avoid modulo bias.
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

/// Returns the symbol set used by the password generator, for display in client UIs.
pub fn symbols() -> &'static str {
    // Guaranteed ASCII.
    std::str::from_utf8(SYMBOLS).unwrap_or_default()
}

/// Optional per-request overrides applied on top of the saved [`PasswordOptions`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasswordWishes {
    /// Password length override.
    pub length: Option<usize>,
    /// Whether to include lowercase letters.
    pub lowercase: Option<bool>,
    /// Whether to include uppercase letters.
    pub uppercase: Option<bool>,
    /// Whether to include digits.
    pub digits: Option<bool>,
    /// Whether to include symbols.
    pub symbols: Option<bool>,
    /// Whether to exclude visually ambiguous characters.
    pub avoid_ambiguous: Option<bool>,
}

impl PasswordOptions {
    /// Returns a copy of these options with any `Some` fields from `wishes` applied.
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

/// Character category for color-coded password display so digits, letters, and symbols are
/// visually distinct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharacterKind {
    /// A letter (any Unicode script) or whitespace.
    Letter,
    /// A numeric digit.
    Digit,
    /// Punctuation or symbol.
    Other,
}

/// Classifies a character for syntax-highlighted password display across all clients.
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
        // Without overrides, the saved settings are returned unchanged.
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
            // All character sets remain present even with ambiguous characters excluded.
            for kind in [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS] {
                assert!(has(&password, kind), "{password}");
            }
        }
        // When allowed, ambiguous characters reliably appear in a 128-character password.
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
        // Partial JSON (e.g., from an older version) fills missing fields with defaults.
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
        // Over enough draws, every allowed character should appear at least once.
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
        // Every character produced by the generator maps to its expected category.
        for symbol in SYMBOLS {
            assert_eq!(character_kind(*symbol as char), CharacterKind::Other);
        }
        for digit in DIGITS {
            assert_eq!(character_kind(*digit as char), CharacterKind::Digit);
        }
    }
}
