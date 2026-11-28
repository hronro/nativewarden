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

/// The longest password this generates. It also keeps every random choice below 256 options,
/// which is what lets one random byte decide it.
const MAX_LENGTH: usize = 128;

/// What a generated password is made of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

/// Generates a password with at least one character from every kind that was asked for.
pub fn generate_password(options: &PasswordOptions) -> Result<String> {
    let kinds: Vec<&[u8]> = [
        (options.lowercase, LOWERCASE),
        (options.uppercase, UPPERCASE),
        (options.digits, DIGITS),
        (options.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter_map(|(wanted, characters)| wanted.then_some(characters))
    .collect();
    if kinds.is_empty() {
        return Err(Error::InvalidInput(
            "a password needs at least one kind of character".into(),
        ));
    }
    if options.length < kinds.len() || options.length > MAX_LENGTH {
        return Err(Error::InvalidInput(format!(
            "a password with these kinds of character can be {} to {MAX_LENGTH} characters long",
            kinds.len()
        )));
    }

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
}
