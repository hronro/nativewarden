//! Time-based one-time passwords (RFC 6238), in the forms Bitwarden stores them.
//!
//! An item's TOTP field holds one of three things: a bare base32 secret, an `otpauth://totp/...`
//! URI that can also set the algorithm, digit count and period, or a `steam://SECRET` URI for
//! Steam Guard codes.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::error::{Error, Result};

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

struct Params {
    secret: Vec<u8>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    steam: bool,
}

/// How many seconds the code computed at `unix_time` stays valid, counting that second.
pub(crate) fn seconds_left(config: &str, unix_time: u64) -> Result<u64> {
    let period = period(config)?;
    Ok(period - unix_time % period)
}

/// How long a code made from this key lasts, in seconds.
pub(crate) fn period(config: &str) -> Result<u64> {
    Ok(parse(config)?.period)
}

/// Computes the code that `config` produces at `unix_time` (seconds since the epoch).
pub(crate) fn code(config: &str, unix_time: u64) -> Result<String> {
    let params = parse(config)?;
    let counter = (unix_time / params.period).to_be_bytes();

    macro_rules! mac {
        ($hash:ty) => {{
            let mut mac = Hmac::<$hash>::new_from_slice(&params.secret)
                .map_err(|_| invalid("the secret is not a usable key"))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    let digest = match params.algorithm {
        Algorithm::Sha1 => mac!(Sha1),
        Algorithm::Sha256 => mac!(Sha256),
        Algorithm::Sha512 => mac!(Sha512),
    };

    // Dynamic truncation: the low nibble of the last byte picks four bytes of the digest.
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let mut binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);

    if params.steam {
        let mut code = String::with_capacity(5);
        for _ in 0..5 {
            code.push(char::from(
                STEAM_ALPHABET[binary as usize % STEAM_ALPHABET.len()],
            ));
            binary /= STEAM_ALPHABET.len() as u32;
        }
        return Ok(code);
    }

    let modulus = 10u64.pow(params.digits);
    Ok(format!(
        "{:0width$}",
        u64::from(binary) % modulus,
        width = params.digits as usize
    ))
}

fn parse(config: &str) -> Result<Params> {
    let config = config.trim();
    let mut params = Params {
        secret: Vec::new(),
        algorithm: Algorithm::Sha1,
        digits: 6,
        period: 30,
        steam: false,
    };

    if let Some(secret) = strip_prefix_ignore_case(config, "steam://") {
        params.secret = decode_secret(secret)?;
        params.steam = true;
        return Ok(params);
    }

    if strip_prefix_ignore_case(config, "otpauth://").is_none() {
        params.secret = decode_secret(config)?;
        return Ok(params);
    }

    let url = reqwest::Url::parse(config).map_err(|_| invalid("the otpauth URI is malformed"))?;
    if !url
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case("totp"))
    {
        return Err(invalid("only time-based otpauth URIs are supported"));
    }
    let mut secret = None;
    for (key, value) in url.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(decode_secret(&value)?),
            "algorithm" => {
                params.algorithm = match value.to_ascii_uppercase().as_str() {
                    "SHA1" => Algorithm::Sha1,
                    "SHA256" => Algorithm::Sha256,
                    "SHA512" => Algorithm::Sha512,
                    _ => return Err(invalid("the algorithm is not SHA1, SHA256 or SHA512")),
                }
            }
            "digits" => {
                params.digits = value
                    .parse()
                    .ok()
                    .filter(|digits| (1..=10).contains(digits))
                    .ok_or_else(|| invalid("the digit count is out of range"))?;
            }
            "period" => {
                params.period = value
                    .parse()
                    .ok()
                    .filter(|period| *period > 0)
                    .ok_or_else(|| invalid("the period is not a positive number"))?;
            }
            _ => {}
        }
    }
    params.secret = secret.ok_or_else(|| invalid("the otpauth URI has no secret"))?;
    Ok(params)
}

/// Decodes a base32 secret the way authenticator apps accept it: any case, with or without
/// padding, and with spaces or dashes for readability.
fn decode_secret(secret: &str) -> Result<Vec<u8>> {
    let cleaned: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let decoded = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| invalid("the secret is not valid base32"))?;
    if decoded.is_empty() {
        return Err(invalid("the secret is empty"));
    }
    Ok(decoded)
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &value[prefix.len()..])
}

fn invalid(reason: &str) -> Error {
    Error::InvalidInput(format!(
        "the item's authenticator key cannot be used: {reason}"
    ))
}

/// A code as it is shown, which is not as it is typed or copied: in two halves with a
/// space between, as authenticator apps show one, where it has halves to speak of.
pub fn grouped(code: &str) -> String {
    let length = code.chars().count();
    if length <= 4 || !length.is_multiple_of(2) {
        return code.to_owned();
    }
    let half = code
        .char_indices()
        .nth(length / 2)
        .map_or(code.len(), |(at, _)| at);
    format!("{} {}", &code[..half], &code[half..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_shown_in_two_halves_where_it_has_them() {
        assert_eq!(grouped("123456"), "123 456");
        assert_eq!(grouped("12345678"), "1234 5678");
        // Too short to want it, or with no middle to put the space in.
        assert_eq!(grouped("1234"), "1234");
        assert_eq!(grouped("1234567"), "1234567");
        assert_eq!(grouped(""), "");
    }

    // The secrets from RFC 6238 appendix B, base32-encoded.
    const SHA1_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const SHA256_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    const SHA512_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

    fn uri(secret: &str, algorithm: &str) -> String {
        format!("otpauth://totp/Example:alice?secret={secret}&algorithm={algorithm}&digits=8")
    }

    #[test]
    fn matches_the_rfc_6238_vectors() {
        let vectors: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for &(time, sha1, sha256, sha512) in vectors {
            assert_eq!(code(&uri(SHA1_SECRET, "SHA1"), time).unwrap(), sha1);
            assert_eq!(code(&uri(SHA256_SECRET, "SHA256"), time).unwrap(), sha256);
            assert_eq!(code(&uri(SHA512_SECRET, "SHA512"), time).unwrap(), sha512);
        }
    }

    #[test]
    fn a_bare_secret_means_six_digits_sha1_and_thirty_seconds() {
        // The RFC's 8-digit SHA-1 code at T=59 is 94287082; six digits keeps the low six.
        assert_eq!(code(SHA1_SECRET, 59).unwrap(), "287082");
        // Lower case, spaces, dashes and padding are all tolerated.
        assert_eq!(
            code("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq==", 59).unwrap(),
            "287082"
        );
        // The code is stable within a period and changes at its boundary.
        assert_eq!(
            code(SHA1_SECRET, 30).unwrap(),
            code(SHA1_SECRET, 59).unwrap()
        );
        assert_ne!(
            code(SHA1_SECRET, 59).unwrap(),
            code(SHA1_SECRET, 60).unwrap()
        );
    }

    #[test]
    fn the_period_and_digits_can_be_set() {
        let config = format!("otpauth://totp/x?secret={SHA1_SECRET}&period=60&digits=7");
        // With a 60-second period, T=59 is still counter 0 and T=60 is counter 1.
        assert_eq!(code(&config, 0).unwrap(), code(&config, 59).unwrap());
        assert_ne!(code(&config, 59).unwrap(), code(&config, 60).unwrap());
        assert_eq!(code(&config, 0).unwrap().len(), 7);
    }

    #[test]
    fn a_code_counts_down_to_the_end_of_its_period() {
        assert_eq!(seconds_left(SHA1_SECRET, 0).unwrap(), 30);
        assert_eq!(seconds_left(SHA1_SECRET, 29).unwrap(), 1);
        assert_eq!(seconds_left(SHA1_SECRET, 30).unwrap(), 30);
        let slow = format!("otpauth://totp/x?secret={SHA1_SECRET}&period=60");
        assert_eq!(seconds_left(&slow, 45).unwrap(), 15);
    }

    #[test]
    fn steam_codes_use_the_steam_alphabet() {
        let steam = code(&format!("steam://{SHA1_SECRET}"), 59).unwrap();
        assert_eq!(steam.len(), 5);
        assert!(steam.bytes().all(|byte| STEAM_ALPHABET.contains(&byte)));
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        for config in [
            "",
            "not base32!",
            "otpauth://hotp/x?secret=GEZDGNBV",
            "otpauth://totp/x",
            "otpauth://totp/x?secret=GEZDGNBV&digits=0",
            "otpauth://totp/x?secret=GEZDGNBV&period=0",
            "otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5",
        ] {
            assert!(code(config, 59).is_err(), "{config:?} should be rejected");
        }
    }
}
