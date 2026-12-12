//! CBOR (RFC 8949) decoder for Bitwarden's newer COSE encryption format.
//!
//! COSE keys, COSE envelopes, and sealed vault items are all encoded in CBOR. This module
//! only decodes CBOR; this crate does not encode it.
//!
//! Because COSE headers are parsed before authentication, this decoder is defensive against
//! untrusted input: it never pre-allocates from untrusted length prefixes, enforces
//! [`MAX_DEPTH`] and [`MAX_VALUES`], rejects trailing bytes, and rejects indefinite-length
//! strings and unassigned simple values.

use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// Maximum container/tag nesting depth, preventing stack exhaustion on crafted inputs.
pub const MAX_DEPTH: usize = 64;

/// Maximum total CBOR values decoded from a single input, bounding memory amplification.
/// Sealed vault items typically contain tens to hundreds of values.
pub const MAX_VALUES: usize = 1 << 16;

/// A decoded CBOR value.
///
/// Decoded values often contain keys or vault data, so contents are zeroized on drop and
/// redacted in `Debug` output.
#[derive(Clone, PartialEq)]
pub enum Value {
    /// Integer in CBOR's full range (−2⁶⁴ to 2⁶⁴ − 1, wider than `i64`).
    Integer(i128),
    /// Byte string.
    Bytes(Vec<u8>),
    /// UTF-8 text string.
    Text(String),
    /// Array of values.
    Array(Vec<Value>),
    /// Key-value pairs in wire order. Duplicate keys are not rejected here; callers looking
    /// up entries must handle or reject duplicates.
    Map(Vec<(Value, Value)>),
    /// Semantic tag wrapping a value.
    Tagged(u64, Box<Value>),
    /// Boolean.
    Bool(bool),
    /// Null or undefined (both decode to `Null`).
    Null,
    /// Floating-point number (decoded from half, single, or double precision).
    Float(f64),
}

/// Decodes a single CBOR value from `bytes`, rejecting any trailing data.
pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
    let mut reader = Reader {
        rest: bytes,
        values: 0,
    };
    let value = reader.value(0)?;
    if !reader.rest.is_empty() {
        return Err(Error::Malformed("trailing bytes after CBOR value"));
    }
    Ok(value)
}

impl Value {
    pub(crate) fn as_integer(&self) -> Option<i128> {
        match self {
            Value::Integer(integer) => Some(*integer),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    // Because `Value` implements `Drop`, fields cannot be moved out directly; these helpers
    // take ownership using `std::mem::take`.

    /// Takes the byte vector from `Value::Bytes` wrapped in `Zeroizing`.
    pub(crate) fn take_bytes(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Value::Bytes(bytes) => Some(Zeroizing::new(std::mem::take(bytes))),
            _ => None,
        }
    }

    /// Takes the elements from `Value::Array`.
    pub(crate) fn take_array(&mut self) -> Option<Vec<Value>> {
        match self {
            Value::Array(items) => Some(std::mem::take(items)),
            _ => None,
        }
    }

    /// Takes the key-value pairs from `Value::Map`.
    pub(crate) fn take_map(&mut self) -> Option<Vec<(Value, Value)>> {
        match self {
            Value::Map(pairs) => Some(std::mem::take(pairs)),
            _ => None,
        }
    }
}

impl Drop for Value {
    fn drop(&mut self) {
        match self {
            Value::Integer(integer) => integer.zeroize(),
            Value::Bytes(bytes) => bytes.zeroize(),
            Value::Text(text) => text.zeroize(),
            Value::Bool(bool) => bool.zeroize(),
            Value::Float(float) => float.zeroize(),
            // Nested values zeroize themselves when dropped.
            Value::Array(_) | Value::Map(_) | Value::Tagged(..) | Value::Null => {}
        }
    }
}

/// CBOR break stop code ending an indefinite-length array or map.
const BREAK: u8 = 0xff;

struct Reader<'a> {
    rest: &'a [u8],
    /// Total values started so far.
    values: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, Error> {
        let (&byte, rest) = self.rest.split_first().ok_or(CUT_SHORT)?;
        self.rest = rest;
        Ok(byte)
    }

    fn take(&mut self, length: u64) -> Result<&'a [u8], Error> {
        // Validate the claimed length against the remaining slice before slicing.
        let length = usize::try_from(length).map_err(|_| CUT_SHORT)?;
        if length > self.rest.len() {
            return Err(CUT_SHORT);
        }
        let (taken, rest) = self.rest.split_at(length);
        self.rest = rest;
        Ok(taken)
    }

    /// Reads the CBOR argument following the initial byte (count, length, or integer value).
    /// Returns `None` for the indefinite-length marker (additional info 31).
    fn argument(&mut self, short: u8) -> Result<Option<u64>, Error> {
        let width = match short {
            0..=23 => return Ok(Some(u64::from(short))),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            31 => return Ok(None),
            _ => return Err(Error::Malformed("reserved CBOR additional info")),
        };
        let mut number = 0;
        for &byte in self.take(width)? {
            number = number << 8 | u64::from(byte);
        }
        Ok(Some(number))
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Malformed("CBOR nesting depth exceeded"));
        }
        self.values += 1;
        if self.values > MAX_VALUES {
            return Err(Error::Malformed("CBOR value count limit exceeded"));
        }
        let first = self.byte()?;
        let (kind, short) = (first >> 5, first & 0x1f);
        if kind == 7 {
            return self.simple(short);
        }
        let argument = self.argument(short)?;
        // Only arrays and maps are allowed to use indefinite length.
        let counted = || argument.ok_or(Error::Malformed("unexpected indefinite-length CBOR item"));
        Ok(match kind {
            0 => Value::Integer(i128::from(counted()?)),
            1 => Value::Integer(-1 - i128::from(counted()?)),
            2 => Value::Bytes(self.take(counted()?)?.to_vec()),
            3 => Value::Text(
                std::str::from_utf8(self.take(counted()?)?)
                    .map_err(|_| Error::Malformed("CBOR text is not valid UTF-8"))?
                    .to_owned(),
            ),
            4 => {
                // Grow dynamically rather than pre-allocating from the untrusted count.
                let mut items = Vec::new();
                while self.another(argument, items.len())? {
                    items.push(self.value(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => {
                let mut pairs = Vec::new();
                while self.another(argument, pairs.len())? {
                    let key = self.value(depth + 1)?;
                    pairs.push((key, self.value(depth + 1)?));
                }
                Value::Map(pairs)
            }
            _ => Value::Tagged(counted()?, Box::new(self.value(depth + 1)?)),
        })
    }

    /// Returns whether an array or map with `read` items so far has another item remaining.
    fn another(&mut self, count: Option<u64>, read: usize) -> Result<bool, Error> {
        match count {
            Some(count) => Ok((read as u64) < count),
            None if self.rest.first() == Some(&BREAK) => {
                self.rest = &self.rest[1..];
                Ok(false)
            }
            None => Ok(true),
        }
    }

    /// Decodes CBOR major type 7 (booleans, null/undefined, and floats).
    fn simple(&mut self, short: u8) -> Result<Value, Error> {
        Ok(match short {
            20 => Value::Bool(false),
            21 => Value::Bool(true),
            22 | 23 => Value::Null,
            25 => {
                let bits = self.take(2)?;
                Value::Float(half(u16::from_be_bytes([bits[0], bits[1]])))
            }
            26 => {
                let bits = self.take(4)?.try_into().expect("4 bytes read");
                Value::Float(f64::from(f32::from_be_bytes(bits)))
            }
            27 => {
                let bits = self.take(8)?.try_into().expect("8 bytes read");
                Value::Float(f64::from_be_bytes(bits))
            }
            // Break stop code outside an indefinite-length container.
            31 => return Err(Error::Malformed("unexpected CBOR break byte")),
            _ => return Err(Error::Malformed("unsupported CBOR simple value")),
        })
    }
}

const CUT_SHORT: Error = Error::Malformed("truncated CBOR data");

/// Decodes an IEEE 754 binary16 (half-precision) float to `f64`.
fn half(bits: u16) -> f64 {
    let exponent = i32::from(bits >> 10 & 0x1f);
    let fraction = f64::from(bits & 0x3ff);
    let magnitude = match exponent {
        0 => fraction * 2f64.powi(-24),
        31 if fraction == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (fraction + 1024.0) * 2f64.powi(exponent - 25),
    };
    if bits & 0x8000 == 0 {
        magnitude
    } else {
        -magnitude
    }
}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Integer(_) => f.write_str("Integer(..)"),
            Value::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            Value::Text(text) => write!(f, "Text({} bytes)", text.len()),
            Value::Array(items) => f.debug_list().entries(items).finish(),
            Value::Map(pairs) => f
                .debug_map()
                .entries(pairs.iter().map(|(key, value)| (key, value)))
                .finish(),
            Value::Tagged(tag, value) => write!(f, "Tagged({tag}, {value:?})"),
            Value::Bool(_) => f.write_str("Bool(..)"),
            Value::Null => f.write_str("Null"),
            Value::Float(_) => f.write_str("Float(..)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(hex: &str) -> Result<Value, Error> {
        decode(&data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap())
    }

    fn text(text: &str) -> Value {
        Value::Text(text.to_owned())
    }

    /// Test vectors from RFC 8949 Appendix A for all supported CBOR types.
    #[test]
    fn the_examples_in_the_specification_read_as_it_says() {
        for (hex, integer) in [
            ("00", 0),
            ("01", 1),
            ("0a", 10),
            ("17", 23),
            ("1818", 24),
            ("1819", 25),
            ("1864", 100),
            ("1903e8", 1000),
            ("1a000f4240", 1_000_000),
            ("1b000000e8d4a51000", 1_000_000_000_000),
            ("1bffffffffffffffff", 18_446_744_073_709_551_615),
            ("3bffffffffffffffff", -18_446_744_073_709_551_616),
            ("20", -1),
            ("29", -10),
            ("3863", -100),
            ("3903e7", -1000),
        ] {
            assert_eq!(read(hex), Ok(Value::Integer(integer)), "{hex}");
        }
        for (hex, float) in [
            ("f90000", 0.0),
            ("f93c00", 1.0),
            ("fb3ff199999999999a", 1.1),
            ("f93e00", 1.5),
            ("f97bff", 65504.0),
            ("fa47c35000", 100_000.0),
            ("fa7f7fffff", 3.402_823_466_385_288_6e38),
            ("fb7e37e43c8800759c", 1.0e300),
            ("f90001", 5.960_464_477_539_063e-8),
            ("f90400", 0.000_061_035_156_25),
            ("f9c400", -4.0),
            ("fbc010666666666666", -4.1),
            ("f97c00", f64::INFINITY),
            ("f9fc00", f64::NEG_INFINITY),
            ("fa7f800000", f64::INFINITY),
            ("fbfff0000000000000", f64::NEG_INFINITY),
        ] {
            assert_eq!(read(hex), Ok(Value::Float(float)), "{hex}");
        }
        // Check -0.0 sign bit explicitly since -0.0 == 0.0.
        assert!(matches!(read("f98000"), Ok(Value::Float(zero)) if zero.is_sign_negative()));
        for hex in ["f97e00", "fa7fc00000", "fb7ff8000000000000"] {
            assert!(
                matches!(read(hex), Ok(Value::Float(nan)) if nan.is_nan()),
                "{hex}"
            );
        }

        assert_eq!(read("f4"), Ok(Value::Bool(false)));
        assert_eq!(read("f5"), Ok(Value::Bool(true)));
        assert_eq!(read("f6"), Ok(Value::Null));
        assert_eq!(read("f7"), Ok(Value::Null));

        assert_eq!(read("40"), Ok(Value::Bytes(vec![])));
        assert_eq!(read("4401020304"), Ok(Value::Bytes(vec![1, 2, 3, 4])));
        assert_eq!(read("60"), Ok(text("")));
        assert_eq!(read("6161"), Ok(text("a")));
        assert_eq!(read("6449455446"), Ok(text("IETF")));
        assert_eq!(read("62225c"), Ok(text("\"\\")));
        assert_eq!(read("62c3bc"), Ok(text("ü")));
        assert_eq!(read("63e6b0b4"), Ok(text("水")));
        assert_eq!(read("64f0908591"), Ok(text("𐅑")));

        let one_to_three = || Value::Array((1..=3).map(Value::Integer).collect());
        let nested = || {
            Value::Array(vec![
                Value::Integer(1),
                Value::Array(vec![Value::Integer(2), Value::Integer(3)]),
                Value::Array(vec![Value::Integer(4), Value::Integer(5)]),
            ])
        };
        assert_eq!(read("80"), Ok(Value::Array(vec![])));
        assert_eq!(read("83010203"), Ok(one_to_three()));
        assert_eq!(read("8301820203820405"), Ok(nested()));
        assert_eq!(
            read("98190102030405060708090a0b0c0d0e0f101112131415161718181819"),
            Ok(Value::Array((1..=25).map(Value::Integer).collect()))
        );
        assert_eq!(read("a0"), Ok(Value::Map(vec![])));
        assert_eq!(
            read("a201020304"),
            Ok(Value::Map(vec![
                (Value::Integer(1), Value::Integer(2)),
                (Value::Integer(3), Value::Integer(4)),
            ]))
        );
        assert_eq!(
            read("a26161016162820203"),
            Ok(Value::Map(vec![
                (text("a"), Value::Integer(1)),
                (
                    text("b"),
                    Value::Array(vec![Value::Integer(2), Value::Integer(3)])
                ),
            ]))
        );
        assert_eq!(
            read("826161a161626163"),
            Ok(Value::Array(vec![
                text("a"),
                Value::Map(vec![(text("b"), text("c"))])
            ]))
        );

        assert_eq!(
            read("c074323031332d30332d32315432303a30343a30305a"),
            Ok(Value::Tagged(0, Box::new(text("2013-03-21T20:04:00Z"))))
        );
        assert_eq!(
            read("c11a514b67b0"),
            Ok(Value::Tagged(1, Box::new(Value::Integer(1_363_896_240))))
        );
        assert_eq!(
            read("d74401020304"),
            Ok(Value::Tagged(23, Box::new(Value::Bytes(vec![1, 2, 3, 4]))))
        );

        // Indefinite-length arrays and maps.
        assert_eq!(read("9fff"), Ok(Value::Array(vec![])));
        assert_eq!(read("9f018202039f0405ffff"), Ok(nested()));
        assert_eq!(read("9f01820203820405ff"), Ok(nested()));
        assert_eq!(read("83018202039f0405ff"), Ok(nested()));
        assert_eq!(read("83019f0203ff820405"), Ok(nested()));
        assert_eq!(
            read("bf61610161629f0203ffff"),
            Ok(Value::Map(vec![
                (text("a"), Value::Integer(1)),
                (
                    text("b"),
                    Value::Array(vec![Value::Integer(2), Value::Integer(3)])
                ),
            ]))
        );
        assert_eq!(
            read("826161bf61626163ff"),
            Ok(Value::Array(vec![
                text("a"),
                Value::Map(vec![(text("b"), text("c"))])
            ]))
        );
        assert_eq!(
            read("bf6346756ef563416d7421ff"),
            Ok(Value::Map(vec![
                (text("Fun"), Value::Bool(true)),
                (text("Amt"), Value::Integer(-2)),
            ]))
        );
    }

    #[test]
    fn what_is_not_one_whole_value_is_refused() {
        for (hex, why) in [
            ("", "empty input"),
            ("0000", "trailing value"),
            ("f6ff", "trailing break byte"),
            ("18", "truncated 1-byte uint"),
            ("1b00000000000000", "truncated 8-byte uint"),
            ("44010203", "truncated byte string"),
            ("64494554", "truncated text string"),
            ("830102", "truncated array"),
            ("a2010203", "map missing value"),
            ("9f0102", "unterminated indefinite-length array"),
            ("bf6161", "unterminated indefinite-length map mid-entry"),
            ("bf6161ff", "break byte mid-entry in indefinite-length map"),
            ("c0", "tag without payload"),
            ("f9", "truncated float16"),
            ("ff", "stray break byte"),
            ("62c328", "invalid UTF-8 text"),
            ("1c", "reserved additional info 28"),
            ("1d", "reserved additional info 29"),
            ("1e", "reserved additional info 30"),
            ("5c", "reserved length info 28"),
            ("1f", "indefinite-length uint"),
            ("3f", "indefinite-length negint"),
            ("df00", "indefinite-length tag"),
            ("5f42010243030405ff", "indefinite-length byte string"),
            (
                "7f657374726561646d696e67ff",
                "indefinite-length text string",
            ),
            ("f0", "unassigned simple value 16"),
            ("f8ff", "unassigned simple value 255"),
            ("f818", "simple value 24"),
            // Huge claimed lengths must fail without allocating.
            ("5bffffffffffffffff", "u64::MAX byte string length"),
            ("9bffffffffffffffff", "u64::MAX array length"),
            ("bb7fffffffffffffff01", "huge map length"),
        ] {
            assert!(
                matches!(read(hex), Err(Error::Malformed(_))),
                "{why}: {hex}"
            );
        }
    }

    #[test]
    fn nesting_stops_at_the_limit_and_not_at_the_end_of_the_stack() {
        let nested = |depth: usize, opening: u8| {
            let mut bytes = vec![opening; depth];
            bytes.push(0x00);
            bytes
        };
        // Nested arrays and nested tags.
        for opening in [0x81, 0xc1] {
            assert!(decode(&nested(MAX_DEPTH, opening)).is_ok());
            assert_eq!(
                decode(&nested(MAX_DEPTH + 1, opening)),
                Err(Error::Malformed("CBOR nesting depth exceeded"))
            );
            assert!(decode(&nested(1_000_000, opening)).is_err());
        }
        // Maps nested through values and through keys.
        let mut through_values = [0xa1, 0x00].repeat(100_000);
        through_values.push(0x00);
        assert!(decode(&through_values).is_err());
        assert!(decode(&vec![0xa1; 100_000]).is_err());
        assert!(decode(&vec![0x9f; 100_000]).is_err());
        assert!(decode(&vec![0xbf; 100_000]).is_err());
    }

    #[test]
    fn there_is_a_limit_to_how_many_values_are_read() {
        // An array counts as one value, plus each element inside it.
        let list_of = |items: usize| {
            let mut bytes = vec![0x9f];
            bytes.resize(1 + items, 0x00);
            bytes.push(BREAK);
            bytes
        };
        assert!(decode(&list_of(MAX_VALUES - 1)).is_ok());
        assert_eq!(
            decode(&list_of(MAX_VALUES)),
            Err(Error::Malformed("CBOR value count limit exceeded"))
        );
        // Enforced regardless of nesting or definite vs. indefinite length.
        let mut counted = vec![0x9a, 0x00, 0x10, 0x00, 0x00];
        counted.resize(5 + (1 << 20), 0xf6);
        assert!(decode(&counted).is_err());
        let pairs = [0xa1, 0x00].repeat(MAX_DEPTH / 2);
        let mut nested = [0x82].repeat(MAX_DEPTH / 2);
        nested.extend(pairs.repeat(4 * MAX_VALUES / MAX_DEPTH));
        assert!(decode(&nested).is_err());
        // A single large byte string counts as only one value.
        let mut long = vec![0x5a, 0x00, 0x10, 0x00, 0x00];
        long.resize(5 + (1 << 20), 0xaa);
        assert!(decode(&long).is_ok());
    }

    #[test]
    fn printing_a_value_shows_its_shape_and_not_its_contents() {
        let value = read("a2646e616d65667365637265746470696e731a00bc614e").unwrap();
        let printed = format!("{value:?}");
        assert_eq!(
            printed,
            "{Text(4 bytes): Text(6 bytes), Text(4 bytes): Integer(..)}"
        );
        assert!(!printed.contains("secret") && !printed.contains("12345678"));
    }
}
