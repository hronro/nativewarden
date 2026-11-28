//! Bitwarden's newer encryption: keys that describe themselves, and values that say how they
//! were made.
//!
//! Both are COSE objects (RFC 9052), which is to say CBOR maps and lists with numbered fields.
//!
//! A **key** is a `COSE_Key`: thirty-two secret bytes, the cipher they are for, and an
//! identifier, sixteen random bytes that name the key without giving anything away about it.
//!
//! An **encrypted value** is a `COSE_Encrypt0`: a header, a nonce and the ciphertext. The
//! header says which cipher and which key made the value and what it holds. It is written
//! once, as bytes, and those bytes are authenticated together with the ciphertext, so none
//! of what it says can be changed without the key.
//!
//! Three ciphers are read, all of which authenticate what they encrypt:
//!
//! - XChaCha20-Poly1305,
//! - XAES-256-GCM (<https://c2sp.org/XAES-256-GCM>), which derives a fresh AES-256-GCM key
//!   from the key and half of a long nonce, so that nonces can be drawn at random for as
//!   long as anyone likes,
//! - plain AES-256-GCM, only for keys that seal one thing once.
//!
//! The first two come from the RustCrypto crates as they are. XAES-256-GCM is put together
//! here from AES and AES-256-GCM, in the dozen lines its specification asks for.
//!
//! This is all for reading. Nothing here encrypts.

use aes::{
    Aes256,
    cipher::{BlockCipherEncrypt, KeyInit},
};
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Payload},
};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

use crate::{
    Error,
    cbor::{self, Value},
};

/// The ciphers, by the numbers they go by. The first is IANA's. The other two are
/// Bitwarden's own, from the range set aside for private use.
const AES_256_GCM: i128 = 3;
const XCHACHA20_POLY1305: i128 = -70_000;
const XAES_256_GCM: i128 = -70_010;

/// The fields of a key.
mod key_field {
    pub(super) const KIND: i128 = 1;
    pub(super) const ID: i128 = 2;
    pub(super) const ALGORITHM: i128 = 3;
    pub(super) const OPERATIONS: i128 = 4;
    pub(super) const SECRET: i128 = -1;
}
/// The kind of key that is a shared secret, as opposed to one half of a pair.
const SYMMETRIC: i128 = 4;
/// What a key says it may be used for: encrypting, decrypting, wrapping keys, unwrapping them.
const OPERATIONS: std::ops::RangeInclusive<i128> = 3..=6;

/// The fields of a value's header.
mod header {
    pub(super) const ALGORITHM: i128 = 1;
    pub(super) const CRITICAL: i128 = 2;
    pub(super) const CONTENT_TYPE: i128 = 3;
    pub(super) const KEY_ID: i128 = 4;
    pub(super) const NONCE: i128 = 5;
    /// Bitwarden's own: what kind of object this is, and what it is an object of that kind
    /// for. Both are optional, because values were written before there were either.
    pub(super) const OBJECT: i128 = -80_002;
    pub(super) const PURPOSE: i128 = -80_001;
}
/// The kind of object that is data sealed as a whole.
const SEALED_DATA: i128 = 2;

/// No header or key Bitwarden writes has more than a handful of fields. A header is read
/// before anything is authenticated, so it is not given the chance to be large.
const MOST_FIELDS: usize = 32;

/// How long a key's identifier is.
pub(crate) const ID_LENGTH: usize = 16;

/// A cipher that this crate decrypts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Algorithm {
    XChaCha20Poly1305,
    XAes256Gcm,
    Aes256Gcm,
}

impl Algorithm {
    fn named(number: i128) -> Result<Self, Error> {
        match number {
            XCHACHA20_POLY1305 => Ok(Algorithm::XChaCha20Poly1305),
            XAES_256_GCM => Ok(Algorithm::XAes256Gcm),
            AES_256_GCM => Ok(Algorithm::Aes256Gcm),
            other => Err(Error::UnsupportedAlgorithm(
                i64::try_from(other).unwrap_or(i64::MIN),
            )),
        }
    }
}

/// What a value says it holds. A value that does not say, or names something not on this
/// list, is not decrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Holds {
    /// Text, padded so that its length says less about it.
    Text,
    /// A key the way keys were always written: bare bytes for the classic kind, and a
    /// padded `COSE_Key` for the newer ones.
    LegacyKey,
    /// A `COSE_Key`.
    CoseKey,
    /// A private key, in PKCS #8.
    PrivateKey,
    /// A public key.
    PublicKey,
    /// Bytes that are nothing in particular, a file for one.
    Bytes,
    /// CBOR.
    Cbor,
    /// Padded CBOR, which is what data sealed as a whole is.
    SealedData,
}

impl Holds {
    fn named(content_type: &Value) -> Result<Self, Error> {
        let unknown = Error::Malformed("the value holds something this crate does not know");
        // Bitwarden's own kinds go by name, and the rest by their registered numbers.
        if let Some(name) = content_type.as_text() {
            return match name {
                "application/x.bitwarden.utf8-padded" => Ok(Holds::Text),
                "application/x.bitwarden.legacy-key" => Ok(Holds::LegacyKey),
                "application/x.bitwarden.spki-public-key" => Ok(Holds::PublicKey),
                "application/x.bitwarden.cbor-padded" => Ok(Holds::SealedData),
                _ => Err(unknown),
            };
        }
        match content_type.as_integer() {
            Some(284) => Ok(Holds::PrivateKey),
            Some(101) => Ok(Holds::CoseKey),
            Some(42) => Ok(Holds::Bytes),
            Some(60) => Ok(Holds::Cbor),
            _ => Err(unknown),
        }
    }
}

/// A key of one of the newer kinds.
pub(crate) struct Key {
    id: [u8; ID_LENGTH],
    algorithm: Algorithm,
    secret: Zeroizing<[u8; 32]>,
    /// The key as it was read, which is how it is written again.
    encoded: Zeroizing<Vec<u8>>,
}

impl Key {
    /// Reads a key from its CBOR.
    pub(crate) fn decode(encoded: &[u8]) -> Result<Self, Error> {
        let mut fields = Fields::of(&mut cbor::decode(encoded)?)?;

        if fields.integer(key_field::KIND)? != Some(SYMMETRIC) {
            return Err(Error::Malformed("the key is not a symmetric key"));
        }
        let id = fields
            .bytes(key_field::ID)?
            .and_then(|id| <[u8; ID_LENGTH]>::try_from(id.as_slice()).ok())
            .ok_or(Error::Malformed(
                "the key has no identifier of sixteen bytes",
            ))?;
        let algorithm = Algorithm::named(
            fields
                .integer(key_field::ALGORITHM)?
                .ok_or(Error::Malformed("the key does not name its cipher"))?,
        )?;
        // What the key may be used for is not enforced here, where it is only ever decrypted
        // with, as it is not in Bitwarden's own implementation. A key that claims a use
        // other than encryption is still not one of these.
        if let Some(mut operations) = fields.take(key_field::OPERATIONS) {
            let known = operations.take_array().is_some_and(|operations| {
                operations.iter().all(|operation| {
                    operation
                        .as_integer()
                        .is_some_and(|operation| OPERATIONS.contains(&operation))
                })
            });
            if !known {
                return Err(Error::Malformed("the key is for something else"));
            }
        }
        let secret = fields
            .bytes(key_field::SECRET)?
            .ok_or(Error::Malformed("the key has no secret in it"))?;
        let mut key = Zeroizing::new([0; 32]);
        if secret.len() != key.len() {
            return Err(Error::KeyLength(secret.len()));
        }
        key.copy_from_slice(&secret);

        Ok(Self {
            id,
            algorithm,
            secret: key,
            encoded: Zeroizing::new(encoded.to_vec()),
        })
    }

    /// The key as CBOR.
    pub(crate) fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// Decrypts a value, and says what the value holds. Padding is taken off text.
    ///
    /// Data sealed as a whole is not a value: it is refused here and read by
    /// [`Key::open_sealed`], which checks more.
    pub(crate) fn open_value(&self, message: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Holds), Error> {
        // A plain AES-256-GCM key is safe for a limited number of values, so it is only ever
        // the key of one sealed thing.
        if self.algorithm == Algorithm::Aes256Gcm {
            return Err(Error::WrongKind);
        }
        let message = Message::parse(message)?;
        if message.holds == Holds::SealedData {
            return Err(Error::WrongKind);
        }
        let mut plaintext = self.decrypt(&message)?;
        if message.holds == Holds::Text {
            unpad(&mut plaintext)?;
        }
        Ok((plaintext, message.holds))
    }

    /// Opens data that was sealed as a whole, for the purpose given, and takes off its
    /// padding. What comes back is CBOR.
    pub(crate) fn open_sealed(
        &self,
        message: &[u8],
        purpose: i128,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let message = Message::parse(message)?;
        // Sealed data says what it was sealed as. Data written before it did is accepted
        // without; data that says something else is not.
        let fits = |named: Option<i128>, expected| named.is_none_or(|named| named == expected);
        if message.holds != Holds::SealedData
            || !fits(message.object, SEALED_DATA)
            || !fits(message.purpose, purpose)
        {
            return Err(Error::WrongKind);
        }
        let mut plaintext = self.decrypt(&message)?;
        unpad(&mut plaintext)?;
        Ok(plaintext)
    }

    /// Checks that the value was made with this kind of key and names this one, and
    /// decrypts it. The cipher authenticates the header along with the ciphertext, and
    /// gives back nothing if either was altered.
    fn decrypt(&self, message: &Message) -> Result<Zeroizing<Vec<u8>>, Error> {
        let named = message
            .algorithm
            .ok_or(Error::Malformed("the value does not name its cipher"))?;
        if Algorithm::named(named)? != self.algorithm {
            return Err(Error::WrongKind);
        }
        if message.key_id.as_deref().map(Vec::as_slice) != Some(self.id.as_slice()) {
            return Err(Error::WrongKey);
        }

        let authenticated = authenticated_with(&message.protected);
        let payload = Payload {
            msg: &message.ciphertext,
            aad: &authenticated,
        };
        let wrong_nonce = Error::Malformed("the nonce is not of the length the cipher takes");
        let plaintext = match self.algorithm {
            Algorithm::XChaCha20Poly1305 => {
                let nonce: &[u8; 24] = message.nonce[..].try_into().map_err(|_| wrong_nonce)?;
                XChaCha20Poly1305::new((&*self.secret).into()).decrypt(nonce.into(), payload)
            }
            Algorithm::XAes256Gcm => {
                let nonce: &[u8; 24] = message.nonce[..].try_into().map_err(|_| wrong_nonce)?;
                let (for_the_key, for_the_cipher) = nonce.split_at(12);
                let for_the_cipher: &[u8; 12] =
                    for_the_cipher.try_into().expect("twelve of twenty-four");
                let key = xaes_key(&self.secret, for_the_key);
                Aes256Gcm::new((&*key).into()).decrypt(for_the_cipher.into(), payload)
            }
            Algorithm::Aes256Gcm => {
                let nonce: &[u8; 12] = message.nonce[..].try_into().map_err(|_| wrong_nonce)?;
                Aes256Gcm::new((&*self.secret).into()).decrypt(nonce.into(), payload)
            }
        };
        plaintext
            .map(Zeroizing::new)
            .map_err(|_| Error::NotAuthentic)
    }
}

/// An encrypted value, taken apart. Nothing in it has been checked against a key yet.
struct Message {
    /// The header as it was written. It is authenticated as these bytes, whatever they
    /// were read as.
    protected: Zeroizing<Vec<u8>>,
    algorithm: Option<i128>,
    holds: Holds,
    key_id: Option<Zeroizing<Vec<u8>>>,
    object: Option<i128>,
    purpose: Option<i128>,
    nonce: Zeroizing<Vec<u8>>,
    ciphertext: Zeroizing<Vec<u8>>,
}

impl Message {
    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let not_a_value = Error::Malformed("the value is not a header, a nonce and a ciphertext");
        let mut parts = cbor::decode(bytes)?
            .take_array()
            .ok_or(not_a_value.clone())?;
        let [protected, unprotected, ciphertext] = parts.as_mut_slice() else {
            return Err(not_a_value);
        };
        let protected = protected.take_bytes().ok_or(not_a_value.clone())?;
        let ciphertext = ciphertext.take_bytes().ok_or(not_a_value)?;

        let mut header = Fields::of(&mut cbor::decode(&protected)?)?;
        // A value can list fields that whoever reads it has to understand. None are known
        // here, so a value that lists any is not for this reader.
        if header.take(header::CRITICAL).is_some() {
            return Err(Error::Malformed(
                "the value asks for something this crate does not know",
            ));
        }
        let holds = Holds::named(
            &header
                .take(header::CONTENT_TYPE)
                .ok_or(Error::Malformed("the value does not say what it holds"))?,
        )?;

        // The nonce is outside the authenticated header. It needs no protecting: the cipher
        // gives nothing back for any nonce but the one the value was made with.
        let nonce = Fields::of(unprotected)?
            .bytes(header::NONCE)?
            .ok_or(Error::Malformed("the value has no nonce"))?;

        Ok(Self {
            algorithm: header.integer(header::ALGORITHM)?,
            holds,
            key_id: header.bytes(header::KEY_ID)?,
            object: header.integer(header::OBJECT)?,
            purpose: header.integer(header::PURPOSE)?,
            protected,
            nonce,
            ciphertext,
        })
    }
}

/// The numbered fields of a CBOR map. A field that is there twice makes the whole map
/// unreadable, since there is no saying which of the two was meant.
struct Fields(Vec<(i128, Value)>);

impl Fields {
    fn of(map: &mut Value) -> Result<Self, Error> {
        let pairs = map
            .take_map()
            .ok_or(Error::Malformed("there is no map where one has to be"))?;
        if pairs.len() > MOST_FIELDS {
            return Err(Error::Malformed("a map has too many fields"));
        }
        let mut fields: Vec<(i128, Value)> = Vec::with_capacity(pairs.len());
        for (label, value) in pairs {
            match label.as_integer() {
                Some(number) if fields.iter().any(|(seen, _)| *seen == number) => {
                    return Err(Error::Malformed("a field is there twice"));
                }
                Some(number) => fields.push((number, value)),
                // Fields can be named in words as well. None of the ones read here are.
                None if label.as_text().is_some() => {}
                None => return Err(Error::Malformed("a field has neither number nor name")),
            }
        }
        Ok(Self(fields))
    }

    fn take(&mut self, field: i128) -> Option<Value> {
        let position = self.0.iter().position(|(number, _)| *number == field)?;
        Some(self.0.swap_remove(position).1)
    }

    /// A field that has to be a whole number if it is there at all.
    fn integer(&mut self, field: i128) -> Result<Option<i128>, Error> {
        self.take(field)
            .map(|value| {
                value
                    .as_integer()
                    .ok_or(Error::Malformed("a field that has to be a number is not"))
            })
            .transpose()
    }

    /// A field that has to be bytes if it is there at all.
    fn bytes(&mut self, field: i128) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        self.take(field)
            .map(|mut value| {
                value
                    .take_bytes()
                    .ok_or(Error::Malformed("a field that has to be bytes is not"))
            })
            .transpose()
    }
}

/// What the cipher authenticates besides the ciphertext: COSE's `Enc_structure`, a list of
/// the word "Encrypt0", the header as it was written, and data from outside the value, of
/// which Bitwarden uses none.
fn authenticated_with(protected: &[u8]) -> Vec<u8> {
    let mut structure = Vec::with_capacity(protected.len() + 20);
    structure.push(0x83); // a list of three
    structure.push(0x68); // a text of eight bytes
    structure.extend_from_slice(b"Encrypt0");
    // Bytes, with their length written the shortest way there is.
    let length = protected.len() as u64;
    match length {
        0..=23 => structure.push(0x40 | length as u8),
        24..=0xff => structure.extend_from_slice(&[0x58, length as u8]),
        0x100..=0xffff => {
            structure.push(0x59);
            structure.extend_from_slice(&(length as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            structure.push(0x5a);
            structure.extend_from_slice(&(length as u32).to_be_bytes());
        }
        _ => {
            structure.push(0x5b);
            structure.extend_from_slice(&length.to_be_bytes());
        }
    }
    structure.extend_from_slice(protected);
    structure.push(0x40); // no bytes
    structure
}

/// The AES-256-GCM key that XAES-256-GCM uses for one value: a CMAC, keyed with the long-term
/// key, of two blocks that differ in a counter and both hold the first half of the nonce.
///
/// Each block is a single full one, for which CMAC comes to one encryption of the block
/// combined with a subkey, and the subkey is the encryption of zero, doubled.
fn xaes_key(key: &[u8; 32], nonce_half: &[u8]) -> Zeroizing<[u8; 32]> {
    let aes = Aes256::new(key.into());

    let mut subkey = Zeroizing::new([0u8; 16]);
    aes.encrypt_block((&mut *subkey).into());
    // Doubling is a shift to the left by one bit, and if a bit fell off the end, folding it
    // back in. That is done without branching on the bit, which is secret.
    let fell_off = subkey[0] >> 7;
    for index in 0..15 {
        subkey[index] = subkey[index] << 1 | subkey[index + 1] >> 7;
    }
    subkey[15] = subkey[15] << 1 ^ (0x87 & fell_off.wrapping_neg());

    let mut derived = Zeroizing::new([0u8; 32]);
    let (halves, _) = derived.as_chunks_mut::<16>();
    for (counter, half) in [1, 2].into_iter().zip(halves) {
        half[..4].copy_from_slice(&[0, counter, b'X', 0]);
        half[4..].copy_from_slice(nonce_half);
        for (byte, mask) in half.iter_mut().zip(subkey.iter()) {
            *byte ^= mask;
        }
        aes.encrypt_block(half.into());
    }
    derived
}

/// Takes padding off: the last byte says how many bytes of padding there are, at least one,
/// and every one of them says the same.
///
/// Bitwarden's own implementation looks at the last byte only. Padding is only ever written
/// one way, and what is checked here has already been authenticated, so holding it to the
/// whole rule refuses nothing an honest client wrote.
pub(crate) fn unpad(padded: &mut Zeroizing<Vec<u8>>) -> Result<(), Error> {
    let count = usize::from(*padded.last().ok_or(Error::Decrypt)?);
    if count == 0 || count > padded.len() {
        return Err(Error::Decrypt);
    }
    let kept = padded.len() - count;
    if padded[kept..]
        .iter()
        .any(|&byte| usize::from(byte) != count)
    {
        return Err(Error::Decrypt);
    }
    padded.truncate(kept);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(hex: &str) -> Vec<u8> {
        data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap()
    }

    /// The two worked examples in the specification of XAES-256-GCM, down to the key each
    /// derives on the way.
    #[test]
    fn xaes_256_gcm_gives_the_answers_in_its_specification() {
        let nonce = b"ABCDEFGHIJKLMNOPQRSTUVWX";
        for (key, derived, authenticated, ciphertext) in [
            (
                [1u8; 32],
                "c8612c9ed53fe43e8e005b828a1631a0bbcb6ab2f46514ec4f439fcfd0fa969b",
                "",
                "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
            ),
            (
                [3u8; 32],
                "e9c621d4cdd9b11b00a6427ad7e559aeedd66b3857646677748f8ca796cb3fd8",
                "c2sp.org/XAES-256-GCM",
                "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
            ),
        ] {
            let key_for_the_value = xaes_key(&key, &nonce[..12]);
            assert_eq!(*key_for_the_value, *hex(derived));

            let nonce: &[u8; 12] = nonce[12..].try_into().unwrap();
            let plaintext = Aes256Gcm::new((&*key_for_the_value).into())
                .decrypt(
                    nonce.into(),
                    Payload {
                        msg: &hex(ciphertext),
                        aad: authenticated.as_bytes(),
                    },
                )
                .expect("the example decrypts");
            assert_eq!(plaintext, b"XAES-256-GCM");
        }
    }

    #[test]
    fn padding_is_held_to_the_whole_rule() {
        let unpadded = |bytes: &[u8]| {
            let mut bytes = Zeroizing::new(bytes.to_vec());
            unpad(&mut bytes).map(|()| bytes.to_vec())
        };
        assert_eq!(unpadded(&[7, 7, 2, 2]), Ok(vec![7, 7]));
        assert_eq!(unpadded(&[7, 1]), Ok(vec![7]));
        assert_eq!(unpadded(&[1]), Ok(vec![]));
        assert_eq!(unpadded(&[3, 3, 3]), Ok(vec![]));
        assert_eq!(unpadded(&[0xff; 255]), Ok(vec![]));

        for wrong in [
            &[][..],
            // No padding at all, which the rule does not allow.
            &[7, 7, 0],
            // More padding than there are bytes.
            &[7, 7, 4],
            &[2],
            // The last byte is right and the ones before it are not.
            &[7, 1, 2],
            &[7, 0, 3, 3],
        ] {
            assert_eq!(unpadded(wrong), Err(Error::Decrypt), "{wrong:?}");
        }
    }

    #[test]
    fn what_is_authenticated_is_written_the_one_way_cbor_allows() {
        // A list of three: the word, the header as bytes, and no bytes.
        assert_eq!(authenticated_with(&[]), hex("8368456e6372797074304040"));
        assert_eq!(
            authenticated_with(&[0xa0]),
            hex("8368456e63727970743041a040")
        );
        let lengths = [
            (23, "57"),
            (24, "5818"),
            (255, "58ff"),
            (256, "590100"),
            (65_535, "59ffff"),
            (65_536, "5a00010000"),
        ];
        for (length, written) in lengths {
            let structure = authenticated_with(&vec![0; length]);
            let start = hex(&format!("8368456e637279707430{written}"));
            assert_eq!(structure[..start.len()], start, "{length}");
            assert_eq!(structure.len(), start.len() + length + 1);
            assert_eq!(structure.last(), Some(&0x40));
        }
    }
}
