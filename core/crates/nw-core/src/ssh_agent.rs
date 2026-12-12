//! SSH agent wire protocol parser and encoder for listing keys and signing.
//!
//! `ssh` and `git` communicate with an agent using length-prefixed binary messages (4-byte
//! length, 1-byte message type, and payload). This module decodes incoming requests, encodes
//! responses, and inspects signing payloads to identify what is being signed. Vault access and
//! authorization live in `session`; socket transport lives in `nw-agent`.
//!
//! Only key listing, signing, and `session-bind@openssh.com` are supported. Key mutation and
//! lock commands (e.g., `ssh-add`) return `SSH_AGENT_FAILURE` because keys are managed in the
//! vault.

/// Maximum accepted client message length (256 KiB). Login challenges are a few hundred bytes
/// and git signatures sign a hash, so larger messages are rejected.
pub const MAX_MESSAGE: usize = 256 * 1024;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

/// SSH `SSH_MSG_USERAUTH_REQUEST` message type inside login signing payloads.
const USERAUTH_REQUEST: u8 = 50;
/// Prefix for `ssh-keygen -Y sign` and git SSH signing payloads.
const SSHSIG: &[u8] = b"SSHSIG";
/// OpenSSH extension identifying the target session and whether the agent is forwarded.
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// Decoded SSH agent client request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshMessage {
    /// Request the list of available public keys (`SSH_AGENTC_REQUEST_IDENTITIES`).
    List,
    /// Request a signature over `data` using the key matching `key` (`SSH_AGENTC_SIGN_REQUEST`).
    Sign {
        /// SSH wire-format public key blob.
        key: Vec<u8>,
        /// Payload to sign.
        data: Vec<u8>,
        /// Signature algorithm flags (e.g., RSA SHA-256/SHA-512).
        flags: u32,
    },
    /// OpenSSH `session-bind@openssh.com` extension message. Tracked to detect forwarded agent
    /// connections from remote hosts.
    Bind {
        /// `true` if subsequent requests on this connection are forwarded from a remote machine.
        forwarded: bool,
    },
    /// Any unsupported or malformed request.
    Other,
}

/// Parses an SSH agent message body (the bytes following the 4-byte length prefix).
pub fn read_message(message: &[u8]) -> SshMessage {
    let mut reader = Reader(message);
    let read = |reader: &mut Reader<'_>| -> Option<SshMessage> {
        match reader.byte()? {
            REQUEST_IDENTITIES => Some(SshMessage::List),
            SIGN_REQUEST => {
                let key = reader.string()?.to_vec();
                let data = reader.string()?.to_vec();
                let flags = reader.number()?;
                Some(SshMessage::Sign { key, data, flags })
            }
            EXTENSION if reader.string()? == SESSION_BIND => {
                // Skip hostkey, session_identifier, and signature; we only inspect `is_forwarding`.
                for _ in 0..3 {
                    reader.string()?;
                }
                Some(SshMessage::Bind {
                    forwarded: reader.byte()? != 0,
                })
            }
            _ => Some(SshMessage::Other),
        }
    };
    read(&mut reader).unwrap_or(SshMessage::Other)
}

/// Encodes an `SSH_AGENT_IDENTITIES_ANSWER` response containing `(public_key_blob, comment)` pairs.
pub fn identities_answer<'a>(keys: impl IntoIterator<Item = (&'a [u8], &'a str)>) -> Vec<u8> {
    let mut body = Vec::new();
    let mut count = 0_u32;
    for (blob, comment) in keys {
        put(&mut body, blob);
        put(&mut body, comment.as_bytes());
        count += 1;
    }
    let mut message = vec![IDENTITIES_ANSWER];
    message.extend_from_slice(&count.to_be_bytes());
    message.extend_from_slice(&body);
    framed(message)
}

/// Encodes an `SSH_AGENT_SIGN_RESPONSE` message with the wire-format `signature`.
pub fn sign_response(signature: &[u8]) -> Vec<u8> {
    let mut message = vec![SIGN_RESPONSE];
    put(&mut message, signature);
    framed(message)
}

/// Encodes an `SSH_AGENT_FAILURE` response.
pub fn failure() -> Vec<u8> {
    framed(vec![FAILURE])
}

/// Encodes an `SSH_AGENT_SUCCESS` response.
pub fn success() -> Vec<u8> {
    framed(vec![SUCCESS])
}

/// Inferred purpose of an SSH signing request, parsed from the payload to be signed.
///
/// This is advisory information extracted from the client's request to help the user recognize
/// legitimate `ssh` or `git` operations; it is not cryptographically verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshUse {
    /// SSH server authentication.
    Login {
        /// Remote account username reported by `ssh`.
        user: String,
    },
    /// Git commit or tag signing (`SSHSIG` with namespace `git`).
    Git,
    /// Generic `ssh-keygen -Y sign` signature.
    Signature {
        /// Signature namespace (e.g., `file`).
        namespace: String,
    },
    /// Unrecognized payload format.
    Unknown,
}

/// Inspects a signing payload and classifies its likely purpose.
pub fn purpose(data: &[u8]) -> SshUse {
    if let Some(signed) = data.strip_prefix(SSHSIG) {
        return match Reader(signed).string() {
            Some(b"git") => SshUse::Git,
            Some(namespace) => SshUse::Signature {
                namespace: shown(namespace),
            },
            None => SshUse::Unknown,
        };
    }
    // Parse RFC 4252 publickey userauth payload: session_id, SSH_MSG_USERAUTH_REQUEST, user,
    // service, method.
    let mut reader = Reader(data);
    let login = |reader: &mut Reader<'_>| -> Option<SshUse> {
        reader.string()?;
        if reader.byte()? != USERAUTH_REQUEST {
            return None;
        }
        let user = reader.string()?;
        let _service = reader.string()?;
        let method = reader.string()?;
        let by_key = method == b"publickey" || method.starts_with(b"publickey-hostbound-");
        by_key.then(|| SshUse::Login { user: shown(user) })
    };
    login(&mut reader).unwrap_or(SshUse::Unknown)
}

/// Sanitizes an untrusted byte slice for UI display by stripping control characters and
/// truncating to 64 characters.
fn shown(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect()
}

/// Prepends the 4-byte big-endian message length prefix.
fn framed(message: Vec<u8>) -> Vec<u8> {
    let mut framed = Vec::with_capacity(message.len() + 4);
    // Outgoing responses are always far smaller than u32::MAX.
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(&message);
    framed
}

/// Appends an SSH wire-format length-prefixed byte string.
fn put(to: &mut Vec<u8>, bytes: &[u8]) {
    to.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    to.extend_from_slice(bytes);
}

/// Cursor for decoding big-endian integers and length-prefixed strings from an SSH message.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|byte| byte[0])
    }

    fn number(&mut self) -> Option<u32> {
        self.take(4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_be_bytes)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = self.number()?;
        self.take(usize::try_from(length).ok()?)
    }
}

/// Builds a synthetic SSH userauth signing payload for unit and session tests.
#[cfg(test)]
pub(crate) fn login_request(user: &str, method: &str) -> Vec<u8> {
    let mut data = Vec::new();
    put(&mut data, b"session-id");
    data.push(USERAUTH_REQUEST);
    for part in [user, "ssh-connection", method] {
        put(&mut data, part.as_bytes());
    }
    data.push(1);
    put(&mut data, b"ssh-ed25519");
    put(&mut data, b"the public key");
    data
}

#[cfg(test)]
mod tests {
    use super::{login_request as login, *};

    fn message(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
        let mut message = vec![kind];
        for part in parts {
            put(&mut message, part);
        }
        message
    }

    #[test]
    fn the_requests_this_agent_answers_are_read_and_the_rest_is_other() {
        assert_eq!(read_message(&[REQUEST_IDENTITIES]), SshMessage::List);

        let mut sign = message(SIGN_REQUEST, &[b"a key", b"some data"]);
        sign.extend_from_slice(&4_u32.to_be_bytes());
        assert_eq!(
            read_message(&sign),
            SshMessage::Sign {
                key: b"a key".to_vec(),
                data: b"some data".to_vec(),
                flags: 4,
            }
        );
        // Truncated sign requests fall back to Other.
        for length in 0..sign.len() {
            assert_eq!(read_message(&sign[..length]), SshMessage::Other, "{length}");
        }

        for forwarded in [false, true] {
            let mut bind = message(
                EXTENSION,
                &[SESSION_BIND, b"host key", b"session", b"signature"],
            );
            bind.push(u8::from(forwarded));
            assert_eq!(read_message(&bind), SshMessage::Bind { forwarded });
        }
        assert_eq!(
            read_message(&message(EXTENSION, &[b"query", b""])),
            SshMessage::Other
        );

        // All unsupported `ssh-add` operations (add, remove, lock, unlock, smartcard).
        for kind in [17, 18, 19, 20, 21, 22, 23, 25, 26] {
            assert_eq!(
                read_message(&message(kind, &[b"anything"])),
                SshMessage::Other
            );
        }
        assert_eq!(read_message(&[]), SshMessage::Other);
    }

    #[test]
    fn answers_are_written_as_ssh_reads_them() {
        assert_eq!(failure(), [0, 0, 0, 1, 5]);
        assert_eq!(success(), [0, 0, 0, 1, 6]);

        let none = identities_answer([]);
        assert_eq!(none, [0, 0, 0, 5, 12, 0, 0, 0, 0]);

        let two = identities_answer([(&b"first"[..], "one"), (&b"second"[..], "")]);
        let (length, rest) = two.split_at(4);
        assert_eq!(
            u32::from_be_bytes(length.try_into().unwrap()) as usize,
            rest.len()
        );
        let mut reader = Reader(rest);
        assert_eq!(reader.byte(), Some(IDENTITIES_ANSWER));
        assert_eq!(reader.number(), Some(2));
        assert_eq!(reader.string(), Some(&b"first"[..]));
        assert_eq!(reader.string(), Some(&b"one"[..]));
        assert_eq!(reader.string(), Some(&b"second"[..]));
        assert_eq!(reader.string(), Some(&b""[..]));
        assert!(reader.0.is_empty());

        let signed = sign_response(b"a signature");
        let mut reader = Reader(&signed);
        assert_eq!(reader.number(), Some(16));
        assert_eq!(reader.byte(), Some(SIGN_RESPONSE));
        assert_eq!(reader.string(), Some(&b"a signature"[..]));
        assert!(reader.0.is_empty());
    }

    #[test]
    fn what_a_signature_is_for_is_read_from_what_is_to_be_signed() {
        assert_eq!(
            purpose(&login("git", "publickey")),
            SshUse::Login { user: "git".into() }
        );
        assert_eq!(
            purpose(&login("root", "publickey-hostbound-v00@openssh.com")),
            SshUse::Login {
                user: "root".into()
            }
        );
        // Non-publickey auth methods are not recognized as SSH key logins.
        assert_eq!(purpose(&login("root", "password")), SshUse::Unknown);

        let sshsig = |namespace: &str| {
            let mut data = SSHSIG.to_vec();
            for part in [namespace.as_bytes(), b"", b"sha512", &[7; 64]] {
                put(&mut data, part);
            }
            data
        };
        assert_eq!(purpose(&sshsig("git")), SshUse::Git);
        assert_eq!(
            purpose(&sshsig("file")),
            SshUse::Signature {
                namespace: "file".into()
            }
        );
        assert_eq!(purpose(SSHSIG), SshUse::Unknown);

        assert_eq!(purpose(b""), SshUse::Unknown);
        assert_eq!(purpose(b"anything at all"), SshUse::Unknown);
        assert_eq!(purpose(&[0, 0, 0, 0, USERAUTH_REQUEST]), SshUse::Unknown);
    }

    #[test]
    fn a_name_out_of_a_request_is_made_fit_to_show() {
        let SshUse::Login { user } = purpose(&login("an\u{1b}[31mgry\nuser\0", "publickey")) else {
            panic!("expected Login variant");
        };
        assert_eq!(user, "an[31mgryuser");

        let long = "x".repeat(500);
        let SshUse::Login { user } = purpose(&login(&long, "publickey")) else {
            panic!("expected Login variant");
        };
        assert_eq!(user.len(), 64);
    }
}
