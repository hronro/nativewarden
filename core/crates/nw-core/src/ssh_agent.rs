//! The SSH agent protocol, as far as an agent that lists keys and signs with them speaks it.
//!
//! `ssh` and `git` talk to an agent in messages: four bytes that say how long the message
//! is, one that says what it is, and then what that kind of message is made of. This module
//! reads the ones this agent answers and writes its answers, and says what a signature is
//! wanted for, as far as what is to be signed gives that away. It knows nothing of vaults
//! or sockets: the session decides whether a key may be used, and `nw-agent` listens.
//!
//! The agent lists and signs, and that is all it will ever do. Adding a key, removing one,
//! limiting or locking the agent, all of which `ssh-add` can ask for, are answered with a
//! failure: the keys are the vault's, and are managed where the vault is.

/// The longest message taken from a client. What is signed for a login is a few hundred
/// bytes and a commit is hashed before it comes here, so anything near this is not a
/// request this agent would answer.
pub const MAX_MESSAGE: usize = 256 * 1024;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

/// The number that begins a request to log in, in what `ssh` asks to have signed.
const USERAUTH_REQUEST: u8 = 50;
/// What begins something `ssh-keygen -Y sign` asks to have signed, and git through it.
const SSHSIG: &[u8] = b"SSHSIG";
/// The extension by which `ssh` says which connection to a server what follows is for.
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// What a client asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshMessage {
    /// Which keys there are.
    List,
    /// A signature over `data` with the key whose public half is `key`.
    Sign {
        /// The public key, as SSH sends one.
        key: Vec<u8>,
        /// What to sign.
        data: Vec<u8>,
        /// How, for a key that can sign in more than one way.
        flags: u32,
    },
    /// `ssh` saying which connection to a server the requests after this belong to. It is
    /// taken note of for one thing: whether they come from another machine, by way of a
    /// connection this machine's `ssh` is forwarding the agent over.
    Bind {
        /// Whether what follows comes from the far end of a forwarded connection.
        forwarded: bool,
    },
    /// Anything else, which this agent does not do.
    Other,
}

/// Reads a message: everything after the four bytes that gave its length.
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
                // The server's key, what names the connection, and the server's signature
                // over that. They are not checked: nothing is decided by them here.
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

/// The answer to [`SshMessage::List`]: each key as SSH sends it, with a few words that say
/// which it is. Ready to be written to the client.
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

/// The answer to [`SshMessage::Sign`] when the signature was made.
pub fn sign_response(signature: &[u8]) -> Vec<u8> {
    let mut message = vec![SIGN_RESPONSE];
    put(&mut message, signature);
    framed(message)
}

/// The answer to whatever was refused, could not be done, or is not done by this agent.
pub fn failure() -> Vec<u8> {
    framed(vec![FAILURE])
}

/// The answer to what was taken note of and needs nothing said.
pub fn success() -> Vec<u8> {
    framed(vec![SUCCESS])
}

/// What a signature is wanted for, as far as what is to be signed says.
///
/// This is read from the request, which whoever is asking wrote. It tells the user what a
/// well-behaved `ssh` or `git` is doing; it is not proof of anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshUse {
    /// Logging in to a server.
    Login {
        /// The name of the account on the server, as `ssh` gave it.
        user: String,
    },
    /// Signing a commit or a tag, for git.
    Git,
    /// Signing something else with `ssh-keygen -Y sign`.
    Signature {
        /// What kind of thing is signed, as whoever asked named it: `file`, for one.
        namespace: String,
    },
    /// Nothing this agent recognises.
    Unknown,
}

/// Says what a signature over `data` is for.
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
    // What names the connection, then the request to log in: who, to what service, by
    // which method, and with which key.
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

/// A name out of a request, made fit to show: text, without anything that is not for
/// showing, and no longer than a name has reason to be.
fn shown(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect()
}

/// A message with its length in front, as it goes to a client.
fn framed(message: Vec<u8>) -> Vec<u8> {
    let mut framed = Vec::with_capacity(message.len() + 4);
    // Nothing written here comes near four gigabytes.
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(&message);
    framed
}

/// Appends a string as SSH writes one: its length in four bytes, then its bytes.
fn put(to: &mut Vec<u8>, bytes: &[u8]) {
    to.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    to.extend_from_slice(bytes);
}

/// Reads SSH's numbers and strings from the front of some bytes.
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

/// What `ssh` asks to have signed in order to log in as `user`, for the tests here and of
/// the session.
#[cfg(test)]
pub(crate) fn login_request(user: &str, method: &str) -> Vec<u8> {
    let mut data = Vec::new();
    put(&mut data, b"what names the connection");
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
        // Cut short anywhere, it is not a request to sign.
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

        // Everything `ssh-add` can ask for but a list: adding a key, with and without
        // limits, removing one or all, locking and unlocking, and smartcards.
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
        // A request to log in some other way is not one a key signs.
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
            panic!("a request to log in");
        };
        assert_eq!(user, "an[31mgryuser");

        let long = "x".repeat(500);
        let SshUse::Login { user } = purpose(&login(&long, "publickey")) else {
            panic!("a request to log in");
        };
        assert_eq!(user.len(), 64);
    }
}
