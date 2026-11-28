# Bitwarden test vectors

These files are copied, unmodified, from the `test-vectors/` directory of
[bitwarden/sdk-internal](https://github.com/bitwarden/sdk-internal) at commit
`8b69a3d515aa53d7c7d26e02d72c8af8af11875d`.

Each one describes an account that Bitwarden's own code produced: its email, master password
and key derivation settings, its keys as a server would store them, and a small vault given
both encrypted and decrypted. The tests in `src/session.rs` unlock each account and check
that this client decrypts the vault to the same plaintext, which makes them a check against
an implementation other than our own. The two accounts on Bitwarden's newer encryption
(`v2-…`) are read a second time, key by key, by the tests of the cryptography itself in
`core/crates/nw-crypto/tests/newer.rs`.

Only the vectors that unlock with a master password are included. The upstream directory also
has accounts that unlock through a trusted device or a key connector, which this client does
not support yet.

Copyright Bitwarden Inc. Upstream licenses these files under the GNU General Public License
v3.0 or the Bitwarden Software Development Kit License; they are used here under the GPL.
