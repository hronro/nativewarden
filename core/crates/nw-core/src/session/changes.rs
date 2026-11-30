//! Changing what is in the vault: its items and its folders.

use super::Core;
use crate::{
    api::Call,
    error::{Error, Result},
    model::{Cipher, ItemQuery, ItemSummary},
    store::{iso_timestamp, unix_now},
    write::{self, Change, NewItem, NewLogin},
};

impl Core {
    /// Whether the vault that is open is one this client changes. It is not for an account on
    /// Bitwarden's newer encryption, which is read and not written, and the error says so.
    /// A shell asks in order not to offer what would only be refused.
    pub fn check_writable(&self) -> Result<()> {
        self.state().unlocked()?.keys.check_writable()
    }

    /// Creates a login in the user's own vault and returns its outline.
    pub async fn create_login(&self, new: NewLogin) -> Result<ItemSummary> {
        self.create_item(new.into()).await
    }

    /// Creates an item in the user's own vault and returns its outline.
    ///
    /// Like every change, this needs the vault unlocked and the server reachable, and it ends
    /// by downloading the vault again so that the local copy is what the server now has.
    pub async fn create_item(&self, new: NewItem) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        // Whether the item is given a key of its own depends on whether the server keeps
        // one, which it is asked. A server that cannot be asked gets an item without.
        let own_key = self
            .authorized(&api, Call::Config)
            .await
            .is_ok_and(|config| write::keeps_item_keys(&config));
        let request = {
            let state = self.state();
            let (unlocked, user_id) = state.writable()?;
            let folder_id = match &new.folder {
                Some(name) => Some(unlocked.directory.folder_id(name)?),
                None => None,
            };
            let crypto = unlocked.keys.for_item(None, None)?;
            if own_key {
                write::new_item_with_its_own_key(&new, &crypto, folder_id.as_deref(), user_id)?
            } else {
                write::new_item(&new, &crypto, folder_id.as_deref(), user_id)?
            }
        };
        let created = self.authorized(&api, Call::CreateItem(&request)).await?;
        self.sync_with(&api).await?;
        self.summary_of(
            created
                .get("id")
                .and_then(|id| id.as_str())
                .unwrap_or_default(),
        )
    }

    /// Makes a folder. Its name has to be one no other folder has, because folders are
    /// chosen by name here.
    pub async fn create_folder(&self, name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let request = self.folder_request(name, None)?;
        self.authorized(&api, Call::CreateFolder(&request)).await?;
        self.sync_with(&api).await
    }

    /// Gives the folder called `name` another name.
    pub async fn rename_folder(&self, name: &str, new_name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.state().unlocked()?.directory.folder_id(name)?;
        let request = self.folder_request(new_name, Some(name))?;
        self.authorized(&api, Call::UpdateFolder(&id, &request))
            .await?;
        self.sync_with(&api).await
    }

    /// Deletes the folder called `name`. What was in it stays in the vault, in no folder.
    pub async fn delete_folder(&self, name: &str) -> Result<()> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = {
            let state = self.state();
            let (unlocked, _) = state.writable()?;
            unlocked.directory.folder_id(name)?
        };
        self.authorized(&api, Call::DeleteFolder(&id)).await?;
        self.sync_with(&api).await
    }

    /// The request that names a folder. `replacing` is the name the folder has now, which is
    /// the one name that is not in the way.
    fn folder_request(&self, name: &str, replacing: Option<&str>) -> Result<serde_json::Value> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::InvalidInput("a folder needs a name".into()));
        }
        let state = self.state();
        let (unlocked, _) = state.writable()?;
        let taken = unlocked
            .directory
            .folders
            .values()
            .any(|existing| existing == name && Some(existing.as_str()) != replacing);
        if taken {
            return Err(Error::InvalidInput(format!(
                "there is already a folder named \"{name}\""
            )));
        }
        let crypto = unlocked.keys.for_item(None, None)?;
        Ok(serde_json::json!({ "name": crypto.encrypt(name)? }))
    }

    /// Changes an item and returns its outline afterwards.
    ///
    /// The item is fetched fresh from the server first, so the change is made to its current
    /// contents, and the server is told which revision that was, so that it refuses the update
    /// if someone else changed the item in between. Everything about the item that is not being
    /// changed is sent back exactly as it was received.
    pub async fn edit(&self, query: &ItemQuery, changes: Vec<Change>) -> Result<ItemSummary> {
        if changes.is_empty() {
            return Err(Error::InvalidInput("nothing to change".into()));
        }
        // Whether this account's vault is one this client changes at all is known without
        // asking the server anything.
        self.state().unlocked()?.keys.check_writable()?;
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let id = id.as_str();
        let current = self.authorized(&api, Call::Item(id)).await?;

        let request = {
            let state = self.state();
            let (unlocked, user_id) = state.writable()?;
            let cipher: Cipher = serde_json::from_value(current.clone()).map_err(|error| {
                Error::Server(format!("the item the server sent cannot be read: {error}"))
            })?;
            if cipher.is_sealed() {
                return Err(Error::Unsupported(
                    "changing an item stored in the newer sealed format".into(),
                ));
            }
            // What is written is encrypted under the keys the fresh copy names, so they
            // have to be the ones the item was read with. See `Cipher::check_same_keys`.
            state
                .vault
                .as_ref()
                .and_then(|vault| vault.ciphers.iter().find(|synced| synced.id == id))
                .ok_or_else(|| Error::NotFound(id.to_owned()))?
                .check_same_keys(&cipher)?;
            let crypto = cipher.crypto(&unlocked.keys)?;
            let folder_id = |name: &str| unlocked.directory.folder_id(name);
            let now = iso_timestamp(unix_now());
            write::edited(current, &changes, &crypto, &folder_id, user_id, &now)?
        };
        self.authorized(&api, Call::UpdateItem(id, &request))
            .await?;
        self.sync_with(&api).await?;
        self.summary_of(id)
    }

    /// Moves an item to the trash.
    pub async fn trash(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let id = id.as_str();
        self.authorized(&api, Call::TrashItem(id)).await?;
        self.sync_with(&api).await?;
        self.summary_of(id)
    }

    /// Takes an item back out of the trash. The query has to ask for the trash.
    pub async fn restore(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let id = id.as_str();
        self.authorized(&api, Call::RestoreItem(id)).await?;
        self.sync_with(&api).await?;
        self.summary_of(id)
    }

    /// Deletes an item for good, whether or not it is in the trash, and returns the outline it
    /// had.
    pub async fn delete(&self, query: &ItemQuery) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.id_of(query)?;
        let summary = self.summary_of(&id)?;
        let id = id.as_str();
        self.authorized(&api, Call::DeleteItem(id)).await?;
        self.sync_with(&api).await?;
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        super::tests::{kdf, keys_of},
        *,
    };
    use crate::{
        FieldInput, FieldKind, UriInput, UriMatch,
        crypto::{KeyRing, MasterKey},
        model::{Directory, Item},
    };

    /// Edits one of a vector's items and returns the request that would be sent, along with the
    /// keys and the item as the "server" described it.
    fn edit(
        item_name: &str,
        tamper: impl Fn(&mut Value),
        changes: &[Change],
    ) -> (KeyRing, Value, Value) {
        let vector: Value = serde_json::from_str(include_str!(
            "../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ))
        .unwrap();
        let account = &vector["account"];
        let password = account["password"].as_str().unwrap();
        let unlock = &vector["unlockMethods"][0]["masterPasswordUnlock"]["master_password_unlock"];
        let master_key = MasterKey::derive(
            password,
            account["email"].as_str().unwrap(),
            &kdf(&account["kdf"]),
        )
        .unwrap();
        let keys = KeyRing::unlock(
            &master_key,
            unlock["masterKeyWrappedUserKey"].as_str().unwrap(),
        )
        .unwrap();

        let mut original = vector["vault"]["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|cipher| cipher["decrypted"]["name"] == item_name)
            .expect("the vector has this item")["encrypted"]
            .clone();
        tamper(&mut original);
        let cipher: Cipher = serde_json::from_value(original.clone()).unwrap();
        let request = {
            let crypto = cipher.crypto(&keys).unwrap();
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                original.clone(),
                changes,
                &crypto,
                &folder,
                "the-user-id",
                "2026-01-02T03:04:05.000Z",
            )
            .unwrap()
        };
        (keys, original, request)
    }

    /// Reads a request back the way a client would read the item it describes.
    fn read_back(keys: &KeyRing, request: &Value) -> Item {
        let mut stored = request.clone();
        stored["id"] = json!("an-id");
        let cipher: Cipher = serde_json::from_value(stored).unwrap();
        cipher.item(keys, &Directory::default()).unwrap()
    }

    #[test]
    fn a_new_item_with_its_own_key_holds_on_to_what_is_in_it() {
        let keys = keys_of(include_str!(
            "../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
        let crypto = keys.for_item(None, None).unwrap();
        let mut new = NewItem::named(crate::ItemKind::Login, "Site");
        new.username = Some("someone".into());
        new.password = Some("a password that looks like a.host".into());
        new.uris = vec!["https://site.example".into()];

        // Made for a server that keeps item keys: the key is there, wrapped, and the item
        // reads back as it was written.
        let keyed = write::new_item_with_its_own_key(&new, &crypto, None, "user").unwrap();
        assert!(
            keyed["key"]
                .as_str()
                .is_some_and(|key| key.starts_with("2."))
        );
        let made = read_back(&keys, &keyed).login.unwrap();
        assert_eq!(made.username.as_deref(), Some("someone"));
        assert_eq!(made.uris, ["https://site.example"]);
        // Two items made alike are under two keys.
        let again = write::new_item_with_its_own_key(&new, &crypto, None, "user").unwrap();
        assert_ne!(keyed["key"], again["key"]);

        // What a server does to have a password shown, searched and looked up as an
        // address: it puts the password's ciphertext where the address is. The item has a
        // key, so an address is only taken with the hash that says it is that address, and
        // this one has the hash of another.
        let mut swapped = keyed.clone();
        swapped["login"]["uris"][0]["uri"] = swapped["login"]["password"].clone();
        assert!(read_back(&keys, &swapped).login.unwrap().uris.is_empty());
        // Nor does a field of another item fit: it is under another key, and an item with
        // such a field in it is not read at all.
        let mut borrowed = keyed.clone();
        borrowed["login"]["uris"][0] = again["login"]["uris"][0].clone();
        borrowed["id"] = json!("an-id");
        let borrowed: Cipher = serde_json::from_value(borrowed).unwrap();
        assert!(borrowed.item(&keys, &Directory::default()).is_err());

        // An item made without a key, as for a server that would not keep one, has no such
        // hold on its fields, which is why it is made that way only then.
        let keyless = write::new_item(&new, &crypto, None, "user").unwrap();
        assert!(keyless["key"].is_null());
        let mut swapped = keyless.clone();
        swapped["login"]["uris"][0]["uri"] = swapped["login"]["password"].clone();
        assert_eq!(
            read_back(&keys, &swapped).login.unwrap().uris,
            ["a password that looks like a.host"]
        );
    }

    #[test]
    fn an_edit_changes_what_it_was_asked_to_and_nothing_else() {
        // Both of the vector's kinds of item: one encrypted with the user key directly, and
        // one with a key of its own.
        for item_name in ["Keyless Login", "Keyed Login"] {
            let tamper = |item: &mut Value| {
                // Things this client has no model for, of the kind a newer client might add.
                item["someFutureThing"] = json!({ "nested": [1, 2, 3] });
                item["login"]["fido2Credentials"] = json!([{ "credentialId": "opaque" }]);
                item["login"]["alsoNew"] = json!("kept");
            };
            let changes = [
                Change::Name("Renamed".into()),
                Change::Password(Some("a new password".into())),
                Change::AddUri("https://example.com/login".into()),
                Change::SetField(FieldInput {
                    name: "PIN".into(),
                    value: "1234".into(),
                    hidden: Some(true),
                    ..FieldInput::default()
                }),
                Change::Folder(Some("Work".into())),
                Change::Favorite(true),
            ];
            let (keys, original, request) = edit(item_name, tamper, &changes);
            let before = read_back(&keys, &original);
            let after = read_back(&keys, &request);

            // What was asked for.
            assert_eq!(after.name, "Renamed");
            let login = after.login.as_ref().unwrap();
            assert_eq!(login.password.as_deref(), Some("a new password"));
            assert_eq!(login.uris, ["https://example.com/login"]);
            assert_eq!(after.fields.len(), 1);
            assert_eq!(after.fields[0].name, "PIN");
            assert_eq!(after.fields[0].value.as_deref(), Some("1234"));
            assert_eq!(after.fields[0].kind, FieldKind::Hidden);
            assert!(after.favorite);
            assert_eq!(request["folderId"], "id-of-Work");

            // What was not: the same plaintext, and the very same ciphertext, as before.
            assert_eq!(
                login.username,
                before.login.as_ref().unwrap().username,
                "{item_name}"
            );
            assert_eq!(after.notes, before.notes);
            assert_eq!(request["login"]["username"], original["login"]["username"]);
            assert_eq!(request["notes"], original["notes"]);
            assert_eq!(request["key"], original["key"]);
            assert_eq!(request["type"], original["type"]);
            assert_eq!(request["someFutureThing"], json!({ "nested": [1, 2, 3] }));
            assert_eq!(
                request["login"]["fido2Credentials"],
                json!([{ "credentialId": "opaque" }])
            );
            assert_eq!(request["login"]["alsoNew"], "kept");

            // The old password went into the history, still as its original ciphertext.
            assert_eq!(
                request["passwordHistory"][0]["password"],
                original["login"]["password"]
            );
            assert_eq!(
                request["passwordHistory"][0]["lastUsedDate"],
                "2026-01-02T03:04:05.000Z"
            );
            assert_eq!(
                request["login"]["passwordRevisionDate"],
                "2026-01-02T03:04:05.000Z"
            );

            // The address carries the checksum other clients insist on: the base64 SHA-256 of
            // the address, encrypted like any other field of the item.
            let checksum = request["login"]["uris"][0]["uriChecksum"]
                .as_str()
                .unwrap()
                .to_owned();
            let cipher: Cipher = serde_json::from_value({
                let mut stored = request.clone();
                stored["id"] = json!("an-id");
                stored
            })
            .unwrap();
            let decrypted = cipher
                .crypto(&keys)
                .unwrap()
                .optional(Some(&checksum))
                .unwrap();
            assert_eq!(
                decrypted.as_deref(),
                Some("pGF1jY9OB4Lfpv5mts3QAjxtaJTVa0hmNkeVwhG3gPA=")
            );

            // And this client insists on it too, where the others do: in an item with a key
            // of its own, an address is one only if its checksum is there and is its own. So
            // a field that was moved to where an address belongs, the password for one, is
            // not shown as an address. An item without a key of its own is older than the
            // checksum, and its addresses are taken as they are.
            let addresses = |stored: &Value| read_back(&keys, stored).login.unwrap().uris;
            let mut moved = request.clone();
            moved["login"]["uris"][0]["uri"] = request["login"]["password"].clone();
            let mut bare = request.clone();
            bare["login"]["uris"][0]
                .as_object_mut()
                .unwrap()
                .remove("uriChecksum");
            let mut garbled = request.clone();
            garbled["login"]["uris"][0]["uriChecksum"] = json!("2.not|a|value");
            if original["key"].is_string() {
                assert!(addresses(&moved).is_empty(), "{item_name}");
                assert!(addresses(&bare).is_empty(), "{item_name}");
                assert!(addresses(&garbled).is_empty(), "{item_name}");
                // The rest of the item is read as before.
                assert_eq!(read_back(&keys, &moved).name, "Renamed");
            } else {
                assert_eq!(addresses(&moved), ["a new password"], "{item_name}");
                assert_eq!(addresses(&bare), ["https://example.com/login"]);
            }

            // The request says which revision it is based on and who encrypted it, and leaves
            // out what the server only reports.
            assert_eq!(request["lastKnownRevisionDate"], original["revisionDate"]);
            assert_eq!(request["encryptedFor"], "the-user-id");
            for name in ["id", "revisionDate", "creationDate", "edit", "viewPassword"] {
                assert!(request.get(name).is_none(), "{name} should not be sent");
            }
        }
    }

    #[test]
    fn the_redundant_copy_of_the_fields_that_bitwarden_sends_does_not_make_an_item_sealed() {
        // Bitwarden's service puts a string of JSON in `data` on every item in the older
        // format. It must neither stop the item from being changed nor be sent back.
        let legacy_copy = |item: &mut Value| {
            item["data"] = json!(r#"{"Name":"2.x|y|z","Username":"2.x|y|z","Uris":null}"#);
        };
        let (keys, original, request) = edit(
            "Keyed Login",
            legacy_copy,
            &[Change::Notes(Some("changed".into()))],
        );
        let cipher: Cipher = serde_json::from_value(original).unwrap();
        assert!(!cipher.is_sealed());
        assert_eq!(read_back(&keys, &request).notes.as_deref(), Some("changed"));
        assert!(request.get("data").is_none());

        // Whereas an item from a newer account really is sealed, and is recognised as such.
        let vector: Value = serde_json::from_str(include_str!(
            "../../tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"
        ))
        .unwrap();
        let sealed: Cipher =
            serde_json::from_value(vector["vault"]["ciphers"][0]["encrypted"].clone()).unwrap();
        assert!(sealed.is_sealed());
    }

    #[test]
    fn password_history_keeps_the_newest_five_and_ignores_a_change_to_the_same_password() {
        let unchanged = [Change::Password(Some("keyless-password".into()))];
        let (_, original, request) = edit("Keyless Login", |_| {}, &unchanged);
        assert_eq!(request["login"]["password"], original["login"]["password"]);
        assert!(request["passwordHistory"].is_null());

        let full = |item: &mut Value| {
            item["passwordHistory"] = json!([
                { "password": "older-1", "lastUsedDate": "2025-05-05T00:00:00Z" },
                { "password": "older-2", "lastUsedDate": "2025-04-04T00:00:00Z" },
                { "password": "older-3", "lastUsedDate": "2025-03-03T00:00:00Z" },
                { "password": "older-4", "lastUsedDate": "2025-02-02T00:00:00Z" },
                { "password": "older-5", "lastUsedDate": "2025-01-01T00:00:00Z" },
            ]);
        };
        let (_, original, request) = edit("Keyless Login", full, &[Change::Password(None)]);
        let history = request["passwordHistory"].as_array().unwrap();
        assert_eq!(history.len(), 5);
        assert_eq!(history[0]["password"], original["login"]["password"]);
        assert_eq!(history[1]["password"], "older-1");
        assert_eq!(history[4]["password"], "older-4");
        assert!(
            request["login"]["password"].is_null(),
            "the password was cleared"
        );
    }

    #[test]
    fn fields_and_addresses_are_matched_by_their_decrypted_text() {
        let add = [
            Change::AddUri("https://a.example".into()),
            Change::AddUri("https://b.example".into()),
            Change::AddUri("https://a.example".into()),
            Change::SetField(FieldInput {
                name: "Note".into(),
                value: "one".into(),
                hidden: None,
                ..FieldInput::default()
            }),
            Change::SetField(FieldInput {
                name: "Other".into(),
                value: "x".into(),
                hidden: Some(true),
                ..FieldInput::default()
            }),
            Change::SetField(FieldInput {
                name: "Note".into(),
                value: "two".into(),
                hidden: None,
                ..FieldInput::default()
            }),
            Change::RemoveUri("https://a.example".into()),
            Change::RemoveField("Other".into()),
        ];
        let (keys, _, request) = edit("Keyed Login", |_| {}, &add);
        let item = read_back(&keys, &request);
        assert_eq!(item.login.unwrap().uris, ["https://b.example"]);
        assert_eq!(item.fields.len(), 1);
        assert_eq!(item.fields[0].value.as_deref(), Some("two"));
        assert_eq!(item.fields[0].kind, FieldKind::Text);
    }

    /// What an editor needs: to say what the addresses and the fields are to be, and have
    /// the item end up so, without disturbing what it did not touch.
    #[test]
    fn addresses_and_fields_can_be_set_as_a_whole() {
        let hidden = |name: &str, value: &str, hidden: Option<bool>| FieldInput {
            name: name.into(),
            value: value.into(),
            hidden,
            ..FieldInput::default()
        };
        let (keys, _, mut item) = edit(
            "Keyed Login",
            |_| {},
            &[
                Change::AddUri("https://a.example".into()),
                Change::AddUri("https://b.example".into()),
                Change::SetField(hidden("Note", "one", None)),
                Change::SetField(hidden("PIN", "1234", Some(true))),
            ],
        );
        // The item as a server would hand it back.
        let stored = |item: &Value| {
            let mut stored = item.clone();
            stored["id"] = json!("an-id");
            stored["revisionDate"] = json!("2026-01-01T00:00:00.000Z");
            stored
        };
        let change = |item: &Value, changes: &[Change]| {
            let item = stored(item);
            let cipher: Cipher = serde_json::from_value(item.clone()).unwrap();
            let crypto = cipher.crypto(&keys).unwrap();
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                item,
                changes,
                &crypto,
                &folder,
                "the-user-id",
                "2026-01-02T03:04:05.000Z",
            )
        };

        // Things another client put there: how an address is matched, a checkbox, a link to
        // the item's own username, a field of a kind nobody here has heard of, and a key
        // nobody here has heard of.
        {
            let cipher: Cipher = serde_json::from_value(stored(&item)).unwrap();
            let crypto = cipher.crypto(&keys).unwrap();
            let checkbox = json!({
                "type": 2, "name": crypto.encrypt("Remember me").unwrap(),
                "value": crypto.encrypt("true").unwrap(), "linkedId": null,
            });
            let link = json!({
                "type": 3, "name": crypto.encrypt("Same as").unwrap(),
                "value": null, "linkedId": 100,
            });
            item["login"]["uris"][0]["match"] = json!(3);
            let from_the_future = json!({
                "type": 9, "name": crypto.encrypt("From the future").unwrap(),
                "value": crypto.encrypt("?").unwrap(), "linkedId": null,
            });
            let fields = item["fields"].as_array_mut().unwrap();
            fields[0]["somethingNew"] = json!("kept");
            fields.insert(1, checkbox);
            fields.push(link);
            fields.push(from_the_future);
        }
        let before = item.clone();

        let request = change(
            &item,
            &[
                // The second address first, a new one, the second again, then the first,
                // each matched as it was or, for the new one, as it is said to be.
                Change::Uris(vec![
                    "https://b.example".into(),
                    UriInput {
                        uri: "https://c.example".into(),
                        matching: UriMatch::Never,
                    },
                    "https://b.example".into(),
                    UriInput {
                        uri: "https://a.example".into(),
                        matching: UriMatch::Exact,
                    },
                ]),
                // The concealed field with a new value, the checkbox cleared, a new field,
                // the link pointed at the password, and the first field as it was.
                Change::Fields(vec![
                    hidden("PIN", "4321", None),
                    FieldInput {
                        name: "Remember me".into(),
                        value: "false".into(),
                        kind: Some(FieldKind::Boolean),
                        ..FieldInput::default()
                    },
                    hidden("Extra", "x", Some(true)),
                    FieldInput {
                        name: "Same as".into(),
                        kind: Some(FieldKind::Linked),
                        linked_id: Some(101),
                        ..FieldInput::default()
                    },
                    hidden("Note", "one", None),
                ]),
            ],
        )
        .unwrap();
        let read = read_back(&keys, &request);

        assert_eq!(
            read.login.as_ref().unwrap().uris,
            [
                "https://b.example",
                "https://c.example",
                "https://a.example"
            ]
        );
        assert_eq!(
            read.login.as_ref().unwrap().uri_matches,
            [UriMatch::Default, UriMatch::Never, UriMatch::Exact]
        );
        // The addresses that were there are the same entries, moved: nothing about them
        // was encrypted again.
        let uris = &request["login"]["uris"];
        assert_eq!(uris[0], before["login"]["uris"][1]);
        assert_eq!(uris[2], before["login"]["uris"][0]);
        assert_eq!(uris[2]["match"], 3);
        assert_eq!(uris[1]["match"], 5);

        // An address matched another way is the same entry but for that.
        let rematched = change(
            &item,
            &[Change::Uris(vec![
                UriInput {
                    uri: "https://a.example".into(),
                    matching: UriMatch::Host,
                },
                "https://b.example".into(),
            ])],
        )
        .unwrap();
        let (old, new) = (&before["login"]["uris"], &rematched["login"]["uris"]);
        assert_eq!(new[0]["match"], 1);
        assert_eq!(new[0]["uri"], old[0]["uri"]);
        assert_eq!(new[0]["uriChecksum"], old[0]["uriChecksum"]);
        assert_eq!(new[1], old[1]);
        // And one that goes back to the default says nothing about matching again.
        let defaulted = change(&item, &[Change::Uris(vec!["https://a.example".into()])]).unwrap();
        assert!(defaulted["login"]["uris"][0]["match"].is_null());

        let fields: Vec<(&str, Option<&str>, FieldKind, Option<u32>)> = read
            .fields
            .iter()
            .map(|field| {
                (
                    field.name.as_str(),
                    field.value.as_deref(),
                    field.kind,
                    field.linked_id,
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                // In the order asked for, in the places fields of known kinds were,
                ("PIN", Some("4321"), FieldKind::Hidden, None),
                ("Remember me", Some("false"), FieldKind::Boolean, None),
                ("Extra", Some("x"), FieldKind::Hidden, None),
                ("Same as", None, FieldKind::Linked, Some(101)),
                // the field nobody here has heard of where it was, read as best it can be,
                ("From the future", Some("?"), FieldKind::Text, None),
                // and what there was no place left for, at the end.
                ("Note", Some("one"), FieldKind::Text, None),
            ]
        );
        let (old, new) = (&before["fields"], &request["fields"]);
        assert_eq!(new[4], old[4], "a field of an unknown kind is untouched");
        assert_eq!(new[4]["type"], 9);
        assert_eq!(new[5], old[0], "an unchanged field is sent back as it came");
        assert_eq!(new[5]["somethingNew"], "kept");
        assert_eq!(
            new[0]["name"], old[2]["name"],
            "a changed field is the same field"
        );
        assert_ne!(new[0]["value"], old[2]["value"]);
        // The checkbox and the link are the fields they were, with what was asked changed.
        assert_eq!(new[1]["name"], old[1]["name"]);
        assert_ne!(new[1]["value"], old[1]["value"]);
        assert_eq!(new[3]["name"], old[3]["name"]);
        assert_eq!(new[3]["linkedId"], 101);
        assert!(new[3]["value"].is_null(), "a link has no value of its own");

        // Setting either to nothing empties it, but for what this client does not know.
        let request = change(&item, &[Change::Uris(vec![]), Change::Fields(vec![])]).unwrap();
        let read = read_back(&keys, &request);
        assert!(read.login.unwrap().uris.is_empty());
        let names: Vec<&str> = read
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect();
        assert_eq!(names, ["From the future"]);
        assert_eq!(request["fields"][0]["type"], 9);

        // A field can become one of another kind: text a checkbox, a link text.
        let request = change(
            &item,
            &[Change::Fields(vec![
                FieldInput {
                    name: "Note".into(),
                    value: "true".into(),
                    kind: Some(FieldKind::Boolean),
                    ..FieldInput::default()
                },
                FieldInput {
                    name: "Same as".into(),
                    value: "now text".into(),
                    kind: Some(FieldKind::Text),
                    ..FieldInput::default()
                },
            ])],
        )
        .unwrap();
        let read = read_back(&keys, &request);
        assert_eq!(read.fields[0].kind, FieldKind::Boolean);
        assert_eq!(read.fields[0].value.as_deref(), Some("true"));
        assert_eq!(read.fields[1].kind, FieldKind::Text);
        assert_eq!(read.fields[1].value.as_deref(), Some("now text"));
        assert_eq!(read.fields[1].linked_id, None);

        // A field can be shown where it was concealed, and two fields can share a name.
        let request = change(
            &item,
            &[Change::Fields(vec![
                hidden("PIN", "1234", Some(false)),
                hidden("PIN", "5678", Some(true)),
            ])],
        )
        .unwrap();
        let read = read_back(&keys, &request);
        let pins: Vec<(Option<&str>, FieldKind)> = read
            .fields
            .iter()
            .filter(|field| field.name == "PIN")
            .map(|field| (field.value.as_deref(), field.kind))
            .collect();
        assert_eq!(
            pins,
            [
                (Some("1234"), FieldKind::Text),
                (Some("5678"), FieldKind::Hidden)
            ]
        );

        // What makes no sense is refused, and nothing is sent.
        for nonsense in [
            Change::Uris(vec!["https://a.example".into(), "  ".into()]),
            Change::Fields(vec![hidden("", "a value with no name", None)]),
        ] {
            assert!(matches!(
                change(&item, &[nonsense]),
                Err(Error::InvalidInput(_))
            ));
        }
    }

    /// The keys of the account a vector describes.
    /// An item of each kind is made, read back as what it was made of, and then changed.
    #[test]
    fn an_item_of_every_kind_is_made_and_changed() {
        use crate::{ItemKind, NewItem, Property, SshKeyInput};

        let keys = keys_of(include_str!(
            "../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
        let crypto = keys.for_item(None, None).unwrap();
        let make = |new: &NewItem| write::new_item(new, &crypto, Some("folder-id"), "user");
        let edit = |request: &Value, changes: &[Change]| {
            // What the server would send back for the item: what was sent, and an id.
            let mut stored = request.clone();
            stored["id"] = json!("an-id");
            stored["revisionDate"] = json!("2026-01-02T03:04:05.000Z");
            let folder = |name: &str| Ok(format!("id-of-{name}"));
            write::edited(
                stored,
                changes,
                &crypto,
                &folder,
                "user",
                "2026-01-02T03:04:05.000Z",
            )
        };

        // A card.
        let mut card = NewItem::named(ItemKind::Card, "Visa");
        card.properties = vec![
            (Property::CardholderName, "A. Holder".into()),
            (Property::CardNumber, "4111111111111111".into()),
            (Property::CardExpiryMonth, "7".into()),
        ];
        card.notes = Some("the blue one".into());
        card.favorite = true;
        let request = make(&card).unwrap();
        assert_eq!(request["type"], 3);
        assert_eq!(request["folderId"], "folder-id");
        assert_eq!(request["favorite"], true);
        assert!(request["key"].is_null() && request["organizationId"].is_null());
        // Every part a card has is named, set or not, and no other kind's part is there.
        let part = request["card"].as_object().unwrap();
        assert_eq!(part.len(), 6);
        assert!(part["brand"].is_null() && part["code"].is_null() && part["expYear"].is_null());
        assert!(part["number"].as_str().unwrap().starts_with("2."));
        for absent in ["login", "identity", "sshKey", "secureNote"] {
            assert!(request.get(absent).is_none(), "{absent}");
        }
        let read = read_back(&keys, &request);
        assert_eq!((read.kind, read.name.as_str()), (ItemKind::Card, "Visa"));
        assert_eq!(read.notes.as_deref(), Some("the blue one"));
        let made = read.card.unwrap();
        assert_eq!(made.cardholder_name.as_deref(), Some("A. Holder"));
        assert_eq!(made.number.as_deref(), Some("4111111111111111"));
        assert_eq!(made.exp_month.as_deref(), Some("7"));
        assert!(made.brand.is_none() && made.exp_year.is_none() && made.code.is_none());

        let changed = edit(
            &request,
            &[
                Change::Set(Property::CardBrand, Some("Visa".into())),
                Change::Set(Property::CardExpiryMonth, None),
            ],
        )
        .unwrap();
        let read = read_back(&keys, &changed).card.unwrap();
        assert_eq!(read.brand.as_deref(), Some("Visa"));
        assert_eq!(read.exp_month, None);
        assert_eq!(read.number.as_deref(), Some("4111111111111111"));
        assert_eq!(
            changed["card"]["number"], request["card"]["number"],
            "left as it was"
        );

        // An identity.
        let mut identity = NewItem::named(ItemKind::Identity, "Me");
        identity.properties = vec![
            (Property::IdentityFirstName, "Ada".into()),
            (Property::IdentityPostalCode, "N1 9GU".into()),
        ];
        let request = make(&identity).unwrap();
        assert_eq!(request["type"], 4);
        assert_eq!(request["identity"].as_object().unwrap().len(), 18);
        let made = read_back(&keys, &request).identity.unwrap();
        assert_eq!(made.first_name.as_deref(), Some("Ada"));
        assert_eq!(made.postal_code.as_deref(), Some("N1 9GU"));
        assert!(made.last_name.is_none() && made.ssn.is_none());
        let changed = edit(
            &request,
            &[Change::Set(
                Property::IdentitySsn,
                Some("078-05-1120".into()),
            )],
        );
        let read = read_back(&keys, &changed.unwrap()).identity.unwrap();
        assert_eq!(read.ssn.as_deref(), Some("078-05-1120"));
        assert_eq!(read.first_name.as_deref(), Some("Ada"));

        // A note is its notes.
        let mut note = NewItem::named(ItemKind::SecureNote, "Wifi");
        note.notes = Some("the password is on the fridge".into());
        let request = make(&note).unwrap();
        assert_eq!(request["type"], 2);
        assert_eq!(request["secureNote"], json!({ "type": 0 }));
        let read = read_back(&keys, &request);
        assert_eq!(read.kind, ItemKind::SecureNote);
        assert_eq!(read.notes.as_deref(), Some("the password is on the fridge"));

        // An SSH key.
        let key = crate::crypto::generate_ssh_key().unwrap();
        let mut ssh = NewItem::named(ItemKind::SshKey, "Server");
        ssh.ssh_key = Some(key.clone());
        let request = make(&ssh).unwrap();
        assert_eq!(request["type"], 5);
        let made = read_back(&keys, &request).ssh_key.unwrap();
        assert_eq!(made.private_key.as_deref(), Some(key.private_key.as_str()));
        assert_eq!(made.public_key.as_deref(), Some(key.public_key.as_str()));
        assert_eq!(made.fingerprint.as_deref(), Some(key.fingerprint.as_str()));
        let other = crate::crypto::generate_ssh_key().unwrap();
        let mut stored = request.clone();
        stored["sshKey"]["somethingNew"] = json!("kept");
        let changed = edit(&stored, &[Change::SshKey(other.clone())]).unwrap();
        assert_eq!(changed["sshKey"]["somethingNew"], "kept");
        let read = read_back(&keys, &changed).ssh_key.unwrap();
        assert_eq!(read.public_key.as_deref(), Some(other.public_key.as_str()));
        assert_eq!(
            read.fingerprint.as_deref(),
            Some(other.fingerprint.as_str())
        );

        // A login says how its addresses are matched, and lists each once.
        let mut login = NewItem::named(ItemKind::Login, "Site");
        login.uris = vec![
            "https://a.example".into(),
            UriInput {
                uri: "https://b.example".into(),
                matching: UriMatch::RegularExpression,
            },
            "https://a.example".into(),
        ];
        let request = make(&login).unwrap();
        let made = read_back(&keys, &request).login.unwrap();
        assert_eq!(made.uris, ["https://a.example", "https://b.example"]);
        assert_eq!(
            made.uri_matches,
            [UriMatch::Default, UriMatch::RegularExpression]
        );
        assert!(request["login"]["uris"][0]["match"].is_null());
        assert_eq!(request["login"]["uris"][1]["match"], 4);
        // However the repeats fall. Two of one and then two of another used to come out
        // as three: what was looked through for a repeat was as many of the addresses
        // given as had been kept so far, which is fewer once one was left out.
        for (given, kept) in [
            (&["a", "a", "b", "b"][..], &["a", "b"][..]),
            (&["a", "a", "a", "b", "c", "c", "b"], &["a", "b", "c"]),
            (&["a", "b", "c"], &["a", "b", "c"]),
        ] {
            let mut login = NewItem::named(ItemKind::Login, "Site");
            login.uris = given.iter().map(|uri| (*uri).into()).collect();
            let made = read_back(&keys, &make(&login).unwrap()).login.unwrap();
            assert_eq!(made.uris, kept, "{given:?}");
        }

        // What only one kind has is not given to another, when making or when changing.
        let refused = |result: Result<Value>, what: &str| match result {
            Err(Error::InvalidInput(why)) => assert!(why.contains(what), "{why}"),
            Err(other) => panic!("refused for another reason: {other}"),
            Ok(_) => panic!("accepted"),
        };
        let mut wrong = NewItem::named(ItemKind::Card, "X");
        wrong.username = Some("someone".into());
        refused(make(&wrong), "only a login");
        let mut wrong = NewItem::named(ItemKind::Card, "X");
        wrong.properties = vec![(Property::IdentityCity, "Paris".into())];
        refused(make(&wrong), "only an identity");
        let mut wrong = NewItem::named(ItemKind::Login, "X");
        wrong.ssh_key = Some(SshKeyInput { ..key.clone() });
        refused(make(&wrong), "only an SSH key item");
        // An SSH key item that is given no key is made a new one, whoever asks for it: no
        // caller has to know that one is needed.
        let keyed = make(&NewItem::named(ItemKind::SshKey, "X")).unwrap();
        let made = read_back(&keys, &keyed).ssh_key.unwrap();
        assert!(made.public_key.unwrap().starts_with("ssh-ed25519 "));
        assert!(made.private_key.unwrap().contains("OPENSSH PRIVATE KEY"));
        assert!(made.fingerprint.unwrap().starts_with("SHA256:"));
        // One that is given a key without the key in it is still refused.
        let mut hollow = NewItem::named(ItemKind::SshKey, "X");
        hollow.ssh_key = Some(SshKeyInput {
            private_key: String::new(),
            ..key.clone()
        });
        refused(make(&hollow), "needs a key");
        refused(make(&NewItem::named(ItemKind::Other, "X")), "does not know");
        refused(make(&NewItem::named(ItemKind::Card, "  ")), "needs a name");
        let card = make(&NewItem::named(ItemKind::Card, "X")).unwrap();
        refused(
            edit(&card, &[Change::Username(Some("x".into()))]),
            "only a login",
        );
        refused(
            edit(&card, &[Change::Set(Property::IdentityCity, None)]),
            "only an identity",
        );
        refused(edit(&card, &[Change::SshKey(key)]), "only an SSH key item");
    }

    /// An account on Bitwarden's newer encryption is read. Nothing in it is changed, because
    /// this client would have to write the older format into a vault that has left it.
    #[test]
    fn an_account_on_the_newer_encryption_is_read_and_not_written() {
        let classic = keys_of(include_str!(
            "../../tests/vectors/bitwarden/users/v1-pbkdf2-password.json"
        ));
        assert!(classic.check_writable().is_ok());
        assert!(classic.for_item(None, None).unwrap().encrypt("x").is_ok());

        for vector in [
            include_str!("../../tests/vectors/bitwarden/users/v2-pbkdf2-blob.json"),
            include_str!("../../tests/vectors/bitwarden/users/v2-argon2id-blob.json"),
        ] {
            let keys = keys_of(vector);
            let refused = |result: Result<()>| match result {
                Err(Error::Unsupported(what)) => {
                    assert!(what.contains("newer encryption"), "{what}");
                }
                Err(other) => panic!("refused for another reason: {other}"),
                Ok(()) => panic!("an account that is only read was written to"),
            };
            refused(keys.check_writable());
            // Should anything get past that, there is still no encrypting with the key.
            let crypto = keys.for_item(None, None).unwrap();
            refused(crypto.encrypt("x").map(drop));
            let new = NewLogin {
                name: "New".into(),
                ..NewLogin::default()
            };
            refused(write::new_item(&new.into(), &crypto, None, "user").map(drop));
        }
    }
}
