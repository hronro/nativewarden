//! The session's part in Sends: reading them out of the downloaded vault, and the requests
//! that make, change and remove them.
//!
//! Sends arrive with the vault, in the same download, and are kept with it: encrypted, in
//! the same file, and readable only while the vault is unlocked. Like every other change,
//! a change to a Send needs the server, and ends by downloading the vault again so that the
//! local copy is what the server now has. That download is also what tells whoever is
//! watching the core that something changed.

use std::{
    io,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use super::{Core, Unlocked, Vault};
use crate::{
    api::{Api, Call, FileForm},
    error::{Error, Result},
    send::{self, MAX_SEND_FILE_BYTES, NewSend, SendChange, SendContent, SendRecord, SendView},
    store::unix_now,
};

/// The Sends in a downloaded vault that this client can read at all, in the server's order.
/// One that does not parse does not hide the others.
fn records(vault: &Vault) -> impl Iterator<Item = SendRecord> + '_ {
    vault
        .data
        .sends
        .iter()
        .filter_map(|send| serde_json::from_value(send.clone()).ok())
}

/// Every Send that decrypts, sorted by name. One that does not decrypt is left out, as an
/// item is: one damaged Send must not take the rest with it.
fn views(vault: Option<&Vault>, unlocked: &Unlocked) -> Vec<SendView> {
    let mut views: Vec<SendView> = vault
        .into_iter()
        .flat_map(records)
        .filter_map(|record| record.view(&unlocked.keys).ok())
        .collect();
    // By name whatever its case, then two that differ only in case always the same way
    // round, and only then by something as arbitrary as the id.
    views.sort_by_cached_key(|send| (send.name.to_lowercase(), send.name.clone(), send.id.clone()));
    views
}

impl Core {
    /// Every readable Send of the account, sorted by name.
    pub fn sends(&self) -> Result<Vec<SendView>> {
        self.note_use();
        self.peek_sends()
    }

    /// The same, without counting as use of the vault. For a shell that redraws because
    /// something changed in the background, which must not keep an unattended vault
    /// unlocked.
    pub fn peek_sends(&self) -> Result<Vec<SendView>> {
        let state = self.state();
        let unlocked = state.unlocked()?;
        Ok(views(state.vault.as_ref(), unlocked))
    }

    /// The one Send that `which` refers to: its id, or its name. A name has to match in
    /// full, and to be the name of one Send only.
    pub fn get_send(&self, which: &str) -> Result<SendView> {
        let mut sends = self.sends()?;
        let index = send::resolve(which, &sends)?;
        Ok(sends.swap_remove(index))
    }

    /// The link a Send is shared by. Whoever has it can open the Send, so it is as much of
    /// a secret as what the Send carries; a shell asks for it at the moment the user wants
    /// to copy it.
    pub fn send_link(&self, which: &str) -> Result<String> {
        let found = self.get_send(which)?;
        let state = self.state();
        let unlocked = state.unlocked()?;
        let server = &state.account.as_ref().ok_or(Error::NotLoggedIn)?.server;
        let record = state
            .vault
            .as_ref()
            .into_iter()
            .flat_map(records)
            .find(|record| record.id == found.id)
            .ok_or_else(|| Error::NotFound(which.to_owned()))?;
        let secret = record.crypto(&unlocked.keys)?.link_secret();
        send::link(server, &found.access_id, &secret)
    }

    /// Creates a Send and returns it as the server then has it.
    ///
    /// A file is read from disk here, encrypted, and uploaded after the server has been
    /// told about the Send. If the upload fails, the Send is taken back, so that none is
    /// left behind that has no file. Whether the account may send files at all is the
    /// server's to say: Bitwarden's service keeps that to paying accounts.
    pub async fn create_send(&self, new: NewSend) -> Result<SendView> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let file = match &new.content {
            SendContent::File { path } => Some(FileToSend::find(path)?),
            SendContent::Text { .. } => None,
        };

        let (mut request, sealer) = {
            let mut state = self.state();
            state.used();
            let unlocked = state.unlocked()?;
            let (crypto, wrapped_secret) = unlocked.keys.for_new_send()?;
            let file_name = file.as_ref().map(|file| file.name.as_str());
            let request = send::new_request(&new, &crypto, &wrapped_secret, file_name, unix_now())?;
            (request, file.is_some().then(|| crypto.file_sealer()))
        };

        let (Some(file), Some(sealer)) = (file, sealer) else {
            let created = self.authorized(&api, Call::CreateSend(&request)).await?;
            self.sync_with(&api).await?;
            return self.send_after_change(&id_in(&created)?);
        };

        // Reading and encrypting a large file takes seconds, so it happens on a thread
        // where that is allowed, with nothing locked.
        let path = file.path.clone();
        let encrypted = tokio::task::spawn_blocking(move || sealer.seal(&file.read()?))
            .await
            .map_err(|error| Error::Crypto(format!("encrypting the file did not finish: {error}")))?
            .map_err(|error| match error {
                Error::Storage(reason) => {
                    Error::InvalidInput(format!("cannot read {}: {reason}", path.display()))
                }
                other => other,
            })?;
        request["fileLength"] = json!(encrypted.len());

        let announced = self
            .authorized(&api, Call::CreateFileSend(&request))
            .await?;
        let created = announced.get("sendResponse").unwrap_or(&Value::Null);
        let id = id_in(created)?;
        let uploaded = self
            .upload_send_file(&api, &request, &announced, created, encrypted)
            .await;
        if let Err(error) = uploaded {
            // A Send without its file is of no use to anyone. If it cannot even be taken
            // back, it is the failed upload that the user needs to hear about.
            let _ = self.authorized(&api, Call::DeleteSend(&id)).await;
            let _ = self.sync_with(&api).await;
            return Err(error);
        }
        self.sync_with(&api).await?;
        self.send_after_change(&id)
    }

    /// Sends the encrypted file to where the server wants it: to the server itself, or to
    /// the storage it names.
    async fn upload_send_file(
        &self,
        api: &Api,
        request: &Value,
        announced: &Value,
        created: &Value,
        encrypted: Vec<u8>,
    ) -> Result<()> {
        let unreadable = || Error::Server("the server did not say where the file goes".into());
        let text = |value: &Value| value.as_str().map(str::to_owned);
        match announced.get("fileUploadType").and_then(Value::as_u64) {
            // To the server itself.
            Some(0) => {
                let id = id_in(created)?;
                let file_id = created
                    .pointer("/file/id")
                    .and_then(text)
                    .ok_or_else(unreadable)?;
                // The name the server is holding the upload to, which is the one it was
                // just given.
                let name = request
                    .pointer("/file/fileName")
                    .and_then(text)
                    .ok_or_else(unreadable)?;
                let form = FileForm::new("data", &name, &encrypted);
                drop(encrypted);
                self.authorized(
                    api,
                    Call::UploadSendFile {
                        send: &id,
                        file: &file_id,
                        form: &form,
                    },
                )
                .await
                .map(|_| ())
            }
            // To the storage service.
            Some(1) => {
                let url = announced.get("url").and_then(text).ok_or_else(unreadable)?;
                api.upload_to_storage(&url, encrypted).await
            }
            _ => Err(Error::Unsupported(
                "the way this server wants the file of a Send uploaded".into(),
            )),
        }
    }

    /// Changes a Send and returns it as it is afterwards.
    ///
    /// The Send is fetched fresh from the server first, so the change is made to what it
    /// is now, and everything about it that is not being changed is sent back as received.
    pub async fn edit_send(&self, which: &str, changes: Vec<SendChange>) -> Result<SendView> {
        if changes.is_empty() {
            return Err(Error::InvalidInput("nothing to change".into()));
        }
        // Whether this account is one this client changes is known without the server.
        self.state().unlocked()?.keys.check_writable()?;
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.get_send(which)?.id;
        let current = self.authorized(&api, Call::Send(&id)).await?;

        let request = {
            let state = self.state();
            let unlocked = state.unlocked()?;
            unlocked.keys.check_writable()?;
            let record: SendRecord = serde_json::from_value(current.clone()).map_err(|error| {
                Error::Server(format!("the Send the server sent cannot be read: {error}"))
            })?;
            // What is written is encrypted under the secret the fresh copy carries, and
            // whoever has a Send's link has its secret. So it has to be the secret of the
            // Send that was read here: with another Send's in its place, whoever was given
            // that one's link could read what is written to this one.
            let synced_key =
                state
                    .vault
                    .as_ref()
                    .and_then(|vault| {
                        vault.data.sends.iter().find(|send| {
                            send.get("id").and_then(Value::as_str) == Some(id.as_str())
                        })
                    })
                    .ok_or_else(|| Error::NotFound(id.clone()))?
                    .get("key")
                    .and_then(Value::as_str);
            if synced_key.is_none() || synced_key != record.key() {
                return Err(Error::Server(
                    "the Send it sent is not kept under the key it was read with, so nothing \
                     was changed; sync, look at the Send again, and then change it"
                        .into(),
                ));
            }
            let crypto = record.crypto(&unlocked.keys)?;
            send::edited_request(current, &changes, &crypto, unix_now())?
        };
        self.authorized(&api, Call::UpdateSend(&id, &request))
            .await?;
        self.sync_with(&api).await?;
        self.send_after_change(&id)
    }

    /// Takes the password off a Send, so that the link alone opens it again.
    pub async fn remove_send_password(&self, which: &str) -> Result<SendView> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let id = self.get_send(which)?.id;
        self.authorized(&api, Call::RemoveSendPassword(&id)).await?;
        self.sync_with(&api).await?;
        self.send_after_change(&id)
    }

    /// Deletes a Send, at once and for good: there is no trash for Sends, and its link
    /// stops working. Returns the Send as it was.
    pub async fn delete_send(&self, which: &str) -> Result<SendView> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let deleted = self.get_send(which)?;
        self.authorized(&api, Call::DeleteSend(&deleted.id)).await?;
        self.sync_with(&api).await?;
        Ok(deleted)
    }

    /// The Send with this id, as the local copy has it after a change.
    fn send_after_change(&self, id: &str) -> Result<SendView> {
        self.peek_sends()?
            .into_iter()
            .find(|send| send.id == id)
            .ok_or_else(|| Error::NotFound(id.to_owned()))
    }
}

/// The id in a Send as a server describes it.
fn id_in(send: &Value) -> Result<String> {
    send.get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| Error::Server("the server did not say which Send it made".into()))
}

/// A file that is to go into a Send: where it is, and the name the Send gives it.
struct FileToSend {
    path: PathBuf,
    name: String,
}

impl FileToSend {
    /// Looks at the file before anything is asked of the server: it has to be there, to be
    /// a file, to have a name that can be written down, and to be no larger than a Send
    /// takes.
    fn find(path: &Path) -> Result<Self> {
        let cannot = |what: String| Error::InvalidInput(format!("{}: {what}", path.display()));
        // Whoever asks may be in another directory than the process that reads the file.
        if !path.is_absolute() {
            return Err(cannot(
                "the file to send has to be named by its full path".into(),
            ));
        }
        let about = std::fs::metadata(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => cannot("there is no such file".into()),
            _ => cannot(format!("the file cannot be read: {error}")),
        })?;
        if !about.is_file() {
            return Err(cannot("only a single file can be sent".into()));
        }
        if about.len() > MAX_SEND_FILE_BYTES {
            return Err(cannot(format!(
                "the file is larger than the {} MB a Send can carry",
                MAX_SEND_FILE_BYTES / (1024 * 1024)
            )));
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| cannot("the file's name cannot be used for a Send".into()))?;
        Ok(Self {
            path: path.to_owned(),
            name: name.to_owned(),
        })
    }

    /// The file's contents. It can have grown since it was looked at, so the limit is held
    /// to here as well.
    fn read(&self) -> Result<Vec<u8>> {
        let contents =
            std::fs::read(&self.path).map_err(|error| Error::Storage(error.to_string()))?;
        if contents.len() as u64 > MAX_SEND_FILE_BYTES {
            return Err(Error::Storage(format!(
                "the file is larger than the {} MB a Send can carry",
                MAX_SEND_FILE_BYTES / (1024 * 1024)
            )));
        }
        Ok(contents)
    }
}
