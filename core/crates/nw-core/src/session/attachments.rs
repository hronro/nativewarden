//! The session's part in attaching a file to an item, and in taking one off again.
//!
//! An attachment is a file kept with an item: encrypted on this machine with a key of its
//! own, which is itself kept with the item under the item's key. The server is told that a
//! file is coming, and of what size, and says where it is to go: to the server itself, or,
//! with Bitwarden's hosted service, to a storage service. Reading one back is in the session
//! proper, next to everything else that reads.
//!
//! Like every other change, this ends by downloading the vault again, so that the local copy
//! is what the server now has.

use std::{
    io,
    path::{Path, PathBuf},
    time::Instant,
};

use serde_json::{Value, json};

use super::Core;
use crate::{
    api::{Api, Call, FileForm},
    error::{Error, Result},
    model::{ItemQuery, ItemSummary},
};

/// The largest file that is attached. Bitwarden's hosted service takes no more, and the
/// file is read and encrypted in memory.
pub const MAX_ATTACHMENT_BYTES: u64 = 500 * 1024 * 1024;

/// A file that is to be attached: where it is, and the name the attachment gets.
struct FileToAttach {
    path: PathBuf,
    name: String,
}

impl FileToAttach {
    /// Looks at the file before anything is asked of the server: it has to be there, to be
    /// a file, to have a name that can be written down, and to be no larger than is taken.
    fn find(path: &Path) -> Result<Self> {
        let cannot = |what: String| Error::InvalidInput(format!("{}: {what}", path.display()));
        // Whoever asks may be in another directory than the process that reads the file.
        if !path.is_absolute() {
            return Err(cannot(
                "the file to attach has to be named by its full path".into(),
            ));
        }
        let about = std::fs::metadata(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => cannot("there is no such file".into()),
            _ => cannot(format!("the file cannot be read: {error}")),
        })?;
        if !about.is_file() {
            return Err(cannot("only a single file can be attached".into()));
        }
        if about.len() > MAX_ATTACHMENT_BYTES {
            return Err(cannot(too_large()));
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .ok_or_else(|| cannot("the file's name cannot be used for an attachment".into()))?;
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
        if contents.len() as u64 > MAX_ATTACHMENT_BYTES {
            return Err(Error::Storage(too_large()));
        }
        Ok(contents)
    }
}

fn too_large() -> String {
    format!(
        "the file is larger than the {} MB an attachment can be",
        MAX_ATTACHMENT_BYTES / (1024 * 1024)
    )
}

impl Core {
    /// Attaches the file at `path` to an item, under the file's own name, and returns the
    /// item's outline. `path` has to be the file's full path.
    ///
    /// The file is encrypted here, with a key made for it, before any of it leaves. An
    /// account on Bitwarden's newer encryption is not changed by this client, and neither
    /// is an item in the trash.
    pub async fn attach(&self, query: &ItemQuery, path: &Path) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        self.check_writable()?;
        let item_id = self.id_of(query)?;
        if self.summary_of(&item_id)?.trashed {
            return Err(Error::InvalidInput(
                "an item in the trash cannot be changed; restore it first".into(),
            ));
        }
        let file = FileToAttach::find(path)?;

        let (mut request, sealer) = self.with_cipher(&item_id, |cipher, unlocked| {
            let crypto = cipher.crypto(&unlocked.keys)?;
            let (wrapped_key, sealer) = crypto.new_attachment()?;
            let request = json!({
                "key": wrapped_key,
                "fileName": crypto.encrypt(&file.name)?,
                "adminRequest": false,
            });
            Ok((request, sealer))
        })?;
        self.state().last_used = Instant::now();

        // Reading and encrypting a large file takes seconds, so it happens on a thread
        // where that is allowed, with nothing locked.
        let shown = file.path.clone();
        let encrypted = tokio::task::spawn_blocking(move || sealer.seal(&file.read()?))
            .await
            .map_err(|error| Error::Crypto(format!("encrypting the file did not finish: {error}")))?
            .map_err(|error| match error {
                Error::Storage(reason) => {
                    Error::InvalidInput(format!("cannot read {}: {reason}", shown.display()))
                }
                other => other,
            })?;
        // The size the server holds the upload to is that of what is uploaded.
        request["fileSize"] = json!(encrypted.len());

        let announced = self
            .authorized(&api, Call::CreateAttachment(&item_id, &request))
            .await?;
        let attachment_id = announced
            .get("attachmentId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                Error::Server("the server did not say which attachment it made".into())
            })?;
        let uploaded = self
            .upload_attachment(
                &api,
                &item_id,
                &attachment_id,
                &request,
                &announced,
                encrypted,
            )
            .await;
        if let Err(error) = uploaded {
            // An attachment without its file is of no use to anyone. If it cannot even be
            // taken back, it is the failed upload that the user needs to hear about.
            let _ = self
                .authorized(&api, Call::DeleteAttachment(&item_id, &attachment_id))
                .await;
            let _ = self.sync_with(&api).await;
            return Err(error);
        }
        self.sync_with(&api).await?;
        self.summary_of(&item_id)
    }

    /// Sends the encrypted file to where the server wants it: to the server itself, or to
    /// the storage it names.
    async fn upload_attachment(
        &self,
        api: &Api,
        item_id: &str,
        attachment_id: &str,
        request: &Value,
        announced: &Value,
        encrypted: Vec<u8>,
    ) -> Result<()> {
        let unreadable = || Error::Server("the server did not say where the file goes".into());
        match announced.get("fileUploadType").and_then(Value::as_u64) {
            // To the server itself, under the name it was just given.
            Some(0) => {
                let name = request
                    .get("fileName")
                    .and_then(Value::as_str)
                    .ok_or_else(unreadable)?;
                let form = FileForm::new("data", name, &encrypted);
                drop(encrypted);
                self.authorized(
                    api,
                    Call::UploadAttachment {
                        item: item_id,
                        attachment: attachment_id,
                        form: &form,
                    },
                )
                .await
                .map(|_| ())
            }
            // To the storage service.
            Some(1) => {
                let url = announced
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(unreadable)?;
                api.upload_to_storage(url, encrypted).await
            }
            _ => Err(Error::Unsupported(
                "the way this server wants an attachment uploaded".into(),
            )),
        }
    }

    /// Takes an attachment off an item, for good, and returns the item's outline. `which`
    /// is the attachment's id or its exact file name.
    pub async fn remove_attachment(&self, query: &ItemQuery, which: &str) -> Result<ItemSummary> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        self.check_writable()?;
        let item_id = self.id_of(query)?;
        let attachment_id = self.with_cipher(&item_id, |cipher, unlocked| {
            Ok(cipher.attachment(which, &unlocked.keys)?.1.id)
        })?;
        self.state().last_used = Instant::now();
        self.authorized(&api, Call::DeleteAttachment(&item_id, &attachment_id))
            .await?;
        self.sync_with(&api).await?;
        self.summary_of(&item_id)
    }
}
