//! Reading what is in the vault: its items, folders and collections, and the files attached
//! to an item.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::{Core, Unlocked, attachments};
use crate::{
    api::Call,
    error::{Error, Result},
    model::{self, Cipher, CollectionView, FieldSelector, Item, ItemQuery, ItemSummary},
    store::unix_now,
};

/// Where an attachment was saved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAttachment {
    /// The attachment's file name in the vault.
    pub file_name: String,
    /// The file it was written to.
    pub path: String,
    /// How many bytes were written.
    pub bytes: u64,
}

impl Core {
    /// The account's collections, sorted by name, without counting as use of the vault.
    pub fn peek_collections(&self) -> Result<Vec<CollectionView>> {
        let state = self.state();
        let mut collections: Vec<CollectionView> = state
            .unlocked()?
            .directory
            .collections
            .values()
            .cloned()
            .collect();
        collections.sort_by_cached_key(|collection| {
            (
                collection.name.to_lowercase(),
                collection.name.clone(),
                collection.id.clone(),
            )
        });
        Ok(collections)
    }

    /// The outline of every readable item, like [`Core::list`], but without counting as use of
    /// the vault. For a shell that redraws its list because something changed in the
    /// background, which must not keep an unattended vault unlocked.
    pub fn peek_list(&self) -> Result<Vec<ItemSummary>> {
        Ok(self.state().unlocked()?.summaries.clone())
    }

    /// The decrypted item with this id, without counting as use of the vault.
    pub fn peek_item(&self, id: &str) -> Result<Item> {
        self.with_cipher(id, |cipher, unlocked| {
            cipher.item(&unlocked.keys, &unlocked.directory)
        })
    }

    /// The names of the account's folders, in alphabetical order, without counting as use of
    /// the vault.
    pub fn peek_folders(&self) -> Result<Vec<String>> {
        let state = self.state();
        let mut names: Vec<String> = state
            .unlocked()?
            .directory
            .folders
            .values()
            .cloned()
            .collect();
        names.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()).then(a.cmp(b)));
        names.dedup();
        Ok(names)
    }

    /// The outline of every readable item, sorted by name. Includes the trash.
    pub fn list(&self) -> Result<Vec<ItemSummary>> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        Ok(unlocked.summaries.clone())
    }

    /// The outline of the items someone asked to see listed, sorted by name: those that
    /// are not in the trash, or with `trash` those that are as well. With `address`, only
    /// the logins that would be offered to fill in at that address, by the rules filling
    /// in goes by.
    pub fn list_matching(&self, trash: bool, address: Option<&str>) -> Result<Vec<ItemSummary>> {
        let offered = match address {
            Some(address) => {
                Some(self.fill_candidates(&[crate::FillTarget::Url(address.to_owned())], "")?)
            }
            None => None,
        };
        Ok(self
            .list()?
            .into_iter()
            .filter(|item| trash || !item.trashed)
            .filter(|item| {
                offered
                    .as_ref()
                    .is_none_or(|offered| offered.iter().any(|login| login.id == item.id))
            })
            .collect())
    }

    /// Finds one item and decrypts it. See [`ItemQuery`] for how the match is made.
    pub fn get(&self, query: &ItemQuery) -> Result<Item> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        let index = model::resolve(query, &unlocked.summaries)?;
        let vault = state.vault.as_ref().ok_or(Error::Locked)?;
        vault.ciphers[unlocked.sources[index]].item(&unlocked.keys, &unlocked.directory)
    }

    /// Finds one item and returns a single value from it.
    ///
    /// A shell that wants one secret should ask for exactly that, so the rest of the item never
    /// leaves the core. Authenticator codes are computed for the current time.
    pub fn get_field(&self, query: &ItemQuery, field: &FieldSelector) -> Result<String> {
        self.get(query)?.field(field, unix_now())
    }

    /// Downloads one of an item's attachments, decrypts it and writes it to disk.
    ///
    /// `which` is the attachment's file name or id. If `destination` is a directory, the file
    /// goes into it under the attachment's own name, reduced to its last component so that a
    /// name such as `../x` cannot place it anywhere else. An existing file is only replaced
    /// when `overwrite` is set. The file is created readable by the user alone.
    pub async fn save_attachment(
        &self,
        query: &ItemQuery,
        which: &str,
        destination: &Path,
        overwrite: bool,
    ) -> Result<SavedAttachment> {
        let _network = self.network.lock().await;
        let api = self.api(self.account()?.server)?;
        let item_id = self.id_of(query)?;
        let attachment_id = self.with_cipher(&item_id, |cipher, unlocked| {
            Ok(cipher.attachment(which, &unlocked.keys)?.1.id)
        })?;

        let location = self
            .authorized(&api, Call::Attachment(&item_id, &attachment_id))
            .await?;
        let url = location
            .get("url")
            .and_then(|url| url.as_str())
            .ok_or_else(|| {
                Error::Server("the server did not say where the attachment is".into())
            })?;
        // The file as it is kept is a little longer than the file: a key's worth of
        // padding and what authenticates it.
        let most = attachments::MAX_ATTACHMENT_BYTES + 1024 * 1024;
        let encrypted = api.download(url, most).await?;

        let (file_name, contents) = self.with_cipher(&item_id, |cipher, unlocked| {
            let keys = &unlocked.keys;
            let (attachment, view) = cipher.attachment(&attachment_id, keys)?;
            let contents = cipher
                .crypto(keys)?
                .decrypt_file(attachment.key.as_deref(), &encrypted)?;
            Ok((view.file_name, contents))
        })?;

        let path = if destination.is_dir() {
            file_in(destination, &file_name, cfg!(windows)).ok_or_else(|| {
                Error::InvalidInput(format!(
                    "the attachment's name, \"{file_name}\", cannot be used as a file name; \
                     name the file to save it to"
                ))
            })?
        } else {
            destination.to_owned()
        };
        let mut options = fs::OpenOptions::new();
        options.write(true);
        if overwrite {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => {
                Error::InvalidInput(format!("{} already exists", path.display()))
            }
            _ => Error::Storage(format!("cannot write {}: {error}", path.display())),
        })?;
        file.write_all(&contents)
            .and_then(|()| file.sync_all())
            .map_err(|error| Error::Storage(format!("cannot write {}: {error}", path.display())))?;
        Ok(SavedAttachment {
            file_name,
            path: path.display().to_string(),
            bytes: contents.len() as u64,
        })
    }

    /// Runs `action` on the encrypted item with this id, with the vault unlocked.
    pub(super) fn with_cipher<T>(
        &self,
        id: &str,
        action: impl FnOnce(&Cipher, &Unlocked) -> Result<T>,
    ) -> Result<T> {
        let state = self.state();
        let unlocked = state.unlocked()?;
        let cipher = state
            .vault
            .as_ref()
            .and_then(|vault| vault.ciphers.iter().find(|cipher| cipher.id == id))
            .ok_or_else(|| Error::NotFound(id.to_owned()))?;
        action(cipher, unlocked)
    }

    /// The id of the one item a query refers to.
    pub(super) fn id_of(&self, query: &ItemQuery) -> Result<String> {
        let mut state = self.state();
        state.used();
        let unlocked = state.unlocked()?;
        let index = model::resolve(query, &unlocked.summaries)?;
        Ok(unlocked.summaries[index].id.clone())
    }

    /// The outline of the item with this id, as the local copy has it now.
    pub(super) fn summary_of(&self, id: &str) -> Result<ItemSummary> {
        let state = self.state();
        state
            .unlocked()?
            .summaries
            .iter()
            .find(|summary| summary.id == id)
            .cloned()
            .ok_or_else(|| Error::NotFound(id.to_owned()))
    }
}

/// Where a file called `name` goes in `directory`, if `name` can be a file's name there.
///
/// The name is whatever the file was attached as, by this account or by anyone who shares
/// the item, so it is data. Only what follows its last slash is used, of either kind, and
/// not if that is nothing or a way of saying "here" or "up". On Windows more is refused,
/// where a name can say more than a name: with a colon it names a drive, which takes it
/// out of the folder that was chosen, or a second stream of a file; some names are devices
/// and not files, whatever follows their dot; and a dot or a space at the end is dropped by
/// the system, so the file would not be the one that was named.
fn file_in(directory: &Path, name: &str, on_windows: bool) -> Option<PathBuf> {
    let name = file_name_in(name, on_windows)?;
    let path = directory.join(name);
    // Whatever a name turned out to mean, the file is in the folder or it is not written.
    (path.parent() == Some(directory)).then_some(path)
}

/// The name to save an attached file under, out of the name it was attached as. That name
/// is data, and could be a path: only what follows its last slash is used, of either kind,
/// and not if that is nothing or a way of saying "here" or "up". On Windows more is refused,
/// where a name can say more than a name. `None` if nothing usable is left, and whoever
/// asks then has a name of its own to offer.
pub fn save_name(attached_as: &str) -> Option<&str> {
    file_name_in(attached_as, cfg!(windows))
}

fn file_name_in(name: &str, on_windows: bool) -> Option<&str> {
    let name = name.rsplit(['/', '\\']).next()?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    if on_windows {
        let stem = name
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        let numbered = |prefix: &str| {
            stem.strip_prefix(prefix)
                .is_some_and(|rest| rest.len() == 1 && rest.bytes().all(|it| it.is_ascii_digit()))
        };
        let is_device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || numbered("COM")
            || numbered("LPT");
        if is_device || name.contains(':') || name.ends_with(['.', ' ']) {
            return None;
        }
    }
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_to_save_a_file_under_is_the_part_of_its_name_that_is_one() {
        assert_eq!(save_name("statement.pdf"), Some("statement.pdf"));
        // What it was attached as could be a path, with either kind of slash.
        assert_eq!(save_name("../../etc/passwd"), Some("passwd"));
        assert_eq!(
            save_name("C:\\Users\\someone\\codes.txt"),
            Some("codes.txt")
        );
        // Nothing usable is left of these, and whoever asks offers a name of its own.
        for hollow in ["", "/", "a/..", "folder/."] {
            assert_eq!(save_name(hollow), None, "{hollow}");
        }
    }

    #[test]
    fn an_attached_file_is_saved_in_the_folder_that_was_chosen_under_a_name_that_is_one() {
        let folder = Path::new("/home/me/Downloads");
        let saved = |name: &str, on_windows: bool| file_in(folder, name, on_windows);
        for on_windows in [false, true] {
            assert_eq!(
                saved("report.pdf", on_windows),
                Some(folder.join("report.pdf"))
            );
            // Only what follows the last slash, of either kind.
            assert_eq!(
                saved("../../etc/passwd", on_windows),
                Some(folder.join("passwd"))
            );
            assert_eq!(
                saved("C:\\Users\\me\\x.txt", on_windows),
                Some(folder.join("x.txt"))
            );
            for nothing in ["", ".", "..", "dir/", "a/.."] {
                assert_eq!(saved(nothing, on_windows), None, "{nothing:?}");
            }
        }
        // On Windows a name can say more than a name: a drive, which is somewhere else
        // altogether, a second stream of a file, a device, or a name the system changes.
        for name in [
            "C:evil.cmd",
            "report.pdf:hidden",
            "NUL",
            "nul.txt",
            "CON",
            "com1",
            "LPT9.log",
            "aux .txt",
            "report.",
            "report ",
        ] {
            assert_eq!(saved(name, true), None, "{name:?}");
            // Anywhere else it is a name like any other. Tried on Windows itself, the one
            // with a drive in it is caught all the same: by where joining it to the
            // folder's path leads, which is out of the folder.
            if !cfg!(windows) {
                assert!(
                    saved(name, false).is_some(),
                    "{name:?} is a name anywhere else"
                );
            }
        }
        // What only looks like one of those is a name.
        for name in ["COM10", "console.txt", "null", "LPT", "nul2.txt"] {
            assert_eq!(saved(name, true), Some(folder.join(name)), "{name:?}");
        }
    }
}
