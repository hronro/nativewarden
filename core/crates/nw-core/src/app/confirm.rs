//! What the core asks before it does something that cannot be taken back.
//!
//! When to ask is the core's to say, and not only to say: the commands that lose something
//! do not lose it. They put the question into the view, a shell puts it to the user in its
//! own words, and [`App::answer_confirm`] is what does the thing. A shell that never asks
//! cannot lose anything, and one that asks keeps nothing about what it asked.

use std::sync::Arc;

use super::{App, Detail, Screen};
use crate::error::Error;

/// Something that cannot be taken back, which the core asks about before it does it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirm {
    /// Logging out, which removes the account's data from this machine.
    LogOut,
    /// Deleting the selected item for good.
    DeleteItem,
    /// Deleting the selected Send, which has no trash to go to first.
    DeleteSend,
    /// Taking a file off the selected item.
    RemoveAttachment,
    /// Deleting a folder. What is in it stays in the vault, in no folder.
    DeleteFolder,
    /// Closing the editor, which loses what was changed in it and not saved.
    DiscardEdits,
}

/// The question the core is asking before it does something that cannot be taken back. A
/// shell puts it to the user and passes the answer to [`App::answer_confirm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmation {
    /// What would be done.
    pub what: Confirm,
    /// What it would be done to, by name: the item, the Send, the file, the folder, or the
    /// account's email address. Empty where there is nothing to name.
    pub subject: String,
}

/// What is being asked about, with what it takes to do it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Confirming {
    LogOut,
    /// The selected item or Send, by its id.
    Delete {
        item: String,
    },
    /// A file of the selected item, by the ids of both.
    RemoveAttachment {
        item: String,
        attachment: String,
    },
    DeleteFolder {
        name: String,
    },
    DiscardEdits,
}

/// The question as the view has it, or nothing if what it was about has gone: an item
/// that is no longer the one looked at, a file or a folder that is no longer there, an
/// editor that has closed.
pub(super) fn confirmation(
    confirming: &Confirming,
    screen: Screen,
    account: Option<&str>,
    detail: Option<&Detail>,
    folders: &[String],
    is_editing: bool,
) -> Option<Confirmation> {
    let (what, subject) = match confirming {
        Confirming::LogOut => {
            if screen == Screen::LoggedOut {
                return None;
            }
            (Confirm::LogOut, account.unwrap_or_default().to_owned())
        }
        Confirming::Delete { item } => {
            let detail = detail.filter(|detail| detail.id == *item)?;
            let what = if detail.send.is_some() {
                Confirm::DeleteSend
            } else {
                Confirm::DeleteItem
            };
            (what, detail.name.clone())
        }
        Confirming::RemoveAttachment { item, attachment } => {
            let detail = detail.filter(|detail| detail.id == *item)?;
            let file = detail
                .attachments
                .iter()
                .find(|file| file.id == *attachment)?;
            (Confirm::RemoveAttachment, file.file_name.clone())
        }
        Confirming::DeleteFolder { name } => {
            if !folders.contains(name) {
                return None;
            }
            (Confirm::DeleteFolder, name.clone())
        }
        Confirming::DiscardEdits => {
            if !is_editing {
                return None;
            }
            (Confirm::DiscardEdits, String::new())
        }
    };
    Some(Confirmation { what, subject })
}

impl App {
    /// Puts a question into the view, in place of any that was there.
    pub(super) fn ask_to(&self, confirming: Confirming) {
        {
            let mut ui = self.ui();
            ui.problem = None;
            ui.confirming = Some(confirming);
        }
        self.refresh();
    }

    /// Answers the question the view has as [`View::confirm`](super::View::confirm). Yes
    /// does what was asked about; no leaves everything as it is. Either way the question is
    /// over. A yes to nothing is refused; a no to nothing is nothing, since a question can
    /// go away by itself while a shell is still showing it.
    pub fn answer_confirm(self: &Arc<Self>, yes: bool) {
        self.core.note_use();
        let confirming = {
            let mut ui = self.ui();
            // Only what the view shows is being asked. What has lost its subject since it
            // was asked went when the view was made.
            let asked = ui.confirming.take();
            asked.filter(|_| ui.view.confirm.is_some())
        };
        let Some(confirming) = confirming else {
            if yes {
                return self.fail(&Error::InvalidInput("nothing is being asked about".into()));
            }
            return self.refresh();
        };
        if !yes {
            return self.refresh();
        }
        match confirming {
            Confirming::LogOut => self.log_out_now(),
            Confirming::Delete { item } => {
                // Deleted only while it is still the one being looked at.
                let selected = self.ui().selected.clone();
                if selected.as_deref() == Some(item.as_str()) {
                    self.delete_now();
                } else {
                    self.refresh();
                }
            }
            Confirming::RemoveAttachment { item, attachment } => {
                self.remove_attachment_now(item, attachment);
            }
            Confirming::DeleteFolder { name } => self.delete_folder_now(name),
            Confirming::DiscardEdits => self.close_editor(),
        }
    }
}
