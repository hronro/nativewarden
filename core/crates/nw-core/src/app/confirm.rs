//! Core-enforced confirmation prompts for destructive or irreversible actions.
//!
//! Destructive commands do not execute immediately; instead, they place a [`Confirmation`] in the
//! view. The shell displays a localized confirmation dialog and passes the user's response to
//! [`App::answer_confirm`], which executes the action on confirmation. This guarantees that even a
//! misbehaving shell cannot bypass confirmation, and shells do not need to track pending action
//! state.

use std::sync::Arc;

use super::{App, Detail, Screen};
use crate::error::Error;

/// A destructive or irreversible action requiring confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirm {
    /// Log out and remove local account data from this device.
    LogOut,
    /// Permanently delete the selected item.
    DeleteItem,
    /// Permanently delete the selected Send (Sends have no trash).
    DeleteSend,
    /// Permanently remove an attachment from the selected item.
    RemoveAttachment,
    /// Delete a folder. Items inside remain in the vault without a folder.
    DeleteFolder,
    /// Close the editor and discard unsaved changes.
    DiscardEdits,
}

/// Active confirmation prompt exposed in [`View::confirm`](super::View::confirm). Shells render a
/// localized dialog and report the result via [`App::answer_confirm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmation {
    /// The action awaiting confirmation.
    pub what: Confirm,
    /// Display name of the target (item, Send, attachment filename, folder name, or account email),
    /// or empty if not applicable.
    pub subject: String,
}

/// Internal pending confirmation state, carrying the identifiers needed to execute the action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Confirming {
    LogOut,
    /// ID of the selected item or Send.
    Delete {
        item: String,
    },
    /// Item ID and attachment ID.
    RemoveAttachment {
        item: String,
        attachment: String,
    },
    DeleteFolder {
        name: String,
    },
    DiscardEdits,
}

/// Builds the public [`Confirmation`] for the view, or returns `None` if the target is no longer
/// valid (e.g., selection changed, attachment or folder was removed, or the editor closed).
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
    /// Sets a pending confirmation prompt in the view, replacing any existing one.
    pub(super) fn ask_to(&self, confirming: Confirming) {
        {
            let mut ui = self.ui();
            ui.problem = None;
            ui.confirming = Some(confirming);
        }
        self.refresh();
    }

    /// Responds to the active [`View::confirm`](super::View::confirm) prompt.
    ///
    /// Passing `true` executes the pending action; passing `false` cancels it. In both cases the
    /// prompt is cleared. Confirming when no prompt is active fails with [`Error::InvalidInput`];
    /// canceling when no prompt is active is a no-op (since prompts can clear automatically if
    /// their target disappears).
    pub fn answer_confirm(self: &Arc<Self>, yes: bool) {
        self.core.note_use();
        let confirming = {
            let mut ui = self.ui();
            // Only honor confirmations that are still valid in the current view.
            let asked = ui.confirming.take();
            asked.filter(|_| ui.view.confirm.is_some())
        };
        let Some(confirming) = confirming else {
            if yes {
                return self.fail(&Error::InvalidInput(
                    "no confirmation prompt is active".into(),
                ));
            }
            return self.refresh();
        };
        if !yes {
            return self.refresh();
        }
        match confirming {
            Confirming::LogOut => self.log_out_now(),
            Confirming::Delete { item } => {
                // Only delete if the item is still selected.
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
