//! What a shell offers the user to do, and the rules for when each of those can be done.

use super::{Activity, FieldRole, Scope, Screen, View};
use crate::model::ItemKind;

#[cfg(doc)]
use super::App;

/// Something a shell offers the user to do, which cannot always be done: a menu item that
/// is greyed out at times, a button that an item has or has not.
///
/// A shell asks the view two things about each. [`View::can`] says whether it can be done
/// now, which is what a menu item or a button is enabled by. [`View::offers`] says whether
/// what is selected has such a thing to do at all, which is what the buttons beside an item
/// are made from. The rules are in `commands_of` and nowhere else: a shell that worked them
/// out for itself would have to know what every command needs, and would know it
/// differently in two places sooner or later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Fetch the vault again.
    Sync = 0,
    /// Lock the vault.
    Lock = 1,
    /// Log out.
    LogOut = 2,
    /// Search the list.
    Find = 3,
    /// Look in another place: another scope.
    ChoosePlace = 4,
    /// Make an item.
    NewItem = 5,
    /// Make a folder.
    NewFolder = 6,
    /// Make a Send.
    NewSend = 7,
    /// Rename the folder that is being looked in.
    RenameFolder = 8,
    /// Delete the folder that is being looked in.
    DeleteFolder = 9,
    /// Edit what is selected.
    Edit = 10,
    /// Save what is in the editor.
    Save = 11,
    /// Mark the selected item as a favourite, or no longer.
    ToggleFavorite = 12,
    /// Attach a file to the selected item.
    AttachFile = 13,
    /// Move the selected item to the trash.
    MoveToTrash = 14,
    /// Take the selected item out of the trash.
    Restore = 15,
    /// Delete what is selected for good: an item in the trash, or a Send.
    Delete = 16,
    /// Copy the link of the selected Send.
    CopySendLink = 17,
    /// Take the password off the selected Send.
    RemoveSendPassword = 18,
    /// Copy the selected item's username.
    CopyUsername = 19,
    /// Copy the selected item's password.
    CopyPassword = 20,
    /// Copy the selected item's verification code.
    CopyCode = 21,
    /// Save one of the selected item's attached files.
    SaveAttachment = 22,
    /// Take one of the selected item's attached files off it.
    RemoveAttachment = 23,
    /// Get what sets `ssh` up to use the selected item's key: [`App::ssh_host_setup`].
    SetUpSsh = 24,
    /// Change a setting, or stop the vault from being unlocked with the device. Only while
    /// the vault is open: how it locks and what it gives out without asking are its
    /// owner's to say, and only whoever has opened it has shown to be that. A shell has
    /// its settings there to be chosen while this can be done, and at no other time.
    ChangeSettings = 25,
}

/// Some of the [`Command`]s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Commands(u32);

impl Commands {
    /// Whether `command` is one of them.
    pub fn has(self, command: Command) -> bool {
        self.0 & (1 << command as u32) != 0
    }

    /// These, and `command` as well if `when`.
    fn with(self, command: Command, when: bool) -> Self {
        Self(self.0 | (u32::from(when) << command as u32))
    }
}

/// What can be done now, and what the selected item has to do at all, for a view that is
/// otherwise complete.
pub(super) fn commands_of(view: &View) -> (Commands, Commands) {
    use Command::*;
    let unlocked = view.screen == Screen::Unlocked;
    let idle = view.activity == Activity::Idle;
    let editing = view.editing.is_some();
    // One thing at a time: nothing else starts while something is being sent, and while
    // the editor is open what is selected stays as it is.
    let free = unlocked && idle && !editing;
    let can_change = view.can_change;
    let detail = view.detail.as_deref().filter(|_| unlocked);
    let is_send = detail.is_some_and(|detail| detail.send.is_some());
    let trashed = detail.is_some_and(|detail| detail.trashed);
    // An item of the vault that is not in the trash: what most can be done with.
    let kept = detail.is_some() && !is_send && !trashed;
    // What copies one of an item's fields is offered where the item has the field.
    let copies = |command: Command| detail.is_some_and(|detail| detail.field_of(command).is_some());
    let has = |role: FieldRole| {
        detail.is_some_and(|detail| detail.fields.iter().any(|field| field.role == role))
    };

    let offers = Commands::default()
        .with(Edit, detail.is_some() && !trashed)
        .with(ToggleFavorite, kept)
        .with(AttachFile, kept)
        .with(MoveToTrash, kept)
        // In the trash an item is taken out again or deleted. A Send has no trash, and is
        // deleted where it is.
        .with(Restore, trashed)
        .with(Delete, trashed || is_send)
        .with(CopySendLink, copies(CopySendLink))
        .with(RemoveSendPassword, has(FieldRole::SendPassword))
        .with(CopyUsername, copies(CopyUsername))
        .with(CopyPassword, copies(CopyPassword))
        .with(CopyCode, copies(CopyCode))
        .with(
            SaveAttachment,
            detail.is_some_and(|detail| !detail.attachments.is_empty()),
        )
        .with(
            RemoveAttachment,
            kept && detail.is_some_and(|detail| !detail.attachments.is_empty()),
        )
        .with(
            SetUpSsh,
            kept && detail.is_some_and(|detail| detail.kind == ItemKind::SshKey),
        );

    // Copying takes nothing but the item: it is read, here, and nothing is sent.
    let reads = unlocked && !editing;
    let in_folder = matches!(view.scope, Scope::Folder(_));
    let can = Commands::default()
        .with(Sync, unlocked && idle)
        .with(Lock, unlocked)
        .with(LogOut, view.screen != Screen::LoggedOut)
        .with(Find, unlocked)
        .with(ChoosePlace, unlocked && !editing)
        .with(NewItem, free && can_change)
        .with(NewFolder, free && can_change)
        .with(NewSend, free && can_change)
        .with(RenameFolder, free && can_change && in_folder)
        .with(DeleteFolder, free && can_change && in_folder)
        .with(Edit, free && can_change && offers.has(Edit))
        .with(Save, editing && idle && view.draft_can_save)
        .with(
            ToggleFavorite,
            free && can_change && offers.has(ToggleFavorite),
        )
        .with(AttachFile, free && can_change && offers.has(AttachFile))
        // Moving to the trash and back, and deleting, encrypt nothing, and are not held
        // back in a vault that is otherwise only read.
        .with(MoveToTrash, free && offers.has(MoveToTrash))
        .with(Restore, free && offers.has(Restore))
        .with(Delete, free && offers.has(Delete))
        .with(RemoveSendPassword, free && offers.has(RemoveSendPassword))
        .with(CopySendLink, reads && offers.has(CopySendLink))
        .with(CopyUsername, reads && offers.has(CopyUsername))
        .with(CopyPassword, reads && offers.has(CopyPassword))
        .with(CopyCode, reads && offers.has(CopyCode))
        .with(SaveAttachment, free && offers.has(SaveAttachment))
        .with(
            RemoveAttachment,
            free && can_change && offers.has(RemoveAttachment),
        )
        .with(SetUpSsh, reads && offers.has(SetUpSsh))
        .with(ChangeSettings, unlocked);
    (can, offers)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::runtime::Handle;

    use super::*;
    use crate::app::{App, Editing, detail::detail_of, tests::login_item};
    use crate::session::Core;

    #[tokio::test]
    async fn what_can_be_done_follows_from_the_view_and_is_said_in_one_place() {
        use Command::*;
        let directory = tempfile::tempdir().unwrap();
        let core = Arc::new(Core::open(crate::Paths::in_dir(directory.path())).unwrap());
        let app = App::new(core, Handle::current(), || {});
        let all = [
            Sync,
            Lock,
            LogOut,
            Find,
            ChoosePlace,
            NewItem,
            NewFolder,
            NewSend,
            RenameFolder,
            DeleteFolder,
            Edit,
            Save,
            ToggleFavorite,
            AttachFile,
            MoveToTrash,
            Restore,
            Delete,
            CopySendLink,
            RemoveSendPassword,
            CopyUsername,
            CopyPassword,
            CopyCode,
            SaveAttachment,
            RemoveAttachment,
            SetUpSsh,
            ChangeSettings,
        ];
        let listed = |commands: Commands| -> Vec<Command> {
            all.into_iter().filter(|it| commands.has(*it)).collect()
        };
        let can = |view: &View| listed(commands_of(view).0);
        let offers = |view: &View| listed(commands_of(view).1);

        // Nobody logged in: nothing at all. Not the settings either: whoever logs in
        // next would find them made.
        let logged_out = View::clone(&app.view());
        assert_eq!(can(&logged_out), []);
        assert_eq!(app.view().can, Commands::default());
        // Locked: logging out, and no more. The settings are the owner's, and whoever
        // finds the vault locked has not shown to be the owner.
        let locked = View {
            screen: Screen::Locked,
            ..logged_out.clone()
        };
        assert_eq!(can(&locked), [LogOut]);

        // An open vault with nothing selected.
        let open = View {
            screen: Screen::Unlocked,
            can_change: true,
            ..logged_out.clone()
        };
        assert_eq!(
            can(&open),
            [
                Sync,
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                NewItem,
                NewFolder,
                NewSend,
                ChangeSettings
            ]
        );
        assert_eq!(offers(&open), []);
        // Looking in a folder, the folder can be renamed and deleted.
        let in_folder = View {
            scope: Scope::Folder("Work".into()),
            ..open.clone()
        };
        assert!(commands_of(&in_folder).0.has(RenameFolder));
        assert!(commands_of(&in_folder).0.has(DeleteFolder));

        // A login is selected: what it has, and all of it can be done.
        let item = login_item();
        let selected = View {
            detail: Some(Arc::new(detail_of(&item, true, false))),
            ..open.clone()
        };
        let its_own = [
            Edit,
            ToggleFavorite,
            AttachFile,
            MoveToTrash,
            CopyUsername,
            CopyPassword,
            CopyCode,
        ];
        assert_eq!(offers(&selected), its_own);
        for command in its_own {
            assert!(commands_of(&selected).0.has(command), "{command:?}");
        }
        // While something is being sent, nothing else starts. What only reads the item,
        // as copying does, goes on.
        let busy = View {
            activity: Activity::Syncing,
            ..selected.clone()
        };
        assert_eq!(
            can(&busy),
            [
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                CopyUsername,
                CopyPassword,
                CopyCode,
                ChangeSettings
            ]
        );
        assert_eq!(
            offers(&busy),
            its_own,
            "what an item has does not come and go"
        );
        // With the editor open, what is selected stays as it is, and what there is to do
        // is to save, once there is something to save.
        let editing = View {
            editing: Some(Editing::Item),
            ..selected.clone()
        };
        assert_eq!(can(&editing), [Sync, Lock, LogOut, Find, ChangeSettings]);
        let changed = View {
            draft_can_save: true,
            ..editing.clone()
        };
        assert!(commands_of(&changed).0.has(Save));
        // A vault that is only read: an item goes to the trash and comes back, which
        // encrypts nothing, and is otherwise left as it is.
        let read_only = View {
            can_change: false,
            ..selected.clone()
        };
        assert_eq!(
            can(&read_only),
            [
                Sync,
                Lock,
                LogOut,
                Find,
                ChoosePlace,
                MoveToTrash,
                CopyUsername,
                CopyPassword,
                CopyCode,
                ChangeSettings
            ]
        );

        // In the trash an item is taken out again or deleted, and nothing else.
        let mut binned = login_item();
        binned.trashed = true;
        let in_trash = View {
            detail: Some(Arc::new(detail_of(&binned, true, false))),
            ..open.clone()
        };
        assert_eq!(
            offers(&in_trash),
            [Restore, Delete, CopyUsername, CopyPassword, CopyCode]
        );
        assert!(!commands_of(&in_trash).0.has(Edit));

        // A locked vault offers nothing of what was selected when it locked.
        let relocked = View {
            screen: Screen::Locked,
            ..selected.clone()
        };
        assert_eq!(can(&relocked), [LogOut]);
        assert_eq!(offers(&relocked), []);
    }
}
