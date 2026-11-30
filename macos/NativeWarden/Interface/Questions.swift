import AppKit

// The questions the app puts to the user before it does something that wants a yes, or
// a password: each as an alert, ready to be shown.

extension NSAlert {
    /// Asks whether an SSH key may be used.
    static func sshRequestPrompt(_ request: SshRequest) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Allow the SSH key “\(request.keyName)” to be used?")
        alert.informativeText = [request.purpose, request.forwardedWarning, request.fingerprint]
            .compactMap { $0 }
            .filter { !$0.isEmpty }
            .joined(separator: "\n\n")
        // The question comes up over whatever was being done, and Return may have been on
        // its way to something else. So Return says no, and yes is a click on the button
        // that says so.
        let deny = alert.addButton(withTitle: String(localized: "Deny"))
        deny.keyEquivalent = "\r"
        let allow = alert.addButton(withTitle: String(localized: "Allow"))
        allow.keyEquivalent = ""
        if request.isForwarded {
            alert.alertStyle = .critical
        }
        return alert
    }

    /// Asks for the master password, for an item that wants it given again before its
    /// secrets are shown. The field it is typed into is the alert's accessory view.
    static func masterPasswordPrompt(itemName: String, wasWrong: Bool) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Enter your master password for “\(itemName)”")
        alert.informativeText =
            wasWrong
            ? String(localized: "That is not the master password. Try again.")
            : String(localized: "This item asks for it again before its secrets are shown.")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = String(localized: "Master Password")
        field.named("item.password")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: String(localized: "Continue"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Asks for the master password before the vault is set up to be unlocked with the
    /// device. The field it is typed into is the alert's accessory view.
    static func masterPasswordPromptForDeviceUnlock() -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Enter your master password")
        alert.informativeText = String(
            localized:
                "This changes how your vault can be unlocked on this Mac, which takes more than the vault being open.")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = String(localized: "Master Password")
        field.named("settings.unlock.password")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: String(localized: "Continue"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question for what the core asks before it does something that cannot be taken
    /// back. The first button says yes, and the second no.
    static func confirmation(_ confirmation: Confirmation) -> NSAlert {
        switch confirmation.what {
        case .logOut: logOutConfirmation(email: confirmation.subject)
        case .deleteItem: deleteConfirmation(itemName: confirmation.subject)
        case .deleteSend: deleteSendConfirmation(sendName: confirmation.subject)
        case .removeAttachment: removeAttachmentConfirmation(fileName: confirmation.subject)
        case .deleteFolder: deleteFolderConfirmation(folderName: confirmation.subject)
        case .discardEdits: discardConfirmation()
        }
    }

    /// The question asked before a file is taken off an item.
    static func removeAttachmentConfirmation(fileName: String) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = String(localized: "Remove “\(fileName)” from this item?")
        alert.informativeText = String(
            localized: "The file is deleted from your vault. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Remove")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question asked before an item is deleted for good.
    static func deleteConfirmation(itemName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete “\(itemName)” permanently?")
        alert.informativeText = String(
            localized: "It will be gone from the server and from every device. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question asked before a Send is deleted, which is at once and for good.
    static func deleteSendConfirmation(sendName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete the Send “\(sendName)”?")
        alert.informativeText = String(
            localized: "Its link stops working at once. This cannot be undone.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question asked before a folder is deleted.
    static func deleteFolderConfirmation(folderName: String) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Delete the folder “\(folderName)”?")
        alert.informativeText = String(
            localized: "The items in it stay in your vault, in no folder.")
        alert.addButton(withTitle: String(localized: "Delete")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// Asks for the name of a folder, to make one or to rename one. The field the name is
    /// typed into is the alert's accessory view.
    static func folderNamePrompt(renaming current: String?) -> NSAlert {
        let alert = NSAlert()
        alert.messageText =
            current.map { String(localized: "Rename “\($0)”") } ?? String(localized: "New Folder")
        alert.informativeText = String(localized: "Folders are yours alone, and are for sorting items.")
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.stringValue = current ?? ""
        field.placeholderString = String(localized: "Folder Name")
        field.named("folder.name")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(
            withTitle: current == nil ? String(localized: "Create") : String(localized: "Rename"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert
    }

    /// The question asked before an editor is closed with changes in it.
    static func discardConfirmation() -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = String(localized: "Discard your changes?")
        alert.informativeText = String(localized: "What you changed has not been saved.")
        alert.addButton(withTitle: String(localized: "Discard")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Keep Editing"))
        return alert
    }
}
