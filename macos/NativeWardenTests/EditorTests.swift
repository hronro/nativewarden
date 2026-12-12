import AppKit
import XCTest

@testable import NativeWarden

/// Offline tests for vault item actions, the item editor, sidebar scopes, and read-only
/// vaults. Uses Bitwarden's test vectors loaded on disk without a running server; save
/// attempts also verify error handling when the server is unreachable.
@MainActor
final class EditorTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }

    /// Opens a test vault and initializes the main window.
    ///
    /// Called at the start of each test rather than in `async setUp()`, because unlocking
    /// pumps the main run loop to receive notifications from the core.
    private func open(_ vector: String = Vector.classic) throws {
        stage = Stage(core: try makeUnlockedCore(in: self, vector: vector))
    }

    override func tearDown() async throws {
        stage?.close()
        stage = nil
    }

    private let changes: [Selector] = [
        #selector(AppDelegate.editItem(_:)), #selector(AppDelegate.toggleFavorite(_:)),
        #selector(AppDelegate.moveToTrash(_:)),
    ]

    private func isEnabled(_ name: String) -> Bool? {
        stage.find(name, as: NSControl.self)?.isEnabled
    }

    /// Selects an item and opens the editor for it.
    private func edit(_ name: String) {
        stage.selectItem(named: name)
        stage.click("detail.edit")
        XCTAssertEqual(core.snapshot.editing, .item)
    }

    func testAnItemOffersWhatCanBeDoneWithIt() throws {
        try open()
        XCTAssertEqual(
            stage.namesListed(),
            ["Attachment v0", "Attachment v1", "Attachment v2", "Keyed Login", "Keyless Login"])
        XCTAssertTrue(core.snapshot.canChange)
        XCTAssertTrue(stage.offers(#selector(AppDelegate.newLogin(_:))))
        // With nothing selected, item-specific actions are disabled.
        for command in changes {
            XCTAssertFalse(stage.offers(command), "\(command)")
        }
        XCTAssertFalse(stage.offers(#selector(AppDelegate.saveItem(_:))))

        stage.selectItem(named: "Keyed Login")
        XCTAssertEqual(stage.text("detail.name"), "Keyed Login")
        for command in changes {
            XCTAssertTrue(stage.offers(command), "\(command)")
        }
        XCTAssertEqual(isEnabled("detail.edit"), true)
        XCTAssertEqual(isEnabled("detail.favorite"), true)
        XCTAssertEqual(isEnabled("detail.trash"), true)
        XCTAssertEqual(
            stage.find("detail.favorite", as: NSButton.self)?.toolTip, "Add to Favorites")
        // Trash-only actions are hidden and disabled for active items.
        XCTAssertNil(stage.find("detail.restore"))
        XCTAssertNil(stage.find("detail.delete"))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.restoreItem(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.deleteItem(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.saveItem(_:))), "save should be disabled when editor is closed")
        stage.render(as: "item-actions")

        // Move to Trash uses Cmd-Delete, which also deletes text to the start of the line.
        // Disable Move to Trash while a text field (like search) has focus.
        stage.controller.focusSearch()
        XCTAssertTrue(stage.window.firstResponder is NSText)
        XCTAssertFalse(stage.offers(#selector(AppDelegate.moveToTrash(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.editItem(_:))))
        stage.window.makeFirstResponder(nil)
        XCTAssertTrue(stage.offers(#selector(AppDelegate.moveToTrash(_:))))
    }

    func testTheEditorHasAControlForEveryFieldAndPassesOnWhatIsTyped() throws {
        try open()
        edit("Keyed Login")

        // The detail view is replaced by the editor.
        XCTAssertNil(stage.find("detail.name"))
        XCTAssertEqual(stage.text("editor.title"), "Edit Login")
        XCTAssertEqual(stage.text("editor.name"), "Keyed Login")
        XCTAssertEqual(stage.text("editor.field.0"), "keyed@example.com")
        XCTAssertEqual(stage.find("editor.field.0")?.accessibilityLabel(), "Username")
        // The password field is editable and masked by default.
        XCTAssertNotNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        XCTAssertEqual(stage.text("editor.field.1"), "keyed-password")
        XCTAssertNotNil(stage.find("editor.generate"))
        // Empty optional fields (authenticator key and an initial website row) are shown
        // ready for input.
        XCTAssertEqual(stage.find("editor.field.2")?.accessibilityLabel(), "Authenticator Key")
        XCTAssertEqual(stage.text("editor.field.2"), "")
        XCTAssertEqual(stage.find("editor.field.3")?.accessibilityLabel(), "Website")
        XCTAssertEqual(stage.text("editor.field.3"), "")
        XCTAssertNotNil(stage.find("editor.field.3.remove"))
        XCTAssertNil(stage.find("editor.field.0.remove"), "username field should not have a remove button")
        XCTAssertEqual(
            stage.find("editor.field.4", as: NSTextView.self)?.string,
            "Encrypted under a per-item cipher key")
        XCTAssertNil(stage.find("editor.field.5"))
        XCTAssertNotNil(stage.find("editor.addWebsite"))
        XCTAssertNotNil(stage.find("editor.addField"))
        let folder = try XCTUnwrap(stage.find("editor.folder", as: NSPopUpButton.self))
        XCTAssertEqual(folder.itemTitles.filter { !$0.isEmpty }, ["No Folder", "Test Folder"])
        XCTAssertEqual(folder.titleOfSelectedItem, "No Folder")
        XCTAssertEqual(stage.find("editor.favorite", as: NSButton.self)?.state, .off)

        // Save is disabled until the user makes a change.
        XCTAssertFalse(core.snapshot.draftChanged)
        XCTAssertEqual(isEnabled("editor.save"), false)
        XCTAssertEqual(isEnabled("editor.cancel"), true)
        XCTAssertFalse(stage.offers(#selector(AppDelegate.saveItem(_:))))

        // While editing, navigation and item-mutating commands are disabled so the item
        // cannot be switched out from under the editor.
        XCTAssertEqual(isEnabled("vault.list"), false)
        XCTAssertEqual(isEnabled("vault.sidebar"), false)
        XCTAssertFalse(stage.offers(#selector(AppDelegate.newLogin(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.showScope(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.copyPassword(_:))))
        for command in changes {
            XCTAssertFalse(stage.offers(command), "\(command)")
        }
        // Locking the vault remains available and dismisses the editor.
        XCTAssertTrue(stage.offers(#selector(AppDelegate.lockVault(_:))))
        stage.render(as: "editor")

        // Edits flow directly into the core draft, which tracks dirtiness and saveability.
        stage.type("Keyed Login (renamed)", into: "editor.name")
        XCTAssertTrue(core.snapshot.draftChanged)
        XCTAssertTrue(core.snapshot.draftCanSave)
        XCTAssertEqual(isEnabled("editor.save"), true)
        XCTAssertTrue(stage.offers(#selector(AppDelegate.saveItem(_:))))
        stage.type("someone else", into: "editor.field.0")
        stage.type("another password", into: "editor.field.1")
        stage.type("Other notes.\nOn two lines.", intoNotes: "editor.field.4")
        let draft = try XCTUnwrap(core.draft())
        XCTAssertEqual(draft.name, "Keyed Login (renamed)")
        XCTAssertEqual(draft.fields.map(\.role), [.username, .password, .totp, .uri, .notes])
        XCTAssertEqual(draft.fields[0].value, "someone else")
        XCTAssertEqual(draft.fields[1].value, "another password")
        XCTAssertEqual(draft.fields[4].value, "Other notes.\nOn two lines.")
        // Typing updates the draft in place without rebuilding the field controls.
        XCTAssertEqual(stage.text("editor.name"), "Keyed Login (renamed)")

        // A blank name is invalid; the core determines whether the draft can be saved.
        stage.type("  ", into: "editor.name")
        XCTAssertTrue(core.snapshot.draftChanged)
        XCTAssertEqual(isEnabled("editor.save"), false)

        // Reverting all edits clears the dirty flag and disables Save again.
        stage.type("Keyed Login", into: "editor.name")
        stage.type("keyed@example.com", into: "editor.field.0")
        stage.type("keyed-password", into: "editor.field.1")
        stage.type("Encrypted under a per-item cipher key", intoNotes: "editor.field.4")
        XCTAssertFalse(core.snapshot.draftChanged)
        XCTAssertEqual(isEnabled("editor.save"), false)
    }

    func testRowsAreAddedAndRemovedAndASecretCanBeLookedAt() throws {
        try open()
        edit("Keyed Login")

        // Secret fields can be revealed for plaintext editing and concealed again.
        stage.click("editor.field.1.reveal")
        XCTAssertNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        XCTAssertEqual(stage.text("editor.field.1"), "keyed-password")
        stage.type("typed in the open", into: "editor.field.1")
        XCTAssertEqual(core.draft()?.fields[1].value, "typed in the open")
        stage.click("editor.field.1.reveal")
        XCTAssertNotNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        XCTAssertEqual(stage.text("editor.field.1"), "typed in the open")

        // Generating a password reveals it automatically so the user can see what was created.
        stage.click("editor.generate")
        let generated = try XCTUnwrap(stage.text("editor.field.1"))
        XCTAssertEqual(generated.count, 20)
        XCTAssertNotEqual(generated, "typed in the open")
        XCTAssertNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        XCTAssertEqual(core.draft()?.fields[1].value, generated)
        XCTAssertEqual(stage.text("editor.field.0"), "keyed@example.com", "other fields should be unchanged")

        // Adding a website appends a URI row before the notes field.
        stage.click("editor.addWebsite")
        XCTAssertNotNil(stage.find("editor.field.4", as: NSTextField.self))
        XCTAssertNotNil(stage.find("editor.field.5", as: NSTextView.self))
        stage.type("https://example.com", into: "editor.field.3")
        stage.type("https://example.org", into: "editor.field.4")

        // Custom fields have an editable label and can be toggled between plain and hidden.
        stage.click("editor.addField")
        XCTAssertEqual(stage.text("editor.field.5.label"), "")
        stage.type("PIN", into: "editor.field.5.label")
        stage.type("1234", into: "editor.field.5")
        XCTAssertNil(stage.find("editor.field.5", as: NSSecureTextField.self))
        stage.click("editor.field.5.concealed")
        XCTAssertNotNil(stage.find("editor.field.5", as: NSSecureTextField.self))
        XCTAssertEqual(stage.text("editor.field.5"), "1234")
        XCTAssertEqual(stage.text("editor.field.5.label"), "PIN")
        XCTAssertNotNil(stage.find("editor.field.5.reveal"))
        XCTAssertNotNil(stage.find("editor.field.6", as: NSTextView.self))
        stage.render(as: "editor-rows")

        // Removing a row shifts subsequent rows up.
        stage.click("editor.field.3.remove")
        XCTAssertEqual(stage.text("editor.field.3"), "https://example.org")
        XCTAssertEqual(stage.text("editor.field.4.label"), "PIN")
        XCTAssertEqual(stage.text("editor.field.4"), "1234")
        XCTAssertNil(stage.find("editor.field.6"))

        // Assign folder and favorite state.
        stage.choose("Test Folder", from: "editor.folder")
        stage.click("editor.favorite")

        let draft = try XCTUnwrap(core.draft())
        XCTAssertEqual(draft.fields.map(\.role), [.username, .password, .totp, .uri, .custom, .notes])
        XCTAssertEqual(draft.fields[3].value, "https://example.org")
        XCTAssertEqual(draft.fields[4].label, "PIN")
        XCTAssertEqual(draft.fields[4].value, "1234")
        XCTAssertTrue(draft.fields[4].isConcealed)
        XCTAssertEqual(draft.folder, "Test Folder")
        XCTAssertTrue(draft.isFavorite)
        XCTAssertTrue(core.snapshot.draftCanSave)

        // Remove the item from the folder again.
        stage.choose("No Folder", from: "editor.folder")
        XCTAssertNil(core.draft()?.folder)
    }

    func testAnItemThatCannotBeSavedSaysWhyAndTheEditorKeepsWhatWasTyped() throws {
        try open()
        edit("Keyed Login")
        stage.type("Keyed Login (renamed)", into: "editor.name")
        stage.click("editor.save")
        if core.snapshot.activity == .saving {
            // Disable editor controls while saving to prevent duplicate submissions.
            XCTAssertEqual(isEnabled("editor.name"), false)
            XCTAssertEqual(isEnabled("editor.save"), false)
            XCTAssertEqual(isEnabled("editor.cancel"), false)
        }
        wait(for: core, toShow: "save failure") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }

        // Because there is no server, saving fails; the editor stays open with the user's
        // edits intact so they can retry.
        XCTAssertEqual(core.snapshot.editing, .item)
        XCTAssertEqual(stage.text("editor.problem"), "Could not reach the server.")
        XCTAssertEqual(stage.text("editor.name"), "Keyed Login (renamed)")
        XCTAssertEqual(isEnabled("editor.name"), true)
        XCTAssertEqual(isEnabled("editor.save"), true)
        XCTAssertEqual(isEnabled("editor.cancel"), true)
        stage.render(as: "editor-problem")

        // Canceling with unsaved changes prompts for confirmation before discarding edits.
        let question = NSAlert.confirmation(Confirmation(what: .discardEdits, subject: ""))
        XCTAssertEqual(question.buttons.map(\.title), ["Discard", "Keep Editing"])
        XCTAssertTrue(question.buttons[0].hasDestructiveAction)
        // The core requests confirmation; the editor stays open until confirmed.
        var asked: [Confirmation.What] = []
        var discards = false
        stage.controller.confirmations?.ask = { confirmation, _, reply in
            asked.append(confirmation.what)
            reply(discards)
            return {}
        }
        stage.click("editor.cancel")
        XCTAssertEqual(asked, [.discardEdits])
        XCTAssertEqual(core.snapshot.editing, .item)
        XCTAssertNil(core.snapshot.confirm)
        XCTAssertEqual(stage.text("editor.name"), "Keyed Login (renamed)")
        discards = true
        stage.click("editor.cancel")
        XCTAssertEqual(asked, [.discardEdits, .discardEdits])
        XCTAssertNil(core.snapshot.editing)
        XCTAssertNil(stage.find("editor.name"))
        XCTAssertEqual(stage.text("detail.name"), "Keyed Login")
        XCTAssertEqual(isEnabled("vault.list"), true)
        XCTAssertNil(core.draft())
    }

    func testAnEditorWithNothingChangedClosesWithoutAsking() throws {
        try open()
        edit("Keyless Login")
        stage.click("editor.cancel")
        XCTAssertNil(core.snapshot.editing)
        XCTAssertEqual(stage.text("detail.name"), "Keyless Login")
    }

    func testQuittingWithSomethingChangedIsAskedAboutFirst() throws {
        try open()
        var asked = 0
        var replies: [Bool] = []
        stage.delegate.replyToQuitting = { replies.append($0) }
        // With no editor open, or no unsaved changes, quitting proceeds immediately.
        XCTAssertEqual(stage.delegate.applicationShouldTerminate(NSApp), .terminateNow)
        edit("Keyless Login")
        XCTAssertEqual(stage.delegate.applicationShouldTerminate(NSApp), .terminateNow)
        XCTAssertNil(core.snapshot.confirm)
        XCTAssertNil(core.snapshot.editing, "quitting should close a clean editor")

        // With unsaved changes, quitting defers termination and asks the user to confirm.
        edit("Keyless Login")
        stage.type("a password that was just made", into: "editor.field.1")
        XCTAssertTrue(core.snapshot.draftChanged)
        stage.controller.confirmations?.ask = { confirmation, _, _ in
            XCTAssertEqual(confirmation.what, .discardEdits)
            asked += 1
            return {}
        }
        XCTAssertEqual(stage.delegate.applicationShouldTerminate(NSApp), .terminateLater)
        XCTAssertEqual(asked, 1)
        XCTAssertEqual(replies, [], "should wait for user confirmation before replying")
        core.answerConfirm(false)
        XCTAssertEqual(replies, [false])
        XCTAssertEqual(core.snapshot.editing, .item, "editor should remain open after canceling quit")
        XCTAssertEqual(stage.delegate.applicationShouldTerminate(NSApp), .terminateLater)
        XCTAssertEqual(asked, 2)
        core.answerConfirm(true)
        XCTAssertEqual(replies, [false, true])
        XCTAssertNil(core.snapshot.editing)
        // Confirming an unrelated dialog (like Cancel Edit) must not trigger a quit reply.
        edit("Keyless Login")
        stage.type("something else", into: "editor.field.1")
        stage.click("editor.cancel")
        core.answerConfirm(true)
        XCTAssertEqual(replies, [false, true])
    }

    func testANewLoginStartsEmptyAndNeedsAName() throws {
        try open()
        stage.selectItem(named: "Keyed Login")
        stage.delegate.newLogin(nil)
        XCTAssertEqual(core.snapshot.editing, .newItem)
        XCTAssertNil(core.snapshot.detail, "unsaved new item should not be shown as selected detail")

        XCTAssertEqual(stage.text("editor.title"), "New Login")
        XCTAssertEqual(stage.text("editor.name"), "")
        for field in 0...3 {
            XCTAssertEqual(stage.text("editor.field.\(field)"), "", "field \(field)")
        }
        XCTAssertEqual(stage.find("editor.field.4", as: NSTextView.self)?.string, "")
        XCTAssertNil(stage.find("editor.field.5"))
        XCTAssertEqual(isEnabled("editor.save"), false)
        stage.render(as: "editor-new")

        // A login cannot be saved without a name, even if other fields are filled in.
        stage.type("someone", into: "editor.field.0")
        XCTAssertTrue(core.snapshot.draftChanged)
        XCTAssertEqual(isEnabled("editor.save"), false)
        stage.type("Example", into: "editor.name")
        XCTAssertEqual(isEnabled("editor.save"), true)

        core.meaning { $0.cancelEdit() }
        XCTAssertNil(stage.find("editor.name"))
        XCTAssertEqual(stage.text("vault.noSelection"), "No Item Selected")
    }

    func testThePartsOfTheVaultCanBeLookedAtSeparately() throws {
        try open()
        // Sidebar displays the sections and folders reported by the core.
        XCTAssertEqual(
            stage.placesListed(),
            [
                "All Items", "Favorites", "Logins", "Cards", "Identities", "Secure Notes",
                "SSH Keys", "Test Folder", "No Folder", "Sends", "Trash",
            ])
        XCTAssertEqual(stage.placeChosen(), "All Items")
        XCTAssertEqual(stage.window.title, "All Items")
        XCTAssertEqual(stage.window.subtitle, "5 items")
        XCTAssertEqual(stage.namesListed().count, 5)

        stage.selectItem(named: "Keyed Login")
        stage.choosePlace("Favorites")
        XCTAssertEqual(core.snapshot.scope, .favorites)
        XCTAssertEqual(stage.namesListed(), [])
        XCTAssertEqual(stage.text("vault.empty"), "No Favorites")
        // Switching to Favorites preserves the currently selected item in the detail pane.
        XCTAssertEqual(stage.text("detail.name"), "Keyed Login")

        stage.choosePlace("Trash")
        XCTAssertEqual(stage.text("vault.empty"), "Trash Is Empty")
        XCTAssertEqual(stage.window.title, "Trash")
        XCTAssertEqual(stage.window.subtitle, "0 items")
        XCTAssertNil(core.snapshot.detail, "non-trashed item should be deselected when viewing Trash")
        stage.render(as: "vault-trash-empty")

        // View menu items switch scopes and check the active scope.
        let menuItem = NSMenuItem(
            title: "", action: #selector(AppDelegate.showScope(_:)), keyEquivalent: "")
        menuItem.tag = try XCTUnwrap(AppDelegate.menuScopes.firstIndex(of: .trash))
        XCTAssertTrue(stage.delegate.validateUserInterfaceItem(menuItem))
        XCTAssertEqual(menuItem.state, .on)
        menuItem.tag = 0
        XCTAssertTrue(stage.delegate.validateUserInterfaceItem(menuItem))
        XCTAssertEqual(menuItem.state, .off)
        stage.delegate.showScope(menuItem)
        XCTAssertEqual(core.snapshot.scope, .all)
        XCTAssertEqual(stage.placeChosen(), "All Items")
        XCTAssertEqual(stage.namesListed().count, 5)

        // Filter by item type and by folder.
        stage.choosePlace("Logins")
        XCTAssertEqual(core.snapshot.scope, .kind(.login))
        XCTAssertEqual(stage.namesListed().count, 5)
        stage.choosePlace("Cards")
        XCTAssertEqual(stage.namesListed(), [])
        XCTAssertEqual(stage.text("vault.empty"), "No Cards")
        stage.choosePlace("Test Folder")
        XCTAssertEqual(core.snapshot.scope, .folder("Test Folder"))
        XCTAssertEqual(stage.window.title, "Test Folder")
        stage.choosePlace("No Folder")
        XCTAssertEqual(core.snapshot.scope, .noFolder)
        stage.render(as: "vault-no-folder")
    }

    func testAVaultThatIsOnlyReadOffersNothingThatWouldChangeIt() throws {
        // An account using Bitwarden's v2 encryption format, which is currently read-only.
        try open(Vector.newer)
        XCTAssertFalse(stage.core.snapshot.canChange)
        XCTAssertEqual(stage.namesListed(), ["Attachment v2", "Keyed Login"])
        XCTAssertFalse(stage.offers(#selector(AppDelegate.newLogin(_:))))

        stage.selectItem(named: "Keyed Login")
        XCTAssertEqual(stage.text("detail.name"), "Keyed Login")
        XCTAssertEqual(stage.text("field.0.value"), "keyed@example.com")
        XCTAssertEqual(stage.find("detail.edit", as: NSButton.self)?.isEnabled, false)
        XCTAssertEqual(stage.find("detail.favorite", as: NSButton.self)?.isEnabled, false)
        XCTAssertFalse(stage.offers(#selector(AppDelegate.editItem(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.toggleFavorite(_:))))
        // Moving an item to Trash does not re-encrypt item data, so it remains enabled.
        XCTAssertEqual(stage.find("detail.trash", as: NSButton.self)?.isEnabled, true)
        XCTAssertTrue(stage.offers(#selector(AppDelegate.moveToTrash(_:))))
        stage.render(as: "item-read-only")

        // Invoking edit or create commands directly on the core is rejected as unsupported.
        stage.core.editSelected()
        XCTAssertNil(stage.core.snapshot.editing)
        XCTAssertEqual(stage.core.snapshot.problem?.kind, .unsupported)
        XCTAssertEqual(stage.text("vault.status"), "This feature is not supported yet.")
        stage.core.newItem(.login)
        XCTAssertNil(stage.core.snapshot.editing)
        XCTAssertNil(stage.find("editor.name"))
    }

    func testDeletingForGoodIsAskedAboutFirst() {
        let question = NSAlert.deleteConfirmation(itemName: "GitHub")
        XCTAssertEqual(question.messageText, "Delete “GitHub” permanently?")
        XCTAssertEqual(question.buttons.map(\.title), ["Delete", "Cancel"])
        XCTAssertTrue(question.buttons[0].hasDestructiveAction)
    }
}
