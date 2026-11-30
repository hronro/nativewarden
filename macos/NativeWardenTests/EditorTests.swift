import AppKit
import XCTest

@testable import NativeWarden

/// What can be done to the items of an open vault, and the editor, through the app's own
/// controls. The vault is one of Bitwarden's test accounts, put on disk and unlocked: no
/// server is needed to look at it or to edit a draft, and when something is sent the server
/// turns out not to be there, which has to be handled too.
@MainActor
final class EditorTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }

    /// Opens a vault, and the app's window on it.
    ///
    /// Each test does this as it starts, and not `setUp`, because it waits for the vault to
    /// unlock: what the core announces comes round the main queue, and nothing comes round
    /// it to a set-up that is itself a task on it.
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

    /// Opens the editor on an item of the vault.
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
        // With nothing selected there is nothing to edit, mark or throw away.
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
        // What is for an item in the trash is not offered for one that is not.
        XCTAssertNil(stage.find("detail.restore"))
        XCTAssertNil(stage.find("detail.delete"))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.restoreItem(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.deleteItem(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.saveItem(_:))), "no editor is open")
        stage.render(as: "item-actions")

        // The keys that move an item to the trash are the keys that delete what was typed
        // up to the cursor. While the cursor is in the search field, they are for that.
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

        // The item makes way for its editor.
        XCTAssertNil(stage.find("detail.name"))
        XCTAssertEqual(stage.text("editor.title"), "Edit Login")
        XCTAssertEqual(stage.text("editor.name"), "Keyed Login")
        XCTAssertEqual(stage.text("editor.field.0"), "keyed@example.com")
        XCTAssertEqual(stage.find("editor.field.0")?.accessibilityLabel(), "Username")
        // The password is there to be changed, and concealed.
        XCTAssertNotNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        XCTAssertEqual(stage.text("editor.field.1"), "keyed-password")
        XCTAssertNotNil(stage.find("editor.generate"))
        // A field with nothing in it is there all the same, to be given something: here the
        // key of an authenticator, and a first address.
        XCTAssertEqual(stage.find("editor.field.2")?.accessibilityLabel(), "Authenticator Key")
        XCTAssertEqual(stage.text("editor.field.2"), "")
        XCTAssertEqual(stage.find("editor.field.3")?.accessibilityLabel(), "Website")
        XCTAssertEqual(stage.text("editor.field.3"), "")
        XCTAssertNotNil(stage.find("editor.field.3.remove"))
        XCTAssertNil(stage.find("editor.field.0.remove"), "a username is emptied, not removed")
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

        // Nothing has changed, so there is nothing to save.
        XCTAssertFalse(core.snapshot.draftChanged)
        XCTAssertEqual(isEnabled("editor.save"), false)
        XCTAssertEqual(isEnabled("editor.cancel"), true)
        XCTAssertFalse(stage.offers(#selector(AppDelegate.saveItem(_:))))

        // While the editor is open, the list, and whatever else would take the item away
        // from under it, is out of reach.
        XCTAssertEqual(isEnabled("vault.list"), false)
        XCTAssertEqual(isEnabled("vault.sidebar"), false)
        XCTAssertFalse(stage.offers(#selector(AppDelegate.newLogin(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.showScope(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.copyPassword(_:))))
        for command in changes {
            XCTAssertFalse(stage.offers(command), "\(command)")
        }
        // The vault can still be locked, which closes the editor with it.
        XCTAssertTrue(stage.offers(#selector(AppDelegate.lockVault(_:))))
        stage.render(as: "editor")

        // What is typed reaches the core as it is typed, and the core says there is
        // something to save.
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
        // Typing did not rebuild anything: the field is the one that was typed into.
        XCTAssertEqual(stage.text("editor.name"), "Keyed Login (renamed)")

        // An item needs a name. Whether this one can be saved is the core's to say.
        stage.type("  ", into: "editor.name")
        XCTAssertTrue(core.snapshot.draftChanged)
        XCTAssertEqual(isEnabled("editor.save"), false)

        // Put back as it was, there is nothing to save again.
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

        // A secret is shown when asked, typed into in the open, and concealed again.
        stage.click("editor.field.1.reveal")
        XCTAssertNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        XCTAssertEqual(stage.text("editor.field.1"), "keyed-password")
        stage.type("typed in the open", into: "editor.field.1")
        XCTAssertEqual(core.draft()?.fields[1].value, "typed in the open")
        stage.click("editor.field.1.reveal")
        XCTAssertNotNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        XCTAssertEqual(stage.text("editor.field.1"), "typed in the open")

        // A generated password is the core's doing, and is shown, since nobody has seen it.
        stage.click("editor.generate")
        let generated = try XCTUnwrap(stage.text("editor.field.1"))
        XCTAssertEqual(generated.count, 20)
        XCTAssertNotEqual(generated, "typed in the open")
        XCTAssertNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        XCTAssertEqual(core.draft()?.fields[1].value, generated)
        XCTAssertEqual(stage.text("editor.field.0"), "keyed@example.com", "the rest is as it was")

        // Another address goes after the last one, and the notes move down.
        stage.click("editor.addWebsite")
        XCTAssertNotNil(stage.find("editor.field.4", as: NSTextField.self))
        XCTAssertNotNil(stage.find("editor.field.5", as: NSTextView.self))
        stage.type("https://example.com", into: "editor.field.3")
        stage.type("https://example.org", into: "editor.field.4")

        // A custom field has a name of its own, and can be concealed.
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

        // Taking a row away moves the ones after it up.
        stage.click("editor.field.3.remove")
        XCTAssertEqual(stage.text("editor.field.3"), "https://example.org")
        XCTAssertEqual(stage.text("editor.field.4.label"), "PIN")
        XCTAssertEqual(stage.text("editor.field.4"), "1234")
        XCTAssertNil(stage.find("editor.field.6"))

        // Where the item is filed.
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

        // And out of any folder again.
        stage.choose("No Folder", from: "editor.folder")
        XCTAssertNil(core.draft()?.folder)
    }

    func testAnItemThatCannotBeSavedSaysWhyAndTheEditorKeepsWhatWasTyped() throws {
        try open()
        edit("Keyed Login")
        stage.type("Keyed Login (renamed)", into: "editor.name")
        stage.click("editor.save")
        if core.snapshot.activity == .saving {
            // While it is being sent, nothing more is typed into it and it is not sent twice.
            XCTAssertEqual(isEnabled("editor.name"), false)
            XCTAssertEqual(isEnabled("editor.save"), false)
            XCTAssertEqual(isEnabled("editor.cancel"), false)
        }
        wait(for: core, toShow: "that the item could not be saved") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }

        // The server is not there. The editor stays, with what was typed, to try again.
        XCTAssertEqual(core.snapshot.editing, .item)
        XCTAssertEqual(stage.text("editor.problem"), "The server could not be reached.")
        XCTAssertEqual(stage.text("editor.name"), "Keyed Login (renamed)")
        XCTAssertEqual(isEnabled("editor.name"), true)
        XCTAssertEqual(isEnabled("editor.save"), true)
        XCTAssertEqual(isEnabled("editor.cancel"), true)
        stage.render(as: "editor-problem")

        // Giving up loses the change, which is asked about first, and leaves the item as it
        // was.
        let question = NSAlert.confirmation(Confirmation(what: .discardEdits, subject: ""))
        XCTAssertEqual(question.buttons.map(\.title), ["Discard", "Keep Editing"])
        XCTAssertTrue(question.buttons[0].hasDestructiveAction)
        // The core asks, and the editor stays until the answer is yes.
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
        // Nothing open, or an editor with nothing changed in it: there is nothing to lose,
        // and nothing is asked.
        XCTAssertEqual(stage.delegate.applicationShouldTerminate(NSApp), .terminateNow)
        edit("Keyless Login")
        XCTAssertEqual(stage.delegate.applicationShouldTerminate(NSApp), .terminateNow)
        XCTAssertNil(core.snapshot.confirm)
        XCTAssertNil(core.snapshot.editing, "quitting closes an editor that loses nothing")

        // Something changed and not saved: quitting would lose it, so the core asks, the
        // app waits to quit, and the answer decides.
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
        XCTAssertEqual(replies, [], "not until there is an answer")
        core.answerConfirm(false)
        XCTAssertEqual(replies, [false])
        XCTAssertEqual(core.snapshot.editing, .item, "kept, to go on editing")
        XCTAssertEqual(stage.delegate.applicationShouldTerminate(NSApp), .terminateLater)
        XCTAssertEqual(asked, 2)
        core.answerConfirm(true)
        XCTAssertEqual(replies, [false, true])
        XCTAssertNil(core.snapshot.editing)
        // An answer that was not about quitting is not one to it.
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
        XCTAssertNil(core.snapshot.detail, "a login that is not there yet is not the selected one")

        XCTAssertEqual(stage.text("editor.title"), "New Login")
        XCTAssertEqual(stage.text("editor.name"), "")
        for field in 0...3 {
            XCTAssertEqual(stage.text("editor.field.\(field)"), "", "field \(field)")
        }
        XCTAssertEqual(stage.find("editor.field.4", as: NSTextView.self)?.string, "")
        XCTAssertNil(stage.find("editor.field.5"))
        XCTAssertEqual(isEnabled("editor.save"), false)
        stage.render(as: "editor-new")

        // Without a name it is not a login yet, whatever else it has.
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
        // The sidebar lists the places the core says there are, under its own headings.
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
        // What is selected is still an item of the vault, and stays.
        XCTAssertEqual(stage.text("detail.name"), "Keyed Login")

        stage.choosePlace("Trash")
        XCTAssertEqual(stage.text("vault.empty"), "The Trash Is Empty")
        XCTAssertEqual(stage.window.title, "Trash")
        XCTAssertEqual(stage.window.subtitle, "0 items")
        XCTAssertNil(core.snapshot.detail, "nothing outside the trash is selected in it")
        stage.render(as: "vault-trash-empty")

        // The View menu does the same, and ticks the part that is showing.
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

        // The items of one kind, and those of one folder.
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
        // An account on Bitwarden's newer encryption, which this app reads and does not write.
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
        // Throwing an item away writes nothing into the vault, and is not held back.
        XCTAssertEqual(stage.find("detail.trash", as: NSButton.self)?.isEnabled, true)
        XCTAssertTrue(stage.offers(#selector(AppDelegate.moveToTrash(_:))))
        stage.render(as: "item-read-only")

        // Asked all the same, the core says no and says why.
        stage.core.editSelected()
        XCTAssertNil(stage.core.snapshot.editing)
        XCTAssertEqual(stage.core.snapshot.problem?.kind, .unsupported)
        XCTAssertEqual(stage.text("vault.status"), "This is not supported yet.")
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
