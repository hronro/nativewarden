import AppKit
import XCTest

@testable import NativeWarden

/// The kinds of item other than a login, how an address is matched, and attached files,
/// through the app's own controls. The vault is one of Bitwarden's test accounts, as in
/// `EditorTests`: there is no server, so nothing here is saved.
@MainActor
final class KindsTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }

    private func open() throws {
        stage = Stage(core: try makeUnlockedCore(in: self))
    }

    override func tearDown() async throws {
        stage?.close()
        stage = nil
    }

    /// One of the SSH keys the core's tests were given by `ssh-keygen`.
    private func sshVector(_ name: String) throws -> String {
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/crates/nw-crypto/tests/vectors/ssh/\(name)")
        return try String(contentsOf: file, encoding: .utf8)
    }

    func testEveryKindOfItemHasACommandThatMakesOne() throws {
        try open()
        for kind in ItemKind.creatable {
            let action = try XCTUnwrap(AppDelegate.newItemAction(for: kind))
            XCTAssertTrue(stage.offers(action), "\(kind)")
            _ = stage.delegate.perform(action, with: nil)
            XCTAssertEqual(core.snapshot.editing, .newItem)
            XCTAssertEqual(core.draft()?.kind, kind)
            XCTAssertEqual(stage.text("editor.title"), "New \(kind.label)")
            // One thing at a time: nothing else is made while this is open.
            XCTAssertFalse(stage.offers(action))
            core.meaning { $0.cancelEdit() }
        }
        XCTAssertNil(AppDelegate.newItemAction(for: .other))
        // The toolbar's button offers the same five, and so does the File menu.
        XCTAssertEqual(
            MainMenu.newItemMenu(withShortcuts: false).items.map(\.title),
            [
                "New Login", "New Card", "New Identity", "New Secure Note", "New SSH Key", "",
                "New Text Send", "New File Send",
            ])
    }

    func testACardIsFilledInFieldByFieldAndSomeFieldsAreChosen() throws {
        try open()
        stage.delegate.newCard(nil)
        XCTAssertEqual(
            core.draft()?.fields.map(\.role),
            [
                .cardholderName, .cardBrand, .cardNumber, .cardExpiryMonth, .cardExpiryYear,
                .cardSecurityCode, .notes,
            ])
        // A card has no addresses to add; a custom field can go on anything.
        XCTAssertNil(stage.find("editor.addWebsite"))
        XCTAssertNotNil(stage.find("editor.addField"))

        stage.type("My Card", into: "editor.name")
        stage.type("A. Holder", into: "editor.field.0")
        // The number is typed concealed, like any secret.
        XCTAssertNotNil(stage.find("editor.field.2", as: NSSecureTextField.self))
        stage.type("4111111111111111", into: "editor.field.2")

        // A brand and a month are one of a few things, and are chosen. A month is offered
        // by its number and its name, and kept as its number.
        let brand = try XCTUnwrap(stage.find("editor.field.1", as: NSPopUpButton.self))
        XCTAssertEqual(brand.titleOfSelectedItem, "None")
        XCTAssertEqual(brand.itemTitles.filter { !$0.isEmpty }.count, 11)
        stage.choose("Visa", from: "editor.field.1")
        let july = FieldRole.cardExpiryMonth.choiceLabel("7")
        XCTAssertTrue(july.hasPrefix("07"), july)
        stage.choose(july, from: "editor.field.3")
        stage.type("2031", into: "editor.field.4")

        let draft = try XCTUnwrap(core.draft())
        XCTAssertEqual(
            draft.fields.map(\.value), ["A. Holder", "Visa", "4111111111111111", "7", "2031", "", ""])
        XCTAssertTrue(core.snapshot.draftCanSave)
        stage.render(as: "editor-card")

        // And back to nothing.
        stage.choose("None", from: "editor.field.1")
        XCTAssertEqual(core.draft()?.fields[1].value, "")
    }

    func testAnIdentityHasItsPartsInGroups() throws {
        try open()
        stage.delegate.newIdentity(nil)
        let draft = try XCTUnwrap(core.draft())
        XCTAssertEqual(draft.fields.count, 19)
        XCTAssertEqual(draft.fields.first?.role, .identityTitle)
        XCTAssertEqual(draft.fields[0].choices, ["Mr", "Mrs", "Ms", "Mx", "Dr"])
        stage.choose("Dr", from: "editor.field.0")
        stage.type("Ada", into: "editor.field.1")
        stage.type("Lovelace", into: "editor.field.3")
        stage.type("Me", into: "editor.name")
        XCTAssertEqual(core.draft()?.fields.prefix(4).map(\.value), ["Dr", "Ada", "", "Lovelace"])
        stage.render(as: "editor-identity")

        // A note is its name and its notes.
        core.meaning { $0.cancelEdit() }
        stage.delegate.newSecureNote(nil)
        XCTAssertEqual(core.draft()?.fields.map(\.role), [.notes])
        XCTAssertNotNil(stage.find("editor.field.0", as: NSTextView.self))
    }

    func testAnSSHKeyItemStartsWithAKeyAndTakesAnotherFromTheClipboard() throws {
        try open()
        stage.delegate.newSSHKey(nil)
        XCTAssertEqual(
            core.draft()?.fields.map(\.role),
            [.sshPrivateKey, .sshPublicKey, .sshFingerprint, .notes])

        // It starts with a key made for it. The private key is out of sight; what follows
        // from it is shown and is not typed into.
        let made = try XCTUnwrap(core.draft())
        XCTAssertTrue(made.fields[0].value.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----"))
        XCTAssertEqual(stage.text("editor.field.1"), made.fields[1].value)
        XCTAssertTrue(made.fields[1].value.hasPrefix("ssh-ed25519 "))
        XCTAssertTrue(stage.text("editor.field.2")?.hasPrefix("SHA256:") ?? false)
        XCTAssertEqual(stage.find("editor.field.1", as: NSTextField.self)?.isEditable, false)
        XCTAssertNil(stage.find("editor.field.0", as: NSTextView.self))
        XCTAssertNotNil(stage.find("editor.field.0.cover"))
        stage.render(as: "editor-ssh")

        stage.click("editor.field.0.reveal")
        XCTAssertEqual(
            stage.find("editor.field.0", as: NSTextView.self)?.string, made.fields[0].value)
        XCTAssertNil(stage.find("editor.field.0.cover"))

        // Another one on request, which stays in sight since it was being looked at.
        stage.click("editor.generateKey")
        let second = try XCTUnwrap(core.draft())
        XCTAssertNotEqual(second.fields[1].value, made.fields[1].value)
        XCTAssertEqual(stage.text("editor.field.1"), second.fields[1].value)
        XCTAssertEqual(
            stage.find("editor.field.0", as: NSTextView.self)?.string, second.fields[0].value)

        // A key the user already has, from the clipboard: the core says what its public key
        // and fingerprint are.
        stage.pasteboard.clearContents()
        stage.pasteboard.setString(try sshVector("ed25519"), forType: .string)
        stage.click("editor.pasteKey")
        let expected = try sshVector("ed25519.pub").split(separator: " ").prefix(2)
            .joined(separator: " ")
        XCTAssertEqual(stage.text("editor.field.1"), expected)
        XCTAssertEqual(
            stage.text("editor.field.2"),
            try sshVector("ed25519.fingerprint").trimmingCharacters(in: .whitespacesAndNewlines))
        stage.type("Server", into: "editor.name")
        XCTAssertTrue(core.snapshot.draftCanSave)

        // What is no key leaves nothing to follow from it, and cannot be saved. Saving all
        // the same says what is wrong with it.
        stage.pasteboard.clearContents()
        stage.pasteboard.setString(try sshVector("protected"), forType: .string)
        stage.click("editor.pasteKey")
        XCTAssertEqual(stage.text("editor.field.1"), "")
        XCTAssertFalse(core.snapshot.draftCanSave)
        core.save()
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertTrue(stage.text("editor.problemDetail")?.contains("passphrase") ?? false)
        stage.render(as: "editor-ssh-problem")
    }

    func testHowAnAddressIsMatchedIsChosenInItsRow() throws {
        try open()
        stage.selectItem(named: "Keyed Login")
        stage.click("detail.edit")
        let matching = try XCTUnwrap(stage.find("editor.field.3.matching", as: NSPopUpButton.self))
        XCTAssertEqual(
            matching.itemTitles,
            [
                "Default Match", "Base Domain", "Host", "Starts With", "Exact",
                "Regular Expression", "Never",
            ])
        XCTAssertEqual(matching.titleOfSelectedItem, "Default Match")
        XCTAssertNil(stage.find("editor.field.0.matching"), "a username is not matched")

        stage.type("https://example.com/login", into: "editor.field.3")
        stage.choose("Host", from: "editor.field.3.matching")
        XCTAssertEqual(core.draft()?.fields[3].matching, .host)
        XCTAssertTrue(core.snapshot.draftCanSave)
        // Choosing did not rebuild the row that was being typed into.
        XCTAssertEqual(stage.text("editor.field.3"), "https://example.com/login")

        // The same address matched the usual way again.
        stage.choose("Default Match", from: "editor.field.3.matching")
        XCTAssertEqual(core.draft()?.fields[3].matching, .default)
    }

    func testAFileIsAttachedAndAnAttachmentRemovedOnceTheUserHasSaidWhichAndThatTheyMeanIt() throws {
        try open()
        stage.selectItem(named: "Attachment v1")
        let detail = try XCTUnwrap(core.snapshot.detail)
        let view = try XCTUnwrap(stage.controller.root.vault?.detail)
        XCTAssertNotNil(stage.find("detail.attach"))
        XCTAssertNotNil(stage.find("attachment.0.remove"))
        XCTAssertTrue(view.canAttach)
        XCTAssertTrue(stage.offers(#selector(AppDelegate.attachFile(_:))))

        // Asked which file, and told none: nothing is attached, and nothing is asked of
        // the server.
        var asked = 0
        var chosen: URL?
        view.chooseFileToAttach = { _, reply in
            asked += 1
            reply(chosen)
        }
        stage.click("detail.attach")
        XCTAssertEqual(asked, 1)
        XCTAssertEqual(core.snapshot.activity, .idle)
        XCTAssertNil(core.snapshot.problem)

        // Removing asks first, by the file's name, and no means no.
        var named: [String] = []
        var meansIt = false
        stage.controller.confirmations?.ask = { confirmation, _, reply in
            XCTAssertEqual(confirmation.what, .removeAttachment)
            named.append(confirmation.subject)
            reply(meansIt)
            return {}
        }
        stage.click("attachment.0.remove")
        XCTAssertEqual(named, [detail.attachments[0].name])
        XCTAssertEqual(core.snapshot.activity, .idle)
        XCTAssertNil(core.snapshot.problem)

        // Yes goes to the server, which is not there, and that is said.
        meansIt = true
        stage.click("attachment.0.remove")
        wait(for: core, toShow: "that the attachment could not be removed") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        XCTAssertEqual(stage.text("vault.status"), "The server could not be reached.")
        XCTAssertEqual(core.snapshot.detail?.attachments.count, detail.attachments.count)

        // So does a file that was chosen. It is read and encrypted first, so a file that
        // is not there is said to be that, and one that is gets as far as the server.
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("nw-attach-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        chosen = folder.appendingPathComponent("not there.txt")
        stage.click("detail.attach")
        wait(for: core, toShow: "that there is no such file") { snapshot in
            snapshot.activity == .idle && snapshot.problem?.kind == .invalidInput
        }
        XCTAssertTrue(core.snapshot.problem?.detail?.contains("there is no such file") ?? false)
        chosen = folder.appendingPathComponent("letter.txt")
        try Data("Dear reader,\n".utf8).write(to: try XCTUnwrap(chosen))
        stage.click("detail.attach")
        wait(for: core, toShow: "that the file could not be sent") { snapshot in
            snapshot.activity == .idle && snapshot.problem?.kind == .network
        }
        XCTAssertEqual(asked, 3)
    }

    func testAttachedFilesAreListedAndSavedWhereTheUserSays() throws {
        try open()
        stage.selectItem(named: "Attachment v1")
        let detail = try XCTUnwrap(core.snapshot.detail)
        XCTAssertFalse(detail.attachments.isEmpty)
        XCTAssertEqual(stage.text("attachment.0.name"), detail.attachments[0].name)
        stage.render(as: "item-attachment")

        // The user is asked where, with the file's own name suggested, and the core is
        // told. Declining saves nothing.
        var suggested: [String] = []
        var answer: URL?
        let view = try XCTUnwrap(stage.controller.root.vault?.detail)
        view.chooseDestination = { name, _, reply in
            suggested.append(name)
            reply(answer)
        }
        stage.click("attachment.0.save")
        XCTAssertEqual(suggested, [detail.attachments[0].name])
        XCTAssertEqual(core.snapshot.activity, .idle)

        // There is no server here, so fetching it fails, and says so.
        answer = FileManager.default.temporaryDirectory
            .appendingPathComponent("nativewarden-tests-\(UUID().uuidString)")
        stage.click("attachment.0.save")
        wait(for: core, toShow: "that the file could not be fetched") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        XCTAssertEqual(stage.text("vault.status"), "The server could not be reached.")
        XCTAssertFalse(FileManager.default.fileExists(atPath: try XCTUnwrap(answer).path))
    }

    func testAnItemSaysWhenItWasMadeAndChanged() throws {
        try open()
        stage.selectItem(named: "Keyed Login")
        let dates = try XCTUnwrap(stage.text("detail.dates"))
        XCTAssertTrue(dates.hasPrefix("Modified "), dates)
        XCTAssertTrue(dates.contains("Created "), dates)
        // A checkbox reads as a yes or a no, and a month by its name.
        let shown = ItemDetailViewController.displayed(_:kind:role:)
        XCTAssertEqual(shown("true", .yesOrNo, .customBoolean), "Yes")
        XCTAssertEqual(shown("false", .yesOrNo, .customBoolean), "No")
        XCTAssertEqual(shown("x", .text, .username), "x")
        XCTAssertTrue(shown("3", .month, .cardExpiryMonth).hasPrefix("03"))
        // What a value is, the core says, and the words follow from that: a count is a
        // count wherever it is, and a field that stands for another names it.
        XCTAssertEqual(shown("1", .count, .sendAccessCount), "Once")
        XCTAssertEqual(shown("4", .count, .sendMaxAccessCount), "4 Times at Most")
        XCTAssertEqual(shown("true", .yesOrNo, .sendPassword), "Needed to Open It")
        XCTAssertEqual(shown("100", .standsFor, .customLinked), "Same as Username")
        XCTAssertEqual(shown("77777", .standsFor, .customLinked), "Same as Another Field")
    }

    func testABrowserIsOfferedOnlyWhatTheCoreSaysItCanOpen() throws {
        stage = Stage(core: try makeUnlockedCore(in: self, withFillLogins: true))
        stage.selectItem(named: "Example")
        let fields = try XCTUnwrap(core.snapshot.detail).fields
        // Which address a browser can open, and as what, is the core's to say: an item's
        // address is data, and could name any scheme a program on this Mac answers to.
        let address = try XCTUnwrap(fields.firstIndex { $0.role == .uri })
        XCTAssertEqual(fields[address].opens?.absoluteString, "https://www.example.com/login")
        XCTAssertNotNil(stage.find("field.\(address).open"))
        for (index, field) in fields.enumerated() where field.opens == nil {
            XCTAssertNil(stage.find("field.\(index).open"), "\(field.role)")
        }
        // And what a click copies: the username is, and so is the password.
        XCTAssertTrue(fields.filter { $0.role == .username || $0.role == .password }.allSatisfy(\.copies))
    }

    func testASendIsWrittenInAnEditorOfItsOwnKind() throws {
        try open()
        XCTAssertTrue(stage.offers(#selector(AppDelegate.newTextSend(_:))))
        stage.delegate.newTextSend(nil)
        // The list goes to the Sends, which is where it will be.
        XCTAssertEqual(core.snapshot.scope, .sends)
        XCTAssertEqual(stage.placeChosen(), "Sends")
        XCTAssertEqual(stage.window.title, "Sends")
        XCTAssertEqual(stage.window.subtitle, "0 Sends")
        XCTAssertEqual(stage.text("vault.empty"), "Nothing Shared")
        XCTAssertEqual(core.draft()?.kind, .textSend)
        XCTAssertEqual(stage.text("editor.title"), "New Text Send")
        XCTAssertEqual(
            core.draft()?.fields.map(\.role),
            [
                .sendText, .sendDeletion, .sendExpiration, .sendMaxAccessCount, .sendPassword,
                .sendHideEmail, .sendDisabled, .notes,
            ])
        // A Send is neither filed nor a favourite, and has no fields of the user's own.
        XCTAssertNil(stage.find("editor.folder"))
        XCTAssertNil(stage.find("editor.favorite"))
        XCTAssertNil(stage.find("editor.addField"))
        XCTAssertEqual(stage.find("editor.save", as: NSButton.self)?.isEnabled, false)

        stage.type("Wifi", into: "editor.name")
        stage.type("the password is swordfish", intoNotes: "editor.field.0")
        XCTAssertTrue(core.snapshot.draftCanSave)
        stage.click("editor.field.0.concealed")
        XCTAssertEqual(core.draft()?.fields[0].isConcealed, true)
        XCTAssertEqual(
            stage.find("editor.field.0", as: NSTextView.self)?.string, "the password is swordfish",
            "saying that it is shared hidden does not hide it from who is typing it")

        // When it goes is chosen as a time from now. Something has to be chosen for a Send
        // that is not there yet, so nothing is not among the choices.
        let deletion = try XCTUnwrap(stage.find("editor.field.1", as: NSPopUpButton.self))
        XCTAssertEqual(deletion.titleOfSelectedItem, "7 days")
        XCTAssertEqual(deletion.itemTitles.first, "1 hour")
        XCTAssertEqual(deletion.numberOfItems, 7)
        stage.choose("1 day", from: "editor.field.1")
        XCTAssertEqual(core.draft()?.fields[1].value, "86400")
        let expiration = try XCTUnwrap(stage.find("editor.field.2", as: NSPopUpButton.self))
        XCTAssertEqual(expiration.titleOfSelectedItem, "Never")
        stage.choose("1 hour", from: "editor.field.2")
        XCTAssertEqual(core.draft()?.fields[2].value, "3600")

        stage.type("3", into: "editor.field.3")
        XCTAssertNotNil(stage.find("editor.field.4", as: NSSecureTextField.self))
        stage.type("open sesame", into: "editor.field.4")
        stage.click("editor.field.5")
        XCTAssertEqual(core.draft()?.fields[5].value, "true")
        stage.click("editor.field.5")
        XCTAssertEqual(core.draft()?.fields[5].value, "false")
        XCTAssertTrue(core.snapshot.draftCanSave)
        stage.render(as: "editor-send")

        // A number of times that is no number keeps it from being saved.
        stage.type("many", into: "editor.field.3")
        XCTAssertFalse(core.snapshot.draftCanSave)
        core.meaning { $0.cancelEdit() }

        // A file is chosen, and what the core is told is where it is.
        stage.delegate.newFileSend(nil)
        XCTAssertEqual(core.draft()?.kind, .fileSend)
        XCTAssertEqual(stage.text("editor.field.0"), "No File Chosen")
        let editor = try XCTUnwrap(stage.controller.root.vault?.editor)
        var answer: URL?
        editor.chooseFile = { _, reply in reply(answer) }
        stage.click("editor.chooseFile")
        XCTAssertEqual(core.draft()?.fields[0].value, "", "declining chooses nothing")
        answer = URL(fileURLWithPath: "/tmp/quarterly report.pdf")
        stage.click("editor.chooseFile")
        XCTAssertEqual(core.draft()?.fields[0].value, "/tmp/quarterly report.pdf")
        XCTAssertEqual(stage.text("editor.field.0"), "quarterly report.pdf")
        stage.type("Report", into: "editor.name")
        XCTAssertTrue(core.snapshot.draftCanSave)
        stage.render(as: "editor-send-file")

        // What a Send says about itself is put in words.
        let show = ItemDetailViewController.displayed(_:kind:role:)
        XCTAssertEqual(show("1", .count, .sendAccessCount), "Once")
        XCTAssertEqual(show("4", .count, .sendAccessCount), "4 Times")
        XCTAssertEqual(show("10", .count, .sendMaxAccessCount), "10 Times at Most")
        XCTAssertEqual(show("true", .yesOrNo, .sendPassword), "Needed to Open It")
        XCTAssertFalse(show("1800000000", .moment, .sendDeletion).contains("1800000000"))
        XCTAssertEqual(FieldRole.lifetimeLabel("never"), "Never")
        let question = NSAlert.deleteSendConfirmation(sendName: "Wifi")
        XCTAssertEqual(question.messageText, "Delete the Send “Wifi”?")
        XCTAssertTrue(question.buttons[0].hasDestructiveAction)
    }

    func testACustomFieldCanBeACheckboxOrStandForOneOfTheItemsOwn() throws {
        try open()
        stage.selectItem(named: "Keyed Login")
        stage.click("detail.edit")
        XCTAssertNotNil(stage.find("editor.addField"))
        XCTAssertNotNil(stage.find("editor.addCheckbox"))
        XCTAssertNotNil(stage.find("editor.addLinkedField"), "a login has fields to stand for")

        // A checkbox: a name, and a box that is ticked or not.
        stage.click("editor.addCheckbox")
        let box = try XCTUnwrap(core.draft()?.fields.firstIndex { $0.role == .customBoolean })
        XCTAssertEqual(core.draft()?.fields[box].value, "false")
        stage.type("Agreed", into: "editor.field.\(box).label")
        stage.click("editor.field.\(box)")
        XCTAssertEqual(core.draft()?.fields[box].value, "true")
        XCTAssertNotNil(stage.find("editor.field.\(box).remove"))

        // A field that stands for one of the login's own: which one is chosen by name, and
        // until it has been, the item cannot be saved.
        stage.click("editor.addLinkedField")
        let link = try XCTUnwrap(core.draft()?.fields.firstIndex { $0.role == .customLinked })
        stage.type("User", into: "editor.field.\(link).label")
        XCTAssertFalse(core.snapshot.draftCanSave)
        let stands = try XCTUnwrap(stage.find("editor.field.\(link)", as: NSPopUpButton.self))
        XCTAssertEqual(stands.itemTitles.filter { !$0.isEmpty }, ["None", "Username", "Password"])
        stage.choose("Password", from: "editor.field.\(link)")
        XCTAssertEqual(core.draft()?.fields[link].value, "101")
        XCTAssertTrue(core.snapshot.draftCanSave)
        stage.render(as: "editor-field-kinds")

        // What such fields say where an item is shown.
        let show = ItemDetailViewController.displayed(_:kind:role:)
        XCTAssertEqual(show("101", .standsFor, .customLinked), "Same as Password")
        XCTAssertEqual(show("100", .standsFor, .customLinked), "Same as Username")
        XCTAssertEqual(show("7", .standsFor, .customLinked), "Same as Another Field")

        // Whether the item asks for the master password again is the item's own to say.
        XCTAssertEqual(core.draft()?.asksForPassword, false)
        stage.click("editor.askAgain")
        XCTAssertEqual(core.draft()?.asksForPassword, true)
        core.meaning { $0.cancelEdit() }

        // A note has no field for another to stand for.
        stage.delegate.newSecureNote(nil)
        XCTAssertNotNil(stage.find("editor.addCheckbox"))
        XCTAssertNil(stage.find("editor.addLinkedField"))
        // Asking for the master password is put to the user in these words.
        let prompt = NSAlert.masterPasswordPrompt(itemName: "GitHub", wasWrong: false)
        XCTAssertEqual(prompt.messageText, "Enter your master password for “GitHub”")
        XCTAssertEqual(prompt.buttons.map(\.title), ["Continue", "Cancel"])
        XCTAssertTrue(prompt.accessoryView is NSSecureTextField)
        let again = NSAlert.masterPasswordPrompt(itemName: "GitHub", wasWrong: true)
        XCTAssertTrue(again.informativeText.contains("not the master password"))
    }

    func testTheSettingsAreChosenInAWindowAndHoldAtOnce() throws {
        try open()
        let settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: FakeTyping())
        defer { settings.window?.close() }
        func find<View: NSView>(_ name: String, as type: View.Type) -> View? {
            func search(_ view: NSView) -> View? {
                if view.identifier?.rawValue == name, let match = view as? View { return match }
                return view.subviews.lazy.compactMap(search).first
            }
            return settings.window?.contentView.flatMap(search)
        }

        // Each as it is, with what there is to choose from, in words.
        let lock = try XCTUnwrap(find("settings.lockTimeout", as: NSPopUpButton.self))
        XCTAssertEqual(lock.titleOfSelectedItem, "1 hour")
        XCTAssertEqual(
            lock.itemTitles,
            ["1 minute", "5 minutes", "15 minutes", "30 minutes", "1 hour", "4 hours", "Never"])
        let clipboard = try XCTUnwrap(find("settings.clearClipboard", as: NSPopUpButton.self))
        XCTAssertEqual(clipboard.titleOfSelectedItem, "90 seconds")
        let sync = try XCTUnwrap(find("settings.syncInterval", as: NSPopUpButton.self))
        XCTAssertEqual(sync.itemTitles.last, "Only When Asked")
        let icons = try XCTUnwrap(find("settings.websiteIcons", as: NSButton.self))
        XCTAssertEqual(icons.state, .on)

        // A choice holds at once: here, how long a copied secret stays, which the clipboard
        // asks about each time something is copied.
        XCTAssertEqual(core.clearsClipboardAfter, 90)
        clipboard.selectItem(withTitle: "30 seconds")
        _ = clipboard.sendAction(clipboard.action, to: clipboard.target)
        XCTAssertEqual(core.setting(.clearClipboard).value, 30)
        XCTAssertEqual(core.clearsClipboardAfter, 30)
        clipboard.selectItem(withTitle: "Never")
        _ = clipboard.sendAction(clipboard.action, to: clipboard.target)
        XCTAssertNil(core.clearsClipboardAfter)

        lock.selectItem(withTitle: "5 minutes")
        _ = lock.sendAction(lock.action, to: lock.target)
        XCTAssertEqual(core.setting(.lockTimeout).value, 300)

        // Whether the browsers' extension is answered is a setting like any other, and
        // off until it is turned on. These are a test's files, which no browser would be
        // answered from, so no browser is told anything of them.
        let browser = try XCTUnwrap(find("settings.browser", as: NSButton.self))
        XCTAssertEqual(browser.state, .off)
        // Whether the extension fills in at once is on as the settings start out, and is
        // a question only while the extension is answered.
        let atOnce = try XCTUnwrap(find("settings.browserFillsAtOnce", as: NSButton.self))
        XCTAssertEqual(atOnce.state, .on)
        XCTAssertFalse(atOnce.isEnabled)
        browser.performClick(nil)
        XCTAssertEqual(core.setting(.browser).value, 1)
        XCTAssertTrue(atOnce.isEnabled)
        atOnce.performClick(nil)
        XCTAssertEqual(core.setting(.browserFillsAtOnce).value, 0)
        XCTAssertEqual(atOnce.state, .off)
        atOnce.performClick(nil)
        XCTAssertEqual(core.setting(.browserFillsAtOnce).value, 1)
        browser.performClick(nil)
        XCTAssertEqual(core.setting(.browser).value, 0)
        XCTAssertEqual(browser.state, .off)
        XCTAssertFalse(atOnce.isEnabled)

        // Without icons, no item names a site to ask about.
        icons.performClick(nil)
        XCTAssertEqual(core.setting(.websiteIcons).value, 0)
        XCTAssertTrue(core.snapshot.items.allSatisfy { $0.icon == nil })
        // The window follows what the core says, whoever changed it.
        core.set(.lockTimeout, to: 0)
        XCTAssertEqual(lock.titleOfSelectedItem, "Never")
        core.set(.websiteIcons, to: 1)
        XCTAssertEqual(icons.state, .on)

        XCTAssertEqual(Setting.syncInterval.valueLabel(86_400), "1 day")
        XCTAssertEqual(Setting.lockTimeout.valueLabel(42), "42 seconds")
        // The command is there while the vault is open, and only then.
        XCTAssertTrue(stage.offers(#selector(AppDelegate.showSettings(_:))))

        // A locked vault lets nobody change a setting: how it locks, and what it gives out
        // without asking, are for whoever has opened it to say. The window goes when the
        // vault is locked, and is not to be had again until it is open. When that is, the
        // core says.
        XCTAssertTrue(core.snapshot.can.contains(.changeSettings))
        let closed = expectation(
            forNotification: NSWindow.willCloseNotification, object: settings.window)
        core.lock()
        wait(for: [closed], timeout: 5)
        settle()
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertFalse(core.snapshot.can.contains(.changeSettings))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.showSettings(_:))))
        // What was in it is greyed as it goes.
        XCTAssertEqual(lock.titleOfSelectedItem, "Never", "what is set is still shown")
        for name in ["settings.lockTimeout", "settings.clearClipboard", "settings.syncInterval"] {
            XCTAssertEqual(find(name, as: NSPopUpButton.self)?.isEnabled, false, name)
        }
        for name in [
            "settings.websiteIcons", "settings.lockWhenAway", "settings.statusIcon",
            "settings.sshAgent", "settings.openAtLogin", "settings.browser",
            "settings.browserFillsAtOnce",
        ] {
            XCTAssertEqual(find(name, as: NSButton.self)?.isEnabled, false, name)
        }
        // What a password is made of is a setting too, wherever it is chosen.
        let options = GeneratorOptionsView(core: core)
        func inside(_ view: NSView, _ name: String) -> NSView? {
            if view.identifier?.rawValue == name { return view }
            return view.subviews.lazy.compactMap { inside($0, name) }.first
        }
        let length = try XCTUnwrap(inside(options, "generator.length") as? NSPopUpButton)
        XCTAssertFalse(length.isEnabled)
        XCTAssertEqual((inside(options, "generator.locked") as? NSTextField)?.isHidden, false)
        // A shell that changed one all the same is refused by the core, and told so.
        core.set(.lockTimeout, to: 300)
        XCTAssertEqual(core.setting(.lockTimeout).value, 0)
        XCTAssertEqual(core.snapshot.problem?.kind, .locked)
        XCTAssertEqual(lock.titleOfSelectedItem, "Never")
    }

    /// The settings file is believed only as the app wrote it with the vault open. One
    /// that something else changed is found out when the vault is unlocked: every setting
    /// is back to how it starts out, and the user is told so, once. What there is to tell,
    /// and when, is the core's to say.
    func testSettingsThatSomethingElseChangedAreResetAndTheUserIsTold() throws {
        var directory: URL?
        stage = Stage(core: try makeUnlockedCore(in: self) { directory = $0 })
        let password = try Vector(named: Vector.classic).password
        let file = try XCTUnwrap(directory).appendingPathComponent("settings.json")
        var told: [Notice] = []
        var read: (() -> Void)?
        let notices = try XCTUnwrap(stage.controller.notices)
        notices.tell = { notice, _, whenRead in
            told.append(notice)
            read = whenRead
            return true
        }
        func unlock() {
            stage.type(password, into: "unlock.password")
            stage.click("unlock.submit")
            wait(for: core, toShow: "the open vault", timeout: 60) {
                $0.screen == .unlocked && $0.activity == .idle
            }
        }

        // Made here, with the vault open, a setting is kept across a lock, and nothing
        // is told.
        core.set(.lockTimeout, to: 300)
        core.set(.clearClipboard, to: 30)
        core.lock()
        settle()
        unlock()
        XCTAssertEqual(core.setting(.lockTimeout).value, 300)
        XCTAssertNil(core.snapshot.notice)
        XCTAssertTrue(told.isEmpty)

        // Something else writes into the file while the vault is locked: that it never
        // locks. Unlocked, the settings are as they start out, and the user is told.
        core.lock()
        settle()
        var written = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
        XCTAssertNotNil(written["signature"], "the file carries the signature of an open vault")
        written["lock_timeout_secs"] = 0
        try JSONSerialization.data(withJSONObject: written).write(to: file)
        unlock()
        XCTAssertEqual(core.snapshot.notice, .settingsReset)
        XCTAssertEqual(told, [.settingsReset])
        XCTAssertTrue(notices.isTelling)
        XCTAssertEqual(core.setting(.lockTimeout).value, 3_600)
        XCTAssertEqual(core.setting(.clearClipboard).value, 90)
        XCTAssertEqual(core.clearsClipboardAfter, 90, "what goes by a setting goes by the reset")
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        // It is told once, however often the core says something meanwhile.
        core.set(.lockTimeout, to: 900)
        XCTAssertEqual(told.count, 1)
        // Read, it is over, and the core has it no longer.
        read?()
        XCTAssertFalse(notices.isTelling)
        XCTAssertNil(core.snapshot.notice)
        core.lock()
        settle()
        unlock()
        XCTAssertEqual(told.count, 1)
        XCTAssertEqual(core.setting(.lockTimeout).value, 900)

        // In the app's words: what happened, that nothing of the file was used, and
        // where to set them again.
        let alert = NSAlert.notice(.settingsReset)
        XCTAssertEqual(alert.messageText, "Your settings were reset")
        XCTAssertTrue(alert.informativeText.contains("changed by another program"))
        XCTAssertTrue(alert.informativeText.contains("back to its default"))
        XCTAssertEqual(alert.buttons.map(\.title), ["OK"])
    }

    func testTheVaultIsLockedWhenTheMacIsLeftUnlessThatIsTurnedOff() throws {
        try open()
        let settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: FakeTyping())
        defer { settings.window?.close() }
        func box() -> NSButton? {
            func search(_ view: NSView) -> NSButton? {
                if view.identifier?.rawValue == "settings.lockWhenAway" { return view as? NSButton }
                return view.subviews.lazy.compactMap(search).first
            }
            return settings.window?.contentView.flatMap(search)
        }

        // The app listens for the Mac going to sleep, for another user being switched to,
        // and for the screen being locked, which is told to everybody and not by AppKit.
        XCTAssertEqual(
            AppDelegate.awayNotifications.map(\.name.rawValue),
            [
                NSWorkspace.willSleepNotification.rawValue,
                NSWorkspace.sessionDidResignActiveNotification.rawValue,
                "com.apple.screenIsLocked",
            ])
        XCTAssertTrue(AppDelegate.awayNotifications[2].center === DistributedNotificationCenter.default())

        // Turned off, the vault stays as it is when the Mac is left.
        let away = try XCTUnwrap(box())
        XCTAssertEqual(away.state, .on, "it is on unless it is turned off")
        away.performClick(nil)
        XCTAssertEqual(core.setting(.lockWhenAway).value, 0)
        stage.delegate.wasLeft(Notification(name: NSWorkspace.willSleepNotification))
        XCTAssertEqual(core.snapshot.screen, .unlocked)

        // Turned on, which it is unless somebody says otherwise, the vault is locked there
        // and then: what the app is told is passed on, and the core decides.
        away.performClick(nil)
        XCTAssertEqual(core.setting(.lockWhenAway).value, 1)
        stage.delegate.wasLeft(Notification(name: Notification.Name("com.apple.screenIsLocked")))
        XCTAssertEqual(core.snapshot.screen, .locked)
    }

    func testFoldersAreNamedAndDeletedAfterAsking() throws {
        let new = NSAlert.folderNamePrompt(renaming: nil)
        XCTAssertEqual(new.messageText, "New Folder")
        XCTAssertEqual(new.buttons.map(\.title), ["Create", "Cancel"])
        XCTAssertEqual((new.accessoryView as? NSTextField)?.stringValue, "")
        let rename = NSAlert.folderNamePrompt(renaming: "Work")
        XCTAssertEqual(rename.messageText, "Rename “Work”")
        XCTAssertEqual(rename.buttons.map(\.title), ["Rename", "Cancel"])
        XCTAssertEqual((rename.accessoryView as? NSTextField)?.stringValue, "Work")
        let delete = NSAlert.deleteFolderConfirmation(folderName: "Work")
        XCTAssertEqual(delete.messageText, "Delete the folder “Work”?")
        XCTAssertTrue(delete.buttons[0].hasDestructiveAction)

        // The commands for a folder are about the one being looked at.
        try open()
        XCTAssertTrue(stage.offers(#selector(AppDelegate.newFolder(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.renameFolder(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.deleteFolder(_:))))
        stage.choosePlace("Test Folder")
        XCTAssertTrue(stage.offers(#selector(AppDelegate.renameFolder(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.deleteFolder(_:))))
        // A new item made here starts out in this folder.
        stage.delegate.newLogin(nil)
        XCTAssertEqual(core.draft()?.folder, "Test Folder")
        XCTAssertEqual(
            stage.find("editor.folder", as: NSPopUpButton.self)?.titleOfSelectedItem, "Test Folder")
        XCTAssertFalse(stage.offers(#selector(AppDelegate.newFolder(_:))), "not while editing")
    }

    func testWhatCannotBeTakenBackIsAskedAboutByTheCore() throws {
        try open()
        var up: [Confirmation] = []
        var withdrawn = 0
        stage.controller.confirmations?.ask = { confirmation, _, _ in
            up.append(confirmation)
            return { withdrawn += 1 }
        }
        XCTAssertEqual(stage.controller.confirmations?.isAsking, false)

        // Logging out puts the core's question up, about the account, and does nothing.
        stage.delegate.logOut(nil)
        XCTAssertEqual(up, [Confirmation(what: .logOut, subject: core.snapshot.account?.email ?? "?")])
        XCTAssertEqual(stage.controller.confirmations?.isAsking, true)
        XCTAssertEqual(core.snapshot.screen, .unlocked)

        // A later question takes the place of an earlier one, which comes off the screen.
        stage.delegate.newLogin(nil)
        stage.type("Something", into: "editor.name")
        stage.click("editor.cancel")
        XCTAssertEqual(up.map(\.what), [.logOut, .discardEdits])
        XCTAssertEqual(withdrawn, 1)

        // A question goes when what it was about does: a locked vault has no editor.
        core.lock()
        XCTAssertNil(core.snapshot.confirm)
        XCTAssertEqual(withdrawn, 2)
        XCTAssertEqual(stage.controller.confirmations?.isAsking, false)

        // Each is asked in this app's words. The first button is the one that says yes.
        let logOut = NSAlert.confirmation(Confirmation(what: .logOut, subject: "someone@example.com"))
        XCTAssertEqual(logOut.messageText, "Log out of someone@example.com?")
        XCTAssertEqual(logOut.buttons.map(\.title), ["Log Out", "Cancel"])
        let item = NSAlert.confirmation(Confirmation(what: .deleteItem, subject: "GitHub"))
        XCTAssertEqual(item.messageText, "Delete “GitHub” permanently?")
        XCTAssertEqual(item.buttons.map(\.title), ["Delete", "Cancel"])
        let file = NSAlert.confirmation(Confirmation(what: .removeAttachment, subject: "a.txt"))
        XCTAssertEqual(file.messageText, "Remove “a.txt” from this item?")
        XCTAssertEqual(file.buttons.map(\.title), ["Remove", "Cancel"])
        let folder = NSAlert.confirmation(Confirmation(what: .deleteFolder, subject: "Work"))
        XCTAssertEqual(folder.messageText, "Delete the folder “Work”?")
        for question in [logOut, item, file, folder] {
            XCTAssertTrue(question.buttons[0].hasDestructiveAction)
        }
    }
}
