import AppKit
import XCTest

@testable import NativeWarden

/// The whole first slice against a real server, through the app's own window and controls.
///
/// It needs a test server and an account on it, which `macos/live-tests.sh` provides. Run
/// from Xcode, where there is neither, it is skipped.
@MainActor
final class VaultTests: XCTestCase {
    func testLoggingInLookingAtItemsLockingAndLoggingOut() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_EMAIL"],
            let password = environment["NW_TEST_PASSWORD"]
        else {
            throw XCTSkip("needs a test server and an account on it; see macos/live-tests.sh")
        }
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        let core = stage.core

        // MARK: Logging in

        stage.type(server, into: "login.server")
        stage.type(email, into: "login.email")
        stage.type(password, into: "login.password")
        stage.click("login.submit")

        if let code = environment["NW_TEST_CODE"], !code.isEmpty {
            // The account has two-step login: the server answers with a request for a code,
            // and the same screen moves on to its second step.
            wait(for: core, toShow: "the request for a code") { snapshot in
                snapshot.challenge != nil && snapshot.activity == .idle
            }
            XCTAssertEqual(core.snapshot.challenge, .twoFactor([.authenticator]))
            XCTAssertNil(stage.find("login.password"), "the first step makes way for the second")
            XCTAssertNil(stage.find("login.provider"), "one method leaves nothing to choose")
            XCTAssertNil(stage.find("login.sendEmail"))
            XCTAssertNil(stage.find("login.problem"), "being asked for a code is not a failure")
            XCTAssertNotNil(stage.find("login.cancel"))
            XCTAssertEqual(stage.find("login.submit", as: NSButton.self)?.title, "Continue")
            stage.render(as: "login-code")

            // A wrong code is said to be wrong, and the question stands.
            stage.type(code == "000000" ? "111111" : "000000", into: "login.code")
            stage.click("login.submit")
            wait(for: core, toShow: "that the code was wrong") { snapshot in
                snapshot.activity == .idle && snapshot.problem != nil
            }
            XCTAssertNotNil(core.snapshot.challenge)
            XCTAssertEqual(stage.text("login.problem"), "That code was not accepted.")
            XCTAssertNotNil(stage.find("login.problemDetail"))
            stage.render(as: "login-code-wrong")

            stage.type(code, into: "login.code")
            stage.click("login.submit")
        }

        wait(for: core, toShow: "the open vault", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        settle()
        XCTAssertNil(core.snapshot.problem)
        XCTAssertNil(stage.find("login.server"), "the login screen is gone, and the password with it")
        XCTAssertEqual(stage.window.toolbar?.isVisible, true)
        // The window is called what is being looked at, and the sidebar says whose it is.
        XCTAssertEqual(stage.window.title, "All Items")
        XCTAssertEqual(stage.text("vault.account"), email)

        // An open vault can be synced, locked and searched, but with no item selected there
        // is nothing to copy.
        XCTAssertTrue(stage.offers(#selector(AppDelegate.syncVault(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.lockVault(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.findInVault(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.logOut(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.copyPassword(_:))))

        // MARK: The list

        let table = try XCTUnwrap(stage.find("vault.list", as: NSTableView.self))
        XCTAssertEqual(namesShown(in: table), ["Example", "GitHub", "Wifi"])
        XCTAssertNil(stage.find("vault.empty"))
        XCTAssertEqual(stage.text("vault.noSelection"), "No Item Selected")
        let status = try XCTUnwrap(stage.text("vault.status"))
        XCTAssertTrue(status.hasPrefix("Synced Today"), status)
        stage.render(as: "vault")

        // MARK: Searching

        stage.search(for: "git")
        XCTAssertEqual(namesShown(in: table), ["GitHub"])
        stage.search(for: "example.com")
        XCTAssertEqual(namesShown(in: table), ["Example"], "a search looks at addresses too")
        stage.search(for: "no such thing")
        XCTAssertEqual(namesShown(in: table), [])
        XCTAssertEqual(stage.text("vault.empty"), "No Results for “no such thing”")
        stage.render(as: "vault-no-results")
        stage.search(for: "")
        XCTAssertEqual(namesShown(in: table), ["Example", "GitHub", "Wifi"])

        // MARK: One item

        table.selectRowIndexes([1], byExtendingSelection: false)
        settle()
        XCTAssertEqual(core.snapshot.detail?.name, "GitHub")
        XCTAssertNil(stage.find("vault.noSelection"))
        XCTAssertEqual(stage.text("detail.name"), "GitHub")
        XCTAssertEqual(stage.text("detail.place"), "Login · Work")

        XCTAssertEqual(stage.text("field.0.value"), "octocat")
        XCTAssertEqual(stage.find("field.0.value")?.accessibilityLabel(), "Username")
        XCTAssertEqual(stage.text("field.3.value"), "https://github.com/login")
        XCTAssertNotNil(stage.find("field.3.open"), "a web address can be opened")
        XCTAssertEqual(stage.find("field.4.value")?.accessibilityLabel(), "API key")
        XCTAssertEqual(stage.text("field.5.value"), "A sample login.")
        XCTAssertNil(stage.find("field.6"))

        // What is secret shows as dots, and is nowhere in what the core handed over.
        let dots = String(repeating: "•", count: 10)
        XCTAssertEqual(stage.text("field.1.value"), dots)
        XCTAssertEqual(stage.text("field.4.value"), dots)
        XCTAssertFalse("\(core.snapshot)".contains("correct horse"))
        XCTAssertFalse("\(core.snapshot)".contains("ghp_example"))
        stage.render(as: "item")

        // It is fetched when asked for, and put away when asked again.
        stage.click("field.1.reveal")
        XCTAssertEqual(stage.text("field.1.value"), "correct horse battery staple")
        XCTAssertEqual(stage.text("field.4.value"), dots, "one field at a time")
        stage.render(as: "item-revealed")
        stage.click("field.1.reveal")
        XCTAssertEqual(stage.text("field.1.value"), dots)

        // A verification code is shown as it stands, with how long it has left.
        let shownCode = try XCTUnwrap(stage.text("field.2.value"))
        XCTAssertTrue(matches(shownCode, #"\d{3} \d{3}"#), shownCode)
        let countdown = try XCTUnwrap(stage.text("field.2.countdown"))
        XCTAssertTrue(matches(countdown, #"\d{1,2} s"#), countdown)
        XCTAssertNil(stage.find("field.2.reveal"), "there is nothing to reveal about a code")
        // Out of sight, as when the window is closed and the app lives on in the menu bar,
        // the code's clock stops. Back in sight it runs again, on the code of the moment:
        // it used to stay stopped, with a code on screen that had long run out.
        let detail = try XCTUnwrap(stage.controller.root.vault?.detail)
        XCTAssertTrue(detail.isCountingDown)
        detail.viewWillDisappear()
        XCTAssertFalse(detail.isCountingDown)
        detail.viewWillAppear()
        XCTAssertTrue(detail.isCountingDown)
        let codeAgain = try XCTUnwrap(stage.text("field.2.value"))
        XCTAssertTrue(matches(codeAgain, #"\d{3} \d{3}"#), codeAgain)

        // MARK: Copying

        stage.click("field.0.copy")
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "octocat")
        XCTAssertFalse(stage.pasteboard.types?.contains(.concealed) ?? false)

        // A secret is copied without having been revealed, and marked as one.
        stage.click("field.1.copy")
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "correct horse battery staple")
        XCTAssertTrue(stage.pasteboard.types?.contains(.concealed) ?? false)
        XCTAssertEqual(stage.text("field.1.value"), dots, "copying does not reveal")

        // The menu commands copy by what a field is, and are offered when the item has one.
        XCTAssertTrue(stage.offers(#selector(AppDelegate.copyUsername(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.copyPassword(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.copyVerificationCode(_:))))
        stage.delegate.copyVerificationCode(nil)
        let copiedCode = try XCTUnwrap(stage.pasteboard.string(forType: .string))
        XCTAssertTrue(matches(copiedCode, #"\d{6}"#), copiedCode)
        stage.delegate.copyUsername(nil)
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "octocat")

        // MARK: Another item

        stage.click("field.1.reveal")
        table.selectRowIndexes([2], byExtendingSelection: false)
        settle()
        XCTAssertEqual(stage.text("detail.name"), "Wifi")
        XCTAssertEqual(stage.text("detail.place"), "Secure Note")
        XCTAssertEqual(stage.text("field.0.value"), "The password is swordfish.")
        XCTAssertNil(stage.find("field.1"))
        // A note has no password to copy.
        XCTAssertFalse(stage.offers(#selector(AppDelegate.copyPassword(_:))))
        stage.render(as: "item-note")

        // Coming back to an item finds its secrets concealed again.
        table.selectRowIndexes([1], byExtendingSelection: false)
        settle()
        XCTAssertEqual(stage.text("field.1.value"), dots)

        // MARK: Locking and unlocking

        stage.delegate.lockVault(nil)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertNil(stage.find("vault.list"))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.lockVault(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.syncVault(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.copyPassword(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.logOut(_:))), "a locked vault can be left")
        XCTAssertEqual(stage.text("unlock.account"), email)
        XCTAssertNil(stage.window.toolbar)
        XCTAssertNil(core.reveal(itemID: core.snapshot.items.first?.id ?? "x", field: 1))
        stage.render(as: "unlock")

        stage.type("not the password", into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "that the password was wrong") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertEqual(stage.text("unlock.problem"), "That is not the master password.")
        XCTAssertNil(stage.find("unlock.problemDetail"))
        stage.render(as: "unlock-wrong")

        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "the vault open again") { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        settle()
        let reopened = try XCTUnwrap(stage.find("vault.list", as: NSTableView.self))
        XCTAssertEqual(namesShown(in: reopened), ["Example", "GitHub", "Wifi"])
        XCTAssertNotNil(stage.find("vault.noSelection"), "locking forgot what was selected")

        // MARK: Syncing

        stage.delegate.syncVault(nil)
        XCTAssertEqual(stage.text("vault.status"), "Syncing…")
        XCTAssertFalse(stage.offers(#selector(AppDelegate.syncVault(_:))), "one sync at a time")
        wait(for: core, toShow: "the vault fetched again") { $0.activity == .idle }
        XCTAssertNil(core.snapshot.problem)
        XCTAssertTrue(stage.text("vault.status")?.hasPrefix("Synced Today") ?? false)

        // MARK: Logging out

        core.meaning { $0.logOut() }
        XCTAssertEqual(core.snapshot.screen, .loggedOut)
        XCTAssertEqual(stage.text("login.server"), Core.defaultServer)
        XCTAssertEqual(stage.text("login.email"), "", "nothing of the account is left behind")
        XCTAssertNil(stage.find("login.problem"))
    }

    /// Making a login, changing it, marking it, and taking it through the trash, with the
    /// app's own controls and a real server. It uses an account without two-step login, so
    /// as not to need a second code.
    func testAttachingAFileSavingItBackAndRemovingIt() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_PLAIN_EMAIL"],
            let password = environment["NW_TEST_PLAIN_PASSWORD"]
        else {
            throw XCTSkip("needs a test server and an account on it; see macos/live-tests.sh")
        }
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        let core = stage.core
        func done(_ what: String, file: StaticString = #filePath, line: UInt = #line) {
            wait(for: core, toShow: what, timeout: 60, file: file, line: line) {
                $0.activity == .idle
            }
            XCTAssertNil(core.snapshot.problem, what, file: file, line: line)
            settle()
        }
        core.login(server: server, email: email, password: password)
        wait(for: core, toShow: "the open vault", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }

        stage.selectItem(named: "Wifi")
        let view = try XCTUnwrap(stage.controller.root.vault?.detail)
        XCTAssertEqual(core.snapshot.detail?.attachments.count, 0)
        XCTAssertNil(stage.find("attachment.0.name"))

        // A file with something in it that no text is, under a name with a space in it.
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("nw-attach-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("router label.bin")
        let contents = Data((0..<50_000).map { UInt8(truncatingIfNeeded: $0 &* 31 % 253) })
        try contents.write(to: file)

        view.chooseFileToAttach = { _, reply in reply(file) }
        stage.click("detail.attach")
        done("the file attached")
        XCTAssertEqual(core.snapshot.detail?.attachments.map(\.name), ["router label.bin"])
        XCTAssertEqual(stage.text("attachment.0.name"), "router label.bin")
        stage.render(as: "item-attached")

        // Saved back, it is what went up.
        let saved = folder.appendingPathComponent("saved.bin")
        view.chooseDestination = { _, _, reply in reply(saved) }
        stage.click("attachment.0.save")
        done("the file saved")
        XCTAssertEqual(try Data(contentsOf: saved), contents)

        // Removed, once the user has said so: the core asks, by the file's name.
        var asked: [Confirmation] = []
        stage.controller.confirmations?.ask = { confirmation, _, reply in
            asked.append(confirmation)
            reply(true)
            return {}
        }
        stage.click("attachment.0.remove")
        done("the attachment removed")
        XCTAssertEqual(asked, [Confirmation(what: .removeAttachment, subject: "router label.bin")])
        XCTAssertEqual(core.snapshot.detail?.attachments.count, 0)
        XCTAssertNil(stage.find("attachment.0.name"))
    }

    func testMakingChangingAndThrowingAwayAnItem() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_PLAIN_EMAIL"],
            let password = environment["NW_TEST_PLAIN_PASSWORD"]
        else {
            throw XCTSkip("needs a test server and an account on it; see macos/live-tests.sh")
        }
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        let core = stage.core
        /// Waits for what was just asked for to be done, and checks that it was.
        func done(_ what: String, file: StaticString = #filePath, line: UInt = #line) {
            wait(for: core, toShow: what, file: file, line: line) { $0.activity == .idle }
            XCTAssertNil(core.snapshot.problem, what, file: file, line: line)
            settle()
        }

        // Logging in through the screen is the other test's business.
        core.login(server: server, email: email, password: password)
        wait(for: core, toShow: "the open vault", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        XCTAssertEqual(stage.namesListed(), ["Example", "GitHub", "Wifi"])
        XCTAssertTrue(core.snapshot.canChange)

        // MARK: A new login

        stage.delegate.newLogin(nil)
        XCTAssertEqual(stage.text("editor.title"), "New Login")
        stage.type("Bank", into: "editor.name")
        stage.type("someone", into: "editor.field.0")
        stage.click("editor.generate")
        let generated = try XCTUnwrap(stage.text("editor.field.1"))
        XCTAssertEqual(generated.count, 20)
        stage.type("https://bank.example", into: "editor.field.3")
        stage.click("editor.addField")
        stage.type("PIN", into: "editor.field.4.label")
        stage.type("1234", into: "editor.field.4")
        stage.click("editor.field.4.concealed")
        stage.type("Made by a test.", intoNotes: "editor.field.5")
        stage.choose("Work", from: "editor.folder")
        stage.click("editor.favorite")
        // The password that was generated is still in sight after the rows were rebuilt.
        XCTAssertNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        stage.render(as: "editor-filled")

        stage.click("editor.save")
        XCTAssertEqual(stage.text("vault.status"), "Saving…")
        done("the login saved")
        XCTAssertNil(core.snapshot.editing)
        XCTAssertNil(stage.find("editor.name"), "the editor is gone, and what was typed with it")

        // It is in the list, and it is the selected one.
        XCTAssertEqual(stage.namesListed(), ["Bank", "Example", "GitHub", "Wifi"])
        XCTAssertEqual(stage.find("vault.list", as: NSTableView.self)?.selectedRow, 0)
        XCTAssertEqual(stage.text("detail.name"), "Bank")
        XCTAssertEqual(stage.text("detail.place"), "Login · Work")
        XCTAssertEqual(
            stage.find("detail.favorite", as: NSButton.self)?.toolTip, "Remove from Favorites")
        XCTAssertEqual(stage.text("field.0.value"), "someone")
        XCTAssertEqual(stage.text("field.2.value"), "https://bank.example")
        XCTAssertEqual(stage.find("field.3.value")?.accessibilityLabel(), "PIN")
        XCTAssertEqual(stage.text("field.4.value"), "Made by a test.")
        XCTAssertNil(stage.find("field.5"))
        stage.click("field.1.reveal")
        XCTAssertEqual(stage.text("field.1.value"), generated)
        stage.render(as: "item-new")

        // MARK: Changing it

        stage.click("detail.edit")
        XCTAssertEqual(stage.text("editor.title"), "Edit Login")
        XCTAssertEqual(stage.text("editor.name"), "Bank")
        XCTAssertEqual(stage.text("editor.field.1"), generated)
        XCTAssertNotNil(stage.find("editor.field.1", as: NSSecureTextField.self), "concealed again")
        XCTAssertEqual(stage.text("editor.field.3"), "https://bank.example")
        XCTAssertEqual(stage.text("editor.field.4.label"), "PIN")
        XCTAssertEqual(
            stage.find("editor.folder", as: NSPopUpButton.self)?.titleOfSelectedItem, "Work")
        XCTAssertEqual(stage.find("editor.favorite", as: NSButton.self)?.state, .on)

        stage.type("Bank (joint)", into: "editor.name")
        stage.type("hunter3", into: "editor.field.1")
        // The address goes, and the field after it moves up.
        stage.click("editor.field.3.remove")
        XCTAssertEqual(stage.text("editor.field.3.label"), "PIN")
        stage.type("4321", into: "editor.field.3")
        stage.choose("No Folder", from: "editor.folder")
        stage.click("editor.save")
        done("the login changed")

        XCTAssertEqual(stage.namesListed(), ["Bank (joint)", "Example", "GitHub", "Wifi"])
        XCTAssertEqual(stage.text("detail.name"), "Bank (joint)")
        XCTAssertEqual(stage.text("detail.place"), "Login")
        XCTAssertEqual(stage.find("field.2.value")?.accessibilityLabel(), "PIN")
        XCTAssertNil(stage.find("field.4"), "username, password, the field and the notes")
        stage.click("field.1.reveal")
        XCTAssertEqual(stage.text("field.1.value"), "hunter3")
        stage.click("field.2.reveal")
        XCTAssertEqual(stage.text("field.2.value"), "4321")

        // MARK: Favourites

        stage.choosePlace("Favorites")
        XCTAssertEqual(stage.namesListed(), ["Bank (joint)"])
        stage.click("detail.favorite")
        done("the mark taken off")
        XCTAssertEqual(stage.namesListed(), [])
        XCTAssertEqual(stage.text("vault.empty"), "No Favorites")
        XCTAssertEqual(
            stage.find("detail.favorite", as: NSButton.self)?.toolTip, "Add to Favorites")
        stage.choosePlace("All Items")

        // MARK: The trash

        stage.selectItem(named: "Bank (joint)")
        stage.click("detail.trash")
        done("the login thrown away")
        XCTAssertEqual(stage.namesListed(), ["Example", "GitHub", "Wifi"])
        XCTAssertEqual(stage.text("vault.noSelection"), "No Item Selected")

        stage.choosePlace("Trash")
        XCTAssertEqual(stage.namesListed(), ["Bank (joint)"])
        stage.selectItem(named: "Bank (joint)")
        XCTAssertEqual(stage.text("detail.place"), "Login · In Trash")
        // What is in the trash can be taken out or deleted, and nothing else.
        XCTAssertNotNil(stage.find("detail.restore"))
        XCTAssertNotNil(stage.find("detail.delete"))
        XCTAssertNil(stage.find("detail.edit"))
        XCTAssertNil(stage.find("detail.trash"))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.editItem(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.moveToTrash(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.restoreItem(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.deleteItem(_:))))
        stage.render(as: "item-in-trash")

        stage.click("detail.restore")
        done("the login taken out again")
        XCTAssertEqual(stage.text("vault.empty"), "The Trash Is Empty")
        stage.choosePlace("All Items")
        XCTAssertEqual(stage.namesListed(), ["Bank (joint)", "Example", "GitHub", "Wifi"])

        // Thrown away again, and this time deleted. The question that is asked first is the
        // alert's; what happens on "Delete" is this.
        stage.selectItem(named: "Bank (joint)")
        stage.delegate.moveToTrash(nil)
        done("the login thrown away again")
        stage.choosePlace("Trash")
        stage.selectItem(named: "Bank (joint)")
        core.meaning { $0.deleteSelected() }
        done("the login deleted")
        XCTAssertEqual(stage.namesListed(), [])
        stage.choosePlace("All Items")
        XCTAssertEqual(stage.namesListed(), ["Example", "GitHub", "Wifi"])

        // MARK: An editor does not outlast the open vault

        stage.selectItem(named: "GitHub")
        stage.click("detail.edit")
        stage.type("GitHub (renamed)", into: "editor.name")
        stage.delegate.lockVault(nil)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertNil(stage.find("editor.name"))
        XCTAssertNil(core.draft())
        core.unlock(password: password)
        wait(for: core, toShow: "the vault open again") { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        settle()
        XCTAssertEqual(stage.namesListed(), ["Example", "GitHub", "Wifi"], "nothing of it was saved")
    }

    /// Every other kind of item, a folder, and a Send, with the app's own controls and a
    /// real server: made, looked at, and in the Send's case handed out and deleted.
    func testMakingACardAnSSHKeyAFolderAndASend() throws {
        // An account of its own, so that what it leaves behind is in nobody's way.
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_OTHER_EMAIL"],
            let password = environment["NW_TEST_OTHER_PASSWORD"]
        else {
            throw XCTSkip("needs a test server and an account on it; see macos/live-tests.sh")
        }
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        let core = stage.core
        func done(_ what: String, file: StaticString = #filePath, line: UInt = #line) {
            wait(for: core, toShow: what, file: file, line: line) { $0.activity == .idle }
            XCTAssertNil(core.snapshot.problem, what, file: file, line: line)
            settle()
        }
        core.login(server: server, email: email, password: password)
        wait(for: core, toShow: "the open vault", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        settle()

        // MARK: a folder, and a card made while looking at it

        core.createFolder(named: "Money")
        done("the folder made")
        XCTAssertTrue(stage.placesListed().contains("Money"))
        stage.choosePlace("Money")
        XCTAssertEqual(stage.text("vault.empty"), "No Items Here")
        stage.delegate.newCard(nil)
        stage.type("Visa", into: "editor.name")
        stage.type("A. Holder", into: "editor.field.0")
        stage.choose("Visa", from: "editor.field.1")
        stage.type("4111111111111111", into: "editor.field.2")
        stage.choose(FieldRole.cardExpiryMonth.choiceLabel("7"), from: "editor.field.3")
        stage.type("2031", into: "editor.field.4")
        stage.click("editor.save")
        done("the card saved")
        XCTAssertEqual(stage.namesListed(), ["Visa"], "it is in the folder that was being looked at")
        XCTAssertEqual(stage.text("detail.name"), "Visa")
        XCTAssertEqual(stage.text("detail.place"), "Card · Money")
        XCTAssertEqual(stage.text("field.0.value"), "A. Holder")
        XCTAssertEqual(stage.text("field.1.value"), "Visa")
        let dots = String(repeating: "•", count: 10)
        XCTAssertEqual(stage.text("field.2.value"), dots, "a card's number is a secret")
        XCTAssertTrue(stage.text("field.3.value")?.hasPrefix("07") ?? false)
        stage.render(as: "item-card")

        // The folder under another name goes on being looked at; deleted, it leaves the
        // card in the vault.
        core.renameFolder("Money", to: "Cards and Money")
        done("the folder renamed")
        XCTAssertEqual(core.snapshot.scope, .folder("Cards and Money"))
        XCTAssertEqual(stage.window.title, "Cards and Money")
        core.meaning { $0.deleteFolder("Cards and Money") }
        done("the folder deleted")
        XCTAssertEqual(core.snapshot.scope, .all)
        XCTAssertTrue(stage.namesListed().contains("Visa"))

        // MARK: an SSH key

        stage.delegate.newSSHKey(nil)
        let publicKey = try XCTUnwrap(stage.text("editor.field.1"))
        XCTAssertTrue(publicKey.hasPrefix("ssh-ed25519 "))
        stage.type("Server", into: "editor.name")
        stage.click("editor.save")
        done("the key saved")
        XCTAssertEqual(stage.text("detail.place"), "SSH Key")
        XCTAssertEqual(stage.text("field.0.value"), publicKey)
        XCTAssertTrue(stage.text("field.1.value")?.hasPrefix("SHA256:") ?? false)
        stage.click("field.2.reveal")
        XCTAssertTrue(
            stage.text("field.2.value")?.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") ?? false)
        stage.render(as: "item-ssh-key")

        // MARK: how an address is matched

        stage.selectItem(named: "GitHub")
        stage.click("detail.edit")
        stage.choose("Host", from: "editor.field.3.matching")
        stage.click("editor.save")
        done("the matching saved")
        XCTAssertEqual(stage.text("field.3.caption"), "Website · Host")
        // The website's icon was asked for when the item was listed, and has arrived: the
        // server gives one for any site, if only a placeholder.
        XCTAssertEqual(core.snapshot.detail?.icon, "github.com")
        wait(for: core, toShow: "the icon") { $0.iconsRevision > 0 }
        XCTAssertNotNil(core.icon(host: "github.com"))
        XCTAssertNil(core.icon(host: "192.168.1.1"), "nothing is asked about a private address")
        settle()
        stage.render(as: "item-matching")

        // MARK: earlier passwords, and an item that asks for the master password again

        stage.click("detail.edit")
        stage.type("hunter3", into: "editor.field.1")
        stage.click("editor.askAgain")
        stage.click("editor.save")
        done("the password changed")
        XCTAssertEqual(core.snapshot.detail?.pastPasswords.count, 1)
        XCTAssertEqual(core.snapshot.detail?.needsPassword, true)
        XCTAssertTrue(stage.text("history.0.caption")?.hasPrefix("Until ") ?? false)
        XCTAssertEqual(stage.text("history.0.value"), dots)
        // No code is made for it, and the menu still offers to copy what it has.
        XCTAssertEqual(stage.text("field.2.value"), "••• •••")

        // Asked to show the password, the app asks for the master password first, says so
        // when it is wrong, and goes on with what was asked once it is right.
        let view = try XCTUnwrap(stage.controller.root.vault?.detail)
        var asked: [Bool] = []
        var answers = ["not the password", password]
        view.askForPassword = { name, wasWrong, _, reply in
            XCTAssertEqual(name, "GitHub")
            asked.append(wasWrong)
            reply(answers.isEmpty ? nil : answers.removeFirst())
            return {}
        }
        stage.click("field.1.reveal")
        wait(for: core, toShow: "the password accepted", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail?.needsPassword == false
        }
        settle()
        XCTAssertEqual(asked, [false, true])
        XCTAssertEqual(stage.text("field.1.value"), "hunter3", "what was asked for is done")
        XCTAssertNotEqual(stage.text("field.2.value"), "••• •••")
        stage.click("history.0.reveal")
        XCTAssertEqual(stage.text("history.0.value"), "correct horse battery staple")
        stage.click("history.0.copy")
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "correct horse battery staple")
        XCTAssertNotNil(stage.pasteboard.string(forType: .concealed))
        stage.render(as: "item-history")

        // Looked away from and back at, it asks again, and declining leaves it closed.
        stage.selectItem(named: "Visa")
        stage.selectItem(named: "GitHub")
        XCTAssertEqual(core.snapshot.detail?.needsPassword, true)
        asked = []
        stage.click("detail.edit")
        XCTAssertEqual(asked, [false])
        XCTAssertNil(core.snapshot.editing, "declined, so nothing is edited")
        stage.click("field.1.copy")
        XCTAssertEqual(asked, [false, false])
        XCTAssertNotEqual(stage.pasteboard.string(forType: .string), "hunter3")
        // What is not a secret is copied without asking.
        stage.click("field.0.copy")
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "octocat")
        XCTAssertEqual(asked, [false, false])

        // A file of the item is kept back as well, and the password is asked for before a
        // place to put the file is: nowhere is chosen for a file that is not handed out.
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("nw-kept-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("recovery codes.txt")
        try Data("one two three".utf8).write(to: file)
        view.chooseFileToAttach = { _, reply in reply(file) }
        stage.click("detail.attach")
        done("a file attached")
        let saved = folder.appendingPathComponent("saved.txt")
        var placesAskedFor = 0
        view.chooseDestination = { _, _, reply in
            placesAskedFor += 1
            reply(saved)
        }
        stage.click("attachment.0.save")
        XCTAssertEqual(asked, [false, false, false])
        XCTAssertEqual(placesAskedFor, 0)
        XCTAssertNil(core.snapshot.problem, "it was asked for, which is not being refused")
        // Given the password, it goes on to where the file is to be put, and puts it there.
        answers = [password]
        stage.click("attachment.0.save")
        wait(for: core, toShow: "the file saved", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail?.needsPassword == false
                && FileManager.default.fileExists(atPath: saved.path)
        }
        XCTAssertEqual(asked, [false, false, false, false])
        XCTAssertEqual(placesAskedFor, 1)
        XCTAssertEqual(try Data(contentsOf: saved), Data("one two three".utf8))
        XCTAssertNil(core.snapshot.passwordAsk)

        // Taking the file off the item loses it for good, and is kept for after the master
        // password like reading it: the password first, and only then whether to remove.
        stage.selectItem(named: "Visa")
        stage.selectItem(named: "GitHub")
        XCTAssertEqual(core.snapshot.detail?.needsPassword, true)
        var removalsAskedAbout = 0
        stage.controller.confirmations?.ask = { confirmation, _, reply in
            if confirmation.what == .removeAttachment {
                removalsAskedAbout += 1
                reply(false)
            }
            return {}
        }
        asked = []
        answers = []
        stage.click("attachment.0.remove")
        XCTAssertEqual(asked, [false])
        XCTAssertEqual(removalsAskedAbout, 0)
        XCTAssertNil(core.snapshot.problem, "it was asked for, which is not being refused")
        // Asked of the core without the question, it is refused there.
        core.removeAttachment(0)
        XCTAssertNotNil(core.snapshot.problem)
        XCTAssertEqual(core.snapshot.detail?.attachments.count, 1)
        answers = [password]
        stage.click("attachment.0.remove")
        wait(for: core, toShow: "the password accepted", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail?.needsPassword == false
        }
        settle()
        XCTAssertEqual(removalsAskedAbout, 1)
        XCTAssertEqual(core.snapshot.detail?.attachments.count, 1, "the answer was no")

        // Throwing the item away is kept for after the master password as well. Looked away
        // from and back at, it asks; with no answer it stays where it is, by the button and
        // by the menu alike.
        stage.selectItem(named: "Visa")
        stage.selectItem(named: "GitHub")
        XCTAssertEqual(core.snapshot.detail?.needsPassword, true)
        asked = []
        answers = []
        stage.click("detail.trash")
        stage.delegate.moveToTrash(nil)
        XCTAssertEqual(asked, [false, false])
        XCTAssertNil(core.snapshot.problem, "it was asked for, which is not being refused")
        XCTAssertTrue(stage.namesListed().contains("GitHub"))
        // Asked of the core without the question, it is refused there: a shell that forgot
        // to ask would throw nothing away.
        core.trashSelected()
        XCTAssertNotNil(core.snapshot.problem)
        XCTAssertTrue(stage.namesListed().contains("GitHub"))
        // Given the password, it goes.
        answers = [password]
        stage.click("detail.trash")
        wait(for: core, toShow: "the item thrown away", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail == nil
        }
        settle()
        XCTAssertEqual(asked, [false, false, false])
        XCTAssertNil(core.snapshot.problem)
        XCTAssertFalse(stage.namesListed().contains("GitHub"))

        // In the trash it asks again before it is deleted for good, and the password comes
        // before the question about deleting: there is nothing to decide about an item that
        // is not to be deleted.
        stage.choosePlace("Trash")
        stage.selectItem(named: "GitHub")
        XCTAssertEqual(core.snapshot.detail?.needsPassword, true)
        var deletionsAskedAbout = 0
        stage.controller.confirmations?.ask = { confirmation, _, reply in
            if confirmation.what == .deleteItem {
                deletionsAskedAbout += 1
                reply(false)
            }
            return {}
        }
        asked = []
        answers = []
        stage.click("detail.delete")
        XCTAssertEqual(asked, [false])
        XCTAssertEqual(deletionsAskedAbout, 0)
        answers = [password]
        stage.click("detail.delete")
        wait(for: core, toShow: "the password accepted", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail?.needsPassword == false
        }
        settle()
        XCTAssertEqual(deletionsAskedAbout, 1)
        XCTAssertEqual(stage.namesListed(), ["GitHub"], "the answer was no")
        // Taking it out again loses nothing, and is not asked about.
        asked = []
        stage.click("detail.restore")
        done("the item taken out again")
        XCTAssertEqual(asked, [])
        stage.choosePlace("All Items")
        XCTAssertTrue(stage.namesListed().contains("GitHub"))

        // MARK: a Send

        stage.delegate.newTextSend(nil)
        stage.type("Door code", into: "editor.name")
        stage.type("1234 then the green button", intoNotes: "editor.field.0")
        stage.type("open sesame", into: "editor.field.4")
        stage.click("editor.save")
        done("the Send saved")
        XCTAssertEqual(core.snapshot.scope, .sends)
        XCTAssertEqual(stage.namesListed(), ["Door code"])
        XCTAssertEqual(stage.text("detail.name"), "Door code")
        XCTAssertEqual(stage.text("detail.place"), "Text Send")
        XCTAssertEqual(stage.text("field.0.value"), "1234 then the green button")
        // The link is a secret until it is asked for, and copying it is what a Send is for.
        XCTAssertEqual(stage.text("field.1.value"), dots)
        XCTAssertTrue(stage.offers(#selector(AppDelegate.copySendLink(_:))))
        stage.click("detail.copyLink")
        let link = try XCTUnwrap(stage.pasteboard.string(forType: .string))
        XCTAssertTrue(link.hasPrefix(server + "/#/send/"), link)
        XCTAssertNotNil(stage.pasteboard.string(forType: .concealed))
        XCTAssertEqual(stage.text("field.1.value"), dots, "copying does not reveal")
        // What it says about itself is read, not copied.
        XCTAssertNil(stage.find("field.2.copy"))
        XCTAssertEqual(stage.find("field.2.caption", as: NSTextField.self)?.stringValue, "Deleted")
        XCTAssertEqual(stage.text("field.3.value"), "0 Times")
        XCTAssertEqual(stage.text("field.4.value"), "Needed to Open It")
        // A Send is no favourite and has no trash, and can lose its password.
        XCTAssertFalse(stage.offers(#selector(AppDelegate.toggleFavorite(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.moveToTrash(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.deleteItem(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.removeSendPassword(_:))))
        stage.render(as: "item-send")
        stage.delegate.removeSendPassword(nil)
        done("the password taken off")
        XCTAssertFalse(stage.offers(#selector(AppDelegate.removeSendPassword(_:))))

        // Changed: it goes sooner, and is switched off.
        stage.click("detail.edit")
        XCTAssertEqual(stage.text("editor.title"), "Edit Text Send")
        let deletion = try XCTUnwrap(stage.find("editor.field.1", as: NSPopUpButton.self))
        XCTAssertEqual(deletion.titleOfSelectedItem, "Leave as It Is")
        stage.choose("1 hour", from: "editor.field.1")
        let disabled = try XCTUnwrap(core.draft()?.fields.firstIndex { $0.role == .sendDisabled })
        stage.click("editor.field.\(disabled)")
        stage.click("editor.save")
        done("the Send changed")
        XCTAssertEqual(core.snapshot.detail?.fields.last?.role, .sendDisabled)

        // And deleted, which is for good.
        core.meaning { $0.deleteSelected() }
        done("the Send deleted")
        XCTAssertEqual(stage.namesListed(), [])
        XCTAssertEqual(stage.text("vault.empty"), "Nothing Shared")
    }

    /// The names in the list, read from the cells the table shows.
    private func namesShown(in table: NSTableView) -> [String] {
        settle()
        return (0..<table.numberOfRows).map { row in
            let cell = table.view(atColumn: 0, row: row, makeIfNecessary: true) as? NSTableCellView
            return cell?.textField?.stringValue ?? "?"
        }
    }
}
