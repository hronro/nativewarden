import AppKit
import XCTest

@testable import NativeWarden

/// End-to-end UI tests against a live test server (provided by `macos/live-tests.sh`).
/// Skipped automatically when run from Xcode without `NW_TEST_SERVER` configured.
@MainActor
final class VaultTests: XCTestCase {
    func testLoggingInLookingAtItemsLockingAndLoggingOut() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_EMAIL"],
            let password = environment["NW_TEST_PASSWORD"]
        else {
            throw XCTSkip("requires a live test server and account; run via macos/live-tests.sh")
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
            // Two-step login: the server returns a TOTP challenge and the login view advances.
            wait(for: core, toShow: "two-step verification challenge") { snapshot in
                snapshot.challenge != nil && snapshot.activity == .idle
            }
            XCTAssertEqual(core.snapshot.challenge, .twoFactor([.authenticator]))
            XCTAssertNil(stage.find("login.password"), "password field should be hidden during 2FA")
            XCTAssertNil(stage.find("login.provider"), "provider picker should be hidden for a single method")
            XCTAssertNil(stage.find("login.sendEmail"))
            XCTAssertNil(stage.find("login.problem"), "2FA challenge should not show an error")
            XCTAssertNotNil(stage.find("login.cancel"))
            XCTAssertEqual(stage.find("login.submit", as: NSButton.self)?.title, "Continue")
            stage.render(as: "login-code")

            // Entering an invalid code displays an error while keeping the challenge active.
            stage.type(code == "000000" ? "111111" : "000000", into: "login.code")
            stage.click("login.submit")
            wait(for: core, toShow: "invalid 2FA code error") { snapshot in
                snapshot.activity == .idle && snapshot.problem != nil
            }
            XCTAssertNotNil(core.snapshot.challenge)
            XCTAssertEqual(stage.text("login.problem"), "That code was not accepted.")
            XCTAssertNotNil(stage.find("login.problemDetail"))
            stage.render(as: "login-code-wrong")

            stage.type(code, into: "login.code")
            stage.click("login.submit")
        }

        wait(for: core, toShow: "vault unlocked", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        settle()
        XCTAssertNil(core.snapshot.problem)
        XCTAssertNil(stage.find("login.server"), "login screen should be dismissed after unlocking")
        XCTAssertEqual(stage.window.toolbar?.isVisible, true)
        // Window title reflects the active scope, and nothing in the window shows the account email.
        XCTAssertEqual(stage.window.title, "All Items")
        func labels(in view: NSView) -> [String] {
            [(view as? NSTextField)?.stringValue].compactMap { $0 } + view.subviews.flatMap(labels)
        }
        let shown = labels(in: try XCTUnwrap(stage.window.contentView))
        XCTAssertTrue(shown.contains("All Items"), "sidebar labels should be found")
        XCTAssertFalse(shown.contains { $0.contains(email) }, "account email should not be shown")

        // Vault-level commands are enabled, while copy commands stay disabled without a selection.
        XCTAssertTrue(stage.offers(#selector(AppDelegate.syncVault(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.lockVault(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.findInVault(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.logOut(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.copyPassword(_:))))

        // MARK: Item list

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
        XCTAssertEqual(namesShown(in: table), ["Example"], "search should match website URIs too")
        stage.search(for: "no such thing")
        XCTAssertEqual(namesShown(in: table), [])
        XCTAssertEqual(stage.text("vault.empty"), "No Results for “no such thing”")
        stage.render(as: "vault-no-results")
        stage.search(for: "")
        XCTAssertEqual(namesShown(in: table), ["Example", "GitHub", "Wifi"])

        // MARK: Item detail

        table.selectRowIndexes([1], byExtendingSelection: false)
        settle()
        XCTAssertEqual(core.snapshot.detail?.name, "GitHub")
        XCTAssertNil(stage.find("vault.noSelection"))
        XCTAssertEqual(stage.text("detail.name"), "GitHub")
        XCTAssertEqual(stage.text("detail.place"), "Login · Work")

        XCTAssertEqual(stage.text("field.0.value"), "octocat")
        XCTAssertEqual(stage.find("field.0.value")?.accessibilityLabel(), "Username")
        XCTAssertEqual(stage.text("field.3.value"), "https://github.com/login")
        XCTAssertNotNil(stage.find("field.3.open"), "HTTP(S) URI should have an Open button")
        XCTAssertEqual(stage.find("field.4.value")?.accessibilityLabel(), "API key")
        XCTAssertEqual(stage.text("field.5.value"), "A sample login.")
        XCTAssertNil(stage.find("field.6"))

        // Secret fields render masked and their plaintext never appears in the snapshot.
        let dots = String(repeating: "•", count: 10)
        XCTAssertEqual(stage.text("field.1.value"), dots)
        XCTAssertEqual(stage.text("field.4.value"), dots)
        XCTAssertFalse("\(core.snapshot)".contains("correct horse"))
        XCTAssertFalse("\(core.snapshot)".contains("ghp_example"))
        stage.render(as: "item")

        // Clicking Reveal fetches and toggles a single secret field on demand.
        stage.click("field.1.reveal")
        XCTAssertEqual(stage.text("field.1.value"), "correct horse battery staple")
        XCTAssertEqual(stage.text("field.4.value"), dots, "revealing one field should not reveal others")
        stage.render(as: "item-revealed")
        stage.click("field.1.reveal")
        XCTAssertEqual(stage.text("field.1.value"), dots)

        // TOTP fields display the formatted 6-digit code and remaining seconds countdown.
        let shownCode = try XCTUnwrap(stage.text("field.2.value"))
        XCTAssertTrue(matches(shownCode, #"\d{3} \d{3}"#), shownCode)
        let countdown = try XCTUnwrap(stage.text("field.2.countdown"))
        XCTAssertTrue(matches(countdown, #"\d{1,2} s"#), countdown)
        XCTAssertNil(stage.find("field.2.reveal"), "TOTP field should not have a reveal button")
        // Pause the TOTP timer while the detail view is hidden (e.g., window closed),
        // and resume it with a fresh code when the view reappears.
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

        // Copying a secret does not reveal it in the UI and marks the pasteboard item concealed.
        stage.click("field.1.copy")
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "correct horse battery staple")
        XCTAssertTrue(stage.pasteboard.types?.contains(.concealed) ?? false)
        XCTAssertEqual(stage.text("field.1.value"), dots, "copying should not reveal the secret")

        // Menu copy commands are enabled when the selected item has the matching field role.
        XCTAssertTrue(stage.offers(#selector(AppDelegate.copyUsername(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.copyPassword(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.copyVerificationCode(_:))))
        stage.delegate.copyVerificationCode(nil)
        let copiedCode = try XCTUnwrap(stage.pasteboard.string(forType: .string))
        XCTAssertTrue(matches(copiedCode, #"\d{6}"#), copiedCode)
        stage.delegate.copyUsername(nil)
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "octocat")

        // MARK: Switching items

        stage.click("field.1.reveal")
        table.selectRowIndexes([2], byExtendingSelection: false)
        settle()
        XCTAssertEqual(stage.text("detail.name"), "Wifi")
        XCTAssertEqual(stage.text("detail.place"), "Secure Note")
        XCTAssertEqual(stage.text("field.0.value"), "The password is swordfish.")
        XCTAssertNil(stage.find("field.1"))
        // Secure Notes have no password to copy.
        XCTAssertFalse(stage.offers(#selector(AppDelegate.copyPassword(_:))))
        stage.render(as: "item-note")

        // Returning to a previously viewed item re-conceals its secrets.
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
        XCTAssertTrue(stage.offers(#selector(AppDelegate.logOut(_:))), "log out should remain available while locked")
        XCTAssertEqual(stage.text("unlock.account"), email)
        XCTAssertNil(stage.window.toolbar)
        XCTAssertNil(core.reveal(itemID: core.snapshot.items.first?.id ?? "x", field: 1))
        stage.render(as: "unlock")

        stage.type("not the password", into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "wrong master password error") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertEqual(stage.text("unlock.problem"), "Incorrect master password.")
        XCTAssertNil(stage.find("unlock.problemDetail"))
        stage.render(as: "unlock-wrong")

        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "vault unlocked again") { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        settle()
        let reopened = try XCTUnwrap(stage.find("vault.list", as: NSTableView.self))
        XCTAssertEqual(namesShown(in: reopened), ["Example", "GitHub", "Wifi"])
        XCTAssertNotNil(stage.find("vault.noSelection"), "locking should clear item selection")

        // MARK: Syncing

        stage.delegate.syncVault(nil)
        XCTAssertEqual(stage.text("vault.status"), "Syncing…")
        XCTAssertFalse(stage.offers(#selector(AppDelegate.syncVault(_:))), "concurrent sync should be disabled")
        wait(for: core, toShow: "sync complete") { $0.activity == .idle }
        XCTAssertNil(core.snapshot.problem)
        XCTAssertTrue(stage.text("vault.status")?.hasPrefix("Synced Today") ?? false)

        // MARK: Logging out

        core.meaning { $0.logOut() }
        XCTAssertEqual(core.snapshot.screen, .loggedOut)
        XCTAssertEqual(stage.text("login.server"), Core.defaultServer)
        XCTAssertEqual(stage.text("login.email"), "", "logging out should clear the email field")
        XCTAssertNil(stage.find("login.problem"))
    }

    /// Uploads, downloads, and removes a binary file attachment against a live server using
    /// an account without two-step verification.
    func testAttachingAFileSavingItBackAndRemovingIt() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_PLAIN_EMAIL"],
            let password = environment["NW_TEST_PLAIN_PASSWORD"]
        else {
            throw XCTSkip("requires a live test server and account; run via macos/live-tests.sh")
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
        wait(for: core, toShow: "vault unlocked", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }

        stage.selectItem(named: "Wifi")
        let view = try XCTUnwrap(stage.controller.root.vault?.detail)
        XCTAssertEqual(core.snapshot.detail?.attachments.count, 0)
        XCTAssertNil(stage.find("attachment.0.name"))

        // Create a non-text binary file with a space in its filename.
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("nw-attach-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("router label.bin")
        let contents = Data((0..<50_000).map { UInt8(truncatingIfNeeded: $0 &* 31 % 253) })
        try contents.write(to: file)

        view.chooseFileToAttach = { _, reply in reply(file) }
        stage.click("detail.attach")
        done("attachment uploaded")
        XCTAssertEqual(core.snapshot.detail?.attachments.map(\.name), ["router label.bin"])
        XCTAssertEqual(stage.text("attachment.0.name"), "router label.bin")
        stage.render(as: "item-attached")

        // Downloading the attachment reproduces the exact bytes uploaded.
        let saved = folder.appendingPathComponent("saved.bin")
        view.chooseDestination = { _, _, reply in reply(saved) }
        stage.click("attachment.0.save")
        done("attachment downloaded")
        XCTAssertEqual(try Data(contentsOf: saved), contents)

        // Removing the attachment prompts with its filename before deleting it.
        var asked: [Confirmation] = []
        stage.controller.confirmations?.ask = { confirmation, _, reply in
            asked.append(confirmation)
            reply(true)
            return {}
        }
        stage.click("attachment.0.remove")
        done("attachment removed")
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
            throw XCTSkip("requires a live test server and account; run via macos/live-tests.sh")
        }
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        let core = stage.core
        /// Waits for the in-flight core operation to complete without error.
        func done(_ what: String, file: StaticString = #filePath, line: UInt = #line) {
            wait(for: core, toShow: what, file: file, line: line) { $0.activity == .idle }
            XCTAssertNil(core.snapshot.problem, what, file: file, line: line)
            settle()
        }

        // Log in directly; interactive login UI is covered by the test above.
        core.login(server: server, email: email, password: password)
        wait(for: core, toShow: "vault unlocked", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        XCTAssertEqual(stage.namesListed(), ["Example", "GitHub", "Wifi"])
        XCTAssertTrue(core.snapshot.canChange)

        // MARK: Creating a login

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
        // The generated password stays revealed even after adding rows rebuilds the editor.
        XCTAssertNil(stage.find("editor.field.1", as: NSSecureTextField.self))
        stage.render(as: "editor-filled")

        stage.click("editor.save")
        XCTAssertEqual(stage.text("vault.status"), "Saving…")
        done("login saved")
        XCTAssertNil(core.snapshot.editing)
        XCTAssertNil(stage.find("editor.name"), "editor should close after saving")

        // The new item appears sorted in the list and is automatically selected.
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

        // MARK: Editing the login

        stage.click("detail.edit")
        XCTAssertEqual(stage.text("editor.title"), "Edit Login")
        XCTAssertEqual(stage.text("editor.name"), "Bank")
        XCTAssertEqual(stage.text("editor.field.1"), generated)
        XCTAssertNotNil(stage.find("editor.field.1", as: NSSecureTextField.self), "password should start masked when reopening editor")
        XCTAssertEqual(stage.text("editor.field.3"), "https://bank.example")
        XCTAssertEqual(stage.text("editor.field.4.label"), "PIN")
        XCTAssertEqual(
            stage.find("editor.folder", as: NSPopUpButton.self)?.titleOfSelectedItem, "Work")
        XCTAssertEqual(stage.find("editor.favorite", as: NSButton.self)?.state, .on)

        stage.type("Bank (joint)", into: "editor.name")
        stage.type("hunter3", into: "editor.field.1")
        // Removing the website row shifts the custom field up into slot 3.
        stage.click("editor.field.3.remove")
        XCTAssertEqual(stage.text("editor.field.3.label"), "PIN")
        stage.type("4321", into: "editor.field.3")
        stage.choose("No Folder", from: "editor.folder")
        stage.click("editor.save")
        done("login updated")

        XCTAssertEqual(stage.namesListed(), ["Bank (joint)", "Example", "GitHub", "Wifi"])
        XCTAssertEqual(stage.text("detail.name"), "Bank (joint)")
        XCTAssertEqual(stage.text("detail.place"), "Login")
        XCTAssertEqual(stage.find("field.2.value")?.accessibilityLabel(), "PIN")
        XCTAssertNil(stage.find("field.4"), "expected only username, password, custom field, and notes")
        stage.click("field.1.reveal")
        XCTAssertEqual(stage.text("field.1.value"), "hunter3")
        stage.click("field.2.reveal")
        XCTAssertEqual(stage.text("field.2.value"), "4321")

        // MARK: Favorites

        stage.choosePlace("Favorites")
        XCTAssertEqual(stage.namesListed(), ["Bank (joint)"])
        stage.click("detail.favorite")
        done("favorite removed")
        XCTAssertEqual(stage.namesListed(), [])
        XCTAssertEqual(stage.text("vault.empty"), "No Favorites")
        XCTAssertEqual(
            stage.find("detail.favorite", as: NSButton.self)?.toolTip, "Add to Favorites")
        stage.choosePlace("All Items")

        // MARK: Trash

        stage.selectItem(named: "Bank (joint)")
        stage.click("detail.trash")
        done("login moved to trash")
        XCTAssertEqual(stage.namesListed(), ["Example", "GitHub", "Wifi"])
        XCTAssertEqual(stage.text("vault.noSelection"), "No Item Selected")

        stage.choosePlace("Trash")
        XCTAssertEqual(stage.namesListed(), ["Bank (joint)"])
        stage.selectItem(named: "Bank (joint)")
        XCTAssertEqual(stage.text("detail.place"), "Login · In Trash")
        // Trashed items only offer Restore and Delete Permanently.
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
        done("login restored")
        XCTAssertEqual(stage.text("vault.empty"), "The Trash Is Empty")
        stage.choosePlace("All Items")
        XCTAssertEqual(stage.namesListed(), ["Bank (joint)", "Example", "GitHub", "Wifi"])

        // Move to Trash again and permanently delete (confirming via `core.meaning`).
        stage.selectItem(named: "Bank (joint)")
        stage.delegate.moveToTrash(nil)
        done("login moved to trash again")
        stage.choosePlace("Trash")
        stage.selectItem(named: "Bank (joint)")
        core.meaning { $0.deleteSelected() }
        done("login permanently deleted")
        XCTAssertEqual(stage.namesListed(), [])
        stage.choosePlace("All Items")
        XCTAssertEqual(stage.namesListed(), ["Example", "GitHub", "Wifi"])

        // MARK: Locking discards unsaved editor drafts

        stage.selectItem(named: "GitHub")
        stage.click("detail.edit")
        stage.type("GitHub (renamed)", into: "editor.name")
        stage.delegate.lockVault(nil)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertNil(stage.find("editor.name"))
        XCTAssertNil(core.draft())
        core.unlock(password: password)
        wait(for: core, toShow: "vault unlocked again") { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        settle()
        XCTAssertEqual(stage.namesListed(), ["Example", "GitHub", "Wifi"], "unsaved draft should not be persisted")
    }

    /// Exercises folders, cards, SSH keys, URI matching, password history, master password
    /// reprompt, and Sends end-to-end against a live server.
    func testMakingACardAnSSHKeyAFolderAndASend() throws {
        // Uses a dedicated test account so created items don't affect other live tests.
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_OTHER_EMAIL"],
            let password = environment["NW_TEST_OTHER_PASSWORD"]
        else {
            throw XCTSkip("requires a live test server and account; run via macos/live-tests.sh")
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
        wait(for: core, toShow: "vault unlocked", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        settle()

        // MARK: Folders and Cards

        core.createFolder(named: "Money")
        done("folder created")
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
        done("card saved")
        XCTAssertEqual(stage.namesListed(), ["Visa"], "new card should be filed in active folder")
        XCTAssertEqual(stage.text("detail.name"), "Visa")
        XCTAssertEqual(stage.text("detail.place"), "Card · Money")
        XCTAssertEqual(stage.text("field.0.value"), "A. Holder")
        XCTAssertEqual(stage.text("field.1.value"), "Visa")
        let dots = String(repeating: "•", count: 10)
        XCTAssertEqual(stage.text("field.2.value"), dots, "card number should be masked")
        XCTAssertTrue(stage.text("field.3.value")?.hasPrefix("07") ?? false)
        stage.render(as: "item-card")

        // Renaming a folder keeps it selected; deleting it moves its items to No Folder.
        core.renameFolder("Money", to: "Cards and Money")
        done("folder renamed")
        XCTAssertEqual(core.snapshot.scope, .folder("Cards and Money"))
        XCTAssertEqual(stage.window.title, "Cards and Money")
        core.meaning { $0.deleteFolder("Cards and Money") }
        done("folder deleted")
        XCTAssertEqual(core.snapshot.scope, .all)
        XCTAssertTrue(stage.namesListed().contains("Visa"))

        // MARK: SSH Keys

        stage.delegate.newSSHKey(nil)
        let publicKey = try XCTUnwrap(stage.text("editor.field.1"))
        XCTAssertTrue(publicKey.hasPrefix("ssh-ed25519 "))
        stage.type("Server", into: "editor.name")
        stage.click("editor.save")
        done("SSH key saved")
        XCTAssertEqual(stage.text("detail.place"), "SSH Key")
        XCTAssertEqual(stage.text("field.0.value"), publicKey)
        XCTAssertTrue(stage.text("field.1.value")?.hasPrefix("SHA256:") ?? false)
        stage.click("field.2.reveal")
        XCTAssertTrue(
            stage.text("field.2.value")?.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") ?? false)
        stage.render(as: "item-ssh-key")

        // MARK: URI matching and website icons

        stage.selectItem(named: "GitHub")
        stage.click("detail.edit")
        stage.choose("Host", from: "editor.field.3.matching")
        stage.click("editor.save")
        done("URI match rule saved")
        XCTAssertEqual(stage.text("field.3.caption"), "Website · Host")
        // Verify website icon fetching for public hosts (and skipping private IPs).
        XCTAssertEqual(core.snapshot.detail?.icon, "github.com")
        wait(for: core, toShow: "website icon loaded") { $0.iconsRevision > 0 }
        XCTAssertNotNil(core.icon(host: "github.com"))
        XCTAssertNil(core.icon(host: "192.168.1.1"), "should not fetch icons for private IP addresses")
        settle()
        stage.render(as: "item-matching")

        // MARK: Password history and master password reprompt

        stage.click("detail.edit")
        stage.type("hunter3", into: "editor.field.1")
        stage.click("editor.askAgain")
        stage.click("editor.save")
        done("password and reprompt setting saved")
        XCTAssertEqual(core.snapshot.detail?.pastPasswords.count, 1)
        XCTAssertEqual(core.snapshot.detail?.needsPassword, true)
        XCTAssertTrue(stage.text("history.0.caption")?.hasPrefix("Replaced ") ?? false)
        XCTAssertEqual(stage.text("history.0.value"), dots)
        // TOTP is hidden behind dots until reprompt succeeds.
        XCTAssertEqual(stage.text("field.2.value"), "••• •••")

        // Revealing a secret prompts for the master password, retries on wrong input, and
        // completes the reveal once verified.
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
        wait(for: core, toShow: "master password verified", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail?.needsPassword == false
        }
        settle()
        XCTAssertEqual(asked, [false, true])
        XCTAssertEqual(stage.text("field.1.value"), "hunter3", "pending reveal should execute after verification")
        XCTAssertNotEqual(stage.text("field.2.value"), "••• •••")
        stage.click("history.0.reveal")
        XCTAssertEqual(stage.text("history.0.value"), "correct horse battery staple")
        stage.click("history.0.copy")
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "correct horse battery staple")
        XCTAssertNotNil(stage.pasteboard.string(forType: .concealed))
        stage.render(as: "item-history")

        // Selecting another item and returning re-locks reprompt; canceling blocks actions.
        stage.selectItem(named: "Visa")
        stage.selectItem(named: "GitHub")
        XCTAssertEqual(core.snapshot.detail?.needsPassword, true)
        asked = []
        stage.click("detail.edit")
        XCTAssertEqual(asked, [false])
        XCTAssertNil(core.snapshot.editing, "canceling reprompt should block editing")
        stage.click("field.1.copy")
        XCTAssertEqual(asked, [false, false])
        XCTAssertNotEqual(stage.pasteboard.string(forType: .string), "hunter3")
        // Non-secret fields (like username) copy without triggering reprompt.
        stage.click("field.0.copy")
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "octocat")
        XCTAssertEqual(asked, [false, false])

        // Downloading an attachment on a reprompt item verifies the master password before
        // opening the Save panel.
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("nw-kept-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("recovery codes.txt")
        try Data("one two three".utf8).write(to: file)
        view.chooseFileToAttach = { _, reply in reply(file) }
        stage.click("detail.attach")
        done("attachment uploaded")
        let saved = folder.appendingPathComponent("saved.txt")
        var placesAskedFor = 0
        view.chooseDestination = { _, _, reply in
            placesAskedFor += 1
            reply(saved)
        }
        stage.click("attachment.0.save")
        XCTAssertEqual(asked, [false, false, false])
        XCTAssertEqual(placesAskedFor, 0)
        XCTAssertNil(core.snapshot.problem, "reprompt cancel should not report an error")
        // After verifying the master password, the Save panel opens and downloads the file.
        answers = [password]
        stage.click("attachment.0.save")
        wait(for: core, toShow: "attachment downloaded", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail?.needsPassword == false
                && FileManager.default.fileExists(atPath: saved.path)
        }
        XCTAssertEqual(asked, [false, false, false, false])
        XCTAssertEqual(placesAskedFor, 1)
        XCTAssertEqual(try Data(contentsOf: saved), Data("one two three".utf8))
        XCTAssertNil(core.snapshot.passwordAsk)

        // Removing an attachment also requires master password verification before the
        // confirmation alert.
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
        XCTAssertNil(core.snapshot.problem, "reprompt cancel should not report an error")
        // Direct core calls without satisfying reprompt must be rejected.
        core.removeAttachment(0)
        XCTAssertNotNil(core.snapshot.problem)
        XCTAssertEqual(core.snapshot.detail?.attachments.count, 1)
        answers = [password]
        stage.click("attachment.0.remove")
        wait(for: core, toShow: "master password verified", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail?.needsPassword == false
        }
        settle()
        XCTAssertEqual(removalsAskedAbout, 1)
        XCTAssertEqual(core.snapshot.detail?.attachments.count, 1, "declining confirmation should keep attachment")

        // Moving to Trash requires reprompt via both the detail button and the menu command.
        stage.selectItem(named: "Visa")
        stage.selectItem(named: "GitHub")
        XCTAssertEqual(core.snapshot.detail?.needsPassword, true)
        asked = []
        answers = []
        stage.click("detail.trash")
        stage.delegate.moveToTrash(nil)
        XCTAssertEqual(asked, [false, false])
        XCTAssertNil(core.snapshot.problem, "reprompt cancel should not report an error")
        XCTAssertTrue(stage.namesListed().contains("GitHub"))
        // Direct core calls without satisfying reprompt must be rejected.
        core.trashSelected()
        XCTAssertNotNil(core.snapshot.problem)
        XCTAssertTrue(stage.namesListed().contains("GitHub"))
        // Once verified, the item moves to Trash.
        answers = [password]
        stage.click("detail.trash")
        wait(for: core, toShow: "item moved to trash", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail == nil
        }
        settle()
        XCTAssertEqual(asked, [false, false, false])
        XCTAssertNil(core.snapshot.problem)
        XCTAssertFalse(stage.namesListed().contains("GitHub"))

        // Permanently deleting from Trash verifies the master password before confirming.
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
        wait(for: core, toShow: "master password verified", timeout: 60) { snapshot in
            snapshot.activity == .idle && snapshot.detail?.needsPassword == false
        }
        settle()
        XCTAssertEqual(deletionsAskedAbout, 1)
        XCTAssertEqual(stage.namesListed(), ["GitHub"], "declining confirmation should keep item in Trash")
        // Restoring from Trash is non-destructive and does not require reprompt.
        asked = []
        stage.click("detail.restore")
        done("item restored from trash")
        XCTAssertEqual(asked, [])
        stage.choosePlace("All Items")
        XCTAssertTrue(stage.namesListed().contains("GitHub"))

        // MARK: Sends

        stage.delegate.newTextSend(nil)
        stage.type("Door code", into: "editor.name")
        stage.type("1234 then the green button", intoNotes: "editor.field.0")
        stage.type("open sesame", into: "editor.field.4")
        stage.click("editor.save")
        done("Send created")
        XCTAssertEqual(core.snapshot.scope, .sends)
        XCTAssertEqual(stage.namesListed(), ["Door code"])
        XCTAssertEqual(stage.text("detail.name"), "Door code")
        XCTAssertEqual(stage.text("detail.place"), "Text Send")
        XCTAssertEqual(stage.text("field.0.value"), "1234 then the green button")
        // Share link is masked by default and copied as a concealed clipboard secret.
        XCTAssertEqual(stage.text("field.1.value"), dots)
        XCTAssertTrue(stage.offers(#selector(AppDelegate.copySendLink(_:))))
        stage.click("detail.copyLink")
        let link = try XCTUnwrap(stage.pasteboard.string(forType: .string))
        XCTAssertTrue(link.hasPrefix(server + "/#/send/"), link)
        XCTAssertNotNil(stage.pasteboard.string(forType: .concealed))
        XCTAssertEqual(stage.text("field.1.value"), dots, "copying should not reveal the link")
        // Metadata fields (deletion date, access count, password status) are read-only.
        XCTAssertNil(stage.find("field.2.copy"))
        XCTAssertEqual(stage.find("field.2.caption", as: NSTextField.self)?.stringValue, "Deletion Date")
        XCTAssertEqual(stage.text("field.3.value"), "0 times")
        XCTAssertEqual(stage.text("field.4.value"), "Required")
        // Sends don't support Favorites or Trash, but support removing their password.
        XCTAssertFalse(stage.offers(#selector(AppDelegate.toggleFavorite(_:))))
        XCTAssertFalse(stage.offers(#selector(AppDelegate.moveToTrash(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.deleteItem(_:))))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.removeSendPassword(_:))))
        stage.render(as: "item-send")
        stage.delegate.removeSendPassword(nil)
        done("Send password removed")
        XCTAssertFalse(stage.offers(#selector(AppDelegate.removeSendPassword(_:))))

        // Edit the Send to shorten its deletion date and disable it.
        stage.click("detail.edit")
        XCTAssertEqual(stage.text("editor.title"), "Edit Text Send")
        let deletion = try XCTUnwrap(stage.find("editor.field.1", as: NSPopUpButton.self))
        XCTAssertEqual(deletion.titleOfSelectedItem, "Leave as It Is")
        stage.choose("1 hour", from: "editor.field.1")
        let disabled = try XCTUnwrap(core.draft()?.fields.firstIndex { $0.role == .sendDisabled })
        stage.click("editor.field.\(disabled)")
        stage.click("editor.save")
        done("Send updated")
        XCTAssertEqual(core.snapshot.detail?.fields.last?.role, .sendDisabled)

        // Permanently delete the Send.
        core.meaning { $0.deleteSelected() }
        done("Send deleted")
        XCTAssertEqual(stage.namesListed(), [])
        XCTAssertEqual(stage.text("vault.empty"), "Nothing Shared")
    }

    /// Reads displayed item names from the vault list table cells.
    private func namesShown(in table: NSTableView) -> [String] {
        settle()
        return (0..<table.numberOfRows).map { row in
            let cell = table.view(atColumn: 0, row: row, makeIfNecessary: true) as? NSTableCellView
            return cell?.textField?.stringValue ?? "?"
        }
    }
}
