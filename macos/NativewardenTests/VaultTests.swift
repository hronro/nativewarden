import AppKit
import XCTest

@testable import Nativewarden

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
        XCTAssertEqual(stage.window.subtitle, email)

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
        XCTAssertNotNil(shownCode.wholeMatch(of: /\d{3} \d{3}/), shownCode)
        let countdown = try XCTUnwrap(stage.text("field.2.countdown"))
        XCTAssertNotNil(countdown.wholeMatch(of: /\d{1,2} s/), countdown)
        XCTAssertNil(stage.find("field.2.reveal"), "there is nothing to reveal about a code")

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
        XCTAssertNotNil(copiedCode.wholeMatch(of: /\d{6}/), copiedCode)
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
        XCTAssertEqual(stage.window.toolbar?.isVisible, false)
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

        core.logOut()
        XCTAssertEqual(core.snapshot.screen, .loggedOut)
        XCTAssertEqual(stage.text("login.server"), Core.defaultServer)
        XCTAssertEqual(stage.text("login.email"), "", "nothing of the account is left behind")
        XCTAssertNil(stage.find("login.problem"))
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
