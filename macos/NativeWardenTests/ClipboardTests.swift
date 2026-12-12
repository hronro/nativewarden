import AppKit
import XCTest

@testable import NativeWarden

/// Clipboard copying and automatic clearing of secrets.
@MainActor
final class ClipboardTests: XCTestCase {
    private var pasteboard: NSPasteboard!

    override func setUp() async throws {
        // Never touch the general pasteboard; that belongs to the user.
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
    }

    override func tearDown() async throws {
        pasteboard.releaseGlobally()
        pasteboard = nil
    }

    private func wait(_ seconds: TimeInterval) {
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
    }

    func testASecretIsTakenOffAgainAfterAWhile() {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: 0.3)
        clipboard.copy("hunter2", isSecret: true)
        XCTAssertEqual(pasteboard.string(forType: .string), "hunter2")
        XCTAssertTrue(pasteboard.types?.contains(.concealed) ?? false, "should be marked as concealed")
        wait(0.1)
        XCTAssertEqual(pasteboard.string(forType: .string), "hunter2", "should not clear before timeout")
        wait(0.5)
        XCTAssertNil(pasteboard.string(forType: .string))
        XCTAssertEqual(pasteboard.types ?? [], [])
    }

    func testWhatIsNotASecretStays() {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: 0.1)
        clipboard.copy("octocat", isSecret: false)
        XCTAssertFalse(pasteboard.types?.contains(.concealed) ?? false)
        wait(0.4)
        XCTAssertEqual(pasteboard.string(forType: .string), "octocat")

        // Copying non-secret text over a pending secret cancels the clear timer.
        clipboard.copy("hunter2", isSecret: true)
        clipboard.copy("octocat", isSecret: false)
        wait(0.4)
        XCTAssertEqual(pasteboard.string(forType: .string), "octocat")
    }

    func testWhatSomeoneElseCopiedSinceIsLeftAlone() {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: 0.2)
        clipboard.copy("hunter2", isSecret: true)
        // Another app overwrites the pasteboard.
        pasteboard.clearContents()
        pasteboard.setString("a shopping list", forType: .string)
        wait(0.5)
        XCTAssertEqual(pasteboard.string(forType: .string), "a shopping list")
    }

    func testEachSecretGetsItsWholeTime() {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: 0.4)
        clipboard.copy("first", isSecret: true)
        wait(0.25)
        clipboard.copy("second", isSecret: true)
        wait(0.25)
        // The first secret's timer has expired, but the second secret should remain.
        XCTAssertEqual(pasteboard.string(forType: .string), "second")
        wait(0.4)
        XCTAssertNil(pasteboard.string(forType: .string))
    }

    func testASecretDoesNotOutliveTheApp() {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: 60)
        clipboard.copy("hunter2", isSecret: true)
        // Mirrors what the app does on quit.
        clipboard.takeSecretOff()
        XCTAssertNil(pasteboard.string(forType: .string))

        // Calling it again when our secret is no longer on the pasteboard leaves it alone.
        pasteboard.setString("a shopping list", forType: .string)
        clipboard.takeSecretOff()
        XCTAssertEqual(pasteboard.string(forType: .string), "a shopping list")
        clipboard.copy("octocat", isSecret: false)
        clipboard.takeSecretOff()
        XCTAssertEqual(pasteboard.string(forType: .string), "octocat")
    }

    func testASettingOfNeverLeavesSecretsWhereTheyAre() {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: nil)
        clipboard.copy("hunter2", isSecret: true)
        XCTAssertTrue(pasteboard.types?.contains(.concealed) ?? false, "should still be marked as concealed")
        wait(0.3)
        clipboard.takeSecretOff()
        XCTAssertEqual(pasteboard.string(forType: .string), "hunter2")
    }

    func testHowLongASecretStaysIsTheCoresToSay() throws {
        // Default clipboard clear timeout is 90 seconds.
        XCTAssertEqual(try makeCore(in: self).clearsClipboardAfter, 90)
    }
}
