import AppKit
import XCTest

@testable import NativeWarden

/// What is copied, and what does not stay.
@MainActor
final class ClipboardTests: XCTestCase {
    private var pasteboard: NSPasteboard!

    override func setUp() async throws {
        // Never the general pasteboard: that one is the user's.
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
        XCTAssertTrue(pasteboard.types?.contains(.concealed) ?? false, "marked as a secret")
        wait(0.1)
        XCTAssertEqual(pasteboard.string(forType: .string), "hunter2", "not before its time")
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

        // And copying it over a secret that was waiting calls that off.
        clipboard.copy("hunter2", isSecret: true)
        clipboard.copy("octocat", isSecret: false)
        wait(0.4)
        XCTAssertEqual(pasteboard.string(forType: .string), "octocat")
    }

    func testWhatSomeoneElseCopiedSinceIsLeftAlone() {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: 0.2)
        clipboard.copy("hunter2", isSecret: true)
        // Another app puts something there.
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
        // The first one's time is up, and it is not the first that is there.
        XCTAssertEqual(pasteboard.string(forType: .string), "second")
        wait(0.4)
        XCTAssertNil(pasteboard.string(forType: .string))
    }

    func testASecretDoesNotOutliveTheApp() {
        let clipboard = Clipboard(pasteboard: pasteboard, clearsAfter: 60)
        clipboard.copy("hunter2", isSecret: true)
        // What the app does as it quits.
        clipboard.takeSecretOff()
        XCTAssertNil(pasteboard.string(forType: .string))

        // Asked again, with nothing of its own there, it removes nothing.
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
        XCTAssertTrue(pasteboard.types?.contains(.concealed) ?? false, "still marked as one")
        wait(0.3)
        clipboard.takeSecretOff()
        XCTAssertEqual(pasteboard.string(forType: .string), "hunter2")
    }

    func testHowLongASecretStaysIsTheCoresToSay() throws {
        // The setting as it comes: a minute and a half.
        XCTAssertEqual(try makeCore(in: self).clearsClipboardAfter, 90)
    }
}
