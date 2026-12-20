import AppKit
import XCTest

@testable import NativeWarden

/// Tests for the unlock panel shown over the app in front when the browser extension's Open
/// button asks for NativeWarden while the vault is locked. Auto-Type's use of the same panel is
/// tested in `TypingTests`.
///
/// The browser's request goes through the bundled `nw`, as the extension sends it. Touch ID is
/// faked by `FakeDeviceUnlocker`, and the panel is never put on screen.
@MainActor
final class UnlockPanelTests: XCTestCase {
    private var core: Core!
    private var directory: URL!
    private var device: FakeDeviceUnlocker!
    private var panel: UnlockPanelController!
    /// How many times the panel was brought to where the person is.
    private var presented = 0

    private func open() throws {
        var place: URL?
        core = try makeUnlockedCore(in: self, hostsAgent: true, told: { place = $0 })
        directory = try XCTUnwrap(place)
        device = FakeDeviceUnlocker()
        panel = UnlockPanelController(core: core, deviceUnlocker: device)
        presented = 0
        panel.present = { [weak self] _ in self?.presented += 1 }
    }

    override func tearDown() async throws {
        panel?.window.close()
        panel = nil
        device = nil
        core = nil
    }

    private func lock() {
        core.lock()
        wait(for: core, toShow: "vault locked") { $0.screen == .locked }
    }

    private func shown<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: panel.window, as: type)
    }

    /// Clicks the extension's Open button, as far as NativeWarden is concerned.
    private func clickOpen() throws -> [String: Any] {
        try askAsBrowser(["ask": "open"], in: directory)
    }

    private func type(_ password: String) throws {
        let field = try XCTUnwrap(shown("unlockPanel.password", as: NSSecureTextField.self))
        field.stringValue = password
        try XCTUnwrap(shown("unlockPanel.submit", as: NSButton.self)).performClick(nil)
    }

    func testTheBrowsersOpenButtonUnlocksInAPanelOverTheBrowser() throws {
        try open()
        XCTAssertFalse(panel.isShown)
        lock()

        // The app takes the request itself, so `nw` opens nothing.
        let answer = try clickOpen()
        XCTAssertEqual(answer["state"] as? String, "locked")
        XCTAssertEqual(answer["opened"] as? Bool, true)
        waitUntil("the panel is shown") { self.panel.isShown }
        XCTAssertEqual(presented, 1)
        XCTAssertTrue(panel.window.canBecomeKey, "the panel takes the keyboard")
        XCTAssertTrue(panel.window.styleMask.contains(.nonactivatingPanel))
        XCTAssertTrue(panel.window.collectionBehavior.contains(.fullScreenAuxiliary))
        XCTAssertTrue(panel.window.collectionBehavior.contains(.moveToActiveSpace))
        XCTAssertEqual(
            shown("unlockPanel.note", as: NSTextField.self)?.stringValue,
            "Unlock the vault to fill logins in your browser.")
        XCTAssertEqual(
            shown("unlockPanel.account", as: NSTextField.self)?.stringValue,
            core.snapshot.account?.email)
        XCTAssertNil(shown("unlockPanel.device", as: NSButton.self), "no Touch ID unless set up")
        render(panel.window, as: "browser-unlock")

        // Clicking Open again, perhaps from another Space, brings the panel there.
        _ = try clickOpen()
        waitUntil("the panel is brought forward again") { self.presented == 2 }
        XCTAssertTrue(panel.isShown)

        // A wrong password is said in the panel, which stays.
        try type("not the master password")
        wait(for: core, toShow: "wrong password") {
            $0.problem?.kind == .wrongPassword && $0.activity == .idle
        }
        XCTAssertTrue(panel.isShown)
        XCTAssertEqual(
            shown("unlockPanel.problem", as: NSTextField.self)?.stringValue,
            "Incorrect master password.")

        // The right one unlocks the vault, and the panel goes away.
        try type(try Vector(named: Vector.classic).password)
        wait(for: core, toShow: "vault unlocked") { $0.screen == .unlocked && $0.activity == .idle }
        XCTAssertFalse(panel.isShown)
        XCTAssertNil(core.snapshot.browserUnlock)
        XCTAssertEqual(presented, 2)

        // With nothing to unlock, the app is opened as before rather than the panel.
        XCTAssertFalse(core.unlockForBrowser())
        XCTAssertFalse(panel.isShown)
        // Locking again does not bring back the request that was answered.
        lock()
        XCTAssertFalse(panel.isShown)
    }

    func testClosingThePanelLeavesTheVaultLocked() throws {
        try open()
        lock()

        // As when `nw` launched the app to answer the Open button.
        XCTAssertTrue(core.unlockForBrowser())
        XCTAssertTrue(panel.isShown)
        let password = try XCTUnwrap(shown("unlockPanel.password", as: NSSecureTextField.self))
        password.stringValue = "half a pass"
        // Escape from any control closes it.
        panel.window.cancelOperation(nil)
        XCTAssertFalse(panel.isShown)
        XCTAssertNil(core.snapshot.browserUnlock)
        XCTAssertEqual(core.snapshot.screen, .locked)

        // So does Cancel, and what was typed is not kept.
        _ = try clickOpen()
        waitUntil("the panel is shown") { self.panel.isShown }
        XCTAssertEqual(password.stringValue, "")
        try XCTUnwrap(shown("unlockPanel.cancel", as: NSButton.self)).performClick(nil)
        XCTAssertFalse(panel.isShown)
        XCTAssertEqual(core.snapshot.screen, .locked)
    }

    func testTouchIDIsOfferedButNeverAskedForOnItsOwn() throws {
        try open()
        let password = try Vector(named: Vector.classic).password
        let (secret, handle) = try device.enroll(for: [.fingerprint])
        core.enableDeviceUnlock(secret: secret, handle: handle, password: password)
        wait(for: core, toShow: "Touch ID turned on") { $0.deviceUnlock && $0.activity == .idle }
        lock()

        _ = try clickOpen()
        waitUntil("the panel is shown") { self.panel.isShown }
        settle(0.2)
        XCTAssertEqual(device.reasons, [], "Touch ID is not asked for until the button is clicked")
        let button = try XCTUnwrap(shown("unlockPanel.device", as: NSButton.self))
        XCTAssertEqual(button.title, "Touch ID")

        // Canceling the system's sheet leaves the panel up.
        device.nextFailure = .cancelled
        button.performClick(nil)
        waitUntil("Touch ID answered") { !self.panel.isAskingDevice }
        XCTAssertTrue(panel.isShown)
        XCTAssertNil(shown("unlockPanel.deviceProblem", as: NSTextField.self))

        // A failure is said under the password.
        device.nextFailure = .failed("Touch ID is not available right now.")
        button.performClick(nil)
        waitUntil("Touch ID answered") { !self.panel.isAskingDevice }
        XCTAssertEqual(
            shown("unlockPanel.deviceProblem", as: NSTextField.self)?.stringValue,
            "Touch ID is not available right now.")

        button.performClick(nil)
        wait(for: core, toShow: "vault unlocked with Touch ID") { $0.screen == .unlocked }
        XCTAssertFalse(panel.isShown)
        XCTAssertEqual(
            device.reasons, Array(repeating: "unlock your vault to fill a login", count: 3))
    }
}
