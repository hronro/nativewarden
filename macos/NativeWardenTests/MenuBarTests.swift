import AppKit
import XCTest

@testable import NativeWarden

/// Where the app is found: in the Dock while it has a window, by its icon in the menu bar
/// when it has none, and what the settings have to say about that and about being opened at
/// login.
///
/// There is no icon in the user's menu bar here, the test runner's place in the Dock is left
/// alone, and nothing is added to what their Mac opens at login.
@MainActor
final class MenuBarTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }

    private func open() throws {
        stage = Stage(core: try makeUnlockedCore(in: self))
    }

    override func tearDown() async throws {
        stage?.close()
        stage = nil
    }

    private func find<View: NSView>(
        _ name: String, in root: NSView?, as type: View.Type = View.self
    ) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return root.flatMap(search)
    }

    func testTheAppIsInTheDockWhileItHasAWindowOrNoIconInTheMenuBar() {
        // With a window open it is in the Dock, whatever else.
        XCTAssertTrue(AppDelegate.belongsInDock(hasWindows: true, hasStatusIcon: true))
        XCTAssertTrue(AppDelegate.belongsInDock(hasWindows: true, hasStatusIcon: false))
        // With its last window closed it is found in the menu bar, and only there.
        XCTAssertFalse(AppDelegate.belongsInDock(hasWindows: false, hasStatusIcon: true))
        // Unless it has no icon there: then the Dock is the one place left to find it.
        XCTAssertTrue(AppDelegate.belongsInDock(hasWindows: false, hasStatusIcon: false))
    }

    func testTheMenuBarsMenuOffersWhatFitsTheStateOfTheVault() throws {
        func titles(offeringToLock canLock: Bool) -> [String] {
            StatusItemController.menu(offeringToLock: canLock).items
                .filter { !$0.isHidden && !$0.isSeparatorItem }
                .map(\.title)
        }
        XCTAssertEqual(
            titles(offeringToLock: true),
            ["Open NativeWarden", "Lock Vault", "Settings…", "Quit NativeWarden"])
        // What is not open cannot be locked, which the core says.
        XCTAssertEqual(
            titles(offeringToLock: false), ["Open NativeWarden", "Settings…", "Quit NativeWarden"])

        // The first brings the window back, as a plain click on the icon does, and the last
        // ends the app for good: not the window, which is all that closing it ends.
        let items = StatusItemController.menu(offeringToLock: true).items.filter {
            !$0.isSeparatorItem
        }
        XCTAssertEqual(items.first?.action, #selector(AppDelegate.showMainWindow(_:)))
        XCTAssertEqual(items.last?.action, #selector(NSApplication.terminate(_:)))
        for item in items {
            XCTAssertNotNil(item.action, item.title)
        }
        // The app's own menu ends it as well, while a window is open to have a menu for.
        let appMenu = try XCTUnwrap(MainMenu.make().items.first?.submenu)
        let quit = try XCTUnwrap(appMenu.items.last)
        XCTAssertEqual(quit.title, "Quit NativeWarden")
        XCTAssertEqual(quit.action, #selector(NSApplication.terminate(_:)))
        // Closing the last window is not quitting.
        XCTAssertFalse(
            AppDelegate().applicationShouldTerminateAfterLastWindowClosed(NSApplication.shared))
    }

    func testWhetherTheAppIsInTheMenuBarAndOpenedAtLoginIsChosenInSettings() throws {
        try open()
        let login = FakeLoginItem()
        let settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard, loginItem: login, autoFill: FakeAutoFill(), typing: FakeTyping())
        defer { settings.window?.close() }
        func setting<View: NSView>(_ name: String, as type: View.Type) -> View? {
            find(name, in: settings.window?.contentView, as: type)
        }

        // The pages, as the window's toolbar has them. One shows at a time.
        XCTAssertEqual(settings.pane, .general)
        XCTAssertEqual(
            settings.window?.toolbar?.items.map(\.label), ["General", "Security", "SSH Agent"])
        XCTAssertNotNil(setting("settings.statusIcon", as: NSButton.self))
        XCTAssertNil(setting("settings.lockTimeout", as: NSPopUpButton.self))
        XCTAssertNil(setting("settings.sshAgent", as: NSButton.self))
        if let window = settings.window {
            render(window, as: "settings-general")
        }
        settings.show(.security)
        XCTAssertNil(setting("settings.statusIcon", as: NSButton.self))
        XCTAssertNotNil(setting("settings.lockTimeout", as: NSPopUpButton.self))
        XCTAssertNotNil(setting("settings.unlock.fingerprint", as: NSButton.self))
        if let window = settings.window {
            render(window, as: "settings-security")
        }
        settings.show(.ssh)
        XCTAssertNotNil(setting("settings.sshAgent", as: NSButton.self))
        XCTAssertNil(setting("settings.lockTimeout", as: NSPopUpButton.self))
        settings.show(.general)

        // In the menu bar unless told otherwise, and what that means is said under it.
        let status = try XCTUnwrap(setting("settings.statusIcon", as: NSButton.self))
        XCTAssertEqual(status.title, "Show NativeWarden in the menu bar")
        XCTAssertEqual(status.state, .on)
        XCTAssertEqual(core.setting(.statusIcon).value, 1)
        status.performClick(nil)
        XCTAssertEqual(core.setting(.statusIcon).value, 0)
        status.performClick(nil)
        XCTAssertEqual(core.setting(.statusIcon).value, 1)

        // Opening at login is the system's to keep, so it is the system that is asked and
        // told, and the box says what the system says.
        let box = try XCTUnwrap(setting("settings.openAtLogin", as: NSButton.self))
        XCTAssertEqual(box.state, .off)
        XCTAssertTrue(box.isEnabled)
        box.performClick(nil)
        XCTAssertEqual(login.changes, [true])
        XCTAssertEqual(box.state, .on)
        // Refused by the system, it is not on, and why is said.
        login.isEnabled = false
        settings.refreshLoginItem()
        login.nextFailure = NSError(
            domain: "test", code: 1,
            userInfo: [NSLocalizedDescriptionKey: "The system would not have it."])
        box.performClick(nil)
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(
            setting("settings.openAtLogin.note", as: NSTextField.self)?.stringValue,
            "The system would not have it.")
        // Something the user has to do elsewhere is said as well.
        login.isEnabled = true
        login.note = "Allow it in System Settings, under General and Login Items."
        settings.refreshLoginItem()
        XCTAssertEqual(box.state, .on)
        XCTAssertEqual(
            setting("settings.openAtLogin.note", as: NSTextField.self)?.stringValue, login.note)
        // Where the system cannot do it at all, the box is not to be clicked.
        login.unavailability = "Opening at login needs macOS 13 or later."
        settings.refreshLoginItem()
        XCTAssertFalse(box.isEnabled)
        XCTAssertEqual(
            setting("settings.openAtLogin.note", as: NSTextField.self)?.stringValue,
            "Opening at login needs macOS 13 or later.")
    }
}
