import AppKit
import XCTest

@testable import NativeWarden

/// The quick look into the vault, and what goes with it: the menu bar's menu, and the
/// settings that say whether the app is in the menu bar, which key brings the panel up, and
/// whether the app is opened at login.
///
/// The panel here is never on screen, there is no icon in the user's menu bar, no key is
/// taken from them, and nothing is added to what their Mac opens at login.
@MainActor
final class QuickAccessTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }
    private var quick: QuickAccessController!

    private func open() throws {
        stage = Stage(core: try makeUnlockedCore(in: self))
        quick = try XCTUnwrap(stage.delegate.quickAccess)
        quick.hidesWhenNotKey = false
    }

    override func tearDown() async throws {
        quick?.hide()
        quick = nil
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

    private func shown<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: quick.panel.contentView, as: type)
    }

    /// Types into the panel's field, as the keys would.
    private func type(_ text: String) throws {
        let field = try XCTUnwrap(shown("quick.search", as: NSTextField.self))
        field.stringValue = text
        quick.refresh()
    }

    /// Presses one of the keys that move through the answers or act on one.
    private func press(_ command: Selector) throws {
        let field = try XCTUnwrap(shown("quick.search", as: NSTextField.self))
        XCTAssertTrue(quick.control(field, textView: NSTextView(), doCommandBy: command))
    }

    func testAFewLettersFindALoginAndReturnCopiesItsPassword() throws {
        try open()
        // With nothing typed, what there is, by name.
        try type("")
        XCTAssertEqual(
            quick.rows.map(\.name),
            ["Attachment v0", "Attachment v1", "Attachment v2", "Keyed Login", "Keyless Login"])
        XCTAssertEqual(quick.selected?.name, "Attachment v0")
        XCTAssertNil(shown("quick.message"))
        stage.render(as: "main-behind-quick-access")
        render(quick.panel, as: "quick-access")

        // A few letters, whatever their case, and the answers are the ones that have them.
        try type("KEY")
        XCTAssertEqual(quick.rows.map(\.name), ["Keyed Login", "Keyless Login"])
        let keyed = try XCTUnwrap(quick.selected)
        XCTAssertEqual(keyed.subtitle, "keyed@example.com")
        XCTAssertTrue(keyed.hasUsername && keyed.hasPassword)
        XCTAssertFalse(keyed.hasCode)
        let hint = try XCTUnwrap(shown("quick.hint", as: NSTextField.self)).stringValue
        XCTAssertTrue(hint.contains("↩ Copy Password"), hint)
        XCTAssertTrue(hint.contains("⌘U Username"), hint)
        XCTAssertFalse(hint.contains("Code"), hint)
        // The main window is looking at what it was looking at.
        XCTAssertEqual(core.snapshot.search, "")
        XCTAssertNil(core.snapshot.detail)

        // Return copies the password, as a secret, and the panel is done.
        try press(#selector(NSResponder.insertNewline(_:)))
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "keyed-password")
        XCTAssertNotNil(stage.pasteboard.string(forType: .concealed))

        // The arrows move through the answers, and stop at the ends.
        try type("key")
        try press(#selector(NSResponder.moveDown(_:)))
        XCTAssertEqual(quick.selected?.name, "Keyless Login")
        try press(#selector(NSResponder.moveDown(_:)))
        XCTAssertEqual(quick.selected?.name, "Keyless Login")
        // The username, which is no secret, by the key the main window's menu has for it.
        XCTAssertTrue(quick.copy(.username))
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "keyless@example.com")
        XCTAssertNil(stage.pasteboard.string(forType: .concealed))
        // There is no code to copy, and saying so changes nothing.
        try type("key")
        XCTAssertFalse(quick.copy(.code))
        XCTAssertEqual(stage.pasteboard.string(forType: .string), "keyless@example.com")
        try press(#selector(NSResponder.moveUp(_:)))
        try press(#selector(NSResponder.moveUp(_:)))
        XCTAssertEqual(quick.selected?.name, "Keyed Login")

        // What matches nothing says so.
        try type("no such thing")
        XCTAssertTrue(quick.rows.isEmpty)
        XCTAssertEqual(shown("quick.message", as: NSTextField.self)?.stringValue,
            "Nothing in your vault matches.")
        XCTAssertNil(shown("quick.hint"))
    }

    func testAnAnswerIsOpenedInTheMainWindowWhereItIsFoundWhateverWasBeingLookedAt() throws {
        try open()
        // The main window is somewhere else: searching for something, with nothing chosen.
        core.setSearch("attachment")
        settle()
        XCTAssertEqual(stage.namesListed().count, 3)

        try type("keyless")
        let wanted = try XCTUnwrap(quick.selected)
        quick.openSelected()
        settle()
        XCTAssertEqual(core.snapshot.detail?.id, wanted.id)
        XCTAssertEqual(core.snapshot.search, "")
        XCTAssertEqual(stage.text("detail.name"), "Keyless Login")
    }

    func testALockedVaultHasNothingToLookAtAndOffersToBeUnlocked() throws {
        try open()
        var asked: [String?] = []
        quick.openMainWindow = { asked.append($0) }
        core.lock()
        settle()
        XCTAssertTrue(quick.rows.isEmpty)
        XCTAssertEqual(
            shown("quick.message", as: NSTextField.self)?.stringValue, "Your vault is locked.")
        XCTAssertEqual(shown("quick.open", as: NSButton.self)?.title, "Unlock…")
        XCTAssertEqual(shown("quick.search", as: NSTextField.self)?.isEnabled, false)
        XCTAssertNil(shown("quick.results"))
        render(quick.panel, as: "quick-access-locked")
        // Return, or the button, shows the main window, which is where it is unlocked.
        quick.doPrimary()
        try XCTUnwrap(shown("quick.open", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(asked.count, 2)
        XCTAssertTrue(asked.allSatisfy { $0 == nil })
        XCTAssertNil(stage.pasteboard.string(forType: .string))

        // Nobody logged in is said to be that.
        core.logOut()
        settle()
        XCTAssertEqual(
            shown("quick.message", as: NSTextField.self)?.stringValue, "Nobody is logged in.")
        XCTAssertEqual(shown("quick.open", as: NSButton.self)?.title, "Open NativeWarden")
    }

    func testTheMenuBarsMenuOffersWhatFitsTheStateOfTheVault() {
        func titles(_ screen: Screen) -> [String] {
            StatusItemController.menu(for: screen).items
                .filter { !$0.isHidden && !$0.isSeparatorItem }
                .map(\.title)
        }
        XCTAssertEqual(
            titles(.unlocked),
            ["Open NativeWarden", "Quick Access", "Lock Vault", "Settings…", "Quit NativeWarden"])
        // What is not open cannot be locked.
        XCTAssertEqual(
            titles(.locked), ["Open NativeWarden", "Quick Access", "Settings…", "Quit NativeWarden"])
        XCTAssertEqual(titles(.loggedOut), titles(.locked))
        // Every one of them does something.
        for item in StatusItemController.menu(for: .unlocked).items where !item.isSeparatorItem {
            XCTAssertNotNil(item.action, item.title)
        }
        XCTAssertEqual(QuickAccessKey.allCases.map(\.label), ["⌃⌥Space", "⇧⌘Space", "⌥⌘\\"])
        XCTAssertNil(QuickAccessKey(setting: 0))
        XCTAssertNil(QuickAccessKey(setting: 9))
    }

    func testWhetherTheAppIsInTheMenuBarAndOpenedAtLoginIsChosenInSettings() throws {
        try open()
        let login = FakeLoginItem()
        let settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard, loginItem: login)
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

        // In the menu bar unless told otherwise, with the first of the keys.
        let status = try XCTUnwrap(setting("settings.statusIcon", as: NSButton.self))
        XCTAssertEqual(status.title, "Show NativeWarden in the menu bar")
        XCTAssertEqual(status.state, .on)
        let key = try XCTUnwrap(setting("settings.quickAccessKey", as: NSPopUpButton.self))
        XCTAssertEqual(key.itemTitles, ["No Shortcut", "⌃⌥Space", "⇧⌘Space", "⌥⌘\\"])
        XCTAssertEqual(key.titleOfSelectedItem, "⌃⌥Space")
        status.performClick(nil)
        XCTAssertEqual(core.setting(.statusIcon).value, 0)
        key.selectItem(withTitle: "No Shortcut")
        key.sendAction(key.action, to: key.target)
        XCTAssertEqual(core.setting(.quickAccessKey).value, 0)
        key.selectItem(withTitle: "⌥⌘\\")
        key.sendAction(key.action, to: key.target)
        XCTAssertEqual(core.setting(.quickAccessKey).value, 3)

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
