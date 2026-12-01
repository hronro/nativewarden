import AppKit
import Carbon.HIToolbox
import XCTest

@testable import NativeWarden

/// Typing a login into another app: the shortcut, the window that asks which login, the
/// panel the login is typed from one thing at a time, and the settings for it.
///
/// The system's side is stood in for throughout: no shortcut is listened for, the user is
/// asked for no permission, nothing is typed anywhere, and no window is put on the screen.
/// What these tests show is that the app does what the core says, with the right app, at
/// the right moment. That the system's own shortcut, its Accessibility interface and the
/// keys it is handed do what is expected of them is not something a test can see.
@MainActor
final class TypingTests: XCTestCase {
    private var core: Core!
    private var system: FakeTyping!
    private var controller: TypingController!
    /// How often the app's own window was asked to come forward at its lock screen.
    private var lockScreensShown = 0

    private let terminal = TypingFront(
        app: 4242, name: "Terminal",
        program: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
        windowTitle: "ssh example")
    private let other = TypingFront(app: 77, name: "Notes", program: nil, windowTitle: nil)

    /// A core whose vault is open and holds the logins that are kept for tests of filling
    /// them in, set to type logins, with the terminal in front.
    private func open() throws {
        core = try makeUnlockedCore(in: self, withFillLogins: true)
        system = FakeTyping()
        lockScreensShown = 0
        controller = TypingController(core: core, system: system) { [weak self] in
            self?.lockScreensShown += 1
        }
        core.set(.autotype, to: 1)
        system.bring(terminal)
    }

    override func tearDown() async throws {
        controller?.chooser.window.close()
        controller?.panel.window.close()
        controller = nil
        system = nil
        core = nil
    }

    private func find<View: NSView>(_ name: String, in window: NSWindow, as type: View.Type) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            for subview in view.subviews {
                if let match = search(subview) { return match }
            }
            return nil
        }
        return window.contentView.flatMap(search)
    }

    private func asked<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: controller.chooser.window, as: type)
    }

    private func listed<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: controller.panel.window, as: type)
    }

    private var stage: Typing.Stage? { core.snapshot.typing?.stage }

    /// Looks for a login in the window that asks, as typing into its field does.
    private func look(for text: String) throws {
        let field = try XCTUnwrap(asked("typing.search", as: NSSearchField.self))
        field.stringValue = text
        _ = field.sendAction(field.action, to: field.target)
    }

    /// Presses the shortcut, looks for a login by what is typed, and chooses the first.
    private func choose(lookingFor text: String) throws {
        system.press()
        XCTAssertEqual(stage, .choose)
        try look(for: text)
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
    }

    // MARK: The shortcut

    func testTheShortcutIsListenedForWhileTheSettingsSaySoAndIsTheOneTheyHave() throws {
        core = try makeUnlockedCore(in: self, withFillLogins: true)
        system = FakeTyping()
        controller = TypingController(core: core, system: system) {}
        let usual = TypingShortcut(control: true, option: true, key: "B")

        // Logins are not typed unless that is turned on: no shortcut is listened for,
        // and pressing it comes to nothing.
        XCTAssertEqual(system.shortcuts.last, .some(nil))
        XCTAssertNil(controller.listens)
        system.bring(terminal)
        system.press()
        XCTAssertNil(core.snapshot.typing)

        // Turned on, it is the shortcut the core has, which is the usual one at first.
        core.set(.autotype, to: 1)
        XCTAssertEqual(core.typingShortcut, usual)
        XCTAssertEqual(system.shortcuts.last, .some(usual))
        XCTAssertEqual(controller.listens, true)
        // A setting that has nothing to do with it does not have the system asked again.
        let asked = system.shortcuts.count
        core.set(.websiteIcons, to: 0)
        XCTAssertEqual(system.shortcuts.count, asked)

        // Another one is listened for in its place as soon as it is chosen.
        let chosen = TypingShortcut(shift: true, command: true, key: "7")
        core.setTypingShortcut(chosen)
        XCTAssertEqual(core.typingShortcut, chosen)
        XCTAssertEqual(system.shortcuts.last, .some(chosen))
        // Keys that make no shortcut are refused by the core, and nothing changes.
        core.setTypingShortcut(TypingShortcut(key: "K"))
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertEqual(core.typingShortcut, chosen)

        // The system gives a shortcut to one app at a time, and says when it will not.
        system.givesShortcut = false
        core.setTypingShortcut(usual)
        XCTAssertEqual(controller.listens, false)
        system.givesShortcut = true
        controller.listen()
        XCTAssertEqual(controller.listens, true)

        // Turned off again, nothing is listened for.
        core.set(.autotype, to: 0)
        XCTAssertEqual(system.shortcuts.last, .some(nil))
        XCTAssertNil(controller.listens)
    }

    func testAShortcutIsItsKeyAndTheKeysHeldWithItAsTheCoreAndTheSystemCountThem() {
        let usual = TypingShortcut(control: true, option: true, key: "B")
        // The core's number: the key in the lowest eight bits, a bit for each key held.
        XCTAssertEqual(usual.number, 0x100 | 0x200 | UInt32(UInt8(ascii: "B")))
        XCTAssertEqual(TypingShortcut(number: usual.number), usual)
        let all = TypingShortcut(control: true, option: true, shift: true, command: true, key: "9")
        XCTAssertEqual(all.number, 0xF00 | UInt32(UInt8(ascii: "9")))
        XCTAssertEqual(TypingShortcut(number: all.number), all)

        // The system's numbers: where the key is on a keyboard, and the keys held.
        XCTAssertEqual(usual.keyCode, kVK_ANSI_B)
        XCTAssertEqual(usual.carbonModifiers, controlKey | optionKey)
        XCTAssertEqual(all.keyCode, kVK_ANSI_9)
        XCTAssertEqual(all.carbonModifiers, controlKey | optionKey | shiftKey | cmdKey)
        XCTAssertEqual(TypingShortcut(key: "A").keyCode, kVK_ANSI_A)
        XCTAssertEqual(TypingShortcut(key: "Z").keyCode, kVK_ANSI_Z)
        XCTAssertEqual(TypingShortcut(key: "0").keyCode, kVK_ANSI_0)
        XCTAssertNil(TypingShortcut(key: "-").keyCode)
        // Every letter and digit has a key, and no two share one.
        XCTAssertEqual(TypingShortcut.keyCodes.count, 36)
        XCTAssertEqual(Set(TypingShortcut.keyCodes.values).count, 36)

        // From a key that was pressed, and back.
        XCTAssertEqual(
            TypingShortcut(keyCode: kVK_ANSI_K, flags: [.control, .shift]),
            TypingShortcut(control: true, shift: true, key: "K"))
        XCTAssertNil(TypingShortcut(keyCode: kVK_Return, flags: [.command]))

        // As a menu writes it.
        XCTAssertEqual(usual.written, "⌃⌥B")
        XCTAssertEqual(all.written, "⌃⌥⇧⌘9")
    }

    func testTheTitleTheCoreIsToldIsTheWindowsWithTheAppsNameAfterIt() {
        XCTAssertEqual(TypingFront.title(window: "Inbox", app: "Mail"), "Inbox - Mail")
        // A window without a title is known by its app.
        XCTAssertEqual(TypingFront.title(window: nil, app: "Mail"), "Mail")
        XCTAssertEqual(TypingFront.title(window: "", app: "Mail"), "Mail")
        XCTAssertEqual(TypingFront.title(window: "  \n", app: "Mail"), "Mail")
        XCTAssertEqual(terminal.title, "ssh example - Terminal")
        XCTAssertEqual(other.title, "Notes")
    }

    /// The panel comes up next to the window that is typed into, as far as the system
    /// said where that is: to its right, or to its left, level with its top, on the
    /// screen it is on, and in the corner of the screen where there is room on neither
    /// side or nothing was said.
    func testThePanelIsPutNextToTheWindowThatIsTypedInto() {
        // A screen of 1440 by 900 with its menu bar, and a larger one to its right.
        let first = (
            frame: CGRect(x: 0, y: 0, width: 1440, height: 900),
            visible: CGRect(x: 0, y: 0, width: 1440, height: 875)
        )
        let second = (
            frame: CGRect(x: 1440, y: 0, width: 1920, height: 1080),
            visible: CGRect(x: 1440, y: 0, width: 1920, height: 1055)
        )
        let panel = CGSize(width: 300, height: 200)
        // Where a window is said to be is measured from the top of the main screen
        // downwards. Where a window is put is measured from its bottom upwards.
        let corner = { (window: CGRect?) in
            TypingPanelController.corner(
                for: panel, beside: window, screens: [first, second], main: first)
        }
        // To the right of the window, level with its top.
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 100, width: 600, height: 400)), CGPoint(x: 710, y: 800))
        // No room to the right: to the left.
        XCTAssertEqual(
            corner(CGRect(x: 1000, y: 100, width: 420, height: 400)), CGPoint(x: 690, y: 800))
        // No room on either side: in the corner of the screen, clear of the menu bar.
        XCTAssertEqual(
            corner(CGRect(x: 20, y: 60, width: 1400, height: 700)), CGPoint(x: 1116, y: 851))
        // A window whose top is under the menu bar: the panel is wholly on the screen.
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 0, width: 600, height: 400)), CGPoint(x: 710, y: 875))
        // And one near the bottom: the panel does not hang off it.
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 800, width: 600, height: 90)), CGPoint(x: 710, y: 200))
        // A window on the other screen has the panel beside it there.
        XCTAssertEqual(
            corner(CGRect(x: 1600, y: 50, width: 800, height: 600)), CGPoint(x: 2410, y: 850))
        // Where the system did not say where the window is: the corner of the screen
        // the user is on.
        XCTAssertEqual(corner(nil), CGPoint(x: 1116, y: 851))
        XCTAssertEqual(
            TypingPanelController.corner(
                for: panel, beside: nil, screens: [first, second], main: second),
            CGPoint(x: 3036, y: 1031))
        // And nowhere at all without a screen.
        XCTAssertNil(
            TypingPanelController.corner(
                for: panel, beside: CGRect(x: 0, y: 0, width: 10, height: 10), screens: [],
                main: nil))
    }

    // MARK: Choosing a login, and typing it

    func testAWindowThereIsNoLoginForAsksWhichAndThatLoginIsTypedOneThingAtATime() throws {
        try open()

        // The shortcut is pressed in the terminal. The core is told its window's title
        // with the app's name after it, and has the app ask which login is meant.
        system.press()
        let typing = try XCTUnwrap(core.snapshot.typing)
        XCTAssertEqual(typing.stage, .choose)
        XCTAssertEqual(typing.window, "ssh example - Terminal")
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(
            asked("typing.into", as: NSTextField.self)?.stringValue,
            "Into “ssh example - Terminal”")
        XCTAssertNil(asked("typing.caution", as: NSTextField.self))
        XCTAssertEqual(
            asked("typing.empty", as: NSTextField.self)?.stringValue,
            "No login is set up for this window. Search for the one to type.")
        XCTAssertEqual(asked("typing.choose", as: NSButton.self)?.isEnabled, false)
        XCTAssertNil(asked("typing.password", as: NSSecureTextField.self))
        render(controller.chooser.window, as: "typing-none")

        // Looked for, a login is found anywhere in the vault.
        try look(for: "no such login anywhere")
        XCTAssertEqual(asked("typing.empty", as: NSTextField.self)?.stringValue, "No login found.")
        try look(for: "example")
        let table = try XCTUnwrap(asked("typing.logins", as: NSTableView.self))
        let found = try XCTUnwrap(core.snapshot.typing?.logins.map(\.name))
        XCTAssertTrue(found.contains("Example") && found.contains("Example Admin"), "\(found)")
        XCTAssertFalse(found.contains("Old Example"), "nothing is found in the trash")
        XCTAssertEqual(table.numberOfRows, found.count)
        XCTAssertEqual(table.selectedRow, 0)
        XCTAssertNil(asked("typing.empty", as: NSTextField.self))
        render(controller.chooser.window, as: "typing-choose")

        // The arrows go through the list from the field that looks for it, and stop at
        // its ends.
        let search = try XCTUnwrap(asked("typing.search", as: NSSearchField.self))
        let down = #selector(NSResponder.moveDown(_:))
        let up = #selector(NSResponder.moveUp(_:))
        XCTAssertTrue(controller.chooser.control(search, textView: NSTextView(), doCommandBy: down))
        XCTAssertEqual(table.selectedRow, 1)
        XCTAssertTrue(controller.chooser.control(search, textView: NSTextView(), doCommandBy: up))
        XCTAssertTrue(controller.chooser.control(search, textView: NSTextView(), doCommandBy: up))
        XCTAssertEqual(table.selectedRow, 0)
        // What is chosen is the one that is selected: here the one login that is left.
        try look(for: "example admin")
        XCTAssertEqual(core.snapshot.typing?.logins.map(\.name), ["Example Admin"])
        XCTAssertEqual(table.numberOfRows, 1)
        // The app itself is in front while it asks.
        system.bring(nil)
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)

        // The login is there to be typed: the window that asked is gone, the panel lists
        // what the login has, and the terminal is put back in front.
        XCTAssertEqual(stage, .fields)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertEqual(system.broughtForward, [terminal.app])
        XCTAssertEqual(
            listed("typing.panel.login", as: NSTextField.self)?.stringValue, "Example Admin")
        XCTAssertEqual(
            listed("typing.panel.into", as: NSTextField.self)?.stringValue,
            "Typing into “Terminal”")
        XCTAssertEqual(listed("typing.field.0.label", as: NSTextField.self)?.stringValue, "Username")
        XCTAssertEqual(listed("typing.field.0.value", as: NSTextField.self)?.stringValue, "admin")
        XCTAssertEqual(listed("typing.field.1.label", as: NSTextField.self)?.stringValue, "Password")
        // Nothing of the password is drawn, its length included.
        XCTAssertEqual(
            listed("typing.field.1.value", as: NSTextField.self)?.stringValue, "••••••••")
        XCTAssertNil(listed("typing.field.2.type", as: NSButton.self))
        // The panel never takes the keyboard, nor the front.
        XCTAssertFalse(controller.panel.window.canBecomeKey)
        XCTAssertFalse(controller.panel.window.canBecomeMain)
        XCTAssertTrue(controller.panel.window.styleMask.contains(.nonactivatingPanel))
        XCTAssertTrue(controller.panel.window.isFloatingPanel)

        // Nothing is typed while the terminal is not the app in front: what is typed
        // goes to whatever is.
        let username = try XCTUnwrap(listed("typing.field.0.type", as: NSButton.self))
        let password = try XCTUnwrap(listed("typing.field.1.type", as: NSButton.self))
        XCTAssertFalse(username.isEnabled)
        XCTAssertEqual(
            listed("typing.panel.note", as: NSTextField.self)?.stringValue,
            "Click into “Terminal”, where the text is to go, to type here.")
        controller.panel.onType(1)
        XCTAssertEqual(system.typed, [])
        render(controller.panel.window, as: "typing-panel-waiting")

        // With the terminal in front, each button types its one thing, as often as it is
        // pressed, in whichever order.
        system.bring(terminal)
        XCTAssertTrue(username.isEnabled)
        XCTAssertEqual(
            listed("typing.panel.note", as: NSTextField.self)?.stringValue,
            "Put the cursor where each one goes, then click Type.")
        render(controller.panel.window, as: "typing-panel")
        password.performClick(nil)
        XCTAssertEqual(system.typed, ["admin-password"])
        username.performClick(nil)
        username.performClick(nil)
        XCTAssertEqual(system.typed, ["admin-password", "admin", "admin"])
        XCTAssertEqual(stage, .fields)

        // Another app comes in front: the buttons are greyed, and one that is pressed
        // all the same types nothing.
        system.bring(other)
        XCTAssertFalse(password.isEnabled)
        controller.panel.onType(1)
        XCTAssertEqual(system.typed.count, 3)

        // Done: the request is over, and the panel is gone.
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
        controller.panel.onType(0)
        XCTAssertEqual(system.typed.count, 3)
    }

    func testALoginsVerificationCodeIsTypedAsTheOneForTheMoment() throws {
        try open()
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(stage, .fields)
        XCTAssertEqual(core.snapshot.typing?.fields.map(\.kind), [.username, .password, .code])
        XCTAssertEqual(
            listed("typing.field.2.label", as: NSTextField.self)?.stringValue, "Verification Code")
        XCTAssertEqual(
            listed("typing.field.2.value", as: NSTextField.self)?.stringValue, "••••••••")
        try XCTUnwrap(listed("typing.field.2.type", as: NSButton.self)).performClick(nil)
        let code = try XCTUnwrap(system.typed.last)
        XCTAssertTrue(matches(code, "[0-9]{6}"), code)
        // It is the code the app shows for the login at this moment.
        XCTAssertEqual(code, core.authenticatorCode(itemID: FillLogins.example)?.code)
    }

    func testALoginWithNoUsernameHasOnlyItsPasswordToType() throws {
        try open()
        try choose(lookingFor: "router")
        XCTAssertEqual(core.snapshot.typing?.fields.map(\.kind), [.password])
        XCTAssertEqual(listed("typing.field.0.label", as: NSTextField.self)?.stringValue, "Password")
        XCTAssertNil(listed("typing.field.1.type", as: NSButton.self))
        try XCTUnwrap(listed("typing.field.0.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed, ["router-password"])
    }

    func testALoginThatAsksForTheMasterPasswordIsAskedForItBeforeItIsTyped() throws {
        try open()
        try choose(lookingFor: "guarded")

        // The same window asks, and nothing is there to type yet.
        XCTAssertEqual(stage, .password)
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(
            asked("typing.asks", as: NSTextField.self)?.stringValue,
            "“Guarded” asks for your master password before it is typed.")
        XCTAssertNil(asked("typing.search", as: NSSearchField.self))
        XCTAssertNil(asked("typing.wrong", as: NSTextField.self))
        render(controller.chooser.window, as: "typing-password")

        // A wrong one is asked for again, in an empty field.
        let field = try XCTUnwrap(asked("typing.password", as: NSSecureTextField.self))
        let submit = try XCTUnwrap(asked("typing.submit", as: NSButton.self))
        submit.performClick(nil)
        XCTAssertEqual(core.snapshot.activity, .idle, "nothing is checked that is nothing")
        field.stringValue = "not the master password"
        submit.performClick(nil)
        wait(for: core, toShow: "word that it was not the one") { snapshot in
            snapshot.typing?.wasWrong == true && snapshot.activity == .idle
        }
        XCTAssertEqual(
            asked("typing.wrong", as: NSTextField.self)?.stringValue,
            "That is not the master password.")
        XCTAssertEqual(field.stringValue, "")
        XCTAssertEqual(stage, .password)

        // The right one, and the login is there to be typed.
        field.stringValue = try Vector(named: Vector.classic).password
        submit.performClick(nil)
        wait(for: core, toShow: "the login to type") { $0.typing?.stage == .fields }
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertEqual(listed("typing.panel.login", as: NSTextField.self)?.stringValue, "Guarded")
        try XCTUnwrap(listed("typing.field.1.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed, ["guarded-password"])
    }

    func testEscapeAndGoingToAnotherAppTakeTheQuestionAway() throws {
        try open()
        system.press()
        XCTAssertTrue(controller.chooser.isShown)
        // Escape, wherever in the window the keyboard is.
        controller.chooser.window.cancelOperation(nil)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.chooser.isShown)

        // The button that says no. This app is in front while it asks, and the app it
        // asked for is put back there when the answer is no.
        system.press()
        system.bring(nil)
        XCTAssertEqual(system.broughtForward, [])
        XCTAssertEqual(asked("typing.cancel", as: NSButton.self)?.title, "Cancel")
        try XCTUnwrap(asked("typing.cancel", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertEqual(system.broughtForward, [terminal.app])
        system.bring(terminal)

        // Leaving for another app: the question is not left standing where nobody is.
        system.press()
        XCTAssertTrue(controller.chooser.isShown)
        system.bring(other)
        NotificationCenter.default.post(
            name: NSApplication.didResignActiveNotification, object: NSApp)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.chooser.isShown)
        // Whoever went elsewhere is left there: nothing is put in front of them.
        XCTAssertEqual(system.broughtForward, [terminal.app])
        system.bring(terminal)

        // Pressed again while a request is being seen through, the new one takes its place.
        system.press()
        let first = try XCTUnwrap(core.snapshot.typing?.request)
        system.bring(other)
        system.press()
        XCTAssertEqual(core.snapshot.typing?.request, first + 1)
        XCTAssertEqual(core.snapshot.typing?.window, "Notes")
        XCTAssertEqual(controller.target?.front, other)
    }

    func testABrowsersWindowIsSaidToBeOneWhereTheLoginIsChosen() throws {
        try open()
        system.bring(
            TypingFront(
                app: 9, name: "Safari",
                program: "/Applications/Safari.app/Contents/MacOS/Safari", windowTitle: "Sign In"))
        system.press()
        XCTAssertEqual(stage, .choose)
        XCTAssertEqual(core.snapshot.typing?.isBrowser, true)
        XCTAssertEqual(
            asked("typing.caution", as: NSTextField.self)?.stringValue,
            "This is a web browser. NativeWarden cannot tell which website it is showing, so make sure the page is the one you mean."
        )
        render(controller.chooser.window, as: "typing-browser")
    }

    // MARK: A locked vault, and a system that does not let the app type

    func testALockedVaultIsUnlockedAtTheAppsOwnLockScreenWhichSaysWhatWaits() throws {
        try open()
        let app = Stage(core: core)
        defer { app.close() }
        core.lock()
        wait(for: core, toShow: "the locked vault") { $0.screen == .locked }

        // The app's own window is asked forward, once, and neither the window that asks
        // nor the panel is up: the vault is unlocked where it always is.
        system.press()
        XCTAssertEqual(stage, .unlock)
        XCTAssertEqual(lockScreensShown, 1)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(
            app.text("unlock.typing"),
            "Unlock the vault to type a login into “ssh example - Terminal”.")
        app.render(as: "typing-waiting")
        // Told of other changes meanwhile, it is not asked forward again.
        core.typingSearch("anything")
        XCTAssertEqual(lockScreensShown, 1)

        // Unlocked, the request goes on as it would have: here, by asking which login.
        core.unlock(password: try Vector(named: Vector.classic).password)
        wait(for: core, toShow: "the open vault") { $0.screen == .unlocked && $0.activity == .idle }
        XCTAssertEqual(stage, .choose)
        XCTAssertTrue(controller.chooser.isShown)

        // A vault that is locked while the login is there to be typed takes it away.
        try look(for: "router")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertTrue(controller.panel.isShown)
        core.lock()
        wait(for: core, toShow: "the locked vault") { $0.screen == .locked }
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertNil(app.text("unlock.typing"))
        controller.panel.onType(0)
        XCTAssertEqual(system.typed, [])
    }

    func testWithoutTheSystemsLeaveTheAppSaysSoAndShowsWhereItIsGiven() throws {
        try open()
        system.isTrusted = false
        system.press()

        // Nothing typed would reach the other app, which the core is told, and the app
        // says what to do about it. The user is not asked for anything here.
        XCTAssertEqual(stage, .unreachable)
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertEqual(
            asked("typing.unreachable", as: NSTextField.self)?.stringValue,
            "NativeWarden types into other apps, and reads the titles of their windows, only once you have allowed it. Allow NativeWarden under Privacy & Security and Accessibility in System Settings, and then press the shortcut again."
        )
        XCTAssertNil(asked("typing.search", as: NSSearchField.self))
        XCTAssertNil(asked("typing.choose", as: NSButton.self))
        XCTAssertEqual(asked("typing.cancel", as: NSButton.self)?.title, "Close")
        XCTAssertEqual(system.trustAsked, 0)
        render(controller.chooser.window, as: "typing-unreachable")
        try XCTUnwrap(asked("typing.openSettings", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.trustSettingsShown, 1)
        try XCTUnwrap(asked("typing.cancel", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertEqual(system.typed, [])
    }

    func testTheAppThatIsTypedIntoQuittingEndsTheRequest() throws {
        try open()
        try choose(lookingFor: "router")
        XCTAssertTrue(controller.panel.isShown)
        // Another app quitting is nothing to this one.
        system.bring(other)
        system.quit(other.app)
        XCTAssertEqual(stage, .fields)
        system.quit(terminal.app)
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
    }

    // MARK: Settings

    func testTypingLoginsItsShortcutAndTheSystemsLeaveAreInTheSettings() throws {
        core = try makeUnlockedCore(in: self, withFillLogins: true)
        system = FakeTyping()
        system.isTrusted = false
        let app = Stage(core: core)
        defer { app.close() }
        var listens: Bool? = true
        let settings = SettingsWindowController(
            core: core, deviceUnlocker: app.device, clipboard: app.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: system,
            typingListens: { listens })
        let window = try XCTUnwrap(settings.window)
        defer { window.close() }
        func setting<View: NSView>(_ name: String, as type: View.Type) -> View? {
            find(name, in: window, as: type)
        }

        // Off until it is turned on, and which shortcut is no question until then.
        let box = try XCTUnwrap(setting("settings.autotype", as: NSButton.self))
        let field = try XCTUnwrap(setting("settings.autotype.shortcut", as: ShortcutField.self))
        XCTAssertEqual(box.title, "Type logins into other apps with a shortcut")
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(field.title, "⌃⌥B")
        XCTAssertFalse(field.isEnabled)
        // How the system's leave stands, and the way to where it is given.
        XCTAssertEqual(
            setting("settings.autotype.trust.status", as: NSTextField.self)?.stringValue,
            "Not Allowed")
        XCTAssertNotNil(setting("settings.autotype.trust.open", as: NSButton.self))

        // Turned on, the system is asked to ask the user for its leave, since there is
        // none: once, and by the user's own doing.
        XCTAssertEqual(system.trustAsked, 0)
        box.performClick(nil)
        XCTAssertEqual(core.setting(.autotype).value, 1)
        XCTAssertEqual(system.trustAsked, 1)
        XCTAssertTrue(field.isEnabled)
        try XCTUnwrap(setting("settings.autotype.trust.open", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.trustSettingsShown, 1)
        // Back from System Settings with it given, the window says so.
        system.isTrusted = true
        settings.refreshTyping()
        XCTAssertEqual(
            setting("settings.autotype.trust.status", as: NSTextField.self)?.stringValue, "Allowed")
        XCTAssertNil(setting("settings.autotype.trust.open", as: NSButton.self))
        render(window, as: "settings-typing")

        // Another shortcut: a click, and the next keys that are pressed.
        func press(_ key: Int, _ held: NSEvent.ModifierFlags) throws -> NSEvent {
            try XCTUnwrap(
                NSEvent.keyEvent(
                    with: .keyDown, location: .zero, modifierFlags: held, timestamp: 0,
                    windowNumber: window.windowNumber, context: nil, characters: "",
                    charactersIgnoringModifiers: "", isARepeat: false, keyCode: UInt16(key)))
        }
        XCTAssertFalse(field.take(try press(kVK_ANSI_K, [.control, .shift])), "not listening")
        field.performClick(nil)
        XCTAssertTrue(field.isRecording)
        XCTAssertEqual(field.title, "Type a Shortcut…")
        // A key that is no letter and no digit is let go by, and the listening goes on.
        XCTAssertFalse(field.take(try press(kVK_F5, [.control])))
        XCTAssertTrue(field.isRecording)
        XCTAssertTrue(field.take(try press(kVK_ANSI_K, [.control, .shift])))
        XCTAssertFalse(field.isRecording)
        XCTAssertEqual(core.typingShortcut, TypingShortcut(control: true, shift: true, key: "K"))
        XCTAssertEqual(field.title, "⌃⇧K")
        XCTAssertNil(setting("settings.problem", as: NSView.self))

        // A key that is typed is no shortcut, which is the core's to say: it is refused,
        // said, and the shortcut is the one there was.
        field.performClick(nil)
        XCTAssertTrue(field.take(try press(kVK_ANSI_J, [.shift])))
        XCTAssertEqual(core.typingShortcut, TypingShortcut(control: true, shift: true, key: "K"))
        XCTAssertEqual(field.title, "⌃⇧K")
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        // Escape keeps the one there is.
        field.performClick(nil)
        XCTAssertTrue(field.take(try press(kVK_Escape, [])))
        XCTAssertFalse(field.isRecording)
        XCTAssertEqual(field.title, "⌃⇧K")

        // A shortcut the system would not give is said to be that.
        XCTAssertNil(setting("settings.autotype.shortcut.note", as: NSTextField.self))
        listens = false
        settings.refreshTyping()
        XCTAssertEqual(
            setting("settings.autotype.shortcut.note", as: NSTextField.self)?.stringValue,
            "macOS would not give NativeWarden this shortcut. Another app may be using it: choose another one."
        )

        // Turned off, nothing more is asked of the system.
        box.performClick(nil)
        XCTAssertEqual(core.setting(.autotype).value, 0)
        XCTAssertEqual(system.trustAsked, 1)
        XCTAssertFalse(field.isEnabled)
        XCTAssertNil(setting("settings.autotype.shortcut.note", as: NSTextField.self))

        // Like every setting, it is changed only while the vault is open.
        core.lock()
        wait(for: core, toShow: "the locked vault") { $0.screen == .locked }
        XCTAssertFalse(box.isEnabled)
        XCTAssertFalse(field.isEnabled)
    }
}
