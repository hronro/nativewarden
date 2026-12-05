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
    /// The app's clipboard, on a pasteboard of the test's own: never the general one.
    private var pasteboard: NSPasteboard!
    /// Where the app and what fills logins in meet, for a test that has a login filled in.
    private var socket: URL?

    private func clipboard() -> Clipboard {
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
        return Clipboard(pasteboard: pasteboard, clearsAfter: nil)
    }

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
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {
            [weak self] in
            self?.lockScreensShown += 1
        }
        // Where the pointer is, is the test's to say: the system is not asked.
        controller.pointer = { CGPoint(x: 400, y: 300) }
        core.set(.autotype, to: 1)
        system.bring(terminal)
    }

    override func tearDown() async throws {
        controller?.chooser.window.close()
        controller?.panel.window.close()
        controller?.codePanel.window.close()
        controller = nil
        system = nil
        pasteboard?.releaseGlobally()
        pasteboard = nil
        if let socket {
            try? FileManager.default.removeItem(at: socket)
        }
        socket = nil
        core = nil
    }

    /// Has a login filled in for its name and its password, as AutoFill does, which is
    /// what has the core offer its code: the extension asks the app over their socket,
    /// and says what it filled the login in for.
    private func fillIn(_ record: String = FillLogins.example) throws {
        if socket == nil {
            let socket = FileManager.default.temporaryDirectory
                .appendingPathComponent("nwt-\(UUID().uuidString.prefix(8)).sock")
            self.socket = socket
            XCTAssertTrue(core.serveFills(at: socket, allowing: nil))
            waitUntil("the app listens") { FileManager.default.fileExists(atPath: socket.path) }
        }
        let filler = try XCTUnwrap(Filler(socket: try XCTUnwrap(socket).path, peers: nil))
        let before = core.snapshot.code?.offer ?? 0
        Task { _ = await filler.credential(id: record, wanted: .password) }
        waitUntil("the code is offered") { (self.core.snapshot.code?.offer ?? 0) > before }
    }

    private func offered<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        find(name, in: controller.codePanel.window, as: type)
    }

    private func isCode(_ text: String?) -> Bool {
        text?.count == 6 && text?.allSatisfy(\.isNumber) == true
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
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {}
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

        // The system's numbers: where the key is on a keyboard, and the keys held. An
        // American keyboard has the keys where the system names them after.
        let american = KeyboardLayout.american
        XCTAssertEqual(usual.keyCode(on: american), kVK_ANSI_B)
        XCTAssertEqual(usual.carbonModifiers, controlKey | optionKey)
        XCTAssertEqual(all.keyCode(on: american), kVK_ANSI_9)
        XCTAssertEqual(all.carbonModifiers, controlKey | optionKey | shiftKey | cmdKey)
        XCTAssertEqual(TypingShortcut(key: "A").keyCode(on: american), kVK_ANSI_A)
        XCTAssertEqual(TypingShortcut(key: "Z").keyCode(on: american), kVK_ANSI_Z)
        XCTAssertEqual(TypingShortcut(key: "0").keyCode(on: american), kVK_ANSI_0)
        XCTAssertNil(TypingShortcut(key: "-").keyCode(on: american))
        // Every letter and digit has a key, and no two share one.
        XCTAssertEqual(american.keyCodes.count, 36)
        XCTAssertEqual(Set(american.keyCodes.values).count, 36)

        // From a key that was pressed, and back.
        XCTAssertEqual(
            TypingShortcut(keyCode: kVK_ANSI_K, flags: [.control, .shift], on: american),
            TypingShortcut(control: true, shift: true, key: "K"))
        XCTAssertNil(TypingShortcut(keyCode: kVK_Return, flags: [.command], on: american))

        // As a menu writes it.
        XCTAssertEqual(usual.written, "⌃⌥B")
        XCTAssertEqual(usual.held, "⌃⌥")
        XCTAssertEqual(all.written, "⌃⌥⇧⌘9")
    }

    /// A keyboard laid out as a French one is, as far as these tests look: A and Q change
    /// places, and so do Z and W, M is where an American keyboard has its semicolon, and
    /// the digits are typed with Shift held, on the keys an American one has them on.
    private static let french = KeyboardLayout.reading { key, withShift in
        switch key {
        case kVK_ANSI_A: return "Q"
        case kVK_ANSI_Q: return "A"
        case kVK_ANSI_Z: return "W"
        case kVK_ANSI_W: return "Z"
        case kVK_ANSI_Semicolon: return "M"
        case kVK_ANSI_M: return withShift ? "?" : ","
        default:
            guard let character = KeyboardLayout.american.character(for: key) else { return nil }
            if character.isNumber {
                return withShift ? character : "&"
            }
            return character
        }
    }

    func testTheKeyForALetterIsWhereTheKeyboardHasIt() throws {
        // A letter's key is the one that types it, wherever an American keyboard has it.
        let french = Self.french
        XCTAssertEqual(french.keyCode(for: "A"), kVK_ANSI_Q)
        XCTAssertEqual(french.keyCode(for: "Q"), kVK_ANSI_A)
        XCTAssertEqual(french.keyCode(for: "Z"), kVK_ANSI_W)
        XCTAssertEqual(french.keyCode(for: "W"), kVK_ANSI_Z)
        XCTAssertEqual(french.keyCode(for: "M"), kVK_ANSI_Semicolon)
        XCTAssertEqual(french.keyCode(for: "B"), kVK_ANSI_B)
        // A digit that is typed only with Shift held has the key it is printed on.
        XCTAssertEqual(french.keyCode(for: "1"), kVK_ANSI_1)
        XCTAssertEqual(french.keyCode(for: "0"), kVK_ANSI_0)
        // And back: the key says which letter, and a key that is no letter's says none,
        // though an American keyboard has one there.
        XCTAssertEqual(french.character(for: kVK_ANSI_Q), "A")
        XCTAssertEqual(french.character(for: kVK_ANSI_Semicolon), "M")
        XCTAssertEqual(french.character(for: kVK_ANSI_1), "1")
        XCTAssertNil(french.character(for: kVK_ANSI_M))
        XCTAssertNil(french.character(for: kVK_Return))
        XCTAssertNil(french.keyCode(for: "-"))
        XCTAssertEqual(
            TypingShortcut(control: true, option: true, key: "A").keyCode(on: french), kVK_ANSI_Q)
        XCTAssertEqual(
            TypingShortcut(keyCode: kVK_ANSI_Q, flags: [.control, .option], on: french),
            TypingShortcut(control: true, option: true, key: "A"))
        XCTAssertNil(TypingShortcut(keyCode: kVK_ANSI_M, flags: [.control, .option], on: french))

        // Where the system says nothing of the keys, they are an American keyboard's. So
        // is a letter or a digit that no key types, if its key is nobody else's.
        XCTAssertEqual(KeyboardLayout.reading { _, _ in nil }, .american)
        let withoutDigits = KeyboardLayout.reading { key, _ in
            KeyboardLayout.american.character(for: key).flatMap { $0.isNumber ? nil : $0 }
        }
        XCTAssertEqual(withoutDigits, .american)
        // Two keys that type the same: the one where an American keyboard has it.
        let twice = KeyboardLayout.reading { key, _ in
            key == kVK_ANSI_Grave ? "B" : KeyboardLayout.american.character(for: key)
        }
        XCTAssertEqual(twice.keyCode(for: "B"), kVK_ANSI_B)

        // The system's own French keyboard comes to the same, read as the system describes
        // it. It is only read: nothing is chosen, and the user's keyboard stays theirs.
        let wanted = [kTISPropertyInputSourceID as String: "com.apple.keylayout.French"]
        if let sources = TISCreateInputSourceList(wanted as CFDictionary, true)?
            .takeRetainedValue() as? [TISInputSource], let source = sources.first
        {
            XCTAssertEqual(KeyboardLayout.reading(source), french)
        }

        // However a keyboard is laid out, every letter and digit has a key of its own,
        // and the key leads back to it. This one is the keyboard of the Mac the test runs
        // on, as the system says it is laid out: it is only asked.
        for keyboard in [french, .american, KeyboardLayout.current()] {
            XCTAssertEqual(keyboard.keyCodes.count, 36)
            XCTAssertEqual(Set(keyboard.keyCodes.values).count, 36)
            for character in KeyboardLayout.characters {
                let key = try XCTUnwrap(keyboard.keyCode(for: character), "\(character)")
                XCTAssertEqual(keyboard.character(for: key), character)
                XCTAssertTrue(KeyboardLayout.keys.contains(key), "\(character) is on key \(key)")
            }
        }
    }

    func testTheRecorderTakesTheLetterTheKeyboardHasOnTheKeyThatWasPressed() throws {
        let field = ShortcutField()
        var recorded: [TypingShortcut] = []
        field.onRecorded = { recorded.append($0) }
        field.keyboard = { Self.french }
        func press(_ key: Int, _ held: NSEvent.ModifierFlags) throws -> NSEvent {
            try XCTUnwrap(
                NSEvent.keyEvent(
                    with: .keyDown, location: .zero, modifierFlags: held, timestamp: 0,
                    windowNumber: 0, context: nil, characters: "",
                    charactersIgnoringModifiers: "", isARepeat: false, keyCode: UInt16(key)))
        }
        // The key an American keyboard has Q on is this one's A.
        field.startRecording()
        XCTAssertTrue(field.take(try press(kVK_ANSI_Q, [.control, .option])))
        XCTAssertEqual(recorded, [TypingShortcut(control: true, option: true, key: "A")])
        // A digit is the one on the key, though it takes Shift to type it here, and
        // whatever the keys that are held make of the key.
        field.startRecording()
        XCTAssertTrue(field.take(try press(kVK_ANSI_7, [.option, .command])))
        XCTAssertEqual(recorded.last, TypingShortcut(option: true, command: true, key: "7"))
        // A key that is no letter's here is let go by, and the listening goes on.
        field.startRecording()
        XCTAssertFalse(field.take(try press(kVK_ANSI_M, [.control, .option])))
        XCTAssertTrue(field.isRecording)
        XCTAssertEqual(recorded.count, 2)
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
        // The line under the login's name says what to do, and the panel says nothing
        // else: how it is used is said in the settings.
        XCTAssertEqual(
            listed("typing.panel.into", as: NSTextField.self)?.stringValue,
            "Click into “Terminal” to type there")
        XCTAssertNil(listed("typing.panel.note", as: NSTextField.self))
        controller.panel.onType(1)
        XCTAssertEqual(system.typed, [])
        render(controller.panel.window, as: "typing-panel-waiting")

        // With the terminal in front, each button types its one thing, as often as it is
        // pressed, in whichever order.
        system.bring(terminal)
        XCTAssertTrue(username.isEnabled)
        XCTAssertEqual(
            listed("typing.panel.into", as: NSTextField.self)?.stringValue,
            "Typing into “Terminal”")
        XCTAssertNil(listed("typing.panel.note", as: NSTextField.self))
        // Nothing was asked to be remembered, and nothing is said of it.
        XCTAssertNil(listed("typing.panel.remembered", as: NSTextField.self))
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

    // MARK: Remembering a login for a window

    func testALoginThatIsChosenCanBeRememberedForTheWindowByWordsOfItsTitle() throws {
        try open()
        // What is passed on to the core, as well as what comes of it.
        var chosen: [(id: String, remember: String?)] = []
        let passOn = controller.chooser.onChoose
        controller.chooser.onChoose = { id, remember in
            chosen.append((id, remember))
            passOn(id, remember)
        }

        // A problem the app has of something else, from before the question, is not
        // this window's to show: it shows what the request says of itself.
        core.setTypingShortcut(TypingShortcut(key: "K"))
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)

        // The core offers to remember the window by the last part of its title, which
        // on a Mac is the app's name. The app offers it: a box that is not ticked, and
        // the words, which are not the user's to change until it is.
        system.press()
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertEqual(core.snapshot.typing?.remember, "Terminal")
        var box = try XCTUnwrap(asked("typing.remember", as: NSButton.self))
        var words = try XCTUnwrap(asked("typing.remember.words", as: NSTextField.self))
        XCTAssertEqual(box.title, "Remember this login for windows whose title contains:")
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(words.stringValue, "Terminal")
        XCTAssertFalse(words.isEnabled)
        XCTAssertNil(asked("typing.problem", as: NSTextField.self))
        render(controller.chooser.window, as: "typing-remember")

        // Not ticked, nothing is remembered: no words are passed on, and the panel says
        // nothing of it.
        try look(for: "router")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage, .fields)
        XCTAssertEqual(chosen.last?.id, FillLogins.router)
        XCTAssertNil(chosen.last?.remember)
        XCTAssertNil(core.snapshot.typing?.rememberProblem)
        XCTAssertNil(listed("typing.panel.remembered", as: NSTextField.self))
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)

        // Asked again, the box is not ticked again, and the words are the ones offered.
        system.press()
        box = try XCTUnwrap(asked("typing.remember", as: NSButton.self))
        words = try XCTUnwrap(asked("typing.remember.words", as: NSTextField.self))
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(words.stringValue, "Terminal")
        box.performClick(nil)
        XCTAssertEqual(box.state, .on)
        XCTAssertTrue(words.isEnabled)

        // Words that are not in the window's title are not what it is remembered by,
        // which is the core's to say: nothing is chosen, the question stands, and the
        // window says why, with the words left as they were typed.
        try look(for: "router")
        words.stringValue = "Remote Desktop"
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(chosen.last?.remember, "Remote Desktop")
        XCTAssertEqual(stage, .choose)
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertFalse(controller.panel.isShown)
        let refused = try XCTUnwrap(core.snapshot.typing?.rememberProblem)
        XCTAssertEqual(refused.kind, .invalidInput)
        XCTAssertNil(core.snapshot.problem, "which the request says, and not the app")
        XCTAssertEqual(
            asked("typing.problem", as: NSTextField.self)?.stringValue,
            "Something that was entered is not right.")
        XCTAssertNotNil(refused.detail)
        XCTAssertEqual(
            asked("typing.problemDetail", as: NSTextField.self)?.stringValue, refused.detail)
        XCTAssertEqual(words.stringValue, "Remote Desktop")
        XCTAssertEqual(box.state, .on)
        XCTAssertEqual(system.typed, [])
        render(controller.chooser.window, as: "typing-remember-refused")
        // So are no words at all.
        words.stringValue = "  "
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage, .choose)
        XCTAssertNotNil(asked("typing.problem", as: NSTextField.self))

        // Words of the user's own that are in the title are passed on as they stand.
        // The login is there to be typed at once, and how remembering it went is said
        // under its name when that is known: here it could not be, since there is no
        // server to tell, and why is said in the app's words with the core's after them.
        words.stringValue = "ssh example"
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(chosen.last?.id, FillLogins.router)
        XCTAssertEqual(chosen.last?.remember, "ssh example")
        XCTAssertEqual(stage, .fields)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertNotEqual(
            core.snapshot.typing?.rememberProblem?.kind, .invalidInput,
            "what was refused before is no longer so")
        wait(for: core, toShow: "how remembering the login went") {
            $0.typing?.rememberProblem != nil || $0.typing?.remembered != nil
        }
        XCTAssertNil(core.snapshot.typing?.remembered)
        let problem = try XCTUnwrap(core.snapshot.typing?.rememberProblem)
        XCTAssertEqual(problem.kind, .network)
        XCTAssertEqual(
            listed("typing.panel.remembered", as: NSTextField.self)?.stringValue,
            "Not remembered for this window: The server could not be reached.")
        XCTAssertEqual(
            listed("typing.panel.remembered.detail", as: NSTextField.self)?.stringValue,
            problem.detail)
        XCTAssertNil(core.snapshot.problem, "which is no problem of the app's as a whole")
        render(controller.panel.window, as: "typing-panel-not-remembered")
        // The login is typed all the same.
        XCTAssertEqual(stage, .fields)
        try XCTUnwrap(listed("typing.field.0.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed, ["router-password"])
    }

    /// Against a real server, where the login can be changed: it is remembered, the panel
    /// says so, and it is the login for that window from then on. It needs a test server
    /// and an account on it, which `macos/live-tests.sh` provides. Run from Xcode, where
    /// there is neither, it is skipped.
    func testALoginIsRememberedOnAServerAndIsTheOneForItsWindowFromThenOn() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let server = environment["NW_TEST_SERVER"],
            let email = environment["NW_TEST_TYPING_EMAIL"],
            let password = environment["NW_TEST_TYPING_PASSWORD"]
        else {
            throw XCTSkip("needs a test server and an account on it; see macos/live-tests.sh")
        }
        core = try makeCore(in: self)
        system = FakeTyping()
        controller = TypingController(core: core, system: system, clipboard: clipboard()) {}
        core.login(server: server, email: email, password: password)
        wait(for: core, toShow: "the open vault", timeout: 60) { snapshot in
            snapshot.screen == .unlocked && snapshot.activity == .idle
        }
        core.set(.autotype, to: 1)
        system.bring(terminal)

        // No login is for the terminal's window yet, so the one that is meant is looked
        // for, and chosen with the box ticked and the words the core offers.
        system.press()
        XCTAssertEqual(stage, .choose)
        XCTAssertEqual(core.snapshot.typing?.logins.map(\.name), [])
        try look(for: "GitHub")
        XCTAssertEqual(core.snapshot.typing?.logins.map(\.name), ["GitHub"])
        let box = try XCTUnwrap(asked("typing.remember", as: NSButton.self))
        box.performClick(nil)
        XCTAssertEqual(asked("typing.remember.words", as: NSTextField.self)?.stringValue, "Terminal")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage, .fields)
        XCTAssertNil(asked("typing.problem", as: NSTextField.self))

        // The address is added to the login on the server, and the panel says so once
        // the server has taken it.
        wait(for: core, toShow: "how remembering the login went", timeout: 60) {
            $0.typing?.rememberProblem != nil || $0.typing?.remembered != nil
        }
        XCTAssertNil(core.snapshot.typing?.rememberProblem)
        XCTAssertEqual(core.snapshot.typing?.remembered, "Terminal")
        XCTAssertEqual(
            listed("typing.panel.remembered", as: NSTextField.self)?.stringValue,
            "Remembered for windows with “Terminal” in their title.")
        XCTAssertNil(listed("typing.panel.remembered.detail", as: NSTextField.self))
        XCTAssertNil(core.snapshot.problem)
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertNil(stage)

        // It is the login for the window now: asked for again, it is listed without a
        // question, and nothing more is said of remembering.
        system.press()
        XCTAssertEqual(stage, .fields)
        XCTAssertEqual(core.snapshot.typing?.login, "GitHub")
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertNil(listed("typing.panel.remembered", as: NSTextField.self))
    }

    func testNothingIsOfferedToRememberABrowsersWindowBy() throws {
        try open()
        system.bring(
            TypingFront(
                app: 9, name: "Safari",
                program: "/Applications/Safari.app/Contents/MacOS/Safari", windowTitle: "Sign In"))
        system.press()
        XCTAssertEqual(stage, .choose)
        // Nothing is taken to be for a browser's window by its title, so the core
        // offers nothing, and there is no box to tick.
        XCTAssertNil(core.snapshot.typing?.remember)
        XCTAssertNil(asked("typing.remember", as: NSButton.self))
        XCTAssertNil(asked("typing.remember.words", as: NSTextField.self))
        var remembered: [String?] = []
        let passOn = controller.chooser.onChoose
        controller.chooser.onChoose = { id, remember in
            remembered.append(remember)
            passOn(id, remember)
        }
        try look(for: "router")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(remembered, [nil])
        XCTAssertEqual(stage, .fields)
        XCTAssertNil(listed("typing.panel.remembered", as: NSTextField.self))
    }

    func testThePanelSaysWhatTheLoginIsRememberedByOnceItHasBeen() throws {
        // What the core says once the address has been saved, which takes a server.
        // The panel draws it as it is told.
        let panel = TypingPanelController()
        defer { panel.window.close() }
        let field = Typing.Field(kind: .password, label: "", shown: nil)
        func typing(remembered: String?, problem: Problem?) -> Typing {
            Typing(
                request: 1, window: "ssh example - Terminal", stage: .fields, isBrowser: false,
                search: "", logins: [], login: "Router", wasWrong: false, fields: [field],
                remember: nil, remembered: remembered, rememberProblem: problem)
        }
        func said(_ name: String) -> NSTextField? {
            find(name, in: panel.window, as: NSTextField.self)
        }
        panel.show(typing(remembered: nil, problem: nil), app: "Terminal", canType: true)
        XCTAssertNil(said("typing.panel.remembered"))
        let height = panel.window.frame.height
        panel.show(typing(remembered: "Terminal", problem: nil), app: "Terminal", canType: true)
        XCTAssertEqual(
            said("typing.panel.remembered")?.stringValue,
            "Remembered for windows with “Terminal” in their title.")
        XCTAssertNil(said("typing.panel.remembered.detail"))
        // It is a line of the panel's own, over the rows and not in their way.
        XCTAssertGreaterThan(panel.window.frame.height, height)
        XCTAssertNotNil(find("typing.field.0.type", in: panel.window, as: NSButton.self))
        render(panel.window, as: "typing-panel-remembered")
        // Why it could not be: the app's words for the kind of problem, and the core's.
        panel.show(
            typing(
                remembered: nil,
                problem: Problem(kind: .server, detail: "the server answered 400: no")),
            app: "Terminal", canType: true)
        XCTAssertEqual(
            said("typing.panel.remembered")?.stringValue,
            "Not remembered for this window: The server refused.")
        XCTAssertEqual(
            said("typing.panel.remembered.detail")?.stringValue, "the server answered 400: no")
    }

    // MARK: The panel, from the keyboard

    func testWhileThePanelIsUpAShortcutTypesEachOfItsRows() throws {
        try open()
        let held = { (key: Character) in TypingShortcut(control: true, option: true, key: key) }
        // Nothing but the shortcut itself is listened for until there is a panel.
        system.press()
        XCTAssertEqual(system.listenedForFields, [:])
        XCTAssertFalse(system.press(held("1")))
        system.letGo()

        // The login is listed, and for each of its rows the keys of the shortcut with the
        // row's number are listened for: which they are is the core's to say.
        try look(for: "me@example.com")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage, .fields)
        XCTAssertEqual(core.typingFieldShortcut(0), held("1"))
        XCTAssertEqual(core.typingFieldShortcut(2), held("3"))
        XCTAssertNil(core.typingFieldShortcut(9), "there are nine digits to number rows with")
        XCTAssertEqual(system.listenedForFields, [0: held("1"), 1: held("2"), 2: held("3")])
        // Each row has the keys that type it written out on it, in full, as a menu
        // writes them, and where they can be seen: not in the faintest of the label
        // colours, which is what a digit by itself was drawn in and was not seen.
        for (row, keys) in ["⌃⌥1", "⌃⌥2", "⌃⌥3"].enumerated() {
            let label = try XCTUnwrap(listed("typing.field.\(row).key", as: NSTextField.self))
            XCTAssertEqual(label.stringValue, keys)
            XCTAssertEqual(label.textColor, NSColor.secondaryLabelColor)
            XCTAssertEqual(
                listed("typing.field.\(row).type", as: NSButton.self)?.toolTip, keys)
        }
        render(controller.panel.window, as: "typing-panel-keys")

        // A shortcut is pressed with keys held, which would make a command of what is
        // typed. Nothing is typed until they are let go of, and then it is that row.
        XCTAssertTrue(system.press(held("2")))
        XCTAssertEqual(system.typed, [])
        system.letGo()
        XCTAssertEqual(system.typed.count, 1)
        let password = try XCTUnwrap(system.typed.last)
        XCTAssertTrue(system.press(held("1")))
        system.letGo()
        XCTAssertEqual(system.typed, [password, "me@example.com"])
        XCTAssertNotEqual(password, "me@example.com")
        XCTAssertTrue(system.press(held("3")))
        system.letGo()
        XCTAssertEqual(system.typed.last, core.authenticatorCode(itemID: FillLogins.example)?.code)
        // The button of a row types the same, and the row's shortcut what its button does.
        try XCTUnwrap(listed("typing.field.1.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed.last, password)
        XCTAssertEqual(system.typed.count, 4)
        // Other keys are nobody's here.
        XCTAssertFalse(system.press(held("4")))
        XCTAssertFalse(system.press(TypingShortcut(control: true, key: "1")))
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)

        // Keys that are held and held are not waited for for ever: nothing is typed.
        XCTAssertTrue(system.press(held("1")))
        system.holdTooLong()
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)

        // Like a button, a shortcut types only while the app the login is for is the one
        // in front: what is typed goes to whatever is. The panel says what to do.
        system.bring(other)
        XCTAssertTrue(system.press(held("1")))
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)
        XCTAssertEqual(
            listed("typing.panel.into", as: NSTextField.self)?.stringValue,
            "Click into “Terminal” to type there")
        // Nor where another app came in front while the keys were still held.
        system.bring(terminal)
        XCTAssertTrue(system.press(held("1")))
        system.bring(other)
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)
        system.bring(terminal)

        // Done: the shortcuts go with the panel, and are other apps' to use again.
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(system.listenedForFields, [:])
        XCTAssertEqual(system.fieldShortcuts.last, [:])
        XCTAssertFalse(system.press(held("1")))
        system.letGo()
        XCTAssertEqual(system.typed.count, 4)
    }

    func testARowHasNoNumberWhereItsShortcutIsNotToBeHad() throws {
        try open()
        // The system gives a shortcut to one app at a time: a row whose shortcut it
        // would not give has no number, and the other rows keep theirs.
        system.refusedFields = [1]
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(Set(system.listenedForFields.keys), [0, 2])
        XCTAssertEqual(listed("typing.field.0.key", as: NSTextField.self)?.stringValue, "⌃⌥1")
        XCTAssertNil(listed("typing.field.1.key", as: NSTextField.self))
        XCTAssertEqual(listed("typing.field.2.key", as: NSTextField.self)?.stringValue, "⌃⌥3")
        XCTAssertFalse(system.press(TypingShortcut(control: true, option: true, key: "2")))
        system.letGo()
        XCTAssertEqual(system.typed, [])
        // Its button types it as ever.
        try XCTUnwrap(listed("typing.field.1.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed.count, 1)
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)

        // Where it would give none of them, no row has keys written on it.
        system.refusedFields = [0, 1, 2]
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(system.listenedForFields, [:])
        for row in 0..<3 {
            XCTAssertNil(listed("typing.field.\(row).key", as: NSTextField.self))
        }
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        system.refusedFields = []

        // The row whose number is the shortcut's own key has none, which the core says:
        // those keys are the shortcut itself.
        let second = TypingShortcut(control: true, option: true, key: "2")
        core.setTypingShortcut(second)
        XCTAssertEqual(system.listenedFor, second)
        try choose(lookingFor: "me@example.com")
        XCTAssertNil(core.typingFieldShortcut(1))
        XCTAssertEqual(
            system.listenedForFields,
            [
                0: TypingShortcut(control: true, option: true, key: "1"),
                2: TypingShortcut(control: true, option: true, key: "3"),
            ])
        XCTAssertNil(listed("typing.field.1.key", as: NSTextField.self))
        XCTAssertEqual(listed("typing.field.0.key", as: NSTextField.self)?.stringValue, "⌃⌥1")
    }

    func testTheShortcutAgainInTheSameWindowPutsThePanelAway() throws {
        try open()
        try choose(lookingFor: "router")
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertFalse(system.listenedForFields.isEmpty)
        let first = try XCTUnwrap(core.snapshot.typing?.request)

        // Pressed again where the login is listed, the shortcut puts the list away,
        // which is the core's doing: no request is made, and the one there was is over.
        system.press()
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertFalse(controller.chooser.isShown)
        XCTAssertEqual(system.listenedForFields, [:])
        controller.panel.onType(0)
        XCTAssertEqual(system.typed, [])

        // And once more, it asks again.
        system.press()
        XCTAssertEqual(stage, .choose)
        XCTAssertTrue(controller.chooser.isShown)
        XCTAssertGreaterThan(try XCTUnwrap(core.snapshot.typing?.request), first)
        try look(for: "router")
        try XCTUnwrap(asked("typing.choose", as: NSButton.self)).performClick(nil)
        XCTAssertTrue(controller.panel.isShown)

        // Pressed in another window while the list is up, it is a request for that one.
        system.bring(other)
        system.press()
        XCTAssertEqual(stage, .choose)
        XCTAssertEqual(core.snapshot.typing?.window, "Notes")
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertEqual(system.listenedForFields, [:])
    }

    func testAKeyboardThatIsLaidOutOtherwiseHasTheShortcutsListenedForAnew() throws {
        try open()
        let usual = TypingShortcut(control: true, option: true, key: "B")
        XCTAssertEqual(system.shortcuts.last, .some(usual))
        // A shortcut is listened for by where its key is, which is another place on
        // another keyboard: the system is asked again, for the same shortcut.
        let asked = system.shortcuts.count
        system.layOut(Self.french)
        XCTAssertEqual(system.shortcuts.count, asked + 1)
        XCTAssertEqual(system.shortcuts.last, .some(usual))
        XCTAssertEqual(controller.listens, true)
        XCTAssertEqual(system.fieldShortcuts.count, 0, "there is no panel, and no row's shortcut")

        // So are the shortcuts of the rows, while the panel is up.
        try choose(lookingFor: "me@example.com")
        let rows = system.listenedForFields
        XCTAssertEqual(rows.count, 3)
        let askedForRows = system.fieldShortcuts.count
        system.layOut(.american)
        XCTAssertEqual(system.shortcuts.count, asked + 2)
        XCTAssertEqual(system.fieldShortcuts.count, askedForRows + 1)
        XCTAssertEqual(system.fieldShortcuts.last, rows)
        XCTAssertEqual(listed("typing.field.0.key", as: NSTextField.self)?.stringValue, "⌃⌥1")
        // One that the system does not give on this keyboard loses its keys.
        system.refusedFields = [2]
        system.layOut(Self.french)
        XCTAssertEqual(Set(system.listenedForFields.keys), [0, 1])
        XCTAssertNil(listed("typing.field.2.key", as: NSTextField.self))
        XCTAssertTrue(controller.panel.isShown)

        // While logins are not typed, nothing is listened for on any keyboard.
        try XCTUnwrap(listed("typing.panel.close", as: NSButton.self)).performClick(nil)
        core.set(.autotype, to: 0)
        system.layOut(.american)
        XCTAssertEqual(system.shortcuts.last, .some(nil))
        XCTAssertNil(controller.listens)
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

    // MARK: A login's code, offered once the login was filled in

    func testTheCodeOfALoginThatWasFilledInIsShownInAPanelThatCopiesIt() throws {
        try open()
        let held = { (key: Character) in TypingShortcut(control: true, option: true, key: key) }
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertEqual(system.listenedForFields, [:])

        // The login was filled in for its name and password, and has a code as well. The
        // core offers it, and the panel shows it: whose it is, the code in two halves as
        // the core says a code is shown, and a button for each thing done with it.
        try fillIn()
        XCTAssertTrue(controller.codePanel.isShown)
        XCTAssertEqual(offered("code.panel.login", as: NSTextField.self)?.stringValue, "Example")
        let shown = try XCTUnwrap(offered("code.panel.code", as: NSTextField.self)).stringValue
        XCTAssertEqual(shown.count, 7)
        XCTAssertTrue(isCode(shown.replacingOccurrences(of: " ", with: "")), shown)
        XCTAssertEqual(offered("code.panel.copy", as: NSButton.self)?.title, "Copy")
        XCTAssertEqual(offered("code.panel.type", as: NSButton.self)?.title, "Type")
        // It never has the keyboard, so each has a shortcut, which is the core's to say
        // and is listened for while the panel is up: the keys that ask for a login to be
        // typed, with V for typing the code and C for copying it. Each is written out
        // beside its button, in full, as a menu writes the keys of a command.
        XCTAssertEqual(core.codeShortcut(.type), held("V"))
        XCTAssertEqual(core.codeShortcut(.copy), held("C"))
        XCTAssertEqual(system.listenedForFields, [0: held("V"), 1: held("C")])
        for (name, keys) in [("copy", "⌃⌥C"), ("type", "⌃⌥V")] {
            let label = try XCTUnwrap(offered("code.panel.\(name).key", as: NSTextField.self))
            XCTAssertEqual(label.stringValue, keys)
            XCTAssertEqual(label.textColor, NSColor.secondaryLabelColor)
            XCTAssertEqual(offered("code.panel.\(name)", as: NSButton.self)?.toolTip, keys)
        }
        XCTAssertFalse(controller.codePanel.window.canBecomeKey, "it takes no keyboard")
        render(controller.codePanel.window, as: "code-panel")

        // Copied, it is on the app's clipboard as every secret is put there, and the
        // offer is over: the panel goes, and its shortcuts are other apps' again.
        try XCTUnwrap(offered("code.panel.copy", as: NSButton.self)).performClick(nil)
        XCTAssertTrue(isCode(pasteboard.string(forType: .string)))
        XCTAssertNotNil(pasteboard.string(forType: .concealed))
        XCTAssertNil(core.snapshot.code)
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertEqual(system.listenedForFields, [:])
        XCTAssertEqual(system.typed, [])

        // The shortcut copies it as the button does.
        pasteboard.clearContents()
        try fillIn()
        XCTAssertTrue(system.press(held("C")))
        XCTAssertTrue(isCode(pasteboard.string(forType: .string)))
        XCTAssertFalse(controller.codePanel.isShown)
        system.letGo()

        // And the button that closes the panel puts the code away with nothing done.
        pasteboard.clearContents()
        try fillIn()
        try XCTUnwrap(offered("code.panel.close", as: NSButton.self)).performClick(nil)
        XCTAssertNil(core.snapshot.code)
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertNil(pasteboard.string(forType: .string))
    }

    func testTheOfferedCodeIsTypedWhereTheCursorIsInTheAppInFront() throws {
        try open()
        let typeIt = TypingShortcut(control: true, option: true, key: "V")

        // The button types it into the app that is in front, and that is the end of the
        // offer.
        try fillIn()
        let button = try XCTUnwrap(offered("code.panel.type", as: NSButton.self))
        XCTAssertTrue(button.isEnabled)
        button.performClick(nil)
        XCTAssertEqual(system.typed.count, 1)
        XCTAssertTrue(isCode(system.typed.last))
        XCTAssertNil(core.snapshot.code)
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertNil(pasteboard.string(forType: .string), "typing it copies nothing")

        // So does its shortcut, once the keys of the shortcut have been let go of: held,
        // they would make a command of every digit.
        try fillIn()
        XCTAssertTrue(system.press(typeIt))
        XCTAssertEqual(system.typed.count, 1)
        XCTAssertNotNil(core.snapshot.code, "nothing is taken from the core while keys are held")
        system.letGo()
        XCTAssertEqual(system.typed.count, 2)
        XCTAssertTrue(isCode(system.typed.last))
        XCTAssertFalse(controller.codePanel.isShown)

        // With this app itself in front there is nowhere to type it: the button is
        // greyed, the shortcut types nothing, and the offer stands.
        try fillIn()
        system.bring(nil)
        XCTAssertEqual(offered("code.panel.type", as: NSButton.self)?.isEnabled, false)
        system.press(typeIt)
        system.letGo()
        XCTAssertEqual(system.typed.count, 2)
        XCTAssertNotNil(core.snapshot.code)
        system.bring(terminal)
        XCTAssertEqual(offered("code.panel.type", as: NSButton.self)?.isEnabled, true)

        // Without the system's leave nothing typed here arrives anywhere. The user is
        // shown where it is given, and the offer stands.
        system.isTrusted = false
        try XCTUnwrap(offered("code.panel.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.trustSettingsShown, 1)
        XCTAssertEqual(system.typed.count, 2)
        XCTAssertNotNil(core.snapshot.code)
        system.isTrusted = true
        try XCTUnwrap(offered("code.panel.type", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(system.typed.count, 3)
    }

    func testWhereLoginsAreNotTypedTheOfferedCodeIsOnlyCopied() throws {
        try open()
        core.set(.autotype, to: 0)
        try fillIn()
        XCTAssertEqual(core.snapshot.code?.types, false)
        XCTAssertTrue(controller.codePanel.isShown)
        XCTAssertNil(offered("code.panel.type", as: NSButton.self), "there is no button to type it")
        XCTAssertNil(offered("code.panel.type.key", as: NSTextField.self))
        let copyIt = TypingShortcut(control: true, option: true, key: "C")
        XCTAssertEqual(system.listenedForFields, [1: copyIt])
        XCTAssertFalse(system.press(TypingShortcut(control: true, option: true, key: "V")))
        system.letGo()
        XCTAssertEqual(system.typed, [])
        XCTAssertNotNil(core.snapshot.code)
        // Turned on while the code is offered, it is typed after all.
        core.set(.autotype, to: 1)
        XCTAssertNotNil(offered("code.panel.type", as: NSButton.self))
        XCTAssertEqual(system.listenedForFields.count, 2)
    }

    func testAnOfferedCodeAndALoginBeingTypedGiveWayToEachOther() throws {
        try open()
        let held = { (key: Character) in TypingShortcut(control: true, option: true, key: key) }
        // A login is listed to be typed, with its shortcuts.
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(stage, .fields)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertEqual(system.listenedForFields, [0: held("1"), 1: held("2"), 2: held("3")])

        // A code is offered: the last thing asked for is the one that floats over the
        // user's work, and the shortcuts are the code's.
        try fillIn()
        XCTAssertNil(core.snapshot.typing)
        XCTAssertFalse(controller.panel.isShown)
        XCTAssertTrue(controller.codePanel.isShown)
        XCTAssertEqual(system.listenedForFields, [0: held("V"), 1: held("C")])

        // And a login asked to be typed takes the code's place in turn.
        try choose(lookingFor: "me@example.com")
        XCTAssertEqual(stage, .fields)
        XCTAssertNil(core.snapshot.code)
        XCTAssertFalse(controller.codePanel.isShown)
        XCTAssertTrue(controller.panel.isShown)
        XCTAssertEqual(system.listenedForFields, [0: held("1"), 1: held("2"), 2: held("3")])

        // A vault that is locked offers nothing.
        try fillIn()
        XCTAssertTrue(controller.codePanel.isShown)
        core.lock()
        waitUntil("the panel goes with the vault") { !self.controller.codePanel.isShown }
        XCTAssertEqual(system.listenedForFields, [:])
    }

    /// Where the panel goes where the fields are known: beside them, level with their
    /// top, without covering them, and where they are not, where the pointer is.
    func testTheCodePanelIsPutBesideTheFieldsTheLoginWentInto() throws {
        // A screen of 1440 by 900 with its menu bar, and a larger one to its right.
        let first = (
            frame: CGRect(x: 0, y: 0, width: 1440, height: 900),
            visible: CGRect(x: 0, y: 0, width: 1440, height: 875)
        )
        let second = (
            frame: CGRect(x: 1440, y: 0, width: 1920, height: 1080),
            visible: CGRect(x: 1440, y: 0, width: 1920, height: 1055)
        )
        let panel = CGSize(width: 260, height: 120)
        let pointer = CGPoint(x: 100, y: 500)
        // Fields are measured from the top of the main screen downwards, as a browser
        // and the Accessibility interface measure. A panel is put by its top left
        // corner, measured from the bottom upwards.
        let corner = { (fields: CGRect?) in
            CodePanelController.corner(
                for: panel, beside: fields, near: pointer, screens: [first, second])
        }
        // A name and a password in the middle of a page: to their right, level with
        // their top.
        XCTAssertEqual(
            corner(CGRect(x: 500, y: 300, width: 300, height: 80)), CGPoint(x: 812, y: 600))
        // Fields at the right edge of the screen: to their left.
        XCTAssertEqual(
            corner(CGRect(x: 1100, y: 300, width: 300, height: 80)),
            CGPoint(x: 1100 - 12 - 260, y: 600))
        // A form as wide as the screen: below it, and above where there is no room below.
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 300, width: 1300, height: 80)),
            CGPoint(x: 100, y: 900 - 380 - 12))
        XCTAssertEqual(
            corner(CGRect(x: 100, y: 780, width: 1300, height: 80)),
            CGPoint(x: 100, y: 900 - 780 + 12 + 120))
        // On the screen the fields are on.
        XCTAssertEqual(
            corner(CGRect(x: 1640, y: 100, width: 300, height: 80)), CGPoint(x: 1952, y: 800))
        // Fields that are not known, that are nothing, or that are on no screen: where the
        // pointer is.
        let atThePointer = CGPoint(x: 114, y: 486)
        XCTAssertEqual(corner(nil), atThePointer)
        XCTAssertEqual(corner(CGRect(x: 500, y: 300, width: 0, height: 0)), atThePointer)
        XCTAssertEqual(corner(CGRect(x: -5000, y: 300, width: 300, height: 80)), atThePointer)

        // What fills logins in for the system does not say where the fields are. The
        // panel is then put beside what has the keyboard, which the system is asked for,
        // and that is the field that was filled in.
        try open()
        system.focused = CGRect(x: 500, y: 300, width: 300, height: 24)
        var placed: [NSRect] = []
        controller.float = { placed.append($0.frame) }
        try fillIn()
        XCTAssertNil(core.snapshot.code?.near)
        let screens = NSScreen.screens.map { (frame: $0.frame, visible: $0.visibleFrame) }
        let size = controller.codePanel.window.frame.size
        let expected = try XCTUnwrap(
            CodePanelController.corner(
                for: size, beside: system.focused, near: CGPoint(x: 400, y: 300), screens: screens))
        XCTAssertEqual(placed.count, 1)
        XCTAssertEqual(placed.first?.minX, expected.x)
        XCTAssertEqual(placed.first?.maxY, expected.y)
    }

    /// Where the panel goes: just below the pointer and to its right, on the screen the
    /// pointer is on, and wholly on that screen.
    func testTheCodePanelIsPutWhereThePointerIs() {
        // A screen of 1440 by 900 with its menu bar, and a larger one to its right.
        let first = (
            frame: CGRect(x: 0, y: 0, width: 1440, height: 900),
            visible: CGRect(x: 0, y: 0, width: 1440, height: 875)
        )
        let second = (
            frame: CGRect(x: 1440, y: 0, width: 1920, height: 1080),
            visible: CGRect(x: 1440, y: 0, width: 1920, height: 1055)
        )
        let panel = CGSize(width: 260, height: 120)
        // Both are measured as windows are: from the bottom of the main screen upwards.
        let corner = { (pointer: CGPoint?) in
            CodePanelController.corner(for: panel, near: pointer, screens: [first, second])
        }
        // Below the pointer and to its right.
        XCTAssertEqual(corner(CGPoint(x: 400, y: 500)), CGPoint(x: 414, y: 486))
        // At the right edge there is no room to the right, and at the bottom none below.
        XCTAssertEqual(corner(CGPoint(x: 1400, y: 500)), CGPoint(x: 1400 - 14 - 260, y: 486))
        XCTAssertEqual(corner(CGPoint(x: 400, y: 60)), CGPoint(x: 414, y: 60 + 14 + 120))
        // On the screen the pointer is on, and under its menu bar.
        XCTAssertEqual(corner(CGPoint(x: 2000, y: 1070)), CGPoint(x: 2014, y: 1055))
        // Where the pointer is not said to be, or is on no screen, in the corner of the
        // main screen.
        XCTAssertEqual(corner(nil), CGPoint(x: 1440 - 260 - 24, y: 875 - 24))
        XCTAssertEqual(corner(CGPoint(x: -500, y: -500)), CGPoint(x: 1440 - 260 - 24, y: 875 - 24))
        XCTAssertNil(CodePanelController.corner(for: panel, near: nil, screens: []))
    }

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
        // The key is the letter this keyboard has there, which the system is asked.
        system.layOut(Self.french)
        field.performClick(nil)
        XCTAssertTrue(field.take(try press(kVK_ANSI_Q, [.control, .option])))
        XCTAssertEqual(core.typingShortcut, TypingShortcut(control: true, option: true, key: "A"))
        XCTAssertEqual(field.title, "⌃⌥A")
        system.layOut(.american)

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
