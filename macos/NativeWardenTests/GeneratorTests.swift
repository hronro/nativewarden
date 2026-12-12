import AppKit
import XCTest

@testable import NativeWarden

/// Tests for the password generator window and the editor's generator options popover.
@MainActor
final class GeneratorTests: XCTestCase {
    private var generator: GeneratorWindowController!
    private var pasteboard: NSPasteboard!

    override func tearDown() async throws {
        generator?.window?.close()
        generator = nil
        pasteboard?.releaseGlobally()
        pasteboard = nil
    }

    private func find<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        // Skip hidden views so lookups match what is actually visible in the window.
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return generator.window?.contentView.flatMap(search)
    }

    private func box(_ setting: Setting) throws -> NSButton {
        try XCTUnwrap(find("generator.\(setting)", as: NSButton.self))
    }

    func testAPasswordIsMadeTheWayTheChoicesSayAndCopiedAsASecret() throws {
        // Generator options are stored as vault settings, so unlock the vault first.
        let core = try makeUnlockedCore(in: self)
        // Never touch the general pasteboard; that belongs to the user.
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
        generator = GeneratorWindowController(
            core: core, clipboard: Clipboard(pasteboard: pasteboard, clearsAfter: nil))
        let shown = try XCTUnwrap(find("generator.password", as: NSTextField.self))
        let length = try XCTUnwrap(find("generator.length", as: NSPopUpButton.self))

        // Opening the window immediately generates a 20-character password using all sets.
        let first = generator.password
        XCTAssertEqual(first.count, 20)
        XCTAssertEqual(shown.stringValue, first)
        XCTAssertEqual(length.titleOfSelectedItem, "20 characters")
        for kind in [Setting.generatorUppercase, .generatorLowercase, .generatorDigits, .generatorSymbols] {
            XCTAssertEqual(try box(kind).state, .on, "\(kind)")
        }
        XCTAssertEqual(try box(.generatorAvoidAmbiguous).state, .off)
        XCTAssertEqual(try box(.generatorUppercase).title, "A–Z")
        if let window = generator.window {
            render(window, as: "generator")
        }
        // Keep the field non-selectable so AppKit's field editor doesn't strip syntax colors.
        XCTAssertFalse(shown.isSelectable)

        // Clicking Regenerate produces a new password.
        try XCTUnwrap(find("generator.again", as: NSButton.self)).performClick(nil)
        XCTAssertNotEqual(generator.password, first)
        XCTAssertEqual(shown.stringValue, generator.password)

        // Changing length immediately generates a new password and persists the setting.
        length.selectItem(withTitle: "32 characters")
        length.sendAction(length.action, to: length.target)
        XCTAssertEqual(generator.password.count, 32)
        XCTAssertEqual(core.setting(.generatorLength).value, 32)

        // Restrict to digits only, then exclude visually ambiguous characters (0, 1).
        for kind in [Setting.generatorUppercase, .generatorLowercase, .generatorSymbols] {
            try box(kind).performClick(nil)
            XCTAssertEqual(core.setting(kind).value, 0)
        }
        XCTAssertTrue(generator.password.allSatisfy(\.isNumber), generator.password)
        try box(.generatorAvoidAmbiguous).performClick(nil)
        for _ in 0..<20 {
            generator.generateAgain()
            XCTAssertFalse(generator.password.contains { "01".contains($0) }, generator.password)
            XCTAssertEqual(generator.password.count, 32)
        }

        // At least one character class must remain enabled: clicking the last one reverts
        // the checkbox, shows an error message, and preserves the current password.
        let kept = generator.password
        try box(.generatorDigits).performClick(nil)
        XCTAssertEqual(try box(.generatorDigits).state, .on)
        XCTAssertEqual(core.setting(.generatorDigits).value, 1)
        XCTAssertNotNil(find("generator.problem"))
        XCTAssertEqual(generator.password, kept)
        // Making a valid change clears the error and regenerates the password.
        try box(.generatorLowercase).performClick(nil)
        XCTAssertNil(find("generator.problem"))
        XCTAssertNotEqual(generator.password, kept)

        // Regardless of password length, the Regenerate button stays right-aligned and the
        // window height adjusts to fit its content.
        let again = try XCTUnwrap(find("generator.again", as: NSButton.self))
        let window = try XCTUnwrap(generator.window)
        let content = try XCTUnwrap(window.contentView)
        func measure(_ title: String, as name: String) -> (button: NSRect, height: CGFloat) {
            length.selectItem(withTitle: title)
            length.sendAction(length.action, to: length.target)
            content.layoutSubtreeIfNeeded()
            render(window, as: name)
            XCTAssertEqual(content.frame.height, content.fittingSize.height, accuracy: 0.5, title)
            return (again.convert(again.bounds, to: content), content.frame.height)
        }
        let short = measure("8 characters", as: "generator-short")
        let long = measure("128 characters", as: "generator-long")
        XCTAssertEqual(generator.password.count, 128)
        XCTAssertEqual(short.button.maxX, long.button.maxX, accuracy: 0.5)
        XCTAssertGreaterThan(short.button.maxX, content.bounds.maxX - 50)
        XCTAssertGreaterThan(long.height, short.height + 30)
        // The password wraps across lines without overlapping the Regenerate button.
        let text = shown.convert(shown.bounds, to: content)
        XCTAssertLessThanOrEqual(text.maxX, long.button.minX)
        XCTAssertGreaterThan(text.height, 60)

        // Copying marks the pasteboard item as concealed so clipboard managers ignore it.
        try XCTUnwrap(find("generator.copy", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(pasteboard.string(forType: .string), generator.password)
        XCTAssertNotNil(pasteboard.string(forType: .concealed))

        // External changes to core settings update the generator window controls.
        core.set(.generatorLength, to: 12)
        XCTAssertEqual(length.titleOfSelectedItem, "12 characters")

        // While locked, generating passwords still works using saved settings, but changing
        // options is disabled with an explanatory note.
        XCTAssertTrue(length.isEnabled)
        XCTAssertNil(find("generator.locked", as: NSTextField.self))
        core.lock()
        XCTAssertFalse(length.isEnabled)
        XCTAssertFalse(try box(.generatorSymbols).isEnabled)
        XCTAssertNotNil(find("generator.locked", as: NSTextField.self))
        try XCTUnwrap(find("generator.again", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(generator.password.count, 12)
        core.set(.generatorLength, to: 20)
        XCTAssertEqual(core.setting(.generatorLength).value, 12)
        XCTAssertEqual(length.titleOfSelectedItem, "12 characters")
    }

    func testMakingAPasswordTakesNoVaultAndItsChoicesTakeAnOpenOne() throws {
        // Even when logged out, the generator produces default 20-character passwords while
        // keeping settings controls disabled so they cannot be modified before login.
        let core = try makeCore(in: self)
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
        generator = GeneratorWindowController(
            core: core, clipboard: Clipboard(pasteboard: pasteboard, clearsAfter: nil))
        XCTAssertEqual(generator.password.count, 20)
        let length = try XCTUnwrap(find("generator.length", as: NSPopUpButton.self))
        XCTAssertFalse(length.isEnabled)
        XCTAssertFalse(try box(.generatorSymbols).isEnabled)
        XCTAssertNotNil(find("generator.locked", as: NSTextField.self))
        XCTAssertFalse(core.snapshot.can.contains(.changeSettings))
        core.set(.generatorLength, to: 12)
        XCTAssertEqual(core.setting(.generatorLength).value, 20)
        XCTAssertEqual(core.snapshot.problem?.kind, .notLoggedIn)
    }

    func testAPasswordIsShownInItsColoursAndBrokenWhereTheLineEnds() throws {
        let shown = GeneratorWindowController.displayed("ab12!?Cd")
        XCTAssertEqual(shown.string, "ab12!?Cd")
        func attribute<Value>(_ key: NSAttributedString.Key, at index: Int) -> Value? {
            shown.attribute(key, at: index, effectiveRange: nil) as? Value
        }
        // Letters, digits, and symbols each use a distinct foreground color.
        let letter: NSColor = try XCTUnwrap(attribute(.foregroundColor, at: 0))
        let digit: NSColor = try XCTUnwrap(attribute(.foregroundColor, at: 2))
        let symbol: NSColor = try XCTUnwrap(attribute(.foregroundColor, at: 4))
        XCTAssertNotEqual(letter, digit)
        XCTAssertNotEqual(letter, symbol)
        XCTAssertNotEqual(digit, symbol)
        XCTAssertEqual(attribute(.foregroundColor, at: 6), letter)
        // Passwords wrap by character rather than word boundaries.
        for index in 0..<shown.length {
            let paragraph: NSParagraphStyle = try XCTUnwrap(attribute(.paragraphStyle, at: index))
            XCTAssertEqual(paragraph.lineBreakMode, .byCharWrapping)
        }
    }

    func testAnEditorOffersTheChoicesNextToThePasswordAndGeneratesByThem() throws {
        let stage = Stage(core: try makeUnlockedCore(in: self))
        defer { stage.close() }
        let core = stage.core
        core.set(.generatorLength, to: 40)
        for kind in [Setting.generatorUppercase, .generatorDigits, .generatorSymbols] {
            core.set(kind, to: 0)
        }

        core.newItem(.login)
        settle()
        func draftPassword() -> String? {
            core.draft()?.fields.first { $0.role == .password }?.value
        }
        stage.click("editor.generate")
        let first = try XCTUnwrap(draftPassword())
        XCTAssertEqual(first.count, 40)
        XCTAssertTrue(first.allSatisfy { $0.isLowercase && $0.isLetter }, first)

        // The options button opens a compact popover (not the full generator window) so the
        // user can adjust settings right next to the password field.
        let editor = try XCTUnwrap(stage.controller.root.vault?.editor)
        XCTAssertNil(editor.generatorOptions)
        stage.click("editor.generatorOptions")
        XCTAssertNil(stage.delegate.generatorWindow)
        let popover = try XCTUnwrap(editor.generatorOptions)
        let choices = try XCTUnwrap(popover.contentViewController?.view)
        func choice<View: NSView>(_ name: String, as type: View.Type) -> View? {
            func search(_ view: NSView) -> View? {
                if view.isHidden { return nil }
                if view.identifier?.rawValue == name, let match = view as? View { return match }
                return view.subviews.lazy.compactMap(search).first
            }
            return search(choices)
        }
        XCTAssertNil(choice("generator.password", as: NSTextField.self))
        XCTAssertNil(choice("generator.copy", as: NSButton.self))
        let length = try XCTUnwrap(choice("generator.length", as: NSPopUpButton.self))
        XCTAssertEqual(length.titleOfSelectedItem, "40 characters")
        XCTAssertEqual(choice("generator.generatorDigits", as: NSButton.self)?.state, .off)

        // Changing options in the popover persists immediately without altering the current field.
        length.selectItem(withTitle: "16 characters")
        length.sendAction(length.action, to: length.target)
        try XCTUnwrap(choice("generator.generatorDigits", as: NSButton.self)).performClick(nil)
        try XCTUnwrap(choice("generator.generatorLowercase", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(core.setting(.generatorLength).value, 16)
        XCTAssertEqual(core.setting(.generatorDigits).value, 1)
        XCTAssertEqual(core.setting(.generatorLowercase).value, 0)
        XCTAssertEqual(draftPassword(), first)
        // Invalid changes (such as disabling the last character class) show an error here too.
        try XCTUnwrap(choice("generator.generatorDigits", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(core.setting(.generatorDigits).value, 1)
        XCTAssertNotNil(choice("generator.problem", as: NSView.self))
        let picture = NSWindow(
            contentRect: NSRect(origin: .zero, size: choices.fittingSize), styleMask: [.titled],
            backing: .buffered, defer: false)
        picture.isReleasedWhenClosed = false
        picture.contentView = choices
        render(picture, as: "editor-generator-options")
        picture.close()

        // Subsequent clicks on Generate use the updated settings.
        stage.click("editor.generate")
        let second = try XCTUnwrap(draftPassword())
        XCTAssertEqual(second.count, 16)
        XCTAssertTrue(second.allSatisfy(\.isNumber), second)
        core.meaning { $0.cancelEdit() }
    }
}
