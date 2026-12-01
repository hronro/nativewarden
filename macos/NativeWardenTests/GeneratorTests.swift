import AppKit
import XCTest

@testable import NativeWarden

/// The password generator: what a password is made of is chosen in its window or next to a
/// password field, holds at once and for good, and is what both go by.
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
        // What is hidden is not there, as far as someone looking at the window can tell.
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
        // What a password is made of is a setting, and is chosen with the vault open.
        let core = try makeUnlockedCore(in: self)
        // Never the general pasteboard: that one is the user's.
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
        generator = GeneratorWindowController(
            core: core, clipboard: Clipboard(pasteboard: pasteboard, clearsAfter: nil))
        let shown = try XCTUnwrap(find("generator.password", as: NSTextField.self))
        let length = try XCTUnwrap(find("generator.length", as: NSPopUpButton.self))

        // One is there as soon as the window is: twenty characters of every kind.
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
        // It is there to be looked at and copied whole. Text that can be selected is drawn
        // plain while it is, and the colours would come and go.
        XCTAssertFalse(shown.isSelectable)

        // Another on request.
        try XCTUnwrap(find("generator.again", as: NSButton.self)).performClick(nil)
        XCTAssertNotEqual(generator.password, first)
        XCTAssertEqual(shown.stringValue, generator.password)

        // Longer, which makes a new one at once and is kept.
        length.selectItem(withTitle: "32 characters")
        length.sendAction(length.action, to: length.target)
        XCTAssertEqual(generator.password.count, 32)
        XCTAssertEqual(core.setting(.generatorLength).value, 32)

        // Digits only, and none that are taken for letters.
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

        // The last kind cannot be turned off, since there would be nothing to make a
        // password of. The box goes back to what holds, the reason is given, and the
        // password that was showing stays.
        let kept = generator.password
        try box(.generatorDigits).performClick(nil)
        XCTAssertEqual(try box(.generatorDigits).state, .on)
        XCTAssertEqual(core.setting(.generatorDigits).value, 1)
        XCTAssertNotNil(find("generator.problem"))
        XCTAssertEqual(generator.password, kept)
        // The next choice that can be made takes the complaint away.
        try box(.generatorLowercase).performClick(nil)
        XCTAssertNil(find("generator.problem"))
        XCTAssertNotEqual(generator.password, kept)

        // However short or long the password, the button that makes another is in the
        // same place, at the end of the line, and the window is as tall as what is in it.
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
        // The password ends before the button begins, and takes the lines it needs.
        let text = shown.convert(shown.bounds, to: content)
        XCTAssertLessThanOrEqual(text.maxX, long.button.minX)
        XCTAssertGreaterThan(text.height, 60)

        // Copied, it is on the clipboard as a secret, which clipboard managers leave alone.
        try XCTUnwrap(find("generator.copy", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(pasteboard.string(forType: .string), generator.password)
        XCTAssertNotNil(pasteboard.string(forType: .concealed))

        // Changed somewhere else, the choices here follow.
        core.set(.generatorLength, to: 12)
        XCTAssertEqual(length.titleOfSelectedItem, "12 characters")

        // With the vault locked a password is made all the same, as the settings have it,
        // and what it is made of is not changed: the choices are greyed, and say why.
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
        // Nobody is logged in here. A password is made, twenty characters of every kind,
        // which is how it is when nothing has been chosen. Nothing is chosen now either:
        // whoever logs in next would find it made.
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
        // Letters, digits and symbols each in a colour of their own, every time.
        let letter: NSColor = try XCTUnwrap(attribute(.foregroundColor, at: 0))
        let digit: NSColor = try XCTUnwrap(attribute(.foregroundColor, at: 2))
        let symbol: NSColor = try XCTUnwrap(attribute(.foregroundColor, at: 4))
        XCTAssertNotEqual(letter, digit)
        XCTAssertNotEqual(letter, symbol)
        XCTAssertNotEqual(digit, symbol)
        XCTAssertEqual(attribute(.foregroundColor, at: 6), letter)
        // A password has no words to keep whole: a line ends where there is no more room.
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

        // The button next to it brings up the choices, and only them: not the generator's
        // window, whose password would have nothing to do with this field.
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

        // A choice made here holds, and leaves what is in the field alone.
        length.selectItem(withTitle: "16 characters")
        length.sendAction(length.action, to: length.target)
        try XCTUnwrap(choice("generator.generatorDigits", as: NSButton.self)).performClick(nil)
        try XCTUnwrap(choice("generator.generatorLowercase", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(core.setting(.generatorLength).value, 16)
        XCTAssertEqual(core.setting(.generatorDigits).value, 1)
        XCTAssertEqual(core.setting(.generatorLowercase).value, 0)
        XCTAssertEqual(draftPassword(), first)
        // What cannot be chosen is refused here as it is in the window, and why is said.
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

        // The next password generated for the field is made the new way.
        stage.click("editor.generate")
        let second = try XCTUnwrap(draftPassword())
        XCTAssertEqual(second.count, 16)
        XCTAssertTrue(second.allSatisfy(\.isNumber), second)
        core.meaning { $0.cancelEdit() }
    }
}
