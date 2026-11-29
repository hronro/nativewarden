import AppKit
import XCTest

@testable import NativeWarden

/// The password generator: what a password is made of is chosen in its window, holds at
/// once and for good, and is what the die in an item's editor goes by as well.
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
        // Making passwords takes no vault: nobody is logged in here.
        let core = try makeCore(in: self)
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

        // Copied, it is on the clipboard as a secret, which clipboard managers leave alone.
        try XCTUnwrap(find("generator.copy", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(pasteboard.string(forType: .string), generator.password)
        XCTAssertNotNil(pasteboard.string(forType: .concealed))

        // Changed somewhere else, the choices here follow.
        core.set(.generatorLength, to: 12)
        XCTAssertEqual(length.titleOfSelectedItem, "12 characters")
    }

    func testTheDieInAnEditorMakesPasswordsTheSameWay() throws {
        let stage = Stage(core: try makeUnlockedCore(in: self))
        defer { stage.close() }
        let core = stage.core
        core.set(.generatorLength, to: 40)
        for kind in [Setting.generatorUppercase, .generatorDigits, .generatorSymbols] {
            core.set(kind, to: 0)
        }

        core.newItem(.login)
        settle()
        XCTAssertNotNil(stage.find("editor.generatorOptions"))
        stage.click("editor.generate")
        let password = try XCTUnwrap(
            core.draft()?.fields.first { $0.role == .password }?.value)
        XCTAssertEqual(password.count, 40)
        XCTAssertTrue(password.allSatisfy { $0.isLowercase && $0.isLetter }, password)
        core.cancelEdit()
    }
}
