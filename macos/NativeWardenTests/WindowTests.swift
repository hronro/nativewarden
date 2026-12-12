import AppKit
import XCTest

@testable import NativeWarden

/// Main window sizing, responsive column layout, and keyboard deselection.
@MainActor
final class WindowTests: XCTestCase {
    /// Returns the content column and its scroll view's document view for a pane.
    private func column(in stage: Stage, scrolledBy name: String) throws -> (column: NSView, pane: NSView) {
        let scrollView = try XCTUnwrap(stage.find(name, as: NSScrollView.self))
        let document = try XCTUnwrap(scrollView.documentView)
        return (try XCTUnwrap(document.subviews.first), document)
    }

    func testTheWindowIsAsWideAsItIsMadeAndAnItemKeepsToAColumnInTheMiddle() throws {
        let stage = Stage(core: try makeUnlockedCore(in: self))
        defer { stage.close() }
        let core = stage.core
        core.select(itemID: try XCTUnwrap(core.snapshot.items.first).id)
        settle()

        /// Resizes the window and returns its resulting frame size.
        func resize(to size: NSSize) -> NSSize {
            stage.window.setFrame(NSRect(origin: .zero, size: size), display: false)
            stage.window.layoutIfNeeded()
            settle()
            return stage.window.frame.size
        }

        // Full-screen width on a large display: no subview constraint should cap the window
        // width, or the window would leave empty space beneath its full-width toolbar.
        let large = NSSize(width: 2560, height: 1440)
        XCTAssertEqual(resize(to: large), large)
        let shown = try column(in: stage, scrolledBy: "vault.detail")
        XCTAssertGreaterThan(shown.pane.frame.width, 1500)
        XCTAssertEqual(shown.column.frame.width, Metrics.contentWidth, accuracy: 0.5)
        XCTAssertEqual(shown.column.frame.midX, shown.pane.bounds.midX, accuracy: 1)
        stage.render(as: "window-wide")

        // The editor stays centered with its action buttons aligned to the column edge under
        // both overlay scrollbars and legacy (always-visible) scrollbars.
        stage.click("detail.edit")
        settle()
        XCTAssertEqual(resize(to: large), large)
        let scrollView = try XCTUnwrap(stage.find("editor", as: NSScrollView.self))
        for style in [NSScroller.Style.overlay, .legacy] {
            scrollView.scrollerStyle = style
            stage.window.layoutIfNeeded()
            settle()
            let edited = try column(in: stage, scrolledBy: "editor")
            XCTAssertEqual(edited.column.frame.width, Metrics.contentWidth, accuracy: 0.5)
            XCTAssertEqual(edited.column.frame.midX, edited.pane.bounds.midX, accuracy: 1)
            // Compare the button's visual alignment rect rather than its full frame.
            let save = try XCTUnwrap(stage.find("editor.save", as: NSButton.self))
            let seen = try XCTUnwrap(save.superview).convert(
                save.alignmentRect(forFrame: save.frame), to: edited.pane)
            XCTAssertEqual(seen.maxX, edited.column.frame.maxX, accuracy: 1, "\(style.rawValue)")
        }
        scrollView.scrollerStyle = .overlay
        stage.render(as: "window-wide-editor")

        // At a smaller window width, the column shrinks to fill the pane minus margins.
        let small = NSSize(width: 1000, height: 640)
        XCTAssertEqual(resize(to: small), small)
        let narrow = try column(in: stage, scrolledBy: "editor")
        XCTAssertLessThan(narrow.column.frame.width, Metrics.contentWidth)
        XCTAssertEqual(
            narrow.column.frame.width, narrow.pane.frame.width - 2 * Metrics.margin, accuracy: 0.5)
        core.meaning { $0.cancelEdit() }
        settle()
        let back = try column(in: stage, scrolledBy: "vault.detail")
        XCTAssertEqual(
            back.column.frame.width, back.pane.frame.width - 2 * Metrics.margin, accuracy: 0.5)
    }

    /// Pressing Escape clears the selected item regardless of which pane has focus, except
    /// while editing an item (where Escape belongs to the editor).
    func testEscapeLetsGoOfTheSelectedItemWhereverTheKeyboardIs() throws {
        let stage = Stage(core: try makeUnlockedCore(in: self))
        defer { stage.close() }
        let core = stage.core
        let list = try XCTUnwrap(stage.find("vault.list", as: NSTableView.self))
        let places = try XCTUnwrap(stage.find("vault.sidebar", as: NSTableView.self))
        /// Returns the empty-selection placeholder text, if visible.
        func saidOfNoItem() -> String? { stage.text("vault.noSelection") }
        let first = try XCTUnwrap(core.snapshot.items.first).id

        /// Dispatches `cancelOperation(_:)` to the responder chain as Escape does, without
        /// synthesizing a real key event.
        func escape(with responder: NSResponder?) {
            XCTAssertTrue(stage.window.makeFirstResponder(responder))
            stage.window.firstResponder?.tryToPerform(#selector(NSResponder.cancelOperation(_:)), with: nil)
            settle()
        }

        // With nothing selected, Escape is a no-op.
        XCTAssertFalse(core.snapshot.can.contains(.deselect))
        XCTAssertEqual(saidOfNoItem(), "No Item Selected")
        escape(with: list)
        XCTAssertNil(core.snapshot.detail)

        // Escape works whether focus is in the item list, the sidebar, or the window itself.
        for (keyboard, responder) in [("the list", list), ("the places", places), ("the window", nil)] as [(String, NSResponder?)] {
            core.select(itemID: first)
            settle()
            XCTAssertEqual(core.snapshot.detail?.id, first, keyboard)
            XCTAssertTrue(core.snapshot.can.contains(.deselect), keyboard)
            XCTAssertEqual(list.selectedRow, 0, keyboard)
            XCTAssertNil(saidOfNoItem(), keyboard)

            escape(with: responder)
            XCTAssertNil(core.snapshot.detail, keyboard)
            XCTAssertEqual(list.selectedRow, -1, keyboard)
            XCTAssertEqual(saidOfNoItem(), "No Item Selected", keyboard)
        }
        stage.render(as: "window-let-go")

        // While editing an item, deselection is disabled and direct core calls are rejected.
        core.select(itemID: first)
        settle()
        stage.click("detail.edit")
        settle()
        XCTAssertNotNil(core.snapshot.editing)
        XCTAssertFalse(core.snapshot.can.contains(.deselect))
        XCTAssertFalse(stage.controller.letGoOfSelection())
        core.select(itemID: nil)
        settle()
        XCTAssertEqual(core.snapshot.detail?.id, first)
        XCTAssertNotNil(core.snapshot.editing)
        core.meaning { $0.cancelEdit() }
        settle()
    }
}
