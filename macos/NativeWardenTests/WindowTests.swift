import AppKit
import XCTest

@testable import NativeWarden

/// The main window's size: it is as large as it is made, and what is in it finds its place.
@MainActor
final class WindowTests: XCTestCase {
    /// The column of fields in a pane: what the pane's scroll view scrolls holds only it.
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

        /// Makes the window a size and says what size it then is.
        func resize(to size: NSSize) -> NSSize {
            stage.window.setFrame(NSRect(origin: .zero, size: size), display: false)
            stage.window.layoutIfNeeded()
            settle()
            return stage.window.frame.size
        }

        // A large display, all of it, which is what full screen is. Nothing in the window
        // may say that it cannot be that wide: it would then sit in a part of the screen
        // with its toolbar, which fills the screen regardless, out of step above it.
        let large = NSSize(width: 2560, height: 1440)
        XCTAssertEqual(resize(to: large), large)
        let shown = try column(in: stage, scrolledBy: "vault.detail")
        XCTAssertGreaterThan(shown.pane.frame.width, 1500)
        XCTAssertEqual(shown.column.frame.width, Metrics.contentWidth, accuracy: 0.5)
        XCTAssertEqual(shown.column.frame.midX, shown.pane.bounds.midX, accuracy: 1)
        stage.render(as: "window-wide")

        // The editor is in the same place, and so are its buttons, under it.
        stage.click("detail.edit")
        settle()
        XCTAssertEqual(resize(to: large), large)
        let edited = try column(in: stage, scrolledBy: "editor")
        XCTAssertEqual(edited.column.frame.width, Metrics.contentWidth, accuracy: 0.5)
        XCTAssertEqual(edited.column.frame.midX, edited.pane.bounds.midX, accuracy: 1)
        let save = try XCTUnwrap(stage.find("editor.save", as: NSButton.self))
        let saveEnd = save.convert(save.bounds, to: edited.pane).maxX
        XCTAssertEqual(saveEnd, edited.column.frame.maxX, accuracy: 1)
        stage.render(as: "window-wide-editor")

        // Small again, the column is as wide as the pane lets it be, with its margins.
        let small = NSSize(width: 1000, height: 640)
        XCTAssertEqual(resize(to: small), small)
        let narrow = try column(in: stage, scrolledBy: "editor")
        XCTAssertLessThan(narrow.column.frame.width, Metrics.contentWidth)
        XCTAssertEqual(
            narrow.column.frame.width, narrow.pane.frame.width - 2 * Metrics.margin, accuracy: 0.5)
        core.cancelEdit()
        settle()
        let back = try column(in: stage, scrolledBy: "vault.detail")
        XCTAssertEqual(
            back.column.frame.width, back.pane.frame.width - 2 * Metrics.margin, accuracy: 0.5)
    }
}
