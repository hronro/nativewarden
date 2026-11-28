import AppKit
import XCTest

@testable import NativeWarden

/// A core in a directory of its own, which is removed afterwards. It answers no command line:
/// that is the real app's to do, with the real vault.
@MainActor
func makeCore(in test: XCTestCase) throws -> Core {
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("nativewarden-tests-\(UUID().uuidString)", isDirectory: true)
    test.addTeardownBlock {
        try? FileManager.default.removeItem(at: directory)
    }
    return try Core(dataDirectory: directory, hostsAgent: false)
}

extension XCTestCase {
    /// Waits, by being told of changes, until the core's snapshot satisfies `wanted`.
    @MainActor
    func wait(
        for core: Core, toShow what: String, timeout: TimeInterval = 30,
        file: StaticString = #filePath, line: UInt = #line,
        _ wanted: @escaping @MainActor (Snapshot) -> Bool
    ) {
        if wanted(core.snapshot) { return }
        let reached = expectation(description: what)
        // The observer is called on the main thread, where the notification is posted.
        nonisolated(unsafe) var isDone = false
        let observer = NotificationCenter.default.addObserver(
            forName: .coreDidChange, object: core, queue: nil
        ) { _ in
            MainActor.assumeIsolated {
                if !isDone, wanted(core.snapshot) {
                    isDone = true
                    reached.fulfill()
                }
            }
        }
        wait(for: [reached], timeout: timeout)
        NotificationCenter.default.removeObserver(observer)
        if !isDone {
            XCTFail("the core never showed \(what); it shows \(core.snapshot)", file: file, line: line)
        }
    }

    /// Whether the whole of `text` matches a regular expression. Swift's own `Regex` needs a
    /// newer system than the oldest the app runs on.
    func matches(_ text: String, _ pattern: String) -> Bool {
        text.range(of: "^(?:\(pattern))$", options: .regularExpression) != nil
    }

    /// Lets the main run loop turn for a moment, for layout and for work queued on it.
    @MainActor
    func settle(_ seconds: TimeInterval = 0.05) {
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
    }
}

/// The app as the real one puts itself together, delegate, window and all, around a core of
/// the test's own, and with a window that is never put on screen.
@MainActor
final class Stage {
    let core: Core
    let pasteboard: NSPasteboard
    /// What carries out the menu and toolbar commands.
    let delegate = AppDelegate()
    let controller: MainWindowController
    let window: NSWindow

    init(core: Core) {
        self.core = core
        // Never the general pasteboard: that one is the user's.
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
        delegate.start(with: core, pasteboard: pasteboard)
        controller = delegate.mainWindow!
        window = controller.window!
        window.setFrame(NSRect(x: 0, y: 0, width: 920, height: 620), display: false)
        window.layoutIfNeeded()
    }

    func close() {
        pasteboard.releaseGlobally()
        window.close()
    }

    /// Whether the menu item or toolbar button for a command would be enabled now.
    func offers(_ command: Selector) -> Bool {
        delegate.validateUserInterfaceItem(
            NSMenuItem(title: "", action: command, keyEquivalent: ""))
    }

    /// Types into the search field in the toolbar.
    func search(for text: String) {
        let field = controller.searchField
        field.stringValue = text
        _ = field.sendAction(field.action, to: field.target)
    }

    /// The view with this name, wherever it is in the window. Hidden views are not found.
    func find<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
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

    /// The text of the label or field with this name, or `nil` if it is not showing.
    func text(_ name: String) -> String? {
        find(name, as: NSTextField.self)?.stringValue
    }

    func type(_ text: String, into name: String, file: StaticString = #filePath, line: UInt = #line) {
        guard let field = find(name, as: NSTextField.self) else {
            return XCTFail("there is no field named \(name)", file: file, line: line)
        }
        field.stringValue = text
        // What a field tells its delegate when the user types.
        NotificationCenter.default.post(name: NSControl.textDidChangeNotification, object: field)
    }

    func click(_ name: String, file: StaticString = #filePath, line: UInt = #line) {
        guard let button = find(name, as: NSButton.self) else {
            return XCTFail("there is no button named \(name)", file: file, line: line)
        }
        XCTAssertTrue(button.isEnabled, "the button \(name) is disabled", file: file, line: line)
        button.performClick(nil)
    }

    /// Saves a picture of the window's content, if the tests were asked for pictures by
    /// setting `NW_RENDER_DIR`. This is how the screens can be looked at without anything
    /// being put on, or captured from, the display.
    func render(as name: String) {
        // The view around the content draws the title bar and the toolbar.
        guard let directory = ProcessInfo.processInfo.environment["NW_RENDER_DIR"],
            !directory.isEmpty, let view = window.contentView?.superview ?? window.contentView
        else { return }
        window.layoutIfNeeded()
        view.layoutSubtreeIfNeeded()
        guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        let folder = URL(fileURLWithPath: directory, isDirectory: true)
        let url = folder.appendingPathComponent("\(name).png")
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try? bitmap.representation(using: .png, properties: [:])?.write(to: url)
    }
}
