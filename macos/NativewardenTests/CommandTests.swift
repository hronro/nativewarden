import AppKit
import XCTest

@testable import Nativewarden

/// The menu bar and the commands behind it.
@MainActor
final class CommandTests: XCTestCase {
    /// Every item in the menu bar that does something, with the menu it is in.
    private func commands(in menu: NSMenu, under path: String = "") -> [(String, NSMenuItem)] {
        menu.items.flatMap { item -> [(String, NSMenuItem)] in
            let name = path.isEmpty ? item.title : "\(path) > \(item.title)"
            if let submenu = item.submenu { return commands(in: submenu, under: name) }
            return item.action == nil ? [] : [(name, item)]
        }
    }

    func testEveryMenuCommandHasSomeoneToCarryItOut() {
        // An action nobody implements is a menu item that is grey for ever, and nothing says
        // so when it is built: a selector is only a name.
        let delegate = AppDelegate()
        let recipients: [AnyClass] = [NSApplication.self, NSWindow.self, NSText.self, UndoManager.self]
        for (name, item) in commands(in: MainMenu.make()) {
            let action = item.action!
            let isHandled =
                delegate.responds(to: action)
                || recipients.contains { $0.instancesRespond(to: action) }
            XCTAssertTrue(isHandled, "nothing carries out \(name) (\(action))")
        }
    }

    func testNoTwoMenuCommandsShareAShortcut() {
        var seen: [String: String] = [:]
        for (name, item) in commands(in: MainMenu.make()) where !item.keyEquivalent.isEmpty {
            let shortcut = "\(item.keyEquivalentModifierMask.rawValue)+\(item.keyEquivalent)"
            XCTAssertNil(seen[shortcut], "\(name) has the shortcut of \(seen[shortcut] ?? "")")
            seen[shortcut] = name
        }
    }

    func testWithNobodyLoggedInThereIsNothingToLockSyncOrCopy() throws {
        let stage = Stage(core: try makeCore(in: self))
        defer { stage.close() }
        let delegate = stage.delegate

        let unavailable: [Selector] = [
            #selector(AppDelegate.syncVault(_:)), #selector(AppDelegate.lockVault(_:)),
            #selector(AppDelegate.logOut(_:)), #selector(AppDelegate.findInVault(_:)),
            #selector(AppDelegate.copyUsername(_:)), #selector(AppDelegate.copyPassword(_:)),
            #selector(AppDelegate.copyVerificationCode(_:)),
        ]
        for action in unavailable {
            let item = NSMenuItem(title: "", action: action, keyEquivalent: "")
            XCTAssertFalse(delegate.validateUserInterfaceItem(item), "\(action)")
            // A toolbar button asks the same question and gets the same answer.
            let button = NSToolbarItem(itemIdentifier: NSToolbarItem.Identifier("test"))
            button.action = action
            XCTAssertFalse(delegate.validateUserInterfaceItem(button), "\(action)")
        }
        let window = NSMenuItem(
            title: "", action: #selector(AppDelegate.showMainWindow(_:)), keyEquivalent: "")
        XCTAssertTrue(delegate.validateUserInterfaceItem(window))
    }

    func testADelegateWithNoCoreOffersNothing() {
        let item = NSMenuItem(
            title: "", action: #selector(AppDelegate.showMainWindow(_:)), keyEquivalent: "")
        XCTAssertFalse(AppDelegate().validateUserInterfaceItem(item))
    }
}
