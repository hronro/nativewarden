import AppKit

/// Manages NativeWarden's menu bar status item.
///
/// Left-clicking reopens the main window; right-clicking (or Control-clicking) opens a
/// compact context menu with Lock Vault, Settings, and Quit.
@MainActor
final class StatusItemController: NSObject {
    private var item: NSStatusItem?
    /// Invoked on a plain left-click.
    var clicked: () -> Void = {}
    /// Builds the context menu shown on right-click or Control-click.
    var menu: () -> NSMenu = { NSMenu() }

    var isVisible: Bool { item != nil }

    /// Shows or removes the status item in the system menu bar.
    func setVisible(_ visible: Bool) {
        if visible, item == nil {
            let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
            item.button?.image = Symbol.vault.image("NativeWarden")
            item.button?.image?.isTemplate = true
            item.button?.target = self
            item.button?.action = #selector(buttonClicked)
            item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
            self.item = item
        } else if !visible, let item {
            NSStatusBar.system.removeStatusItem(item)
            self.item = nil
        }
    }

    @objc private func buttonClicked() {
        let event = NSApp.currentEvent
        let wantsMenu =
            event?.type == .rightMouseUp || event?.modifierFlags.contains(.control) == true
        guard wantsMenu, let item else {
            clicked()
            return
        }
        // Attach the menu only for this click so subsequent left-clicks trigger `buttonClicked`.
        item.menu = menu()
        item.button?.performClick(nil)
        item.menu = nil
    }

    /// Builds the menu bar context menu, including Lock Vault only when `canLock` is `true`.
    static func menu(offeringToLock canLock: Bool) -> NSMenu {
        let menu = NSMenu()
        menu.addItem(
            withTitle: String(localized: "Open NativeWarden"),
            action: #selector(AppDelegate.showMainWindow(_:)), keyEquivalent: "")
        menu.addItem(.separator())
        let lock = menu.addItem(
            withTitle: String(localized: "Lock Vault"), action: #selector(AppDelegate.lockVault(_:)),
            keyEquivalent: "")
        lock.isHidden = !canLock
        menu.addItem(
            withTitle: String(localized: "Settings…"),
            action: #selector(AppDelegate.showSettings(_:)), keyEquivalent: "")
        menu.addItem(.separator())
        menu.addItem(
            withTitle: String(localized: "Quit NativeWarden"),
            action: #selector(NSApplication.terminate(_:)), keyEquivalent: "")
        return menu
    }
}
