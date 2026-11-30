import AppKit

/// The app's place in the menu bar, which is where it is found while it has no window open
/// and is not in the Dock: a click brings the window back, and a right click the few things
/// an app is asked for from there, quitting among them.
@MainActor
final class StatusItemController: NSObject {
    private var item: NSStatusItem?
    /// What a click does.
    var clicked: () -> Void = {}
    /// The menu a right click, or a click with Control, brings up. Made each time it is
    /// asked for, since what it offers depends on the state of the vault.
    var menu: () -> NSMenu = { NSMenu() }

    var isVisible: Bool { item != nil }

    /// Puts the icon in the menu bar, or takes it out.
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
        // Shown once, from the icon, and then taken off again so that the next plain
        // click is a click.
        item.menu = menu()
        item.button?.performClick(nil)
        item.menu = nil
    }

    /// What the menu bar's menu offers. Locking is in it where the core says the vault can
    /// be locked.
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
