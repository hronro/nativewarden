import AppKit

/// The menu bar. There is no nib, so it is put together here.
@MainActor
enum MainMenu {
    static func make() -> NSMenu {
        let name = "NativeWarden"
        let main = NSMenu()

        let app = submenu(of: main, titled: name)
        app.addItem(
            withTitle: String(localized: "About \(name)"),
            action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        app.addItem(.separator())
        let services = NSMenuItem(
            title: String(localized: "Services"), action: nil, keyEquivalent: "")
        services.submenu = NSMenu()
        NSApp.servicesMenu = services.submenu
        app.addItem(services)
        app.addItem(.separator())
        app.addItem(
            withTitle: String(localized: "Hide \(name)"), action: #selector(NSApplication.hide(_:)),
            keyEquivalent: "h")
        app.addItem(
            withTitle: String(localized: "Hide Others"),
            action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h"
        ).keyEquivalentModifierMask = [.command, .option]
        app.addItem(
            withTitle: String(localized: "Show All"),
            action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(
            withTitle: String(localized: "Quit \(name)"),
            action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        let file = submenu(of: main, titled: String(localized: "File"))
        file.addItem(
            withTitle: String(localized: "New Login"), action: #selector(AppDelegate.newLogin(_:)),
            keyEquivalent: "n")
        file.addItem(.separator())
        file.addItem(
            withTitle: String(localized: "Sync Vault"), action: #selector(AppDelegate.syncVault(_:)),
            keyEquivalent: "r")
        file.addItem(
            withTitle: String(localized: "Lock Vault"), action: #selector(AppDelegate.lockVault(_:)),
            keyEquivalent: "l")
        file.addItem(
            withTitle: String(localized: "Log Out…"), action: #selector(AppDelegate.logOut(_:)),
            keyEquivalent: "")
        file.addItem(.separator())
        file.addItem(
            withTitle: String(localized: "Close Window"),
            action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")

        let edit = submenu(of: main, titled: String(localized: "Edit"))
        edit.addItem(
            withTitle: String(localized: "Undo"), action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(
            withTitle: String(localized: "Redo"), action: Selector(("redo:")), keyEquivalent: "Z")
        edit.addItem(.separator())
        edit.addItem(
            withTitle: String(localized: "Cut"), action: #selector(NSText.cut(_:)),
            keyEquivalent: "x")
        edit.addItem(
            withTitle: String(localized: "Copy"), action: #selector(NSText.copy(_:)),
            keyEquivalent: "c")
        edit.addItem(
            withTitle: String(localized: "Paste"), action: #selector(NSText.paste(_:)),
            keyEquivalent: "v")
        edit.addItem(
            withTitle: String(localized: "Select All"), action: #selector(NSText.selectAll(_:)),
            keyEquivalent: "a")
        edit.addItem(.separator())
        edit.addItem(
            withTitle: String(localized: "Find"), action: #selector(AppDelegate.findInVault(_:)),
            keyEquivalent: "f")

        let view = submenu(of: main, titled: String(localized: "View"))
        for (index, scope) in Scope.allCases.enumerated() {
            let item = view.addItem(
                withTitle: scope.label, action: #selector(AppDelegate.showScope(_:)),
                keyEquivalent: "\(index + 1)")
            item.tag = index
        }

        let item = submenu(of: main, titled: String(localized: "Item"))
        item.addItem(
            withTitle: String(localized: "Edit"), action: #selector(AppDelegate.editItem(_:)),
            keyEquivalent: "e")
        item.addItem(
            withTitle: String(localized: "Save"), action: #selector(AppDelegate.saveItem(_:)),
            keyEquivalent: "s")
        item.addItem(.separator())
        // Its title says which way it would go; the app delegate sets it.
        item.addItem(
            withTitle: String(localized: "Add to Favorites"),
            action: #selector(AppDelegate.toggleFavorite(_:)), keyEquivalent: "")
        item.addItem(
            withTitle: String(localized: "Move to Trash"),
            action: #selector(AppDelegate.moveToTrash(_:)), keyEquivalent: "\u{8}")
        item.addItem(
            withTitle: String(localized: "Restore"), action: #selector(AppDelegate.restoreItem(_:)),
            keyEquivalent: "")
        item.addItem(
            withTitle: String(localized: "Delete Permanently…"),
            action: #selector(AppDelegate.deleteItem(_:)), keyEquivalent: "")
        item.addItem(.separator())
        // The shortcuts are the ones Bitwarden's own desktop app uses for the same commands.
        item.addItem(
            withTitle: String(localized: "Copy Username"),
            action: #selector(AppDelegate.copyUsername(_:)), keyEquivalent: "u")
        item.addItem(
            withTitle: String(localized: "Copy Password"),
            action: #selector(AppDelegate.copyPassword(_:)), keyEquivalent: "p")
        item.addItem(
            withTitle: String(localized: "Copy Verification Code"),
            action: #selector(AppDelegate.copyVerificationCode(_:)), keyEquivalent: "t")

        let window = submenu(of: main, titled: String(localized: "Window"))
        window.addItem(
            withTitle: String(localized: "Minimize"),
            action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        window.addItem(
            withTitle: String(localized: "Zoom"), action: #selector(NSWindow.performZoom(_:)),
            keyEquivalent: "")
        window.addItem(.separator())
        window.addItem(
            withTitle: name, action: #selector(AppDelegate.showMainWindow(_:)), keyEquivalent: "0")
        window.addItem(.separator())
        window.addItem(
            withTitle: String(localized: "Bring All to Front"),
            action: #selector(NSApplication.arrangeInFront(_:)), keyEquivalent: "")
        NSApp.windowsMenu = window

        return main
    }

    private static func submenu(of menu: NSMenu, titled title: String) -> NSMenu {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        let submenu = NSMenu(title: title)
        item.submenu = submenu
        menu.addItem(item)
        return submenu
    }
}
