import AppKit
import Carbon.HIToolbox

/// The app's place in the menu bar: a click brings up the quick look into the vault, and a
/// right click the few things an app is asked for from there.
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

    /// What the menu bar's menu offers, for the state the vault is in.
    static func menu(for screen: Screen) -> NSMenu {
        let menu = NSMenu()
        menu.addItem(
            withTitle: String(localized: "Open NativeWarden"),
            action: #selector(AppDelegate.showMainWindow(_:)), keyEquivalent: "")
        menu.addItem(
            withTitle: String(localized: "Quick Access"),
            action: #selector(AppDelegate.showQuickAccess(_:)), keyEquivalent: "")
        menu.addItem(.separator())
        let lock = menu.addItem(
            withTitle: String(localized: "Lock Vault"), action: #selector(AppDelegate.lockVault(_:)),
            keyEquivalent: "")
        lock.isHidden = screen != .unlocked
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

/// A key that brings up the quick look from anywhere, as the setting numbers them.
enum QuickAccessKey: UInt64, CaseIterable {
    case controlOptionSpace = 1
    case shiftCommandSpace = 2
    case optionCommandBackslash = 3

    /// The setting's value for it. Zero, which is no key, and anything unknown are `nil`.
    init?(setting: UInt64) {
        self.init(rawValue: setting)
    }

    /// As the system writes it in menus.
    var label: String {
        switch self {
        case .controlOptionSpace: "⌃⌥Space"
        case .shiftCommandSpace: "⇧⌘Space"
        case .optionCommandBackslash: "⌥⌘\\"
        }
    }

    /// The key and what is held with it, as the system's hot key service wants them.
    fileprivate var code: (key: UInt32, modifiers: UInt32) {
        switch self {
        case .controlOptionSpace: (UInt32(kVK_Space), UInt32(controlKey | optionKey))
        case .shiftCommandSpace: (UInt32(kVK_Space), UInt32(shiftKey | cmdKey))
        case .optionCommandBackslash: (UInt32(kVK_ANSI_Backslash), UInt32(optionKey | cmdKey))
        }
    }
}

/// A key that the system hands to this app wherever it is pressed.
///
/// This is the system's hot key service, which needs no permission from the user: it does
/// not watch the keyboard, it is told by the system when the one combination is pressed.
@MainActor
final class HotKey {
    private var reference: EventHotKeyRef?
    private static var handler: EventHandlerRef?
    /// What each registered key does, by the number it was registered under.
    private static var actions: [UInt32: () -> Void] = [:]
    private static var lastNumber: UInt32 = 0
    private let number: UInt32

    /// Registers the key, or gives `nil` if the system will not have it: another app may
    /// hold the same one.
    init?(_ key: QuickAccessKey, pressed: @escaping () -> Void) {
        Self.installHandler()
        Self.lastNumber += 1
        number = Self.lastNumber
        let identifier = EventHotKeyID(signature: OSType(0x4E57_514B), id: number)  // "NWQK"
        let status = RegisterEventHotKey(
            key.code.key, key.code.modifiers, identifier, GetApplicationEventTarget(), 0,
            &reference)
        guard status == noErr, reference != nil else { return nil }
        Self.actions[number] = pressed
    }

    /// Gives the key back to the system. Whoever registered it does this when it is no
    /// longer wanted; nothing does it for them.
    func release() {
        if let reference {
            UnregisterEventHotKey(reference)
        }
        reference = nil
        Self.actions[number] = nil
    }

    /// One handler for all of them, installed the first time a key is registered.
    private static func installHandler() {
        guard handler == nil else { return }
        var kind = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(
            GetApplicationEventTarget(),
            { _, event, _ in
                var identifier = EventHotKeyID()
                let status = GetEventParameter(
                    event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID),
                    nil, MemoryLayout<EventHotKeyID>.size, nil, &identifier)
                guard status == noErr else { return status }
                let number = identifier.id
                // The system calls this on the main thread, which is where the app lives.
                MainActor.assumeIsolated {
                    HotKey.actions[number]?()
                }
                return noErr
            }, 1, &kind, nil, &handler)
    }
}
