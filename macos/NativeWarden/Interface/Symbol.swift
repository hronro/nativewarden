import AppKit

/// SF Symbols used throughout the macOS app.
///
/// Centralizing symbol names here allows automated tests to verify that every symbol exists
/// on the minimum supported macOS version, preventing blank icon-only buttons.
enum Symbol: String, CaseIterable {
    // Item types.
    case login = "key.fill"
    case secureNote = "note.text"
    case card = "creditcard.fill"
    case identity = "person.text.rectangle.fill"
    case sshKey = "terminal.fill"
    case otherItem = "questionmark.square.dashed"
    case send = "paperplane.fill"

    // Sidebar scopes.
    case allItems = "square.grid.2x2"
    case favorites = "star"
    case folder = "folder"
    case noFolder = "tray"
    case trash = "trash"
    case logins = "key"
    case cards = "creditcard"
    case identities = "person.text.rectangle"
    case sshKeys = "terminal"
    case sends = "paperplane"
    case collection = "shippingbox"

    // Vault and toolbar actions.
    case vault = "lock.shield.fill"
    case locked = "lock.fill"
    case touchID = "touchid"
    case watch = "applewatch"
    case unlocked = "lock.open"
    case lock = "lock"
    case sync = "arrow.triangle.2.circlepath"
    case add = "plus"
    case search = "magnifyingglass"
    case nothingSelected = "rectangle.stack"
    case nothingFound = "magnifyingglass.circle"

    // Item and field actions.
    case favorite = "star.fill"
    case edit = "pencil"
    case restore = "arrow.uturn.backward"
    case show = "eye"
    case hide = "eye.slash"
    case openInBrowser = "safari"
    case copy = "doc.on.doc"
    case copied = "checkmark"
    case website = "globe"
    case attachment = "paperclip"
    case download = "arrow.down.circle"
    case link = "link"
    case history = "clock.arrow.circlepath"

    // Editor and settings.
    case addRow = "plus.circle.fill"
    case removeRow = "minus.circle.fill"
    // Use a circular arrow for generation; a die icon is easily mistaken for the copy icon at
    // small sizes.
    case generate = "arrow.clockwise"
    case generatorOptions = "slider.horizontal.3"
    case settings = "gearshape"
    // Settings tabs without a shared symbol above.
    case autoFill = "rectangle.and.pencil.and.ellipsis"
    case typing = "keyboard"
    case paste = "doc.on.clipboard"
    case warning = "exclamationmark.triangle.fill"
    case close = "xmark.circle.fill"

    /// Creates an SF Symbol image with the given accessibility description.
    func image(_ description: String) -> NSImage? {
        NSImage(systemSymbolName: rawValue, accessibilityDescription: description)
    }
}

extension DeviceProof {
    /// SF Symbol representing this biometric or device unlock method.
    var symbol: Symbol {
        switch self {
        case .fingerprint: return .touchID
        case .watch: return .watch
        }
    }
}

extension NSButton {
    /// Creates a borderless icon-only button, such as inline field action buttons.
    static func symbol(
        _ symbol: Symbol, described description: String, target: AnyObject?, action: Selector
    ) -> NSButton {
        let button = NSButton(
            image: symbol.image(description) ?? NSImage(), target: target, action: action)
        button.isBordered = false
        button.toolTip = description
        button.setAccessibilityLabel(description)
        button.contentTintColor = .secondaryLabelColor
        return button
    }
}
