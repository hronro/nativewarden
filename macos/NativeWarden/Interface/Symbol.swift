import AppKit

/// The system symbols the app draws with.
///
/// They are all named here for a reason. A symbol that the system does not have is simply not
/// drawn, and nothing says so: a button with only a symbol on it would be an empty space. The
/// symbols came with different versions of macOS, so a test checks every one of these against
/// the oldest version the app runs on.
enum Symbol: String, CaseIterable {
    // The kinds of item.
    case login = "key.fill"
    case secureNote = "note.text"
    case card = "creditcard.fill"
    case identity = "person.text.rectangle.fill"
    case sshKey = "terminal.fill"
    case otherItem = "questionmark.square.dashed"
    case send = "paperplane.fill"

    // The places in the sidebar.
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

    // The vault as a whole.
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

    // What is done with an item and its fields.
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

    // The editor.
    case addRow = "plus.circle.fill"
    case removeRow = "minus.circle.fill"
    // An arrow going round, for making another: a die, at this size, was taken for the two
    // sheets of paper that mean copying.
    case generate = "arrow.clockwise"
    case generatorOptions = "slider.horizontal.3"
    case settings = "gearshape"
    case paste = "doc.on.clipboard"
    case warning = "exclamationmark.triangle.fill"
    case close = "xmark.circle.fill"

    /// The symbol as an image, described in words for someone who cannot see it.
    func image(_ description: String) -> NSImage? {
        NSImage(systemSymbolName: rawValue, accessibilityDescription: description)
    }
}

extension DeviceProof {
    /// The picture that goes with a way of unlocking.
    var symbol: Symbol {
        switch self {
        case .fingerprint: return .touchID
        case .watch: return .watch
        }
    }
}

extension NSButton {
    /// A borderless button that shows only a symbol, such as the ones beside a field.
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
