import AppKit

/// The system symbols the app draws with.
///
/// They are all named here for a reason. A symbol that the system does not have is simply not
/// drawn, and nothing says so: a button with only a symbol on it would be an empty space. The
/// symbols came with different versions of macOS, so a test checks every one of these against
/// the oldest version the app runs on.
enum Symbol: String, CaseIterable {
    case login = "key"
    case secureNote = "note.text"
    case card = "creditcard"
    case identity = "person.text.rectangle"
    case sshKey = "terminal"
    case otherItem = "questionmark.square.dashed"
    case locked = "lock.fill"
    case favorite = "star.fill"
    case show = "eye"
    case hide = "eye.slash"
    case openInBrowser = "safari"
    case copy = "doc.on.doc"
    case copied = "checkmark"
    case sync = "arrow.triangle.2.circlepath"
    case lock = "lock"
    case add = "plus"
    case notFavorite = "star"
    case trash = "trash"
    case remove = "minus.circle"
    case generate = "dice"

    /// The symbol as an image, described in words for someone who cannot see it.
    func image(_ description: String) -> NSImage? {
        NSImage(systemSymbolName: rawValue, accessibilityDescription: description)
    }
}
