import AppKit

/// Where copied values go, and where secrets do not stay.
///
/// A secret that was copied is taken off the clipboard again after a while, if it is still
/// what is on it: whoever copied a password and went on to something else should not find it
/// pasted into a chat an hour later. How long that while is, is the user's setting, which the
/// core keeps. Doing it is the shell's job, since the clipboard is the system's.
@MainActor
final class Clipboard {
    private let pasteboard: NSPasteboard
    /// How long a secret stays, asked each time one is copied, since the user can change it.
    private let clearsAfter: () -> TimeInterval?

    /// What the pasteboard's change count was once the last secret had been put on it, for as
    /// long as that secret is waiting to be taken off again.
    private var secretChangeCount: Int?
    private var timer: Timer?

    /// - Parameters:
    ///   - pasteboard: The tests give it one of their own. Never the general one: that is the
    ///     user's.
    ///   - clearsAfter: How long a secret stays, or `nil` to leave it.
    init(pasteboard: NSPasteboard = .general, clearsAfter: @escaping () -> TimeInterval?) {
        self.pasteboard = pasteboard
        self.clearsAfter = clearsAfter
    }

    /// A clipboard on which a secret always stays the same length of time.
    convenience init(pasteboard: NSPasteboard = .general, clearsAfter: TimeInterval?) {
        self.init(pasteboard: pasteboard, clearsAfter: { clearsAfter })
    }

    /// The text that is on the clipboard, if what is on it is text. Read only when the user
    /// asks for it to be taken, as with a key to paste.
    var string: String? {
        pasteboard.string(forType: .string)
    }

    func copy(_ value: String, isSecret: Bool) {
        forget()
        if isSecret {
            // On this Mac only: the system otherwise offers what is copied to the user's
            // other devices, where nothing takes it off again.
            pasteboard.prepareForNewContents(with: .currentHostOnly)
        } else {
            pasteboard.clearContents()
        }
        pasteboard.setString(value, forType: .string)
        guard isSecret else { return }
        // The convention by which clipboard managers know not to keep a copy.
        pasteboard.setString("", forType: .concealed)
        guard let clearsAfter = clearsAfter() else { return }
        secretChangeCount = pasteboard.changeCount
        timer = Timer.scheduledTimer(withTimeInterval: clearsAfter, repeats: false) {
            [weak self] _ in
            MainActor.assumeIsolated {
                self?.takeSecretOff()
            }
        }
    }

    /// Takes the secret off the clipboard now, if it is still what is there. Whatever was
    /// copied since, here or in another app, is not this one's to remove. Called when the
    /// time is up, and when the app quits before it is.
    func takeSecretOff() {
        let changeCount = secretChangeCount
        forget()
        if let changeCount, pasteboard.changeCount == changeCount {
            pasteboard.clearContents()
        }
    }

    private func forget() {
        timer?.invalidate()
        timer = nil
        secretChangeCount = nil
    }
}

extension NSPasteboard.PasteboardType {
    /// Marks what is on the pasteboard as a secret. See nspasteboard.org.
    static let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
}
