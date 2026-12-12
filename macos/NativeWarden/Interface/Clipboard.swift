import AppKit

/// Manages copying values to the macOS pasteboard and automatically clearing secrets.
///
/// Copied secrets are marked concealed (to prevent clipboard history managers from saving
/// them), restricted to the local Mac (no Universal Clipboard sync), and cleared after the
/// user's configured timeout—provided nothing else has overwritten the pasteboard since.
@MainActor
final class Clipboard {
    private let pasteboard: NSPasteboard
    /// Returns the current auto-clear timeout, queried on each copy so setting changes apply immediately.
    private let clearsAfter: () -> TimeInterval?

    /// Pasteboard `changeCount` recorded when the last secret was copied, used to verify the
    /// clipboard still holds our secret before clearing it.
    private var secretChangeCount: Int?
    private var timer: Timer?

    /// - Parameters:
    ///   - pasteboard: Target pasteboard (tests pass an isolated pasteboard instead of `.general`).
    ///   - clearsAfter: Closure returning the secret auto-clear delay, or `nil` to disable auto-clear.
    init(pasteboard: NSPasteboard = .general, clearsAfter: @escaping () -> TimeInterval?) {
        self.pasteboard = pasteboard
        self.clearsAfter = clearsAfter
    }

    /// Convenience initializer with a fixed auto-clear delay.
    convenience init(pasteboard: NSPasteboard = .general, clearsAfter: TimeInterval?) {
        self.init(pasteboard: pasteboard, clearsAfter: { clearsAfter })
    }

    /// Current plain-text contents of the pasteboard, if any. Read only on explicit user action.
    var string: String? {
        pasteboard.string(forType: .string)
    }

    func copy(_ value: String, isSecret: Bool) {
        forget()
        if isSecret {
            // Restrict to this Mac so Universal Clipboard does not sync secrets to other devices
            // where NativeWarden cannot clear them.
            pasteboard.prepareForNewContents(with: .currentHostOnly)
        } else {
            pasteboard.clearContents()
        }
        pasteboard.setString(value, forType: .string)
        guard isSecret else { return }
        // Signal clipboard managers not to record this entry.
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

    /// Clears the pasteboard if it still holds the secret we last copied. Leaves the pasteboard
    /// untouched if the user copied something else in the meantime.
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
    /// Marks pasteboard contents as sensitive/concealed (see nspasteboard.org).
    static let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
}
