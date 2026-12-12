import Foundation
import Security

/// Shared App Group paths and entitlement checks connecting the host app and AutoFill extension.
///
/// The sandboxed AutoFill extension can only communicate with the main app through their shared
/// App Group container. Both the AutoFill entitlement and App Group identifier are read from the
/// binary's runtime entitlements, returning `false`/`nil` on builds not signed for AutoFill.
enum FillPlace {
    /// Reads an entitlement value from this process's code signature.
    private static func entitlement(_ entitlement: String) -> Any? {
        guard let task = SecTaskCreateFromSelf(nil) else { return nil }
        return SecTaskCopyValueForEntitlement(task, entitlement as CFString, nil)
    }

    /// Whether this binary carries the AutoFill Credential Provider entitlement.
    static var isProvider: Bool {
        entitlement("com.apple.developer.authentication-services.autofill-credential-provider")
            as? Bool ?? false
    }

    /// First App Group identifier from this binary's entitlements, if any.
    static var group: String? {
        (entitlement("com.apple.security.application-groups") as? [String])?.first
    }

    /// Shared App Group container directory, or `nil` if unavailable.
    static var directory: URL? {
        group.flatMap {
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0)
        }
    }

    /// Unix socket path inside the shared container where the host app listens for AutoFill.
    static var socket: URL? {
        // Keep the filename short to stay well within `sockaddr_un.sun_path` limits.
        directory?.appendingPathComponent("fill.sock")
    }

    // MARK: Quiet Launch Marker

    /// Maximum age for a quiet-start marker file before it is ignored.
    private static let quietStartLasts: TimeInterval = 60

    private static func quietStartMark(in directory: URL) -> URL {
        directory.appendingPathComponent("start-quietly")
    }

    /// Writes a marker file signaling that the extension is launching the host app in the
    /// background without opening a window (sandboxed extensions cannot pass launch arguments).
    static func askForQuietStart(in directory: URL? = FillPlace.directory) {
        guard let directory else { return }
        try? Data().write(to: quietStartMark(in: directory))
    }

    /// Consumes the quiet-start marker file and returns `true` if it was written recently.
    static func takeQuietStart(in directory: URL? = FillPlace.directory, now: Date = Date()) -> Bool {
        guard let directory else { return false }
        let mark = quietStartMark(in: directory)
        guard
            let left = (try? FileManager.default.attributesOfItem(atPath: mark.path))?[
                .modificationDate] as? Date
        else { return false }
        try? FileManager.default.removeItem(at: mark)
        return abs(now.timeIntervalSince(left)) <= quietStartLasts
    }
}
