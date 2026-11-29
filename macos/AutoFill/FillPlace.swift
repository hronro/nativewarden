import Foundation
import Security

/// Where the app and its AutoFill extension meet, and whether this build can meet at all.
///
/// The extension lives in a sandbox and reaches nothing of the app's but one directory the
/// system gives the two of them: their app group's. Which group that is, is in how the
/// program was signed, and so is whether the system will let it provide logins. A build
/// that was not signed for AutoFill has neither, and says so where it is asked.
enum FillPlace {
    /// What this program's signature says about `entitlement`.
    private static func entitlement(_ entitlement: String) -> Any? {
        guard let task = SecTaskCreateFromSelf(nil) else { return nil }
        return SecTaskCopyValueForEntitlement(task, entitlement as CFString, nil)
    }

    /// Whether this program was signed to provide logins to the system's AutoFill.
    static var isProvider: Bool {
        entitlement("com.apple.developer.authentication-services.autofill-credential-provider")
            as? Bool ?? false
    }

    /// The app group this program was signed into, if any.
    static var group: String? {
        (entitlement("com.apple.security.application-groups") as? [String])?.first
    }

    /// The directory the app and its extension share. Nil in a build that has none.
    static var directory: URL? {
        group.flatMap {
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0)
        }
    }

    /// The socket the app listens at for its extension, in the directory the two share.
    /// Nil in a build that has no such directory.
    static var socket: URL? {
        // A short name: the whole path has to fit in what a socket's address can hold.
        directory?.appendingPathComponent("fill.sock")
    }

    // MARK: Starting the app without a window

    /// For how long a mark the extension left counts. An app takes a moment to start.
    private static let quietStartLasts: TimeInterval = 60

    private static func quietStartMark(in directory: URL) -> URL {
        directory.appendingPathComponent("start-quietly")
    }

    /// Leaves word for the app that it is being started to have a login filled in
    /// somewhere else, and is to start without a window. The extension does this just
    /// before it starts the app. Word has to be left like this: a program in a sandbox
    /// cannot hand another one arguments when it starts it.
    static func askForQuietStart(in directory: URL? = FillPlace.directory) {
        guard let directory else { return }
        try? Data().write(to: quietStartMark(in: directory))
    }

    /// Whether the extension left word, a moment ago, that the app is to start without a
    /// window. The word is taken: it is for one start.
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
