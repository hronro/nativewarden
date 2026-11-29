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

    /// The socket the app listens at for its extension, in the directory the two share.
    /// Nil in a build that has no such directory.
    static var socket: URL? {
        guard let group,
            let directory = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: group)
        else { return nil }
        // A short name: the whole path has to fit in what a socket's address can hold.
        return directory.appendingPathComponent("fill.sock")
    }
}
