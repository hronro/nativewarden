import CNativeWarden
import Foundation
import Security

/// Whether a process is the other half of this program: the app for the extension, and the
/// extension for the app.
///
/// The app and its AutoFill extension meet at a socket that anything the user runs could
/// reach, or could have got to first. What is asked for there is passwords, and what the
/// extension sends there includes the master password. So each of the two asks the system
/// about the process at the other end before a word is said, and talks only to one that
/// Apple vouches was signed by the same team, under the name the other half goes by. The
/// team alone would let in whatever else that team has signed.
///
/// The team and the name are read from this program's own signature when it runs. The team
/// is written nowhere.
enum FillPeer {
    /// What this program's signature says of it: the team that signed it, and the name it
    /// was signed under, which is its bundle's.
    static let own: (team: String?, identifier: String?) = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return (nil, nil) }
        var onDisk: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &onDisk) == errSecSuccess, let onDisk else {
            return (nil, nil)
        }
        var information: CFDictionary?
        let wanted = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(onDisk, wanted, &information) == errSecSuccess,
            let information = information as? [String: Any]
        else { return (nil, nil) }
        return (
            information[kSecCodeInfoTeamIdentifier as String] as? String,
            information[kSecCodeInfoIdentifier as String] as? String
        )
    }()

    /// The team that signed this program, or `nil` for a build that no team signed. Such a
    /// build has no AutoFill either: the system gives that to signed builds only.
    static var ownTeam: String? { own.team }

    /// What the extension's name has after the app's.
    static let extensionSuffix = ".autofill"

    /// The name the other half is signed under, going by the name of this one: the
    /// extension's is the app's with a word after it, as the system requires of an
    /// extension.
    static func counterpart(of identifier: String) -> String {
        identifier.hasSuffix(extensionSuffix)
            ? String(identifier.dropLast(extensionSuffix.count))
            : identifier + extensionSuffix
    }

    /// What a process's signature has to be for it to count as `team`'s program of that
    /// name: one that leads back to Apple, made with a certificate Apple issued to that
    /// team, for code signed under `identifier`. `nil` where either is not such a name,
    /// which is never put into a requirement.
    static func requirement(forTeam team: String, identifier: String) -> String? {
        let isTeam = !team.isEmpty && team.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
        let isIdentifier =
            !identifier.isEmpty
            && identifier.allSatisfy {
                $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-")
            }
        guard isTeam, isIdentifier else { return nil }
        return "anchor apple generic and identifier \"\(identifier)\""
            + " and certificate leaf[subject.OU] = \"\(team)\""
    }

    /// Whether the process that the system knows by `auditToken` is running code that meets
    /// a requirement. The system is asked about the code as it runs now, not about a file.
    static func meets(_ text: String, auditToken: Data) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
            let requirement
        else { return false }
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
            let code
        else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    /// Whether that process is running code that `team` signed under `identifier`.
    static func isSigned(auditToken: Data, byTeam team: String, as identifier: String) -> Bool {
        guard let text = requirement(forTeam: team, identifier: identifier) else { return false }
        return meets(text, auditToken: auditToken)
    }

    /// Whether that process is the other half of this program.
    static func isOwn(auditToken: Data) -> Bool {
        guard let team = own.team, let identifier = own.identifier else { return false }
        return isSigned(auditToken: auditToken, byTeam: team, as: counterpart(of: identifier))
    }
}

/// What the core asks about whoever is at the other end of the socket, in a form it can
/// call. Whoever hands one to the core keeps it for as long as the core may ask.
final class FillPeerChecker: Sendable {
    private let allows: @Sendable (Data) -> Bool

    /// A check that asks `allows` about the audit token of the process at the other end.
    init(_ allows: @escaping @Sendable (Data) -> Bool) {
        self.allows = allows
    }

    /// The check a copy of the app that is handed out makes: the other process is the
    /// other half of it.
    static let ownCode = FillPeerChecker { FillPeer.isOwn(auditToken: $0) }

    /// What the core is given to call this with.
    var context: UnsafeMutableRawPointer {
        Unmanaged.passUnretained(self).toOpaque()
    }

    /// What the core calls: a process the system says nothing about is not let in.
    static let function: NwFillPeerCheck = { context, token, length in
        guard let context, let token, length > 0 else { return false }
        let checker = Unmanaged<FillPeerChecker>.fromOpaque(context).takeUnretainedValue()
        return checker.allows(Data(bytes: token, count: length))
    }
}
