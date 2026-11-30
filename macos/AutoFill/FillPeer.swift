import CNativeWarden
import Foundation
import Security

/// Whether a process is this program's own: one that was signed by whoever signed this one.
///
/// The app and its AutoFill extension meet at a socket that anything the user runs could
/// reach, or could have got to first. What is asked for there is passwords, and what the
/// extension sends there includes the master password. So each of the two asks the system
/// about the process at the other end before a word is said, and talks only to one that
/// Apple vouches was signed by the same team.
///
/// The team is read from this program's own signature when it runs. It is written nowhere.
enum FillPeer {
    /// The team that signed this program, or `nil` for a build that no team signed. Such a
    /// build has no AutoFill either: the system gives that to signed builds only.
    static let ownTeam: String? = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var onDisk: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &onDisk) == errSecSuccess, let onDisk else {
            return nil
        }
        var information: CFDictionary?
        let wanted = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(onDisk, wanted, &information) == errSecSuccess,
            let information = information as? [String: Any]
        else { return nil }
        return information[kSecCodeInfoTeamIdentifier as String] as? String
    }()

    /// What a process's signature has to be for it to count as `team`'s: one that leads
    /// back to Apple, made with a certificate Apple issued to that team. `nil` for
    /// something that is not a team's name, which is never put into a requirement.
    static func requirement(forTeam team: String) -> String? {
        let isName = !team.isEmpty && team.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
        return isName ? "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\"" : nil
    }

    /// Whether the process that the system knows by `auditToken` is running code that
    /// `team` signed. The system is asked about the code as it runs now, not about a file.
    static func isSigned(auditToken: Data, byTeam team: String) -> Bool {
        guard let text = requirement(forTeam: team) else { return false }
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

    /// Whether that process is this program's own.
    static func isOwn(auditToken: Data) -> Bool {
        guard let ownTeam else { return false }
        return isSigned(auditToken: auditToken, byTeam: ownTeam)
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

    /// The check a copy of the app that is handed out makes: the other process is its own.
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
