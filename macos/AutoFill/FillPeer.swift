import CNativeWarden
import Foundation
import Security

/// Verifies the code signature of the peer process connected to the AutoFill IPC socket.
///
/// Because the shared App Group socket carries credentials (including the master password), both
/// the host app and the AutoFill extension verify the peer's live audit token before exchanging
/// data. The peer must be signed by the same Apple Development / Developer ID team and carry the
/// exact counterpart bundle identifier (app <-> `.autofill` extension).
///
/// Both the team ID and bundle identifier are read dynamically from this process's own signature.
enum FillPeer {
    /// Team identifier and signing identifier extracted from this process's own code signature.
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

    /// Signing team ID of this process, or `nil` for unsigned/ad-hoc builds (which cannot use
    /// macOS AutoFill anyway).
    static var ownTeam: String? { own.team }

    /// Bundle identifier suffix appended to the host app's ID for the AutoFill extension.
    static let extensionSuffix = ".autofill"

    /// Derives the counterpart's signing identifier (app ID <-> extension ID).
    static func counterpart(of identifier: String) -> String {
        identifier.hasSuffix(extensionSuffix)
            ? String(identifier.dropLast(extensionSuffix.count))
            : identifier + extensionSuffix
    }

    /// Builds a macOS code signing requirement matching an Apple-rooted certificate for `team`
    /// and `identifier`, returning `nil` if either input contains unexpected characters.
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

    /// Evaluates a code signing requirement against the running process identified by `auditToken`.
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

    /// Returns whether the process identified by `auditToken` is validly signed by `team` with
    /// signing identifier `identifier`.
    static func isSigned(auditToken: Data, byTeam team: String, as identifier: String) -> Bool {
        guard let text = requirement(forTeam: team, identifier: identifier) else { return false }
        return meets(text, auditToken: auditToken)
    }

    /// Returns whether the process identified by `auditToken` is this binary's signed counterpart.
    static func isOwn(auditToken: Data) -> Bool {
        guard let team = own.team, let identifier = own.identifier else { return false }
        return isSigned(auditToken: auditToken, byTeam: team, as: counterpart(of: identifier))
    }
}

/// Bridges a Swift peer-verification closure to the C `NwFillPeerCheck` callback expected by
/// the core. Callers must retain this instance for as long as the core may invoke it.
final class FillPeerChecker: Sendable {
    private let allows: @Sendable (Data) -> Bool

    /// Creates a checker that validates peer audit tokens using `allows`.
    init(_ allows: @escaping @Sendable (Data) -> Bool) {
        self.allows = allows
    }

    /// Standard production checker requiring the peer to be the signed counterpart binary.
    static let ownCode = FillPeerChecker { FillPeer.isOwn(auditToken: $0) }

    /// Opaque context pointer passed alongside `function` to the C FFI.
    var context: UnsafeMutableRawPointer {
        Unmanaged.passUnretained(self).toOpaque()
    }

    /// C callback invoked by the core; rejects connections with missing or empty audit tokens.
    static let function: NwFillPeerCheck = { context, token, length in
        guard let context, let token, length > 0 else { return false }
        let checker = Unmanaged<FillPeerChecker>.fromOpaque(context).takeUnretainedValue()
        return checker.allows(Data(bytes: token, count: length))
    }
}
