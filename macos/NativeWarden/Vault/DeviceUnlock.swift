import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication

/// Why the device failed to produce its unlock secret.
enum DeviceUnlockError: Error, Equatable {
    /// The prompt was canceled by the user, system, or app; no error message is needed.
    case cancelled
    /// Unlock failed with a user-facing error message.
    case failed(String)
}

/// Biometric or companion authentication methods supported on macOS.
///
/// The macOS login password is intentionally excluded because it is often weaker than the
/// master password and would otherwise bypass vault protection.
enum DeviceProof: String, Codable, CaseIterable, Hashable, Sendable {
    /// Touch ID on the Mac or Magic Keyboard.
    case fingerprint
    /// An unlocked Apple Watch on the user's wrist (confirmed by double-clicking the side button).
    case watch

    /// Display name for this authentication method.
    var name: String {
        switch self {
        case .fingerprint: return "Touch ID"
        case .watch: return "Apple Watch"
        }
    }
}

extension Collection where Element == DeviceProof {
    /// Proofs sorted in canonical display order.
    var inOrder: [DeviceProof] {
        DeviceProof.allCases.filter(contains)
    }
}

/// Abstracts device-backed authentication and secret derivation (Touch ID / Apple Watch + Secure
/// Enclave on macOS).
///
/// The core unlocks the vault using a device-bound secret; this protocol handles only the
/// platform-specific proof and key agreement, with no knowledge of vault internals. Tests provide
/// a mock implementation.
@MainActor
protocol DeviceUnlocker: AnyObject {
    /// Returns a user-facing reason if `proof` is currently unavailable, or `nil` if it can be used.
    func unavailability(of proof: DeviceProof) -> String?

    /// Creates a new secret and opaque handle bound to any one of `proofs`. Does not prompt the
    /// user.
    func enroll(for proofs: Set<DeviceProof>) throws -> (secret: Data, handle: Data)

    /// Returns the proofs associated with `handle`, or an empty set if `handle` is invalid.
    func proofs(for handle: Data) -> Set<DeviceProof>

    /// Re-derives the secret for `handle`, prompting the user to authenticate.
    /// `reason` completes the system prompt "NativeWarden is trying to…".
    func secret(for handle: Data, reason: String) async throws -> Data
}

extension DeviceUnlocker {
    /// Whether at least one proof configured in `handle` is currently available.
    func canProve(for handle: Data) -> Bool {
        proofs(for: handle).contains { unavailability(of: $0) == nil }
    }
}

/// Implements `DeviceUnlocker` using Touch ID, Apple Watch, and a Secure Enclave key.
///
/// Enrollment creates a Secure Enclave P-256 private key gated by the chosen access control
/// policy, then performs ECDH key agreement with an ephemeral peer key. The peer private key is
/// discarded after computing the shared secret, so future derivations require the Secure Enclave
/// key and user authentication.
///
/// The stored handle contains the enclave-wrapped key representation, the ephemeral peer's public
/// key, and the configured proof list (none of which are secret). The proof list is metadata for
/// the UI; actual enforcement is embedded in the Secure Enclave key's access control policy.
///
/// Touch ID keys use `.biometryCurrentSet`, so adding or removing fingerprints invalidates the
/// key and requires re-enabling device unlock. Apple Watch has no equivalent restriction and
/// accepts any watch authorized to unlock this Mac.
final class EnclaveUnlocker: DeviceUnlocker {
    /// Serialized handle persisted by the core between enrollment and unlock.
    private struct Handle: Codable {
        var version = 1
        /// Enclave-wrapped private key, usable only by this Mac's Secure Enclave.
        let enclaveKey: Data
        /// Public half of the ephemeral peer key used for ECDH agreement.
        let peerKey: Data
        /// Proofs the enclave key accepts. Older handles without this field default to Touch ID.
        var proofs: [DeviceProof]?

        var answersTo: Set<DeviceProof> {
            Set(proofs ?? [.fingerprint])
        }

        init?(_ data: Data) {
            guard let handle = try? JSONDecoder().decode(Handle.self, from: data),
                handle.version == 1
            else { return nil }
            self = handle
        }

        init(enclaveKey: Data, peerKey: Data, proofs: Set<DeviceProof>) {
            self.enclaveKey = enclaveKey
            self.peerKey = peerKey
            self.proofs = proofs.inOrder
        }
    }

    func unavailability(of proof: DeviceProof) -> String? {
        guard SecureEnclave.isAvailable else {
            return String(localized: "This Mac does not have a Secure Enclave.")
        }
        var error: NSError?
        if LAContext().canEvaluatePolicy(Self.policy(for: proof), error: &error) {
            return nil
        }
        switch proof {
        case .fingerprint:
            switch (error as? LAError)?.code {
            case .biometryNotEnrolled:
                return String(
                    localized: "No fingerprints are set up for Touch ID on this Mac.")
            case .biometryLockout:
                return String(
                    localized:
                        "Touch ID is locked after too many failed attempts. Unlock your Mac with your password first."
                )
            case .biometryNotAvailable, .biometryNotPaired, .biometryDisconnected:
                return String(localized: "Touch ID is currently unavailable on this Mac.")
            default:
                return error?.localizedDescription
                    ?? String(localized: "Touch ID is currently unavailable on this Mac.")
            }
        case .watch:
            if error?.domain == LAError.errorDomain, error?.code == Self.noWatch {
                return String(
                    localized:
                        "No Apple Watch is in range to approve requests. Make sure it is unlocked on your wrist and allowed to unlock your Mac and apps in System Settings."
                )
            }
            return error?.localizedDescription
                ?? String(localized: "Apple Watch is currently unavailable on this Mac.")
        }
    }

    func enroll(for proofs: Set<DeviceProof>) throws -> (secret: Data, handle: Data) {
        guard !proofs.isEmpty else {
            throw DeviceUnlockError.failed(String(localized: "Select at least one unlock method."))
        }
        do {
            return try Self.enroll(requiring: proofs)
        } catch {
            // Creating a `.biometryCurrentSet` key fails with a low-level error when no
            // fingerprints are enrolled; surface the clearer unavailability message instead.
            if proofs.contains(.fingerprint), let why = unavailability(of: .fingerprint) {
                throw DeviceUnlockError.failed(why)
            }
            throw error
        }
    }

    func proofs(for handle: Data) -> Set<DeviceProof> {
        Handle(handle)?.answersTo ?? []
    }

    func secret(for handle: Data, reason: String) async throws -> Data {
        // Authentication blocks until the user responds, so run it off the main thread.
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result { try Self.secret(for: handle, reason: reason) })
            }
        }
    }

    // MARK: Secure Enclave

    /// Builds the access control flags for `proofs` (matching any selected proof). Passing an
    /// empty set produces an otherwise identical key without user presence, used by tests.
    nonisolated static func rule(requiring proofs: Set<DeviceProof>) -> SecAccessControlCreateFlags {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if proofs.contains(.fingerprint) {
            flags.insert(.biometryCurrentSet)
        }
        if proofs.contains(.watch) {
            // Apple renamed `.watch` to `.companion` in macOS 15.
            if #available(macOS 15.0, *) {
                flags.insert(.companion)
            } else {
                flags.insert(.watch)
            }
        }
        if proofs.count > 1 {
            flags.insert(.or)
        }
        return flags
    }

    /// Generates the Secure Enclave key and derives the initial shared secret.
    nonisolated static func enroll(requiring proofs: Set<DeviceProof>) throws -> (
        secret: Data, handle: Data
    ) {
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, rule(requiring: proofs), &error)
        else {
            throw DeviceUnlockError.failed(notSetUp(proofs, error?.takeRetainedValue()))
        }
        do {
            let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
            // Compute the shared secret from the ephemeral peer side (no auth prompt). The peer
            // private key is discarded when this function returns.
            let peer = P256.KeyAgreement.PrivateKey()
            let agreed = try peer.sharedSecretFromKeyAgreement(with: enclaveKey.publicKey)
            let handle = Handle(
                enclaveKey: enclaveKey.dataRepresentation,
                peerKey: peer.publicKey.rawRepresentation, proofs: proofs)
            return (agreed.withUnsafeBytes { Data($0) }, try JSONEncoder().encode(handle))
        } catch {
            throw DeviceUnlockError.failed(notSetUp(proofs, error))
        }
    }

    /// Re-derives the shared secret using the Secure Enclave key, triggering the system auth prompt.
    nonisolated static func secret(for handle: Data, reason: String) throws -> Data {
        guard let handle = Handle(handle),
            let peer = try? P256.KeyAgreement.PublicKey(rawRepresentation: handle.peerKey)
        else {
            throw DeviceUnlockError.failed(
                String(
                    localized:
                        "Couldn't read the device unlock key. Re-enable device unlock in Settings."
                ))
        }
        let context = LAContext()
        context.localizedReason = reason
        // Hide the system fallback button; the unlock screen already shows a master password field.
        context.localizedFallbackTitle = ""
        do {
            let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: handle.enclaveKey, authenticationContext: context)
            let agreed = try enclaveKey.sharedSecretFromKeyAgreement(with: peer)
            return agreed.withUnsafeBytes { Data($0) }
        } catch where isCancellation(error) {
            throw DeviceUnlockError.cancelled
        } catch {
            throw DeviceUnlockError.failed(notUsed(handle.answersTo, error))
        }
    }

    /// Returns true if `error` represents a cancellation (by user, app, or system) rather than a
    /// real authentication failure.
    ///
    /// Secure Enclave errors can be wrapped across Security, CryptoTokenKit, and
    /// LocalAuthentication layers, so walk the `NSUnderlyingErrorKey` chain.
    nonisolated static func isCancellation(_ error: any Error) -> Bool {
        let calledOff: [LAError.Code] = [.userCancel, .appCancel, .systemCancel, .userFallback]
        var next: NSError? = error as NSError
        // Cap traversal depth in case of a cyclic underlying error chain.
        for _ in 0..<8 {
            guard let current = next else { break }
            switch current.domain {
            case LAError.errorDomain:
                if calledOff.contains(where: { $0.rawValue == current.code }) { return true }
            case TKError.errorDomain:
                if current.code == TKError.Code.canceledByUser.rawValue { return true }
            case NSOSStatusErrorDomain:
                if current.code == Int(errSecUserCanceled) { return true }
            default:
                break
            }
            next = current.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return false
    }

    /// Returns the `LAPolicy` used to check availability of `proof`.
    nonisolated private static func policy(for proof: DeviceProof) -> LAPolicy {
        switch proof {
        case .fingerprint:
            return .deviceOwnerAuthenticationWithBiometrics
        case .watch:
            if #available(macOS 15.0, *) {
                return .deviceOwnerAuthenticationWithCompanion
            } else {
                return .deviceOwnerAuthenticationWithWatch
            }
        }
    }

    /// The `LAError.Code` raw value indicating no Apple Watch is available.
    nonisolated private static var noWatch: Int {
        if #available(macOS 15.0, *) {
            return LAError.Code.companionNotAvailable.rawValue
        } else {
            return LAError.Code.watchNotAvailable.rawValue
        }
    }

    nonisolated private static func named(_ proofs: Set<DeviceProof>, joinedBy word: String) -> String {
        let names = proofs.inOrder.map(\.name)
        return names.isEmpty
            ? String(localized: "Device unlock") : names.joined(separator: " \(word) ")
    }

    nonisolated private static func notSetUp(_ proofs: Set<DeviceProof>, _ error: (any Error)?)
        -> String
    {
        let names = named(proofs, joinedBy: String(localized: "and"))
        let particulars = error.map { " (\($0.localizedDescription))" } ?? ""
        return String(localized: "Couldn't set up \(names)\(particulars).")
    }

    nonisolated private static func notUsed(_ proofs: Set<DeviceProof>, _ error: any Error) -> String {
        let names = named(proofs, joinedBy: String(localized: "or"))
        let what = String(localized: "Couldn't unlock with \(names) (\(error.localizedDescription)).")
        guard proofs.contains(.fingerprint) else { return what }
        return what + " "
            + String(
                localized:
                    "If fingerprints were added or removed since enabling this, re-enable it in Settings."
            )
    }
}
