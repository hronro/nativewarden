import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication

/// Why the device did not produce its secret.
enum DeviceUnlockError: Error, Equatable {
    /// The user, the system or the app called it off. Nothing needs saying.
    case cancelled
    /// It could not be done, for this reason, put for the user.
    case failed(String)
}

/// A way a Mac has of knowing that its owner is there.
///
/// The Mac's own password is not one of them, and is not meant to become one: it is often
/// short, and it would be all that stood between whoever knows it and the vault.
enum DeviceProof: String, Codable, CaseIterable, Hashable, Sendable {
    /// A fingerprint on the Mac's sensor or its keyboard's: Touch ID.
    case fingerprint
    /// An Apple Watch that is unlocked and on its owner's wrist, where they press its side
    /// button twice.
    case watch

    /// What the system calls it.
    var name: String {
        switch self {
        case .fingerprint: return "Touch ID"
        case .watch: return "Apple Watch"
        }
    }
}

extension Collection where Element == DeviceProof {
    /// The proofs in the order they are always shown and named in.
    var inOrder: [DeviceProof] {
        DeviceProof.allCases.filter(contains)
    }
}

/// How this device proves that its owner is there, and what it produces when they are: on a
/// Mac, Touch ID or an Apple Watch, and a key in the Secure Enclave.
///
/// The core unlocks a vault with a secret that only the device can produce. Coming by that
/// secret is what only a shell can do, and is all this does: it knows nothing of vaults. The
/// tests bring one of their own, since a test has neither a finger nor a wrist.
@MainActor
protocol DeviceUnlocker: AnyObject {
    /// Why a proof cannot be given just now, put for the user, or `nil` if it can.
    func unavailability(of proof: DeviceProof) -> String?

    /// Makes a new secret, which the device will make again for whoever gives any one of
    /// `proofs`, and what it needs for that, which is kept: the handle. Nothing is asked of
    /// the user.
    func enroll(for proofs: Set<DeviceProof>) throws -> (secret: Data, handle: Data)

    /// The proofs for which a handle's secret is made again. None, if it is not a handle.
    func proofs(for handle: Data) -> Set<DeviceProof>

    /// Has the secret for a handle made again, which asks the user for one of its proofs.
    /// `reason` finishes the system's sentence "NativeWarden is trying to…".
    func secret(for handle: Data, reason: String) async throws -> Data
}

extension DeviceUnlocker {
    /// Whether one of the proofs that were set up under `handle` can be given just now.
    func canProve(for handle: Data) -> Bool {
        proofs(for: handle).contains { unavailability(of: $0) == nil }
    }
}

/// Touch ID and Apple Watch, by way of the Secure Enclave.
///
/// A key is made in the enclave that can only be used after a proof has been given, and
/// never leaves it. The secret is what that key and a second, ordinary key agree on. When it
/// is set up the secret is worked out from the ordinary key's side, which needs no proof,
/// and that key's private half is then thrown away. From then on the only way to the secret
/// is from the enclave's side, with a finger on the sensor or a press on the watch.
///
/// What is kept, the handle, is the enclave's key as the enclave hands it out, which only
/// this Mac's enclave can use, the ordinary key's public half, and which proofs the key
/// answers to. None of it is a secret. Which proofs is written down for the app's sake
/// only: the rule itself is in the key, where the enclave keeps to it whatever the handle
/// says.
///
/// A key that answers to a fingerprint is for the fingerprints there are now. If one is
/// added or removed, that stops working, and it has to be turned on again with the vault
/// open. There is nothing like it for a watch: the key answers to whichever watch the Mac
/// lets approve for it.
final class EnclaveUnlocker: DeviceUnlocker {
    /// What is kept between setting it up and using it.
    private struct Handle: Codable {
        var version = 1
        /// The enclave's key, wrapped by the enclave for nobody but itself.
        let enclaveKey: Data
        /// The public half of the key it agrees with.
        let peerKey: Data
        /// The proofs the enclave's key answers to. A handle from before there was a choice
        /// says nothing, and its key answers to a fingerprint.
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
            return String(localized: "This Mac has no Secure Enclave to keep the key in.")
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
                    localized: "No fingerprint has been set up for Touch ID on this Mac.")
            case .biometryLockout:
                return String(
                    localized:
                        "Touch ID is locked after too many tries. Unlock the Mac with its password first."
                )
            case .biometryNotAvailable, .biometryNotPaired, .biometryDisconnected:
                return String(localized: "No Touch ID sensor is available on this Mac just now.")
            default:
                return error?.localizedDescription
                    ?? String(localized: "Touch ID is not available on this Mac just now.")
            }
        case .watch:
            if error?.domain == LAError.errorDomain, error?.code == Self.noWatch {
                return String(
                    localized:
                        "No Apple Watch that may approve for this Mac is in reach. It has to be on your wrist and unlocked, and allowed to unlock this Mac and its apps in System Settings."
                )
            }
            return error?.localizedDescription
                ?? String(localized: "Apple Watch is not available to this Mac just now.")
        }
    }

    func enroll(for proofs: Set<DeviceProof>) throws -> (secret: Data, handle: Data) {
        guard !proofs.isEmpty else {
            throw DeviceUnlockError.failed(String(localized: "There is nothing to turn on."))
        }
        do {
            return try Self.enroll(requiring: proofs)
        } catch {
            // A key for the fingerprints there are needs there to be some, and the enclave
            // puts that in its own words. Why there are none is said better.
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
        // Asking for a proof waits for it to be given, so not on the main thread.
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result { try Self.secret(for: handle, reason: reason) })
            }
        }
    }

    // MARK: The enclave

    /// The rule a key is made with: usable for agreeing on a secret, after any one of the
    /// proofs. With none, the key is the same in every other way, which is how the tests try
    /// everything but the finger and the wrist.
    nonisolated static func rule(requiring proofs: Set<DeviceProof>) -> SecAccessControlCreateFlags {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if proofs.contains(.fingerprint) {
            flags.insert(.biometryCurrentSet)
        }
        if proofs.contains(.watch) {
            // One thing under two names: the system calls the watch a companion since
            // macOS 15.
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

    /// Makes the enclave's key and the secret.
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
            // Agreed from this side, which asks for nothing. The private half goes no
            // further than this function.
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

    /// Has the enclave agree on the secret again, which is when it asks for a proof.
    nonisolated static func secret(for handle: Data, reason: String) throws -> Data {
        guard let handle = Handle(handle),
            let peer = try? P256.KeyAgreement.PublicKey(rawRepresentation: handle.peerKey)
        else {
            throw DeviceUnlockError.failed(
                String(
                    localized:
                        "What was kept for unlocking with this Mac cannot be read. Turn it on again in Settings."
                ))
        }
        let context = LAContext()
        context.localizedReason = reason
        // There is nothing to fall back to but the master password, which has its own field.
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

    /// Whether an error says that the asking was called off, by the user, the system or the
    /// app, and not that it went wrong.
    ///
    /// The enclave's errors come up through more than one layer, and which layer's error is
    /// on top is not something Apple promises. So every layer is looked at: the error and
    /// whatever it says it was caused by.
    nonisolated static func isCancellation(_ error: any Error) -> Bool {
        let calledOff: [LAError.Code] = [.userCancel, .appCancel, .systemCancel, .userFallback]
        var next: NSError? = error as NSError
        // An error that names itself as its own cause is not followed for ever.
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

    /// What the system asks about to learn whether a proof can be given.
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

    /// The system's number for there being no watch to ask.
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
            ? String(localized: "This Mac's key") : names.joined(separator: " \(word) ")
    }

    nonisolated private static func notSetUp(_ proofs: Set<DeviceProof>, _ error: (any Error)?)
        -> String
    {
        let names = named(proofs, joinedBy: String(localized: "and"))
        let particulars = error.map { " (\($0.localizedDescription))" } ?? ""
        return String(localized: "\(names) could not be set up\(particulars).")
    }

    nonisolated private static func notUsed(_ proofs: Set<DeviceProof>, _ error: any Error) -> String {
        let names = named(proofs, joinedBy: String(localized: "or"))
        let what = String(localized: "\(names) could not be used (\(error.localizedDescription)).")
        guard proofs.contains(.fingerprint) else { return what }
        return what + " "
            + String(
                localized:
                    "If fingerprints were added or removed since it was turned on, turn it on again in Settings."
            )
    }
}
