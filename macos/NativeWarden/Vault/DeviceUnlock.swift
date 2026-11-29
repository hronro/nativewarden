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

/// How this device proves that its owner is there, and what it produces when they are: on a
/// Mac, Touch ID and a key in the Secure Enclave.
///
/// The core unlocks a vault with a secret that only the device can produce. Coming by that
/// secret is what only a shell can do, and is all this does: it knows nothing of vaults. The
/// tests bring one of their own, since a test has no finger.
@MainActor
protocol DeviceUnlocker: AnyObject {
    /// What the method is called, as the system calls it.
    var name: String { get }

    /// Why it cannot be used just now, put for the user, or `nil` if it can.
    var unavailability: String? { get }

    /// Makes a new secret, and what is needed to have the same one made again, which is
    /// kept: the handle. Nothing is asked of the user.
    func enroll() throws -> (secret: Data, handle: Data)

    /// Has the secret for a handle made again, which asks the user to prove they are there.
    /// `reason` finishes the system's sentence "NativeWarden is trying to…".
    func secret(for handle: Data, reason: String) async throws -> Data
}

/// Touch ID, by way of the Secure Enclave.
///
/// A key is made in the enclave that can only be used after a fingerprint has been
/// recognised, and never leaves it. The secret is what that key and a second, ordinary key
/// agree on. When it is set up the secret is worked out from the ordinary key's side, which
/// needs no fingerprint, and that key's private half is then thrown away. From then on the
/// only way to the secret is from the enclave's side, with a finger on the sensor.
///
/// What is kept, the handle, is the enclave's key as the enclave hands it out, which only
/// this Mac's enclave can use, and the ordinary key's public half. Neither is a secret.
///
/// The key is for the fingerprints there are now. If one is added or removed, the key stops
/// working, and Touch ID has to be turned on again with the vault open.
final class TouchID: DeviceUnlocker {
    let name = "Touch ID"

    /// What is kept between setting it up and using it.
    private struct Handle: Codable {
        var version = 1
        /// The enclave's key, wrapped by the enclave for nobody but itself.
        let enclaveKey: Data
        /// The public half of the key it agrees with.
        let peerKey: Data
    }

    var unavailability: String? {
        guard SecureEnclave.isAvailable else {
            return String(localized: "This Mac has no Secure Enclave to keep the key in.")
        }
        var error: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            return nil
        }
        switch (error as? LAError)?.code {
        case .biometryNotEnrolled:
            return String(localized: "No fingerprint has been set up for Touch ID on this Mac.")
        case .biometryLockout:
            return String(
                localized: "Touch ID is locked after too many tries. Unlock the Mac with its password first.")
        case .biometryNotAvailable, .biometryNotPaired, .biometryDisconnected:
            return String(localized: "No Touch ID sensor is available on this Mac just now.")
        default:
            return error?.localizedDescription
                ?? String(localized: "Touch ID is not available on this Mac just now.")
        }
    }

    func enroll() throws -> (secret: Data, handle: Data) {
        try Self.enroll(requiringFingerprint: true)
    }

    func secret(for handle: Data, reason: String) async throws -> Data {
        // Asking for a fingerprint waits for the finger, so not on the main thread.
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result { try Self.secret(for: handle, reason: reason) })
            }
        }
    }

    // MARK: The enclave

    /// Makes the enclave's key and the secret. Without the fingerprint the key is the same
    /// in every other way, which is how the tests try everything but the finger.
    nonisolated static func enroll(requiringFingerprint: Bool) throws -> (secret: Data, handle: Data) {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if requiringFingerprint {
            flags.insert(.biometryCurrentSet)
        }
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error)
        else {
            throw DeviceUnlockError.failed(notSetUp(error?.takeRetainedValue()))
        }
        do {
            let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
            // Agreed from this side, which asks for nothing. The private half goes no
            // further than this function.
            let peer = P256.KeyAgreement.PrivateKey()
            let agreed = try peer.sharedSecretFromKeyAgreement(with: enclaveKey.publicKey)
            let handle = Handle(
                enclaveKey: enclaveKey.dataRepresentation,
                peerKey: peer.publicKey.rawRepresentation)
            return (agreed.withUnsafeBytes { Data($0) }, try JSONEncoder().encode(handle))
        } catch {
            throw DeviceUnlockError.failed(notSetUp(error))
        }
    }

    /// Has the enclave agree on the secret again, which is when it asks for the finger.
    nonisolated static func secret(for handle: Data, reason: String) throws -> Data {
        guard let handle = try? JSONDecoder().decode(Handle.self, from: handle),
            handle.version == 1,
            let peer = try? P256.KeyAgreement.PublicKey(rawRepresentation: handle.peerKey)
        else {
            throw DeviceUnlockError.failed(
                String(localized: "What was kept for Touch ID cannot be read. Turn it on again."))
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
            throw DeviceUnlockError.failed(notUsed(error))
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

    nonisolated private static func notSetUp(_ error: (any Error)?) -> String {
        let particulars = error.map { " (\($0.localizedDescription))" } ?? ""
        return String(localized: "Touch ID could not be set up\(particulars).")
    }

    nonisolated private static func notUsed(_ error: any Error) -> String {
        String(
            localized:
                "Touch ID could not be used (\(error.localizedDescription)). If fingerprints were added or removed since it was turned on, turn it on again in Settings."
        )
    }
}
