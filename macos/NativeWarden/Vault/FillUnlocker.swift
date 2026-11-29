import Foundation

/// Unlocks the vault with the device when the AutoFill extension asks for that.
///
/// The extension holds no keys, and what Touch ID or the watch give is not for it to hold
/// either. So where the vault is set up to be unlocked with them, the extension asks, and
/// it is the app that has the device prove its owner is there and opens the vault with
/// what comes of it, exactly as its own lock screen does. The extension sees that the
/// vault is open and goes on. No window of the app's is shown for it: the system's prompt
/// is all there is to see.
///
/// Called off, or not possible just now, it comes to nothing, and the master password is
/// still asked for where the login was.
@MainActor
final class FillUnlocker {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    /// How often it had been asked when this last looked.
    private var seen: UInt64
    /// Whether the device is being asked just now.
    private(set) var isAsking = false

    init(core: Core, deviceUnlocker: any DeviceUnlocker) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        seen = core.snapshot.deviceUnlockAsked
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
    }

    @objc private func coreDidChange() {
        let snapshot = core.snapshot
        guard snapshot.deviceUnlockAsked != seen else { return }
        seen = snapshot.deviceUnlockAsked
        // One prompt at a time, and none where a proof cannot be given just now.
        guard snapshot.screen == .locked, snapshot.deviceUnlock, !isAsking,
            let handle = core.deviceUnlockHandle,
            deviceUnlocker.proofs(for: handle).contains(where: {
                deviceUnlocker.unavailability(of: $0) == nil
            })
        else { return }
        isAsking = true
        Task { @MainActor [weak self, core, deviceUnlocker] in
            defer { self?.isAsking = false }
            guard
                var secret = try? await deviceUnlocker.secret(
                    for: handle, reason: String(localized: "unlock your vault to fill in a login"))
            else { return }
            // If the vault was unlocked some other way in the meantime, it is unlocked.
            if core.snapshot.screen == .locked {
                core.unlock(withDeviceSecret: secret)
            }
            secret.resetBytes(in: 0..<secret.count)
        }
    }
}
