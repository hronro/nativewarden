import Foundation

/// Handles device-unlock requests initiated by the AutoFill extension.
///
/// Because the extension runs in a separate sandbox without vault keys or Secure Enclave access,
/// it delegates Touch ID / Apple Watch authentication to the main app. This class triggers the
/// system authentication prompt without showing an app window; once unlocked, the extension
/// detects the unlocked state and proceeds. If canceled or unavailable, the extension falls back
/// to asking for the master password.
@MainActor
final class FillUnlocker {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    /// Last observed `deviceUnlockAsked` counter value.
    private var seen: UInt64
    /// Whether an authentication prompt is currently active.
    private(set) var isAsking = false

    init(core: Core, deviceUnlocker: any DeviceUnlocker) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        seen = core.snapshot.deviceUnlockAsked
        core.follow(self) { $0.coreDidChange() }
    }

    private func coreDidChange() {
        let snapshot = core.snapshot
        guard snapshot.deviceUnlockAsked != seen else { return }
        seen = snapshot.deviceUnlockAsked
        // Allow only one prompt at a time, and skip if no enrolled proof is currently available.
        guard snapshot.screen == .locked, snapshot.deviceUnlock, !isAsking,
            let handle = core.deviceUnlockHandle, deviceUnlocker.canProve(for: handle)
        else { return }
        isAsking = true
        Task { @MainActor [weak self, core, deviceUnlocker] in
            defer { self?.isAsking = false }
            guard
                var secret = try? await deviceUnlocker.secret(
                    for: handle, reason: String(localized: "unlock your vault to fill a login"))
            else { return }
            // Skip if the vault was already unlocked elsewhere in the meantime.
            if core.snapshot.screen == .locked {
                core.unlock(withDeviceSecret: secret)
            }
            secret.resetBytes(in: 0..<secret.count)
        }
    }
}
