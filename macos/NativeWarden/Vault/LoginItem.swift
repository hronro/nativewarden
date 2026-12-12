import Foundation
import ServiceManagement

/// Manages the "Open at Login" setting via macOS, which owns the authoritative state in System
/// Settings. Tests provide a mock implementation so they never modify the user's login items.
@MainActor
protocol LoginItem: AnyObject {
    /// User-facing explanation if Open at Login is unavailable on this OS version, or `nil`.
    var unavailability: String? { get }
    /// Whether the app is currently registered to open at login.
    var isEnabled: Bool { get }
    /// Additional user action required for the setting to take effect, if any.
    var note: String? { get }
    func setEnabled(_ enabled: Bool) throws
}

/// Live login item implementation backed by `SMAppService.mainApp`.
final class SystemLoginItem: LoginItem {
    var unavailability: String? {
        if #available(macOS 13.0, *) {
            return nil
        }
        return String(localized: "Open at Login requires macOS 13 or later.")
    }

    var isEnabled: Bool {
        if #available(macOS 13.0, *) {
            let status = SMAppService.mainApp.status
            return status == .enabled || status == .requiresApproval
        }
        return false
    }

    var note: String? {
        if #available(macOS 13.0, *), SMAppService.mainApp.status == .requiresApproval {
            return String(
                localized: "Allow NativeWarden in System Settings under General > Login Items.")
        }
        return nil
    }

    func setEnabled(_ enabled: Bool) throws {
        guard #available(macOS 13.0, *) else { return }
        if enabled {
            try SMAppService.mainApp.register()
        } else {
            try SMAppService.mainApp.unregister()
        }
    }
}
