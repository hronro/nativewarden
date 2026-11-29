import Foundation
import ServiceManagement

/// Whether the app is opened when the user logs in to the Mac, which is the system's to
/// keep and to show in its own settings, and so is asked of the system each time and not
/// remembered here. The tests bring one of their own: a test must not add to what the user's
/// Mac opens at login.
@MainActor
protocol LoginItem: AnyObject {
    /// Why it cannot be turned on or off here, put for the user, or `nil` if it can.
    var unavailability: String? { get }
    /// Whether the app is opened at login as things stand.
    var isEnabled: Bool { get }
    /// Something the user has to do elsewhere for it to take effect, if there is anything.
    var note: String? { get }
    func setEnabled(_ enabled: Bool) throws
}

/// The app itself as a login item, by the system's service for that.
final class SystemLoginItem: LoginItem {
    var unavailability: String? {
        if #available(macOS 13.0, *) {
            return nil
        }
        return String(localized: "Opening at login needs macOS 13 or later.")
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
                localized: "Allow it in System Settings, under General and Login Items.")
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
