import AppKit

/// Prompts the user to approve or deny SSH agent signing requests.
///
/// When `ssh` or `git` requests a signature, the core publishes the pending request in the
/// snapshot. This controller brings NativeWarden to the front and, once the vault is unlocked,
/// prompts via Touch ID / Apple Watch or an alert sheet according to `Snapshot.sshQuestion`.
/// If the caller disconnects or times out, any open sheet is dismissed automatically.
@MainActor
final class SshRequestController {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    private weak var window: NSWindow?

    /// Activates NativeWarden in front of the requesting application. Overridden in tests.
    var comeForward: () -> Void = {
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Presents the approval sheet on `window` and returns a closure to dismiss it if the
    /// request expires before the user responds. Overridden in tests.
    var ask: (SshRequest, NSWindow, @escaping (Bool) -> Void) -> (() -> Void) = {
        request, window, answer in
        let alert = NSAlert.sshRequestPrompt(request)
        alert.beginSheetModal(for: window) { response in
            // Ignore `.abort` responses caused by programmatic dismissal.
            // The first button (bound to Return) is Deny; the second is Allow.
            switch response {
            case .alertFirstButtonReturn: answer(false)
            case .alertSecondButtonReturn: answer(true)
            default: break
            }
        }
        return { [weak window, weak sheet = alert.window] in
            if let window, let sheet, window.attachedSheet === sheet {
                window.endSheet(sheet, returnCode: .abort)
            }
        }
    }

    /// ID of the request for which NativeWarden was last brought to the front.
    private var noticed: UInt64?
    /// Active sheet request ID and its dismissal closure.
    private var asking: (id: UInt64, dismiss: () -> Void)?
    /// ID of the request currently awaiting Touch ID / Apple Watch confirmation.
    private(set) var askingDevice: UInt64?

    init(core: Core, deviceUnlocker: any DeviceUnlocker, window: NSWindow) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.window = window
        core.follow(self) { $0.update() }
    }

    /// Whether an SSH approval sheet is currently displayed.
    var isAsking: Bool { asking != nil }

    private func update() {
        let snapshot = core.snapshot
        let request = snapshot.sshRequest
        if let asking, asking.id != request?.id || snapshot.sshQuestion != .words {
            // Dismiss the sheet if the request expired or was resolved another way.
            self.asking = nil
            asking.dismiss()
        }
        guard let request else {
            noticed = nil
            return
        }
        if noticed != request.id {
            noticed = request.id
            comeForward()
            window?.makeKeyAndOrderFront(nil)
        }
        // While locked, `UnlockViewController` handles unlocking and any biometric prompt.
        guard snapshot.screen == .unlocked else { return }
        switch snapshot.sshQuestion {
        case .none: break
        case .device: askDevice(about: request)
        case .words: askWithSheet(request)
        }
    }

    /// Returns the Secure Enclave key handle if biometric authentication is currently usable.
    private var usableDeviceHandle: Data? {
        guard let handle = core.deviceUnlockHandle, deviceUnlocker.canProve(for: handle)
        else { return nil }
        return handle
    }

    /// Prompts via Touch ID / Apple Watch and forwards the result to the core. If biometric
    /// authentication is unavailable or fails, the core falls back to the confirmation sheet.
    private func askDevice(about request: SshRequest) {
        guard askingDevice == nil else { return }
        guard let handle = usableDeviceHandle else {
            return core.deviceAnswered(.unavailable, about: request.id)
        }
        askingDevice = request.id
        Task { @MainActor [weak self, core, deviceUnlocker] in
            var answer = DeviceAnswer.failed
            // The returned secret verifies user presence and is zeroed immediately afterward.
            var secret = Data()
            do {
                secret = try await deviceUnlocker.secret(for: handle, reason: request.proofReason)
                answer = .proved
            } catch DeviceUnlockError.cancelled {
                answer = .declined
            } catch {
            }
            self?.askingDevice = nil
            core.deviceAnswered(answer, secret: secret, about: request.id)
            secret.resetBytes(in: 0..<secret.count)
            // Re-check snapshot in case a newer request arrived while the prompt was open
            // and the stale request ID produced no snapshot change.
            self?.update()
        }
    }

    private func askWithSheet(_ request: SshRequest) {
        guard asking == nil, let window else { return }
        let dismiss = ask(request, window) { [weak self, core] allow in
            guard let self, self.asking?.id == request.id else { return }
            self.asking = nil
            core.answer(sshRequest: request.id, allow: allow)
        }
        asking = (request.id, dismiss)
    }
}
