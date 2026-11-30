import AppKit

/// Puts to the user what the SSH agent has to ask: may this key be used for that.
///
/// `ssh` or `git` asks the agent for a signature, somewhere in a terminal or behind another
/// app's window, and waits. The core holds the request and shows it in the snapshot; this
/// brings the app forward and gets an answer. Where the vault is locked the request waits
/// for that to change, which is the lock screen's to say. Once it is open, and if the
/// request needs a yes, the question is put here:
///
/// - with Touch ID or the watch, where the vault is set up to be unlocked with them: giving
///   the proof is the yes, and calling it off is the no;
/// - otherwise, or if that fails, as a sheet with two buttons.
///
/// A request goes away by itself when the program that made it gives up, or nobody answers
/// for a while, and then the question goes with it.
@MainActor
final class SshRequestController {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    private weak var window: NSWindow?

    /// Brings the app in front of whatever it was that asked. The tests have no front.
    var comeForward: () -> Void = {
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Asks the question as a sheet on the window: the request, the window, and what to
    /// call with the answer. It gives back a way to take the question away again, for when
    /// the request has gone. The tests answer for themselves.
    var ask: (SshRequest, NSWindow, @escaping (Bool) -> Void) -> (() -> Void) = {
        request, window, answer in
        let alert = NSAlert.sshRequestPrompt(request)
        alert.beginSheetModal(for: window) { response in
            // Taken away, a sheet ends with a response of its own that is neither button.
            // The first button is the one that Return presses, and says no.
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

    /// The request the app last came forward for.
    private var noticed: UInt64?
    /// The request the question is up for, and how to take the question away.
    private var asking: (id: UInt64, dismiss: () -> Void)?
    /// The request the device is being asked about.
    private(set) var askingDevice: UInt64?
    /// Requests the device has been asked about, so that it is asked once for each.
    private var askedDevice: Set<UInt64> = []

    init(core: Core, deviceUnlocker: any DeviceUnlocker, window: NSWindow) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.window = window
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
    }

    @objc private func coreDidChange() {
        update()
    }

    /// Whether the question is up as a sheet just now.
    var isAsking: Bool { asking != nil }

    private func update() {
        let request = core.snapshot.sshRequest
        if let asking, asking.id != request?.id {
            // The request is gone, or answered some other way, and the question with it.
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
        // Not straight away: whoever just unlocked the vault for this request with a
        // fingerprint answers it in the same breath, and is not to be asked twice.
        let id = request.id
        Task { @MainActor [weak self] in
            self?.askIfStillWaiting(id)
        }
    }

    private func askIfStillWaiting(_ id: UInt64) {
        let snapshot = core.snapshot
        guard let request = snapshot.sshRequest, request.id == id, request.needsApproval,
            snapshot.screen == .unlocked, asking == nil, askingDevice == nil
        else { return }
        // Whether a proof from the device will do for a yes is the core's to say. Where the
        // question has to be put in words, it is, with all there is to say about it.
        if !request.inWords, !askedDevice.contains(id), let handle = usableDeviceHandle {
            askDevice(about: request, handle: handle)
        } else {
            askWithSheet(request)
        }
    }

    /// What the device needs to produce its secret, if the vault is set up to be unlocked
    /// with it and a proof can be given just now.
    private var usableDeviceHandle: Data? {
        guard core.snapshot.deviceUnlock, let handle = core.deviceUnlockHandle else { return nil }
        let usable = deviceUnlocker.proofs(for: handle).contains {
            deviceUnlocker.unavailability(of: $0) == nil
        }
        return usable ? handle : nil
    }

    private func askDevice(about request: SshRequest, handle: Data) {
        askedDevice.insert(request.id)
        askingDevice = request.id
        Task { @MainActor [weak self, core, deviceUnlocker] in
            var allowed: Bool?
            do {
                // What comes back is the secret that would unlock the vault. Here it is
                // only the proof that the owner is there, and is thrown away.
                var secret = try await deviceUnlocker.secret(
                    for: handle, reason: request.proofReason)
                secret.resetBytes(in: 0..<secret.count)
                allowed = true
            } catch DeviceUnlockError.cancelled {
                allowed = false
            } catch {
                // It could not be done, which is not a no: the question is put in words.
                allowed = nil
            }
            self?.askingDevice = nil
            if let allowed {
                core.answer(sshRequest: request.id, allow: allowed)
            } else {
                self?.askIfStillWaiting(request.id)
            }
        }
    }

    private func askWithSheet(_ request: SshRequest) {
        guard let window else { return }
        let dismiss = ask(request, window) { [weak self, core] allow in
            guard let self, self.asking?.id == request.id else { return }
            self.asking = nil
            core.answer(sshRequest: request.id, allow: allow)
        }
        asking = (request.id, dismiss)
    }
}
