import AppKit

/// Puts to the user what the SSH agent has to ask: may this key be used for that.
///
/// `ssh` or `git` asks the agent for a signature, somewhere in a terminal or behind another
/// app's window, and waits. The core holds the request and shows it in the snapshot; this
/// brings the app forward and gets an answer. Where the vault is locked the request waits
/// for that to change, which is the lock screen's to say. Once it is open the question is
/// put here, the way the core says to put it:
///
/// - with Touch ID or the watch, and the core is told how that went;
/// - or as a sheet with two buttons.
///
/// Which of the two, how often the device is asked, and what a proof or its being called
/// off comes to are the core's to say. A request goes away by itself when the program that
/// made it gives up, or nobody answers for a while, and then the question goes with it.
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

    init(core: Core, deviceUnlocker: any DeviceUnlocker, window: NSWindow) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.window = window
        core.follow(self) { $0.update() }
    }

    /// Whether the question is up as a sheet just now.
    var isAsking: Bool { asking != nil }

    private func update() {
        let snapshot = core.snapshot
        let request = snapshot.sshRequest
        if let asking, asking.id != request?.id || snapshot.sshQuestion != .words {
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
        // While the vault is locked the lock screen has the device, and nothing is asked
        // here. Open, the question is put the way the core says.
        guard snapshot.screen == .unlocked else { return }
        switch snapshot.sshQuestion {
        case .none: break
        case .device: askDevice(about: request)
        case .words: askWithSheet(request)
        }
    }

    /// What the device needs to produce its secret, if a proof can be given just now.
    private var usableDeviceHandle: Data? {
        guard let handle = core.deviceUnlockHandle, deviceUnlocker.canProve(for: handle)
        else { return nil }
        return handle
    }

    /// Asks the device, and tells the core how it went. What that comes to for the request
    /// is the core's to say: a proof is the yes, calling it off is the no, and where no
    /// proof came of it the core has the question put in words.
    private func askDevice(about request: SshRequest) {
        guard askingDevice == nil else { return }
        guard let handle = usableDeviceHandle else {
            return core.deviceAnswered(.unavailable, about: request.id)
        }
        askingDevice = request.id
        Task { @MainActor [weak self, core, deviceUnlocker] in
            var answer = DeviceAnswer.failed
            // What comes back is the secret that would unlock the vault. Here it is only
            // the proof that the owner is there.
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
            // The request this was about may have gone while the prompt was up, and another
            // come that was not asked about because the prompt was. Telling the core about
            // a request that is gone changes nothing, so nothing would say to look again:
            // this looks.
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
