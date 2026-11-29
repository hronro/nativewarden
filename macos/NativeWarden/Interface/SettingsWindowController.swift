import AppKit

/// The settings window: how the app behaves, as far as that is the user's to say.
///
/// Which settings there are, what each is set to and what there is to choose from are the
/// core's to say. This window puts a control on each, and tells the core what was chosen,
/// which takes effect at once and is written down for the next time.
final class SettingsWindowController: NSWindowController {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    private let clipboard: Clipboard
    private var popUps: [Setting: NSPopUpButton] = [:]
    private let iconsBox = NSButton()
    private let sshBox = NSButton()
    private let sshAddress = NSTextField(labelWithString: "")
    /// A box for each way the device has of knowing its owner is there, and under each
    /// what it does, or why it cannot be changed.
    private var proofBoxes: [DeviceProof: NSButton] = [:]
    private var proofNotes: [DeviceProof: NSTextField] = [:]
    /// What the boxes were last drawn for.
    private var shownDevice: DeviceState?
    private let problemView = ProblemView(named: "settings.problem")
    private var shownRevision: UInt64?

    init(core: Core, deviceUnlocker: any DeviceUnlocker, clipboard: Clipboard) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        self.clipboard = clipboard
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 300),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = String(localized: "Settings")
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        super.init(window: window)

        var rows: [NSView] = []
        for setting in [Setting.lockTimeout, .clearClipboard, .syncInterval, .sshAgentAsk] {
            let popUp = NSPopUpButton()
            popUp.target = self
            popUp.action = #selector(valueChosen(_:))
            popUp.tag = Setting.allCases.firstIndex(of: setting) ?? 0
            popUp.setAccessibilityLabel(setting.label)
            popUp.named("settings.\(setting)")
            popUps[setting] = popUp
            let label = NSTextField(labelWithString: setting.label)
            rows.append(row([label, spacer(), popUp]))
        }
        // Unlocking with the device is not a setting like the others: it is set up for the
        // account whose vault is open, and what it keeps is the core's.
        var proofs: [NSView] = []
        for (index, proof) in DeviceProof.allCases.enumerated() {
            let box = NSButton()
            box.setButtonType(.switch)
            box.title = String(localized: "Unlock with \(proof.name)")
            box.target = self
            box.action = #selector(proofToggled(_:))
            box.tag = index
            box.named("settings.unlock.\(proof.rawValue)")
            let note = NSTextField.paragraph()
            note.font = .systemFont(ofSize: 11)
            note.textColor = .secondaryLabelColor
            note.named("settings.unlock.\(proof.rawValue).note")
            proofBoxes[proof] = box
            proofNotes[proof] = note
            proofs.append(Self.padded(column([box, note], spacing: 6)))
        }

        let security = CardView(rows: rows.prefix(2).map(Self.padded) + proofs)
        let syncing = CardView(rows: [Self.padded(rows[2])])

        iconsBox.setButtonType(.switch)
        iconsBox.title = Setting.websiteIcons.label
        iconsBox.target = self
        iconsBox.action = #selector(iconsToggled)
        iconsBox.named("settings.websiteIcons")
        let explanation = NSTextField.paragraph(
            String(
                localized:
                    "The icons come from your server's icon service, which is told the host names of the sites you have logins for. Nothing is asked about addresses that are not on the public internet."
            ))
        explanation.font = .systemFont(ofSize: 11)
        explanation.textColor = .secondaryLabelColor
        let icons = CardView(rows: [Self.padded(column([iconsBox, explanation], spacing: 6))])

        let note = NSTextField.paragraph(
            String(
                localized:
                    "These are kept in settings.json, next to the vault. The nw command line reads them when it starts."
            ))
        note.font = .systemFont(ofSize: 11)
        note.textColor = .tertiaryLabelColor

        // The SSH agent: whether it is one, when it asks, and how `ssh` is told where it is.
        sshBox.setButtonType(.switch)
        sshBox.title = Setting.sshAgent.label
        sshBox.target = self
        sshBox.action = #selector(sshToggled)
        sshBox.named("settings.sshAgent")
        let sshExplanation = NSTextField.paragraph(
            String(
                localized:
                    "The keys stay in the vault. ssh is given the list of public keys and, each time it asks and is allowed, a signature. Keys are added and removed as items here, not with ssh-add."
            ))
        sshExplanation.font = .systemFont(ofSize: 11)
        sshExplanation.textColor = .secondaryLabelColor

        let sshSetup = NSTextField.paragraph(
            String(localized: "ssh looks for the agent where it is told to. It listens at:"))
        sshSetup.font = .systemFont(ofSize: 11)
        sshSetup.textColor = .secondaryLabelColor
        sshAddress.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        sshAddress.textColor = .secondaryLabelColor
        sshAddress.isSelectable = true
        sshAddress.lineBreakMode = .byTruncatingMiddle
        sshAddress.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        sshAddress.named("settings.ssh.address")
        let copyShell = NSButton(
            title: String(localized: "Copy Line for a Shell"), target: self,
            action: #selector(copySshShell))
        copyShell.controlSize = .small
        copyShell.toolTip = String(
            localized: "A line that makes every program started from a shell use the agent")
        copyShell.named("settings.ssh.copyShell")
        let copyConfig = NSButton(
            title: String(localized: "Copy Lines for ~/.ssh/config"), target: self,
            action: #selector(copySshConfig))
        copyConfig.controlSize = .small
        copyConfig.toolTip = String(
            localized: "Lines that make ssh use the agent for every server, from every program")
        copyConfig.named("settings.ssh.copyConfig")
        let ssh = CardView(rows: [
            Self.padded(column([sshBox, sshExplanation], spacing: 6)),
            Self.padded(rows[3]),
            Self.padded(
                column([sshSetup, sshAddress, row([copyShell, copyConfig, spacer()])], spacing: 6)),
        ])

        let form = column([security, icons, ssh, syncing, problemView, note], spacing: 14)
        form.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView()
        content.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            form.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            form.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            form.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -18),
            content.widthAnchor.constraint(equalToConstant: 460),
        ])
        window.contentView = content
        window.center()

        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        NotificationCenter.default.addObserver(
            self, selector: #selector(windowBecameKey), name: NSWindow.didBecomeKeyNotification,
            object: window)
        update()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This window is made in code.")
    }

    /// A row with room around it, as the rows of an item have.
    private static func padded(_ view: NSView) -> NSView {
        let holder = NSView()
        holder.addSubview(view)
        view.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            view.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            view.trailingAnchor.constraint(
                equalTo: holder.trailingAnchor, constant: -Metrics.rowInset),
            view.topAnchor.constraint(equalTo: holder.topAnchor, constant: 9),
            view.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -9),
        ])
        return holder
    }

    @objc private func coreDidChange() {
        update()
    }

    private func update() {
        let snapshot = core.snapshot
        // Why a setting could not be written down, if one could not.
        problemView.show(shownRevision == nil ? nil : snapshot.problem)
        if shownDevice != DeviceState(snapshot) {
            refreshDevice()
        }
        guard shownRevision != snapshot.settingsRevision else { return }
        shownRevision = snapshot.settingsRevision

        for (setting, popUp) in popUps {
            let (value, choices) = core.setting(setting)
            popUp.removeAllItems()
            for choice in choices {
                popUp.addItem(withTitle: setting.valueLabel(choice))
                popUp.lastItem?.representedObject = choice
            }
            popUp.selectItem(at: choices.firstIndex(of: value) ?? 0)
        }
        iconsBox.state = core.setting(.websiteIcons).value != 0 ? .on : .off
        let isAgent = core.setting(.sshAgent).value != 0
        sshBox.state = isAgent ? .on : .off
        // When it asks is a question only while it is one.
        popUps[.sshAgentAsk]?.isEnabled = isAgent
        sshAddress.stringValue = core.sshSetup.address
    }

    @objc private func valueChosen(_ sender: NSPopUpButton) {
        guard Setting.allCases.indices.contains(sender.tag),
            let value = sender.selectedItem?.representedObject as? UInt64
        else { return }
        core.set(Setting.allCases[sender.tag], to: value)
    }

    // MARK: Unlocking with the device

    /// What decides how the boxes for the device are drawn, as far as the core knows it.
    /// Whether a watch is in reach it does not know, so that is looked at again whenever
    /// the window comes to the front.
    private struct DeviceState: Equatable {
        let isOpen: Bool
        let isSetUp: Bool

        init(_ snapshot: Snapshot) {
            isOpen = snapshot.screen == .unlocked
            isSetUp = snapshot.deviceUnlock
        }
    }

    /// The proofs that unlock this account's vault now.
    private var enrolledProofs: Set<DeviceProof> {
        guard core.snapshot.deviceUnlock, let handle = core.deviceUnlockHandle else { return [] }
        return deviceUnlocker.proofs(for: handle)
    }

    @objc private func windowBecameKey() {
        refreshDevice()
    }

    /// Draws the boxes for the device again: which proofs unlock the vault, whether each
    /// can be changed just now, and if not, why not.
    func refreshDevice() {
        let state = DeviceState(core.snapshot)
        shownDevice = state
        let enrolled = enrolledProofs
        for proof in DeviceProof.allCases {
            guard let box = proofBoxes[proof], let note = proofNotes[proof] else { continue }
            let isOn = enrolled.contains(proof)
            let unavailability = deviceUnlocker.unavailability(of: proof)
            box.state = isOn ? .on : .off
            if isOn {
                // The only one that is on can always be turned off. Turning off one of two
                // means a new key for the other, and a new key takes the open vault.
                box.isEnabled = state.isOpen || enrolled.count == 1
            } else {
                box.isEnabled = state.isOpen && unavailability == nil
            }
            if let unavailability {
                note.stringValue = unavailability
            } else if state.isOpen {
                note.stringValue = proof.explanation
            } else {
                note.stringValue =
                    isOn
                    ? String(localized: "Unlock the vault to change this.")
                    : String(localized: "Unlock the vault to turn this on.")
            }
        }
    }

    @objc private func proofToggled(_ sender: NSButton) {
        guard DeviceProof.allCases.indices.contains(sender.tag) else { return }
        let proof = DeviceProof.allCases[sender.tag]
        let turningOn = sender.state == .on
        var wanted = enrolledProofs
        if turningOn {
            wanted.insert(proof)
        } else {
            wanted.remove(proof)
        }
        // What did not come to be as it was clicked, said under the box it is about.
        var failures: [DeviceProof: String] = [:]
        if wanted.isEmpty {
            core.disableDeviceUnlock()
        } else {
            // One key answers to every proof that is on, so any change means a new key.
            do {
                var (secret, handle) = try deviceUnlocker.enroll(for: wanted)
                core.enableDeviceUnlock(secret: secret, handle: handle)
                secret.resetBytes(in: 0..<secret.count)
                if enrolledProofs != wanted {
                    failures[proof] =
                        core.snapshot.problem?.message
                        ?? String(localized: "\(proof.name) could not be changed.")
                }
            } catch {
                var why = error.localizedDescription
                if case DeviceUnlockError.failed(let reason) = error {
                    why = reason
                }
                if turningOn {
                    failures[proof] = why
                } else {
                    // Off is off. The key that answers to this proof is not kept because
                    // the one to take its place could not be made. The others go with it,
                    // and are turned on again when they can be.
                    core.disableDeviceUnlock()
                    for other in wanted {
                        failures[other] = String(
                            localized:
                                "\(other.name) was turned off as well, because a new key could not be made for it: \(why)"
                        )
                    }
                }
            }
        }
        // The boxes say what is so, not what was clicked.
        refreshDevice()
        for (proof, failure) in failures {
            proofNotes[proof]?.stringValue = failure
        }
    }

    @objc private func iconsToggled() {
        core.set(.websiteIcons, to: iconsBox.state == .on ? 1 : 0)
    }

    @objc private func sshToggled() {
        core.set(.sshAgent, to: sshBox.state == .on ? 1 : 0)
    }

    @objc private func copySshShell() {
        clipboard.copy(core.sshSetup.shell, isSecret: false)
    }

    @objc private func copySshConfig() {
        clipboard.copy(core.sshSetup.config, isSecret: false)
    }
}

extension DeviceProof {
    /// What turning it on does, for under its box.
    fileprivate var explanation: String {
        switch self {
        case .fingerprint:
            return String(
                localized:
                    "A fingerprint unlocks the vault. The key for that stays in this Mac's Secure Enclave, and stops working when fingerprints are added or removed. The master password always works."
            )
        case .watch:
            return String(
                localized:
                    "Pressing the side button of your Apple Watch twice unlocks the vault, while the watch is unlocked and on your wrist. The key for that stays in this Mac's Secure Enclave. The master password always works."
            )
        }
    }
}
