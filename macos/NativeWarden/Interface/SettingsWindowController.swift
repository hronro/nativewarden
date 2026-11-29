import AppKit

/// The settings window: how the app behaves, as far as that is the user's to say.
///
/// Which settings there are, what each is set to and what there is to choose from are the
/// core's to say. This window puts a control on each, and tells the core what was chosen,
/// which takes effect at once and is written down for the next time.
final class SettingsWindowController: NSWindowController {
    private let core: Core
    private let deviceUnlocker: any DeviceUnlocker
    private var popUps: [Setting: NSPopUpButton] = [:]
    private let iconsBox = NSButton()
    private let deviceBox = NSButton()
    private let deviceNote = NSTextField.paragraph()
    private let problemView = ProblemView(named: "settings.problem")
    private var shownRevision: UInt64?

    init(core: Core, deviceUnlocker: any DeviceUnlocker) {
        self.core = core
        self.deviceUnlocker = deviceUnlocker
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 300),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = String(localized: "Settings")
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        super.init(window: window)

        var rows: [NSView] = []
        for setting in [Setting.lockTimeout, .clearClipboard, .syncInterval] {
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
        deviceBox.setButtonType(.switch)
        deviceBox.title = String(localized: "Unlock with \(deviceUnlocker.name)")
        deviceBox.target = self
        deviceBox.action = #selector(deviceToggled)
        deviceBox.named("settings.deviceUnlock")
        deviceNote.font = .systemFont(ofSize: 11)
        deviceNote.textColor = .secondaryLabelColor
        deviceNote.named("settings.deviceUnlockNote")
        let device = Self.padded(column([deviceBox, deviceNote], spacing: 6))

        let security = CardView(rows: rows.prefix(2).map(Self.padded) + [device])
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

        let form = column([security, icons, syncing, problemView, note], spacing: 14)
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
        updateDevice(snapshot)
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
    }

    @objc private func valueChosen(_ sender: NSPopUpButton) {
        guard Setting.allCases.indices.contains(sender.tag),
            let value = sender.selectedItem?.representedObject as? UInt64
        else { return }
        core.set(Setting.allCases[sender.tag], to: value)
    }

    /// Whether unlocking with the device is on, whether that can be changed just now, and
    /// if not, why not.
    private func updateDevice(_ snapshot: Snapshot) {
        let unavailability = deviceUnlocker.unavailability
        let isOpen = snapshot.screen == .unlocked
        deviceBox.state = snapshot.deviceUnlock ? .on : .off
        // It can always be switched off. Switching it on takes the open vault and a device
        // that is able to.
        deviceBox.isEnabled = snapshot.deviceUnlock || (isOpen && unavailability == nil)
        deviceNote.stringValue =
            unavailability
            ?? (isOpen
                ? String(
                    localized:
                        "Your vault's key is kept on this Mac under a key that stays in the Secure Enclave and answers only to your fingerprint. The master password still unlocks the vault, and is needed again if fingerprints are added or removed."
                )
                : String(localized: "Unlock the vault to turn this on."))
    }

    @objc private func deviceToggled() {
        // Why it did not come to be on, if it was to and did not.
        var failure: String?
        if deviceBox.state == .on {
            do {
                var (secret, handle) = try deviceUnlocker.enroll()
                core.enableDeviceUnlock(secret: secret, handle: handle)
                secret.resetBytes(in: 0..<secret.count)
                if !core.snapshot.deviceUnlock {
                    failure =
                        core.snapshot.problem?.message
                        ?? String(localized: "\(deviceUnlocker.name) could not be turned on.")
                }
            } catch DeviceUnlockError.failed(let why) {
                failure = why
            } catch {
                failure = error.localizedDescription
            }
        } else {
            core.disableDeviceUnlock()
        }
        // The box says what is so, not what was clicked.
        updateDevice(core.snapshot)
        if let failure {
            deviceNote.stringValue = failure
        }
    }

    @objc private func iconsToggled() {
        core.set(.websiteIcons, to: iconsBox.state == .on ? 1 : 0)
    }
}
