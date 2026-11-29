import AppKit

/// The settings window: how the app behaves, as far as that is the user's to say.
///
/// Which settings there are, what each is set to and what there is to choose from are the
/// core's to say. This window puts a control on each, and tells the core what was chosen,
/// which takes effect at once and is written down for the next time.
final class SettingsWindowController: NSWindowController {
    private let core: Core
    private var popUps: [Setting: NSPopUpButton] = [:]
    private let iconsBox = NSButton()
    private let problemView = ProblemView(named: "settings.problem")
    private var shownRevision: UInt64?

    init(core: Core) {
        self.core = core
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
        let security = CardView(rows: rows.prefix(2).map(Self.padded))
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

    @objc private func iconsToggled() {
        core.set(.websiteIcons, to: iconsBox.state == .on ? 1 : 0)
    }
}
