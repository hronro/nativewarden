import AppKit

/// Controls for configuring password generation: length, character sets, and whether to avoid
/// ambiguous characters.
///
/// These options are stored as core settings and shared between the standalone Password Generator
/// window and the inline popover in the item editor. The core validates every change—if an option
/// would leave no allowed character sets, it rejects the change, reports an error, and reverts
/// the control.
final class GeneratorOptionsView: NSView {
    private let core: Core
    private let lengthPopUp = NSPopUpButton()
    private var boxes: [Setting: NSButton] = [:]
    private let problemView = ProblemView(named: "generator.problem")
    /// Explains why options are disabled while the vault is locked.
    private let lockedNote = NSTextField.paragraph(
        String(localized: "Unlock the vault to change password generator settings."))

    /// Called after a setting change is accepted by the core.
    var changed: () -> Void = {}

    /// Character sets in display order with their checkbox labels.
    private static let kinds: [(Setting, String)] = [
        (.generatorUppercase, "A–Z"),
        (.generatorLowercase, "a–z"),
        (.generatorDigits, "0–9"),
        (.generatorSymbols, Core.generatorSymbols),
    ]

    init(core: Core) {
        self.core = core
        super.init(frame: .zero)

        lengthPopUp.target = self
        lengthPopUp.action = #selector(lengthChosen)
        lengthPopUp.setAccessibilityLabel(Setting.generatorLength.label)
        lengthPopUp.named("generator.length")
        let length = row([
            NSTextField(labelWithString: Setting.generatorLength.label), spacer(), lengthPopUp,
        ])

        var kindBoxes: [NSView] = []
        for (setting, title) in Self.kinds {
            let box = checkbox(for: setting, titled: title)
            box.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
            kindBoxes.append(box)
        }
        kindBoxes.append(spacer())
        let alike = checkbox(
            for: .generatorAvoidAmbiguous, titled: Setting.generatorAvoidAmbiguous.label)

        let card = CardView(rows: [
            Self.padded(length),
            Self.padded(row(kindBoxes, spacing: 16)),
            Self.padded(alike),
        ])
        lockedNote.font = .systemFont(ofSize: 11)
        lockedNote.textColor = .secondaryLabelColor
        lockedNote.isHidden = true
        lockedNote.named("generator.locked")
        let stack = column([card, lockedNote, problemView], spacing: 10)
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: topAnchor),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])

        core.follow(self) { $0.showChoices() }
        showChoices()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    private func checkbox(for setting: Setting, titled title: String) -> NSButton {
        let box = NSButton()
        box.setButtonType(.switch)
        box.title = title
        box.target = self
        box.action = #selector(boxToggled(_:))
        box.tag = Setting.allCases.firstIndex(of: setting) ?? 0
        box.named("generator.\(setting)")
        boxes[setting] = box
        return box
    }

    private static func padded(_ view: NSView) -> NSView {
        let holder = NSView.rowHolding(view, top: 10)
        return holder
    }

    /// Syncs all controls with the current core settings.
    private func showChoices() {
        let (length, lengths) = core.setting(.generatorLength)
        lengthPopUp.removeAllItems()
        for choice in lengths {
            lengthPopUp.addItem(withTitle: Setting.generatorLength.valueLabel(choice))
            lengthPopUp.lastItem?.representedObject = choice
        }
        lengthPopUp.selectItem(at: lengths.firstIndex(of: length) ?? 0)
        // Generator options are vault settings and can only be edited while unlocked; passwords
        // can still be generated while locked.
        let canChange = core.snapshot.can.contains(.changeSettings)
        lengthPopUp.isEnabled = canChange
        lockedNote.isHidden = canChange
        for (setting, box) in boxes {
            box.state = core.setting(setting).value != 0 ? .on : .off
            box.isEnabled = canChange
        }
    }

    /// Updates a setting in the core and notifies `changed` if accepted.
    private func set(_ setting: Setting, to value: UInt64) {
        core.set(setting, to: value)
        // Rejected changes surface a problem explaining why and leave the settings unchanged.
        let refused = core.snapshot.problem
        problemView.show(refused)
        showChoices()
        if refused == nil {
            changed()
        }
    }

    @objc private func lengthChosen() {
        guard let length = lengthPopUp.selectedItem?.representedObject as? UInt64 else { return }
        set(.generatorLength, to: length)
    }

    @objc private func boxToggled(_ sender: NSButton) {
        guard Setting.allCases.indices.contains(sender.tag) else { return }
        set(Setting.allCases[sender.tag], to: sender.state == .on ? 1 : 0)
    }
}
