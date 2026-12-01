import AppKit

/// The choices that say what a generated password is made of: how long, which kinds of
/// character, and whether to leave out the ones that look alike.
///
/// They are settings like the others, kept by the core, and wherever a password is
/// generated it is made from the same ones. So this is one view, shown in the password
/// generator's window and, by itself, next to a password in an item's editor. What a
/// password can be made of is the core's to say: a choice that would leave nothing to make
/// one from is refused there, the reason is shown here, and the box that was clicked goes
/// back to what holds.
final class GeneratorOptionsView: NSView {
    private let core: Core
    private let lengthPopUp = NSPopUpButton()
    private var boxes: [Setting: NSButton] = [:]
    private let problemView = ProblemView(named: "generator.problem")
    /// Says why the choices are greyed, while the vault is not open: they are settings.
    private let lockedNote = NSTextField.paragraph(
        String(localized: "What a password is made of is changed while the vault is open."))

    /// Called when a choice has been made and taken: passwords are made another way now.
    var changed: () -> Void = {}

    /// The kinds of character, in the order to offer them, and what each is called.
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
        fatalError("This view is made in code.")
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

    /// Brings the controls in line with the settings as they are.
    private func showChoices() {
        let (length, lengths) = core.setting(.generatorLength)
        lengthPopUp.removeAllItems()
        for choice in lengths {
            lengthPopUp.addItem(withTitle: Setting.generatorLength.valueLabel(choice))
            lengthPopUp.lastItem?.representedObject = choice
        }
        lengthPopUp.selectItem(at: lengths.firstIndex(of: length) ?? 0)
        // What a password is made of is a setting, and is changed only while the vault is
        // open: when that is, the core says. A password is made all the same.
        let canChange = core.snapshot.can.contains(.changeSettings)
        lengthPopUp.isEnabled = canChange
        lockedNote.isHidden = canChange
        for (setting, box) in boxes {
            box.state = core.setting(setting).value != 0 ? .on : .off
            box.isEnabled = canChange
        }
    }

    /// Makes one of the choices. If the core takes it, whoever shows this is told.
    private func set(_ setting: Setting, to value: UInt64) {
        core.set(setting, to: value)
        // A choice that was refused is a problem, which says why, and nothing else changes.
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
