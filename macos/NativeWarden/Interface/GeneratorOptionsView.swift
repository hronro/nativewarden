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
        let stack = column([card, problemView], spacing: 10)
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: topAnchor),
            stack.leadingAnchor.constraint(equalTo: leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])

        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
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
        let holder = NSView()
        holder.addSubview(view)
        view.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            view.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            view.trailingAnchor.constraint(
                equalTo: holder.trailingAnchor, constant: -Metrics.rowInset),
            view.topAnchor.constraint(equalTo: holder.topAnchor, constant: 10),
            view.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -10),
        ])
        return holder
    }

    /// The choices can be made somewhere else as well: in the other place this view is
    /// shown, or from the command line. The controls follow.
    @objc private func coreDidChange() {
        showChoices()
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
        for (setting, box) in boxes {
            box.state = core.setting(setting).value != 0 ? .on : .off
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
