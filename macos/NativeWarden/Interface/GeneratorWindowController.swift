import AppKit

/// The password generator: a password made the way the user wants them made, to look at and
/// to copy, and the choices that say what that way is.
///
/// The choices are settings like the others, kept by the core, and the die in an item's
/// editor makes passwords from the same ones. What a password can be made of is the core's to
/// say: a choice that would leave nothing to make one from is refused there, and the box
/// that was clicked goes back to what holds.
final class GeneratorWindowController: NSWindowController {
    private let core: Core
    private let clipboard: Clipboard

    private let passwordLabel = NSTextField(wrappingLabelWithString: "")
    private let lengthPopUp = NSPopUpButton()
    private var boxes: [Setting: NSButton] = [:]
    private let problemView = ProblemView(named: "generator.problem")
    private let copyButton = NSButton()
    /// The password that is showing.
    private(set) var password = ""

    /// The kinds of character, in the order to offer them, and what each is called.
    private static let kinds: [(Setting, String)] = [
        (.generatorUppercase, "A–Z"),
        (.generatorLowercase, "a–z"),
        (.generatorDigits, "0–9"),
        (.generatorSymbols, "!@#$%^&*"),
    ]

    init(core: Core, clipboard: Clipboard) {
        self.core = core
        self.clipboard = clipboard
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 420, height: 300),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = String(localized: "Password Generator")
        window.isReleasedWhenClosed = false
        window.tabbingMode = .disallowed
        super.init(window: window)

        passwordLabel.isSelectable = true
        passwordLabel.maximumNumberOfLines = 4
        passwordLabel.lineBreakMode = .byCharWrapping
        passwordLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        passwordLabel.named("generator.password")

        let again = NSButton.symbol(
            .generate, described: String(localized: "Generate Another"), target: self,
            action: #selector(generateAgain))
        again.named("generator.again")
        copyButton.title = String(localized: "Copy")
        copyButton.bezelStyle = .rounded
        copyButton.keyEquivalent = "\r"
        copyButton.target = self
        copyButton.action = #selector(copyPassword)
        copyButton.named("generator.copy")

        let preview = CardView(rows: [Self.padded(row([passwordLabel, again], spacing: 10))])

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

        let options = CardView(rows: [
            Self.padded(length),
            Self.padded(row(kindBoxes, spacing: 16)),
            Self.padded(alike),
        ])

        let note = NSTextField.paragraph(
            String(
                localized:
                    "The die next to a password in an item's editor makes one the same way."))
        note.font = .systemFont(ofSize: 11)
        note.textColor = .tertiaryLabelColor

        let form = column(
            [preview, options, problemView, row([note, spacer(), copyButton])], spacing: 14)
        form.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView()
        content.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            form.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            form.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            form.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -18),
            content.widthAnchor.constraint(equalToConstant: 420),
        ])
        window.contentView = content
        window.center()

        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        showChoices()
        generateAgain()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This window is made in code.")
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

    /// The settings window, or the command line, may have changed what a password is made
    /// of. The choices follow; the password that is showing stays until another is asked for.
    @objc private func coreDidChange() {
        showChoices()
    }

    /// Brings the controls in line with the settings as they are.
    private func showChoices() {
        let (length, lengths) = core.setting(.generatorLength)
        lengthPopUp.removeAllItems()
        for choice in lengths {
            lengthPopUp.addItem(withTitle: String(localized: "\(choice) characters"))
            lengthPopUp.lastItem?.representedObject = choice
        }
        lengthPopUp.selectItem(at: lengths.firstIndex(of: length) ?? 0)
        for (setting, box) in boxes {
            box.state = core.setting(setting).value != 0 ? .on : .off
        }
    }

    /// Changes one of the choices and, if the core took it, makes a password that way.
    private func set(_ setting: Setting, to value: UInt64) {
        core.set(setting, to: value)
        // A choice that was refused is a problem, which says why, and nothing else changes.
        let refused = core.snapshot.problem
        problemView.show(refused)
        showChoices()
        if refused == nil {
            generateAgain()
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

    /// Makes another password and shows it, its digits and its symbols in colours of their
    /// own, as a password that is shown in an item is.
    @objc func generateAgain() {
        password = core.generatePassword() ?? ""
        let font = NSFont.monospacedSystemFont(ofSize: 15, weight: .regular)
        passwordLabel.attributedStringValue = FieldRowView.colored(password, font: font)
        passwordLabel.setAccessibilityValue(password)
        copyButton.isEnabled = !password.isEmpty
    }

    /// Copies the password that is showing, as the secret it is about to become.
    @objc func copyPassword() {
        guard !password.isEmpty else { return }
        clipboard.copy(password, isSecret: true)
    }
}
