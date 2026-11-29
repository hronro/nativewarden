import AppKit

/// The password generator: a password made the way the user wants them made, to look at and
/// to copy, and under it the choices that say what that way is.
///
/// The choices are the same ones an item's editor goes by when it generates a password, and
/// the same view shows them there: see `GeneratorOptionsView`.
final class GeneratorWindowController: NSWindowController {
    private let core: Core
    private let clipboard: Clipboard

    private let passwordLabel = NSTextField(wrappingLabelWithString: "")
    private let copyButton = NSButton()
    /// The password that is showing.
    private(set) var password = ""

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

        // A label, and not a field to select text in: while text is selected in one it is
        // drawn plain, and the colours that tell a zero from an O would come and go. The
        // button copies the whole of it, which is what a password is copied as.
        passwordLabel.isSelectable = false
        passwordLabel.maximumNumberOfLines = 0
        // It takes whatever room the button leaves, so the button is always at the edge.
        passwordLabel.setContentHuggingPriority(.init(1), for: .horizontal)
        passwordLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        passwordLabel.named("generator.password")

        let again = NSButton.symbol(
            .generate, described: String(localized: "Generate Another"), target: self,
            action: #selector(generateAgain))
        again.setContentHuggingPriority(.required, for: .horizontal)
        again.named("generator.again")
        copyButton.title = String(localized: "Copy")
        copyButton.bezelStyle = .rounded
        copyButton.keyEquivalent = "\r"
        copyButton.target = self
        copyButton.action = #selector(copyPassword)
        copyButton.named("generator.copy")

        let line = row([passwordLabel, again], spacing: 10)
        line.alignment = .centerY
        let holder = NSView()
        holder.addSubview(line)
        line.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            line.leadingAnchor.constraint(equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
            line.trailingAnchor.constraint(
                equalTo: holder.trailingAnchor, constant: -Metrics.rowInset),
            line.topAnchor.constraint(equalTo: holder.topAnchor, constant: 12),
            line.bottomAnchor.constraint(equalTo: holder.bottomAnchor, constant: -12),
        ])
        let preview = CardView(rows: [holder])

        let options = GeneratorOptionsView(core: core)
        // Made another way, the password that is showing is no longer an example of it.
        options.changed = { [weak self] in self?.generateAgain() }

        let note = NSTextField.paragraph(
            String(localized: "A password generated in an item's editor is made the same way."))
        note.font = .systemFont(ofSize: 11)
        note.textColor = .tertiaryLabelColor

        let form = column([preview, options, row([note, spacer(), copyButton])], spacing: 14)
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
        // Return copies, and nothing in the window is waiting to be typed into.
        window.initialFirstResponder = copyButton
        generateAgain()
        window.center()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This window is made in code.")
    }

    /// Makes another password and shows it, its digits and its symbols in colours of their
    /// own, as a password that is shown in an item is.
    @objc func generateAgain() {
        password = core.generatePassword() ?? ""
        passwordLabel.attributedStringValue = Self.displayed(password)
        passwordLabel.setAccessibilityValue(password)
        copyButton.isEnabled = !password.isEmpty
        fitWindow()
    }

    /// A password as it is shown here: coloured, and broken wherever the line ends. A
    /// password has no words, and broken as if it had, at its symbols, its lines come out
    /// every length.
    static func displayed(_ password: String) -> NSAttributedString {
        let font = NSFont.monospacedSystemFont(ofSize: 15, weight: .regular)
        let text = NSMutableAttributedString(
            attributedString: FieldRowView.colored(password, font: font))
        let paragraph = NSMutableParagraphStyle()
        paragraph.lineBreakMode = .byCharWrapping
        text.addAttribute(
            .paragraphStyle, value: paragraph, range: NSRange(location: 0, length: text.length))
        return text
    }

    /// Makes the window as tall as what is in it, which a longer or shorter password
    /// changes. Its top stays where it is.
    private func fitWindow() {
        guard let window, let content = window.contentView else { return }
        content.layoutSubtreeIfNeeded()
        let top = window.frame.maxY
        window.setContentSize(content.fittingSize)
        window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
    }

    /// Copies the password that is showing, as the secret it is about to become.
    @objc func copyPassword() {
        guard !password.isEmpty else { return }
        clipboard.copy(password, isSecret: true)
    }
}
