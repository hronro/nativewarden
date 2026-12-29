import AppKit

/// The Proxy pane of the Settings window: which proxy to connect through, and the fields for one
/// entered by hand.
///
/// No proxy and the system's take effect as soon as they are chosen. A manual proxy takes effect
/// when it is saved, once the core finds that what was typed can be one.
final class ProxySettingsView: NSStackView {
    private let core: Core
    /// Called when the pane's height may have changed.
    var onResize: () -> Void = {}

    private var modeButtons: [ProxyMode: NSButton] = [:]
    private let kindPopUp = NSPopUpButton()
    private let hostField = NSTextField()
    private let portField = NSTextField()
    private let usernameField = NSTextField()
    private let passwordField = NSSecureTextField()
    private let waitingNote = NSTextField.paragraph(
        String(localized: "This proxy is not used until you save it."))
    private let saveButton = NSButton()
    /// The fields and the Save button, shown while a manual proxy is chosen.
    private var manualRows: [NSView] = []
    private var loginRows: [NSView] = []
    /// `ProxyForm.revision` that the fields were last filled in for.
    private var shownRevision: UInt64?

    init(core: Core) {
        self.core = core
        super.init(frame: .zero)
        orientation = .vertical
        alignment = .leading
        spacing = 14

        // Radio buttons with the same parent and action exclude each other.
        for mode in ProxyMode.allCases {
            let button = NSButton(
                radioButtonWithTitle: mode.label, target: self, action: #selector(modeChosen(_:)))
            button.tag = ProxyMode.allCases.firstIndex(of: mode) ?? 0
            button.named("settings.proxy.\(mode)")
            modeButtons[mode] = button
        }
        let systemNote = NSTextField.paragraph(
            String(
                localized:
                    "Uses the proxy in System Settings under Network, if there is one. For a proxy that needs a user name and password, choose Manual proxy."
            ))
        systemNote.font = .systemFont(ofSize: 11.5)
        systemNote.textColor = .secondaryLabelColor
        // The note lines up with the title of the button it is about.
        let indented = NSView()
        indented.addSubview(systemNote)
        systemNote.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            systemNote.topAnchor.constraint(equalTo: indented.topAnchor),
            systemNote.bottomAnchor.constraint(equalTo: indented.bottomAnchor),
            systemNote.leadingAnchor.constraint(equalTo: indented.leadingAnchor, constant: 21),
            systemNote.trailingAnchor.constraint(equalTo: indented.trailingAnchor),
        ])
        let modes = column(
            [modeButtons[.off], modeButtons[.system], indented, modeButtons[.manual]]
                .compactMap { $0 }, spacing: 8)
        if let system = modeButtons[.system] {
            modes.setCustomSpacing(3, after: system)
        }

        for kind in ProxyKind.allCases {
            kindPopUp.addItem(withTitle: kind.label)
        }
        kindPopUp.target = self
        kindPopUp.action = #selector(kindChosen)
        kindPopUp.named("settings.proxy.kind")
        hostField.placeholderString = "proxy.example.com"
        hostField.named("settings.proxy.host")
        portField.named("settings.proxy.port")
        usernameField.placeholderString = String(localized: "Optional")
        usernameField.named("settings.proxy.username")
        passwordField.named("settings.proxy.password")
        func labeled(_ text: String, _ control: NSControl, width: CGFloat? = nil) -> NSView {
            let label = NSTextField(labelWithString: text)
            control.setAccessibilityLabel(text)
            if let width {
                control.widthAnchor.constraint(equalToConstant: width).isActive = true
            }
            if let field = control as? NSTextField {
                // Return saves the form; leaving a field does not.
                field.target = self
                field.action = #selector(save)
                field.cell?.sendsActionOnEndEditing = false
                field.lineBreakMode = .byTruncatingTail
                field.cell?.isScrollable = true
            }
            let line = row([label, spacer(), control])
            line.alignment = .centerY
            return NSView.rowHolding(line, top: 8)
        }
        loginRows = [
            labeled(String(localized: "User name"), usernameField, width: 240),
            labeled(String(localized: "Password"), passwordField, width: 240),
        ]
        let fields = CardView(
            rows: [
                labeled(String(localized: "Type"), kindPopUp),
                labeled(String(localized: "Server"), hostField, width: 240),
                labeled(String(localized: "Port"), portField, width: 80),
            ] + loginRows)

        waitingNote.font = .systemFont(ofSize: 11.5)
        waitingNote.textColor = .secondaryLabelColor
        waitingNote.named("settings.proxy.waiting")
        saveButton.title = String(localized: "Save")
        saveButton.bezelStyle = .rounded
        saveButton.target = self
        saveButton.action = #selector(save)
        saveButton.named("settings.proxy.save")
        let buttons = row([waitingNote, spacer(), saveButton])
        buttons.alignment = .centerY
        manualRows = [fields, buttons]

        for view in [CardView(rows: [NSView.rowHolding(modes, top: 11)])] + manualRows {
            addArrangedSubview(view)
            view.widthAnchor.constraint(equalTo: widthAnchor).isActive = true
        }
        update()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is created programmatically.")
    }

    /// Shows the choice as the core has it now.
    func update() {
        let form = core.proxy
        let canChange = core.snapshot.can.contains(.changeProxy)
        for (mode, button) in modeButtons {
            button.state = mode == form.mode ? .on : .off
            button.isEnabled = canChange
        }
        if shownRevision != form.revision {
            shownRevision = form.revision
            kindPopUp.selectItem(at: ProxyKind.allCases.firstIndex(of: form.kind) ?? 0)
            hostField.stringValue = form.host
            portField.stringValue = form.port
            usernameField.stringValue = form.username
            passwordField.stringValue = ""
            passwordField.placeholderString =
                form.hasPassword ? String(localized: "Saved") : String(localized: "Optional")
        }
        for view in manualRows {
            view.isHidden = form.mode != .manual
        }
        waitingNote.isHidden = form.isInUse
        for control: NSControl in [
            kindPopUp, hostField, portField, usernameField, passwordField, saveButton,
        ] {
            control.isEnabled = canChange
        }
        showKind()
    }

    private var chosenKind: ProxyKind {
        let index = kindPopUp.indexOfSelectedItem
        return ProxyKind.allCases.indices.contains(index) ? ProxyKind.allCases[index] : .http
    }

    /// Shows the fields that the chosen kind of proxy has.
    private func showKind() {
        portField.placeholderString = String(chosenKind.usualPort)
        for view in loginRows {
            view.isHidden = !chosenKind.takesLogin
        }
        onResize()
    }

    @objc private func modeChosen(_ sender: NSButton) {
        guard ProxyMode.allCases.indices.contains(sender.tag) else { return }
        core.chooseProxy(ProxyMode.allCases[sender.tag])
        update()
        if core.proxy.mode == .manual, !core.proxy.isInUse {
            window?.makeFirstResponder(hostField)
        }
    }

    @objc private func kindChosen() {
        showKind()
    }

    @objc private func save() {
        core.saveProxy(
            kind: chosenKind, host: hostField.stringValue, port: portField.stringValue,
            username: usernameField.stringValue, password: passwordField.stringValue)
        update()
    }
}

extension ProxyMode {
    fileprivate var label: String {
        switch self {
        case .off: String(localized: "No proxy")
        case .system: String(localized: "System proxy")
        case .manual: String(localized: "Manual proxy")
        }
    }
}

extension ProxyKind {
    fileprivate var label: String {
        switch self {
        case .http: "HTTP"
        case .socks4: "SOCKS 4"
        case .socks5: "SOCKS 5"
        }
    }
}

extension NSButton {
    /// A button that opens Settings at the choice of proxy, to go beside a problem with it.
    static func proxySettings(named name: String) -> NSButton {
        let button = NSButton(
            title: String(localized: "Proxy Settings…"), target: nil,
            action: #selector(AppDelegate.showProxySettings(_:)))
        button.bezelStyle = .rounded
        button.named(name)
        return button
    }
}
