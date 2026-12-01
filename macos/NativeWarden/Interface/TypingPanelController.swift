import AppKit

/// A panel that never takes the keyboard, and whose controls answer the first click: what
/// is clicked in it leaves the cursor where it was, in another app's window.
private final class FloatingPanel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

/// The panel a login is typed from, one thing at a time.
///
/// It floats over everything, and takes neither the keyboard nor the front: the user's
/// cursor stays in the window of the app they are typing into, and a click on one of the
/// panel's buttons types that one thing there. Going from one field to the next is the
/// user's to do, since what the Tab key does is every app's own business.
///
/// It never has the keyboard, so it is used from the keyboard by shortcuts that are
/// listened for wherever they are pressed while it is up: one for each of the things it
/// lists, whose digit is drawn on its row. Listening for them is not done here: the panel
/// is told which there are, and draws them.
///
/// What the login has to type, in which order, what is shown of it in the open, which
/// shortcut types which of them, how remembering the login for the window went, and that
/// a thing is handed over only while the request stands, are the core's. Nothing secret
/// is drawn here: what is concealed is drawn as dots, whatever its length.
@MainActor
final class TypingPanelController {
    let window: NSPanel

    /// What is passed on: that one of the things is to be typed, by its place in the
    /// list, and that the user is done.
    var onType: (Int) -> Void = { _ in }
    var onClose: () -> Void = {}

    /// Whether the panel is up for a request just now.
    private(set) var isShown = false

    private let nameLabel = NSTextField(labelWithString: "")
    private let intoLabel = NSTextField(labelWithString: "")
    // How remembering the login for the window went, where that was asked for, and what
    // the core has to add where it did not go.
    private let rememberedLabel = NSTextField.paragraph()
    private let rememberedDetail = NSTextField.paragraph()
    private var remembering = NSView()
    private var heading = NSView()
    private var form = NSStackView()
    private let rows = NSStackView()
    private let note = NSTextField.paragraph()
    private var buttons: [NSButton] = []
    private var fields: [Typing.Field] = []
    /// The shortcut that types each of them, by its place, where there is one that is
    /// listened for, and the one that puts the panel away, if it is listened for.
    private var shortcuts: [Int: TypingShortcut] = [:]
    private var closes: TypingShortcut?
    private var request: UInt64?
    private var app = ""
    private var canType = false

    init() {
        window = FloatingPanel(
            contentRect: NSRect(x: 0, y: 0, width: 300, height: 200),
            styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView], backing: .buffered,
            defer: true)
        window.title = String(localized: "Type a Login")
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = true
        window.isFloatingPanel = true
        window.level = .floating
        window.becomesKeyOnlyIfNeeded = true
        window.hidesOnDeactivate = false
        window.isReleasedWhenClosed = false
        // It goes with the user from one space to the next, and over an app that fills
        // the screen.
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            window.standardWindowButton(button)?.isHidden = true
        }

        nameLabel.font = .systemFont(ofSize: 13, weight: .semibold)
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        nameLabel.named("typing.panel.login")
        intoLabel.font = .preferredFont(forTextStyle: .subheadline)
        intoLabel.textColor = .secondaryLabelColor
        intoLabel.lineBreakMode = .byTruncatingMiddle
        intoLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        intoLabel.named("typing.panel.into")
        let close = NSButton.symbol(
            .close, described: String(localized: "Done"), target: self,
            action: #selector(closeClicked))
        close.named("typing.panel.close")
        let names = NSStackView(views: [nameLabel, intoLabel])
        names.orientation = .vertical
        names.alignment = .leading
        names.spacing = 1
        let heading = row([names, spacer(), close])
        heading.alignment = .top
        self.heading = heading

        rememberedLabel.font = .preferredFont(forTextStyle: .subheadline)
        rememberedLabel.textColor = .secondaryLabelColor
        rememberedLabel.named("typing.panel.remembered")
        rememberedDetail.font = .systemFont(ofSize: 11)
        rememberedDetail.textColor = .tertiaryLabelColor
        // A server's own words can be long. Two lines of them, and all of them for the
        // pointer that rests there.
        rememberedDetail.maximumNumberOfLines = 2
        rememberedDetail.lineBreakMode = .byTruncatingTail
        rememberedDetail.isHidden = true
        rememberedDetail.named("typing.panel.remembered.detail")
        // A line of its own under the heading, there only where there is something to say.
        remembering = column([rememberedLabel, rememberedDetail], spacing: 2)
        remembering.isHidden = true

        rows.orientation = .vertical
        rows.alignment = .leading
        rows.spacing = 8
        note.font = .preferredFont(forTextStyle: .subheadline)
        note.textColor = .secondaryLabelColor
        note.named("typing.panel.note")

        form = column([heading, remembering, rows, note], spacing: 12)
        form.translatesAutoresizingMaskIntoConstraints = false
        // The system's own material for something that floats over other windows, in
        // whichever appearance the system is in.
        let backing = NSVisualEffectView()
        backing.material = .popover
        backing.blendingMode = .behindWindow
        backing.state = .active
        backing.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: backing.topAnchor, constant: 14),
            form.leadingAnchor.constraint(equalTo: backing.leadingAnchor, constant: 16),
            form.trailingAnchor.constraint(equalTo: backing.trailingAnchor, constant: -16),
            form.bottomAnchor.constraint(equalTo: backing.bottomAnchor, constant: -14),
            backing.widthAnchor.constraint(equalToConstant: 300),
        ])
        window.contentView = backing
    }

    // MARK: Drawing what the core says

    /// Draws what the login has to type. `app` is what the app that is typed into is
    /// called, and `canType` whether it is the one in front, which is when a button types.
    /// `shortcuts` are the shortcuts that are listened for, for the things the login has,
    /// by their places, and `closes` is the one that puts the panel away, if that is
    /// listened for. `beside` is where the window that is typed into is, as the
    /// Accessibility interface says it, for a panel that is not on the screen yet to be
    /// put next to.
    func show(
        _ typing: Typing, app: String, canType: Bool, shortcuts: [Int: TypingShortcut] = [:],
        closes: TypingShortcut? = nil, beside: CGRect? = nil
    ) {
        let isAnother = request != typing.request || !isShown
        request = typing.request
        isShown = true
        self.app = app
        self.closes = closes
        nameLabel.stringValue = typing.login ?? ""
        intoLabel.stringValue = String(localized: "Typing into “\(app)”")
        // How remembering the login for this window went, where it was asked for: the
        // words it is remembered by, or why it could not be. It is typed either way.
        if let words = typing.remembered {
            rememberedLabel.stringValue = String(
                localized: "Remembered for windows with “\(words)” in their title.")
            rememberedDetail.stringValue = ""
        } else if let problem = typing.rememberProblem {
            rememberedLabel.stringValue = String(
                localized: "Not remembered for this window: \(problem.summary)")
            rememberedDetail.stringValue = problem.detail ?? ""
        } else {
            rememberedLabel.stringValue = ""
            rememberedDetail.stringValue = ""
        }
        remembering.isHidden = rememberedLabel.stringValue.isEmpty
        rememberedDetail.isHidden = rememberedDetail.stringValue.isEmpty
        rememberedDetail.toolTip = rememberedDetail.isHidden ? nil : rememberedDetail.stringValue
        // It goes with the heading it is under, more closely than the rows do.
        form.setCustomSpacing(
            remembering.isHidden ? NSStackView.useDefaultSpacing : 6, after: heading)
        if fields != typing.fields || self.shortcuts != shortcuts || isAnother {
            fields = typing.fields
            self.shortcuts = shortcuts
            drawRows()
        }
        setCanType(canType)
        if let content = window.contentView {
            content.layoutSubtreeIfNeeded()
            let top = window.frame.maxY
            window.setContentSize(content.fittingSize)
            if isAnother {
                place(beside: beside)
            } else {
                // The top stays where the user has it, and the bottom moves.
                window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
            }
        }
    }

    /// Says whether the app that is typed into is the one in front. While it is not, a
    /// button would type into whatever is, and so types nothing: it is greyed, and the
    /// panel says what to do.
    func setCanType(_ canType: Bool) {
        self.canType = canType
        for button in buttons {
            button.isEnabled = canType
        }
        note.stringValue =
            canType
            ? how
            : String(localized: "Click into “\(app)”, where the text is to go, to type here.")
    }

    /// How the panel is used, with the keys that are listened for while it is up: the
    /// ones that are held with a row's number to type that row, and the shortcut that
    /// puts the panel away.
    private var how: String {
        // They are the same keys for every row: those of the shortcut itself.
        let held = shortcuts.min { $0.key < $1.key }?.value.held
        switch (held, closes?.written) {
        case (let held?, let closes?):
            return String(
                localized:
                    "Put the cursor where each one goes, then click Type or press \(held) and its number. \(closes) closes this panel."
            )
        case (let held?, nil):
            return String(
                localized:
                    "Put the cursor where each one goes, then click Type or press \(held) and its number."
            )
        case (nil, let closes?):
            return String(
                localized:
                    "Put the cursor where each one goes, then click Type. \(closes) closes this panel."
            )
        case (nil, nil):
            return String(localized: "Put the cursor where each one goes, then click Type.")
        }
    }

    /// Takes the panel off the screen: the request is over.
    func hide() {
        guard isShown else { return }
        isShown = false
        request = nil
        fields = []
        shortcuts = [:]
        closes = nil
        drawRows()
        window.orderOut(nil)
    }

    private func drawRows() {
        for view in rows.arrangedSubviews {
            rows.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        buttons = []
        for (index, field) in fields.enumerated() {
            let label = NSTextField.caption(field.title)
            label.lineBreakMode = .byTruncatingTail
            label.named("typing.field.\(index).label")
            // What is concealed is drawn as the same few dots, which say nothing of it.
            let value = NSTextField(labelWithString: field.shown ?? "••••••••")
            value.lineBreakMode = .byTruncatingMiddle
            value.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            if field.shown == nil {
                value.textColor = .secondaryLabelColor
                value.setAccessibilityLabel(String(localized: "Concealed"))
            }
            value.named("typing.field.\(index).value")
            let texts = NSStackView(views: [label, value])
            texts.orientation = .vertical
            texts.alignment = .leading
            texts.spacing = 1
            let button = NSButton(
                title: String(localized: "Type"), target: self, action: #selector(typeClicked(_:)))
            button.bezelStyle = .rounded
            button.controlSize = .small
            button.tag = index
            button.isEnabled = canType
            button.setAccessibilityLabel(String(localized: "Type \(field.title)"))
            button.named("typing.field.\(index).type")
            buttons.append(button)
            var parts: [NSView] = [texts, spacer(), button]
            // The digit of its place, where the keys of the shortcut with that digit type
            // it: small and quiet, before what it is the number of. A row that has none
            // among rows that do keeps its place in the column.
            if !shortcuts.isEmpty {
                let shortcut = shortcuts[index]
                let digit = NSTextField(labelWithString: shortcut.map { String($0.key) } ?? "")
                digit.font = .monospacedDigitSystemFont(ofSize: 11, weight: .medium)
                digit.textColor = .tertiaryLabelColor
                digit.alignment = .center
                digit.widthAnchor.constraint(equalToConstant: 10).isActive = true
                if let shortcut {
                    digit.setAccessibilityLabel(String(localized: "Shortcut \(shortcut.written)"))
                    digit.named("typing.field.\(index).key")
                    button.toolTip = shortcut.written
                } else {
                    digit.setAccessibilityElement(false)
                }
                parts.insert(digit, at: 0)
            }
            let line = row(parts)
            line.alignment = .centerY
            rows.addArrangedSubview(line)
            line.widthAnchor.constraint(equalTo: rows.widthAnchor).isActive = true
        }
    }

    /// Puts the panel next to the window that is typed into. It is its user's to drag
    /// from there.
    private func place(beside: CGRect?) {
        let screens = NSScreen.screens.map { (frame: $0.frame, visible: $0.visibleFrame) }
        let main = (NSScreen.main ?? NSScreen.screens.first).map {
            (frame: $0.frame, visible: $0.visibleFrame)
        }
        guard
            let corner = Self.corner(
                for: window.frame.size, beside: beside, screens: screens, main: main)
        else { return }
        window.setFrameTopLeftPoint(corner)
    }

    /// Where the top left corner of a panel of this size goes, in the system's own
    /// measure for windows, which is from the bottom left of the main screen upwards.
    ///
    /// Next to the window that is typed into, level with its top, on the screen that
    /// window is on: to its right where there is room, and else to its left. Where there
    /// is room on neither side, or the system did not say where the window is, at the top
    /// right of the screen, which is out of the way of most of what is typed into.
    ///
    /// `beside` is that window as the Accessibility interface measures it: from the top
    /// left of the main screen, downwards. `screens` are the screens there are, the main
    /// one first, each with the part of it that is free of the menu bar and the Dock.
    static func corner(
        for panel: CGSize, beside: CGRect?,
        screens: [(frame: CGRect, visible: CGRect)], main: (frame: CGRect, visible: CGRect)?
    ) -> CGPoint? {
        let gap: CGFloat = 10
        let aside: CGFloat = 24
        guard let primary = screens.first, let main = main ?? screens.first else { return nil }
        let inTheCorner = { (area: CGRect) in
            CGPoint(x: area.maxX - panel.width - aside, y: area.maxY - aside)
        }
        guard let beside else { return inTheCorner(main.visible) }
        // The same window, measured as windows are: upwards, from the bottom of the
        // main screen.
        let target = CGRect(
            x: beside.minX, y: primary.frame.maxY - beside.maxY, width: beside.width,
            height: beside.height)
        // The screen that has most of the window on it.
        let area =
            screens.max { one, other in
                one.frame.intersection(target).area < other.frame.intersection(target).area
            }
            .flatMap { $0.frame.intersects(target) ? $0.visible : nil } ?? main.visible
        // Level with the window's top, and wholly on the screen.
        let top = min(max(target.maxY, area.minY + panel.height), area.maxY)
        if target.maxX + gap + panel.width <= area.maxX {
            return CGPoint(x: target.maxX + gap, y: top)
        }
        if target.minX - gap - panel.width >= area.minX {
            return CGPoint(x: target.minX - gap - panel.width, y: top)
        }
        return inTheCorner(area)
    }

    // MARK: What the user does

    @objc private func typeClicked(_ sender: NSButton) {
        guard isShown, fields.indices.contains(sender.tag) else { return }
        onType(sender.tag)
    }

    @objc private func closeClicked() {
        onClose()
    }
}

extension CGRect {
    /// How much of the plane it covers. Nothing for a rectangle that is none.
    fileprivate var area: CGFloat {
        isNull || isEmpty ? 0 : width * height
    }
}
