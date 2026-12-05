import AppKit

/// The panel a login's code is offered in, once the login was filled in somewhere that
/// had no place for the code.
///
/// It floats over everything, beside the fields the login went into, and takes neither
/// the keyboard nor the front: the user's cursor stays where they are logging in. It
/// shows the code, large enough to read across, with how long it has left, and two
/// buttons: one puts the code on the clipboard, and one types it where the cursor is.
///
/// It never has the keyboard, so both are also done by shortcuts that are listened for
/// wherever they are pressed while it is up, each written out beside its button as a menu
/// writes the keys of a command. Listening for them is not done here: the panel is told
/// which there are, and draws them.
///
/// When a code is offered, whether it can be typed, which shortcut does what, and when
/// the offer is over are the core's. The code is asked for again here each time one has
/// run out, for as long as the panel is up.
@MainActor
final class CodePanelController {
    let window: NSPanel

    /// What is passed on: that the code is to be typed or copied, and that the user is
    /// done with it.
    var onType: () -> Void = {}
    var onCopy: () -> Void = {}
    var onClose: () -> Void = {}
    /// Asks for the code of an offer, for now, with how long it has left.
    var code: (UInt64) -> (code: String, secondsLeft: Int, period: Int)? = { _ in nil }

    /// Whether the panel is up for an offer just now.
    private(set) var isShown = false

    private let nameLabel = NSTextField(labelWithString: "")
    private let codeLabel = NSTextField(labelWithString: "")
    private let ring = CountdownRing()
    private let copyButton: NSButton
    private let typeButton: NSButton
    private let copyKeys = NSTextField(labelWithString: "")
    private let typeKeys = NSTextField(labelWithString: "")
    private var offer: UInt64?
    /// When the code that is shown runs out, and how long a code lasts in all.
    private var expiry: Date?
    private var period = 30
    private var timer: Timer?

    init() {
        copyButton = NSButton(title: String(localized: "Copy"), target: nil, action: nil)
        typeButton = NSButton(title: String(localized: "Type"), target: nil, action: nil)
        window = FloatingPanel(
            contentRect: NSRect(x: 0, y: 0, width: 260, height: 120),
            styleMask: [.nonactivatingPanel, .titled, .fullSizeContentView], backing: .buffered,
            defer: true)
        window.title = String(localized: "Verification Code")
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

        nameLabel.font = .preferredFont(forTextStyle: .subheadline)
        nameLabel.textColor = .secondaryLabelColor
        nameLabel.lineBreakMode = .byTruncatingTail
        nameLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        nameLabel.named("code.panel.login")
        let close = NSButton.symbol(
            .close, described: String(localized: "Done"), target: self,
            action: #selector(closeClicked))
        close.named("code.panel.close")
        let heading = row([nameLabel, spacer(), close])
        heading.alignment = .centerY

        // The code, large enough to read from where the other window is, in digits that
        // are all one width, so that it does not shift as it changes.
        codeLabel.font = .monospacedDigitSystemFont(ofSize: 30, weight: .medium)
        codeLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
        codeLabel.named("code.panel.code")
        let shown = row([codeLabel, spacer(), ring], spacing: 12)
        shown.alignment = .centerY

        for (button, action, name) in [
            (copyButton, #selector(copyClicked), "code.panel.copy"),
            (typeButton, #selector(typeClicked), "code.panel.type"),
        ] {
            button.target = self
            button.action = action
            button.bezelStyle = .rounded
            button.named(name)
        }
        // The keys that do the same as each button, where the system gave them: written
        // out in full beside it, as a menu writes the keys of a command.
        for (keys, name) in [(copyKeys, "code.panel.copy.key"), (typeKeys, "code.panel.type.key")] {
            keys.font = .systemFont(ofSize: NSFont.systemFontSize(for: .small))
            keys.textColor = .secondaryLabelColor
            keys.setContentCompressionResistancePriority(.required, for: .horizontal)
            keys.setContentHuggingPriority(.required, for: .horizontal)
            keys.isHidden = true
            keys.named(name)
        }
        let buttons = row([copyButton, copyKeys, spacer(), typeKeys, typeButton], spacing: 6)
        buttons.alignment = .centerY

        let form = column([heading, shown, buttons], spacing: 10)
        form.translatesAutoresizingMaskIntoConstraints = false
        for line in [heading, shown, buttons] {
            line.widthAnchor.constraint(equalTo: form.widthAnchor).isActive = true
        }
        // The system's own material for something that floats over other windows, in
        // whichever appearance the system is in.
        let backing = NSVisualEffectView()
        backing.material = .popover
        backing.blendingMode = .behindWindow
        backing.state = .active
        backing.addSubview(form)
        NSLayoutConstraint.activate([
            form.topAnchor.constraint(equalTo: backing.topAnchor, constant: 12),
            form.leadingAnchor.constraint(equalTo: backing.leadingAnchor, constant: 16),
            form.trailingAnchor.constraint(equalTo: backing.trailingAnchor, constant: -16),
            form.bottomAnchor.constraint(equalTo: backing.bottomAnchor, constant: -14),
            backing.widthAnchor.constraint(greaterThanOrEqualToConstant: 260),
        ])
        window.contentView = backing
    }

    // MARK: Drawing what the core says

    /// Draws the offer. `shortcuts` are the shortcuts that are listened for, for what is
    /// done with the code. `canType` says whether another app is in front for it to be
    /// typed into. `fields` is where the fields the login went into are, measured from
    /// the top left of the main screen downwards, and `pointer` where the pointer is: a
    /// panel that is not on the screen yet is put beside the first, and next to the
    /// second where the first is not known.
    func show(
        _ offered: OfferedCode, shortcuts: [OfferedCode.Use: TypingShortcut] = [:],
        canType: Bool, beside fields: CGRect? = nil, near pointer: CGPoint? = nil
    ) {
        let isAnother = offer != offered.offer || !isShown
        offer = offered.offer
        isShown = true
        nameLabel.stringValue = offered.login
        // It is typed only where logins are typed at all, which the core says.
        typeButton.isHidden = !offered.types
        draw(shortcuts[.copy], beside: copyButton, in: copyKeys)
        draw(offered.types ? shortcuts[.type] : nil, beside: typeButton, in: typeKeys)
        setCanType(canType)
        if isAnother {
            showCode()
        }
        if timer == nil {
            timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] timer in
                // A panel that has gone takes its timer with it.
                guard let self else { return timer.invalidate() }
                MainActor.assumeIsolated {
                    self.tick()
                }
            }
        }
        if let content = window.contentView {
            content.layoutSubtreeIfNeeded()
            let top = window.frame.maxY
            window.setContentSize(content.fittingSize)
            if isAnother {
                place(beside: fields, near: pointer)
            } else {
                // The top stays where the user has it, and the bottom moves.
                window.setFrameTopLeftPoint(NSPoint(x: window.frame.minX, y: top))
            }
        }
    }

    /// Says whether there is an app in front for the code to be typed into. While there
    /// is none, the button that types it is greyed: it would type into this app.
    func setCanType(_ canType: Bool) {
        typeButton.isEnabled = canType
    }

    /// Takes the panel off the screen: the offer is over.
    func hide() {
        guard isShown else { return }
        isShown = false
        offer = nil
        expiry = nil
        timer?.invalidate()
        timer = nil
        // Nothing of the code stays in a window that is not shown.
        codeLabel.stringValue = ""
        window.orderOut(nil)
    }

    private func draw(_ shortcut: TypingShortcut?, beside button: NSButton, in keys: NSTextField) {
        keys.stringValue = shortcut?.written ?? ""
        keys.isHidden = shortcut == nil || button.isHidden
        keys.setAccessibilityLabel(shortcut.map { String(localized: "Shortcut \($0.written)") })
        button.toolTip = shortcut?.written
    }

    /// Asks for the code as it is now, and shows it with how long it has left.
    private func showCode() {
        guard let offer, let now = code(offer) else {
            codeLabel.stringValue = ""
            expiry = nil
            return
        }
        expiry = Date().addingTimeInterval(TimeInterval(now.secondsLeft))
        period = max(now.period, 1)
        // In two halves, as the core says a code is shown.
        codeLabel.stringValue = Core.grouped(now.code)
        codeLabel.setAccessibilityLabel(String(localized: "Verification code \(now.code)"))
        ring.show(secondsLeft: now.secondsLeft, of: period)
    }

    private func tick() {
        guard isShown else { return }
        let secondsLeft = expiry.map { Int($0.timeIntervalSinceNow.rounded(.up)) } ?? 0
        if secondsLeft > 0 {
            ring.show(secondsLeft: secondsLeft, of: period)
        } else {
            showCode()
        }
    }

    /// Puts the panel beside the fields, or where the pointer is. It is its user's to
    /// drag from there.
    private func place(beside fields: CGRect?, near pointer: CGPoint?) {
        let screens = NSScreen.screens.map { (frame: $0.frame, visible: $0.visibleFrame) }
        guard
            let corner = Self.corner(
                for: window.frame.size, beside: fields, near: pointer, screens: screens)
        else { return }
        window.setFrameTopLeftPoint(corner)
    }

    /// Where the top left corner of a panel of this size goes, in the system's own
    /// measure for windows, which is from the bottom left of the main screen upwards.
    ///
    /// Beside the fields the login went into, level with the top of them, on the screen
    /// they are on: to their right where there is room, which is where a form leaves
    /// the page empty more often than not, and else to their left. Where there is room
    /// on neither side, below them, and where there is none there either, above. The
    /// fields themselves are never covered: the next thing the person does is in or
    /// under them. Where the fields are not known, or are on no screen, the panel goes
    /// where the pointer is: see the other `corner`.
    ///
    /// `fields` is measured as the Accessibility interface and a browser measure: from
    /// the top left of the main screen, downwards. `screens` are the screens there are,
    /// the main one first, each with the part of it that is free of the menu bar and the
    /// Dock.
    static func corner(
        for panel: CGSize, beside fields: CGRect?, near pointer: CGPoint?,
        screens: [(frame: CGRect, visible: CGRect)]
    ) -> CGPoint? {
        let gap: CGFloat = 12
        guard let main = screens.first else { return nil }
        guard let fields, fields.width > 0, fields.height > 0 else {
            return corner(for: panel, near: pointer, screens: screens)
        }
        // The same fields, measured as windows are: upwards, from the bottom of the
        // main screen.
        let target = CGRect(
            x: fields.minX, y: main.frame.maxY - fields.maxY, width: fields.width,
            height: fields.height)
        // The screen that has most of them on it.
        let best = screens.max { one, other in
            one.frame.intersection(target).area < other.frame.intersection(target).area
        }
        guard let area = best.flatMap({ $0.frame.intersects(target) ? $0.visible : nil }) else {
            return corner(for: panel, near: pointer, screens: screens)
        }
        // Level with the top of the fields, and wholly on the screen.
        let level = min(max(target.maxY, area.minY + panel.height), area.maxY)
        if target.maxX + gap + panel.width <= area.maxX {
            return CGPoint(x: target.maxX + gap, y: level)
        }
        if target.minX - gap - panel.width >= area.minX {
            return CGPoint(x: target.minX - gap - panel.width, y: level)
        }
        let left = min(max(target.minX, area.minX), area.maxX - panel.width)
        if target.minY - gap - panel.height >= area.minY {
            return CGPoint(x: left, y: target.minY - gap)
        }
        if target.maxY + gap + panel.height <= area.maxY {
            return CGPoint(x: left, y: target.maxY + gap + panel.height)
        }
        return corner(for: panel, near: pointer, screens: screens)
    }

    /// Where the top left corner of a panel of this size goes, in the system's own
    /// measure for windows, which is from the bottom left of the main screen upwards.
    ///
    /// Just below the pointer and to its right, on the screen the pointer is on: that is
    /// where the user was looking when they filled the login in. Where there is no room
    /// to the right it goes to the pointer's left, and where there is none below, above
    /// it. Where the system did not say where the pointer is, at the top right of the
    /// main screen.
    ///
    /// `screens` are the screens there are, the main one first, each with the part of it
    /// that is free of the menu bar and the Dock.
    static func corner(
        for panel: CGSize, near pointer: CGPoint?, screens: [(frame: CGRect, visible: CGRect)]
    ) -> CGPoint? {
        let away: CGFloat = 14
        let aside: CGFloat = 24
        guard let main = screens.first else { return nil }
        guard let pointer, let area = screens.first(where: { $0.frame.contains(pointer) })?.visible
        else {
            return CGPoint(x: main.visible.maxX - panel.width - aside, y: main.visible.maxY - aside)
        }
        var left = pointer.x + away
        if left + panel.width > area.maxX {
            left = pointer.x - away - panel.width
        }
        var top = pointer.y - away
        if top - panel.height < area.minY {
            top = pointer.y + away + panel.height
        }
        // Wholly on the screen, whatever the pointer's corner of it.
        left = min(max(left, area.minX), area.maxX - panel.width)
        top = min(max(top, area.minY + panel.height), area.maxY)
        return CGPoint(x: left, y: top)
    }

    // MARK: What the user does

    @objc private func copyClicked() {
        guard isShown else { return }
        onCopy()
    }

    @objc private func typeClicked() {
        guard isShown else { return }
        onType()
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
