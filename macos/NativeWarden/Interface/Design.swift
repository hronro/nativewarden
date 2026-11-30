import AppKit

// The pieces the screens are put together from: the tile an item's picture sits in, the
// rounded boxes that fields are grouped in, and the small things that go with them.

/// The measurements the screens share.
enum Metrics {
    /// How wide the column of an item's fields is at most, however wide the window.
    static let contentWidth: CGFloat = 640
    /// The space between the edge of a pane and what is in it.
    static let margin: CGFloat = 28
    /// How round the corners of a group of fields are.
    static let cardRadius: CGFloat = 10
    /// The space between the edge of a group and what is in its rows.
    static let rowInset: CGFloat = 14
}

extension NSView {
    /// Whether the view is being drawn in a dark appearance.
    var isDark: Bool {
        effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
    }
}

/// The picture that stands for an item: the icon of the website a login is for, or else the
/// symbol of the item's kind on its kind's colour.
final class IconTile: NSView {
    private let side: CGFloat
    private let imageView = NSImageView()
    private var tint: NSColor = .systemGray
    private var showsIcon = false

    init(side: CGFloat) {
        self.side = side
        super.init(frame: NSRect(x: 0, y: 0, width: side, height: side))
        wantsLayer = true
        layer?.cornerRadius = (side * 0.24).rounded()
        layer?.cornerCurve = .continuous
        layer?.masksToBounds = true
        layer?.borderWidth = 0.5

        imageView.imageScaling = .scaleProportionallyUpOrDown
        imageView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(imageView)
        translatesAutoresizingMaskIntoConstraints = false
        setContentHuggingPriority(.required, for: .horizontal)
        setContentHuggingPriority(.required, for: .vertical)
        NSLayoutConstraint.activate([
            widthAnchor.constraint(equalToConstant: side),
            heightAnchor.constraint(equalToConstant: side),
            imageView.centerXAnchor.constraint(equalTo: centerXAnchor),
            imageView.centerYAnchor.constraint(equalTo: centerYAnchor),
            imageView.widthAnchor.constraint(lessThanOrEqualTo: widthAnchor),
            imageView.heightAnchor.constraint(lessThanOrEqualTo: heightAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    override var wantsUpdateLayer: Bool { true }

    /// Shows a website's icon if there is one, and the symbol of the kind if not.
    func show(kind: ItemKind, icon: NSImage?) {
        tint = kind.tint
        showsIcon = icon != nil
        if let icon {
            // An icon keeps a little air around it; small ones are not blown up to blur.
            let room = (side * 0.62).rounded()
            let longest = max(icon.size.width, icon.size.height, 1)
            let scale = min(room / longest, longest < 24 ? 1.5 : room / longest)
            imageView.image = icon
            imageView.symbolConfiguration = nil
            imageView.contentTintColor = nil
            imageView.setFrameSize(
                NSSize(width: icon.size.width * scale, height: icon.size.height * scale))
            sizeConstraints(
                width: (icon.size.width * scale).rounded(),
                height: (icon.size.height * scale).rounded())
        } else {
            imageView.image = kind.symbol
            imageView.symbolConfiguration = NSImage.SymbolConfiguration(
                pointSize: (side * 0.44).rounded(), weight: .medium)
            imageView.contentTintColor = .white
            sizeConstraints(width: nil, height: nil)
        }
        needsDisplay = true
    }

    private var pictureSize: [NSLayoutConstraint] = []

    private func sizeConstraints(width: CGFloat?, height: CGFloat?) {
        NSLayoutConstraint.deactivate(pictureSize)
        pictureSize = []
        if let width, let height {
            pictureSize = [
                imageView.widthAnchor.constraint(equalToConstant: width),
                imageView.heightAnchor.constraint(equalToConstant: height),
            ]
            NSLayoutConstraint.activate(pictureSize)
        }
    }

    override func updateLayer() {
        guard let layer else { return }
        if showsIcon {
            // Icons are drawn to sit on white, in whichever appearance.
            layer.backgroundColor = NSColor(white: isDark ? 0.93 : 1, alpha: 1).cgColor
            layer.borderColor = NSColor.black.withAlphaComponent(isDark ? 0 : 0.1).cgColor
            layer.sublayers?.removeAll { $0.name == "gradient" }
        } else {
            layer.backgroundColor = tint.cgColor
            layer.borderColor = NSColor.clear.cgColor
            // Lighter at the top, as the system's own tiles are.
            let gradient =
                layer.sublayers?.first { $0.name == "gradient" } as? CAGradientLayer
                ?? {
                    let made = CAGradientLayer()
                    made.name = "gradient"
                    layer.insertSublayer(made, at: 0)
                    return made
                }()
            gradient.frame = layer.bounds
            gradient.colors = [
                NSColor.white.withAlphaComponent(0.28).cgColor,
                NSColor.white.withAlphaComponent(0).cgColor,
            ]
        }
    }

    override func layout() {
        super.layout()
        layer?.sublayers?.first { $0.name == "gradient" }?.frame = bounds
    }
}

/// A rounded box that a group of rows sits in, with a hairline between one row and the next.
final class CardView: NSView {
    private let stack = NSStackView()

    init(rows: [NSView] = []) {
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = Metrics.cardRadius
        layer?.cornerCurve = .continuous
        layer?.borderWidth = 0.5
        layer?.masksToBounds = true

        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 0
        addSubview(stack)
        stack.pinEdges(to: self)
        translatesAutoresizingMaskIntoConstraints = false
        for row in rows {
            add(row)
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        layer?.backgroundColor =
            (isDark
            ? NSColor.white.withAlphaComponent(0.055) : NSColor.white.withAlphaComponent(0.9))
            .cgColor
        layer?.borderColor =
            (isDark ? NSColor.white.withAlphaComponent(0.09) : NSColor.black.withAlphaComponent(0.08))
            .cgColor
    }

    /// Adds a row under the ones there are, as wide as the box.
    func add(_ row: NSView) {
        if !stack.arrangedSubviews.isEmpty {
            let line = NSBox()
            line.boxType = .separator
            let holder = NSView()
            holder.addSubview(line)
            line.translatesAutoresizingMaskIntoConstraints = false
            holder.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([
                line.leadingAnchor.constraint(
                    equalTo: holder.leadingAnchor, constant: Metrics.rowInset),
                line.trailingAnchor.constraint(equalTo: holder.trailingAnchor),
                line.topAnchor.constraint(equalTo: holder.topAnchor),
                line.bottomAnchor.constraint(equalTo: holder.bottomAnchor),
            ])
            stack.addArrangedSubview(holder)
            holder.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        }
        stack.addArrangedSubview(row)
        row.translatesAutoresizingMaskIntoConstraints = false
        row.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
    }
}

extension NSTextField {
    /// The heading over a group of fields.
    static func heading(_ text: String) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .systemFont(ofSize: 12, weight: .semibold)
        label.textColor = .secondaryLabelColor
        label.setAccessibilityRole(.staticText)
        return label
    }

    /// The small print under everything else.
    static func footnote(_ text: String = "") -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .systemFont(ofSize: 11)
        label.textColor = .tertiaryLabelColor
        label.lineBreakMode = .byTruncatingTail
        return label
    }
}

/// A view centred in a pane that says there is nothing to show, and what there would be.
final class EmptyStateView: NSView {
    private let imageView = NSImageView()
    private let titleLabel = NSTextField(labelWithString: "")
    private let messageLabel = NSTextField.paragraph()

    /// - Parameter name: What the tests find the title by.
    init(named name: String) {
        super.init(frame: .zero)
        imageView.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 34, weight: .light)
        imageView.contentTintColor = .tertiaryLabelColor
        titleLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        titleLabel.textColor = .secondaryLabelColor
        titleLabel.alignment = .center
        titleLabel.lineBreakMode = .byTruncatingTail
        titleLabel.named(name)
        messageLabel.font = .systemFont(ofSize: 12)
        messageLabel.textColor = .tertiaryLabelColor
        messageLabel.alignment = .center

        let stack = NSStackView(views: [imageView, titleLabel, messageLabel])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 6
        stack.setCustomSpacing(12, after: imageView)
        addSubview(stack)
        stack.translatesAutoresizingMaskIntoConstraints = false
        translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: centerYAnchor),
            stack.leadingAnchor.constraint(greaterThanOrEqualTo: leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -16),
            messageLabel.widthAnchor.constraint(lessThanOrEqualToConstant: 260),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    func show(_ symbol: Symbol, title: String, message: String = "") {
        imageView.image = symbol.image(title)
        titleLabel.stringValue = title
        messageLabel.stringValue = message
        messageLabel.isHidden = message.isEmpty
    }
}

/// A ring that empties as the time a verification code has left runs out.
final class CountdownRing: NSView {
    private let track = CAShapeLayer()
    private let ring = CAShapeLayer()
    private static let side: CGFloat = 16

    init() {
        super.init(frame: NSRect(x: 0, y: 0, width: Self.side, height: Self.side))
        wantsLayer = true
        for shape in [track, ring] {
            shape.fillColor = nil
            shape.lineWidth = 2.5
            shape.lineCap = .round
            layer?.addSublayer(shape)
        }
        translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            widthAnchor.constraint(equalToConstant: Self.side),
            heightAnchor.constraint(equalToConstant: Self.side),
        ])
        setAccessibilityElement(false)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    override func layout() {
        super.layout()
        // From the top, clockwise.
        let path = CGMutablePath()
        path.addArc(
            center: CGPoint(x: bounds.midX, y: bounds.midY), radius: bounds.width / 2 - 2,
            startAngle: .pi / 2, endAngle: .pi / 2 - 2 * .pi, clockwise: true)
        for shape in [track, ring] {
            shape.frame = bounds
            shape.path = path
        }
    }

    override var wantsUpdateLayer: Bool { true }

    private var isUrgent = false

    override func updateLayer() {
        track.strokeColor = NSColor.tertiaryLabelColor.withAlphaComponent(0.25).cgColor
        ring.strokeColor = (isUrgent ? NSColor.systemRed : NSColor.controlAccentColor).cgColor
    }

    /// Shows how much of a code's time is left, and turns red when it is nearly up.
    func show(secondsLeft: Int, of period: Int) {
        isUrgent = secondsLeft <= 5
        ring.strokeEnd = CGFloat(max(0, min(1, Double(secondsLeft) / Double(max(period, 1)))))
        needsDisplay = true
    }
}

/// The app's mark, for the screens that come before a vault is open: a shield with a lock
/// on the accent colour, or grey for a vault that is locked.
final class Emblem: NSView {
    private let imageView = NSImageView()
    private let gradient = CAGradientLayer()
    private let isMuted: Bool
    private static let side: CGFloat = 68

    /// - Parameter isMuted: Whether to draw it in grey, for a vault that is locked.
    init(symbol: Symbol, described description: String, isMuted: Bool = false) {
        self.isMuted = isMuted
        super.init(frame: NSRect(x: 0, y: 0, width: Self.side, height: Self.side))
        wantsLayer = true
        layer?.cornerRadius = 16
        layer?.cornerCurve = .continuous
        layer?.masksToBounds = true
        layer?.addSublayer(gradient)

        imageView.image = symbol.image(description)
        imageView.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 32, weight: .medium)
        imageView.contentTintColor = .white
        imageView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(imageView)
        translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            widthAnchor.constraint(equalToConstant: Self.side),
            heightAnchor.constraint(equalToConstant: Self.side),
            imageView.centerXAnchor.constraint(equalTo: centerXAnchor),
            imageView.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view is made in code.")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        let base: NSColor = isMuted ? .systemGray : .controlAccentColor
        layer?.backgroundColor = base.cgColor
        gradient.colors = [
            NSColor.white.withAlphaComponent(0.3).cgColor,
            NSColor.white.withAlphaComponent(0).cgColor,
        ]
    }

    override func layout() {
        super.layout()
        gradient.frame = bounds
    }
}

/// A view that holds another in the middle of itself, at that view's own size: for something
/// that is to sit centred in a column where everything else fills the width.
@MainActor
func centered(_ view: NSView) -> NSView {
    let holder = NSView()
    holder.addSubview(view)
    view.translatesAutoresizingMaskIntoConstraints = false
    NSLayoutConstraint.activate([
        view.centerXAnchor.constraint(equalTo: holder.centerXAnchor),
        view.topAnchor.constraint(equalTo: holder.topAnchor),
        view.bottomAnchor.constraint(equalTo: holder.bottomAnchor),
        view.leadingAnchor.constraint(greaterThanOrEqualTo: holder.leadingAnchor),
    ])
    return holder
}

extension NSView {
    /// Puts `inner` into this view the way what a row has sits in a card: in from each side
    /// by the row's inset, and from the top and the bottom by `top` and `bottom`, which is
    /// `top` again unless it is said. With `fills` false it need not reach the far side,
    /// only keep clear of it. This is the one place that says how a row is laid out.
    func holdAsRow(_ inner: NSView, top: CGFloat, bottom: CGFloat? = nil, fills: Bool = true) {
        addSubview(inner)
        inner.translatesAutoresizingMaskIntoConstraints = false
        let far = -Metrics.rowInset
        NSLayoutConstraint.activate([
            inner.leadingAnchor.constraint(equalTo: leadingAnchor, constant: Metrics.rowInset),
            fills
                ? inner.trailingAnchor.constraint(equalTo: trailingAnchor, constant: far)
                : inner.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: far),
            inner.topAnchor.constraint(equalTo: topAnchor, constant: top),
            inner.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -(bottom ?? top)),
        ])
    }

    /// A view that holds `inner` as a row of a card holds what it has: see `holdAsRow`.
    static func rowHolding(
        _ inner: NSView, top: CGFloat, bottom: CGFloat? = nil, fills: Bool = true
    ) -> NSView {
        let holder = NSView()
        holder.holdAsRow(inner, top: top, bottom: bottom, fills: fills)
        return holder
    }
}

extension NSButton {
    /// Makes a button that shows or hides a secret say which of the two it does now.
    func showReveals(_ isRevealed: Bool) {
        let description = isRevealed ? String(localized: "Hide") : String(localized: "Show")
        image = (isRevealed ? Symbol.hide : Symbol.show).image(description)
        toolTip = description
        setAccessibilityLabel(description)
    }
}
