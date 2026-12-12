import AppKit

// Shared UI building blocks: item icon tiles, rounded card containers, and supporting helpers.

/// Shared layout metrics.
enum Metrics {
    /// Maximum width of the item detail/editor column regardless of window width.
    static let contentWidth: CGFloat = 640
    /// Horizontal padding between a pane edge and its content.
    static let margin: CGFloat = 28
    /// Corner radius for grouped field cards.
    static let cardRadius: CGFloat = 10
    /// Horizontal inset between a card edge and its row content.
    static let rowInset: CGFloat = 14
}

extension NSView {
    /// Whether the view is currently using a dark appearance.
    var isDark: Bool {
        effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
    }
}

/// Displays an item's website icon, or falls back to a tinted SF Symbol tile for its item type.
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
        fatalError("This view is created programmatically.")
    }

    override var wantsUpdateLayer: Bool { true }

    /// Displays the website icon if available, or falls back to the item type's symbol.
    func show(kind: ItemKind, icon: NSImage?) {
        tint = kind.tint
        showsIcon = icon != nil
        if let icon {
            // Leave breathing room around website icons, and avoid upscaling tiny ones too aggressively.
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
            // Website icons are generally designed for light backgrounds.
            layer.backgroundColor = NSColor(white: isDark ? 0.93 : 1, alpha: 1).cgColor
            layer.borderColor = NSColor.black.withAlphaComponent(isDark ? 0 : 0.1).cgColor
            layer.sublayers?.removeAll { $0.name == "gradient" }
        } else {
            layer.backgroundColor = tint.cgColor
            layer.borderColor = NSColor.clear.cgColor
            // Subtle top highlight matching standard macOS icon tiles.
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

/// A rounded container that stacks rows vertically with hairline separators between them.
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
        fatalError("This view is created programmatically.")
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

    /// Appends a full-width row to the card, adding a separator if needed.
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
    /// Section heading displayed above a group of fields.
    static func heading(_ text: String) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .systemFont(ofSize: 12, weight: .semibold)
        label.textColor = .secondaryLabelColor
        label.setAccessibilityRole(.staticText)
        return label
    }

    /// Small tertiary caption used for metadata footnotes.
    static func footnote(_ text: String = "") -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .systemFont(ofSize: 11)
        label.textColor = .tertiaryLabelColor
        label.lineBreakMode = .byTruncatingTail
        return label
    }
}

/// Centered placeholder view shown when a pane has no content to display.
final class EmptyStateView: NSView {
    private let imageView = NSImageView()
    private let titleLabel = NSTextField(labelWithString: "")
    private let messageLabel = NSTextField.paragraph()

    /// - Parameter name: Accessibility identifier for the title label.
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
        fatalError("This view is created programmatically.")
    }

    func show(_ symbol: Symbol, title: String, message: String = "") {
        imageView.image = symbol.image(title)
        titleLabel.stringValue = title
        messageLabel.stringValue = message
        messageLabel.isHidden = message.isEmpty
    }
}

/// Circular progress ring showing remaining time for a verification code.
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
        fatalError("This view is created programmatically.")
    }

    override func layout() {
        super.layout()
        // Draw clockwise starting from 12 o'clock.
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

    /// Updates the ring progress and highlights it in red when time is almost up.
    func show(secondsLeft: Int, of period: Int) {
        isUrgent = secondsLeft <= 5
        ring.strokeEnd = CGFloat(max(0, min(1, Double(secondsLeft) / Double(max(period, 1)))))
        needsDisplay = true
    }
}

/// App emblem shown on login and lock screens (accent-tinted when logged out, muted gray when locked).
final class Emblem: NSView {
    private let imageView = NSImageView()
    private let gradient = CAGradientLayer()
    private let isMuted: Bool
    private static let side: CGFloat = 68

    /// - Parameter isMuted: Whether to render with a muted gray background (used on the lock screen).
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
        fatalError("This view is created programmatically.")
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

/// Wraps a view so it stays centered at its intrinsic width inside a full-width column.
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
    /// Embeds `inner` as a card row with standard horizontal insets and `top`/`bottom` vertical
    /// padding (defaulting `bottom` to `top`). When `fills` is `false`, `inner` keeps its
    /// intrinsic width instead of stretching to the trailing edge.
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

    /// Creates a container view holding `inner` using `holdAsRow(_:top:bottom:fills:)`.
    static func rowHolding(
        _ inner: NSView, top: CGFloat, bottom: CGFloat? = nil, fills: Bool = true
    ) -> NSView {
        let holder = NSView()
        holder.holdAsRow(inner, top: top, bottom: bottom, fills: fills)
        return holder
    }
}

extension NSButton {
    /// Updates a reveal/hide button's icon, tooltip, and accessibility label for the current state.
    func showReveals(_ isRevealed: Bool) {
        let description = isRevealed ? String(localized: "Hide") : String(localized: "Show")
        image = (isRevealed ? Symbol.hide : Symbol.show).image(description)
        toolTip = description
        setAccessibilityLabel(description)
    }
}
