import AppKit

extension NSView {
    /// Constrains this view to fill `other` with optional uniform insets.
    func pinEdges(to other: NSView, inset: CGFloat = 0) {
        translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            leadingAnchor.constraint(equalTo: other.leadingAnchor, constant: inset),
            trailingAnchor.constraint(equalTo: other.trailingAnchor, constant: -inset),
            topAnchor.constraint(equalTo: other.topAnchor, constant: inset),
            bottomAnchor.constraint(equalTo: other.bottomAnchor, constant: -inset),
        ])
    }

    /// Constraints that center this view inside `other` with horizontal `margin` and cap its width
    /// at `limit`.
    ///
    /// The fill-width equality constraint uses `.dragThatCannotResizeWindow` priority so combining
    /// "match container width" with "width <= limit" does not cap the window's maximum width or
    /// break full-screen resizing.
    func columnConstraints(
        in other: NSView, margin: CGFloat, upTo limit: CGFloat
    ) -> [NSLayoutConstraint] {
        let inside = widthAnchor.constraint(
            lessThanOrEqualTo: other.widthAnchor, constant: -2 * margin)
        inside.priority = .defaultHigh
        let fill = widthAnchor.constraint(equalTo: other.widthAnchor, constant: -2 * margin)
        fill.priority = .dragThatCannotResizeWindow
        return [
            centerXAnchor.constraint(equalTo: other.centerXAnchor),
            widthAnchor.constraint(lessThanOrEqualToConstant: limit),
            inside, fill,
        ]
    }

    /// Sets both the AppKit identifier and accessibility identifier for UI testing and assistive tools.
    @discardableResult
    func named(_ name: String) -> Self {
        identifier = NSUserInterfaceItemIdentifier(name)
        setAccessibilityIdentifier(name)
        return self
    }
}

extension NSTextField {
    /// Secondary subheadline caption label placed above a form field.
    static func caption(_ text: String) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .preferredFont(forTextStyle: .subheadline)
        label.textColor = .secondaryLabelColor
        return label
    }

    /// Non-selectable wrapping label for multi-line body text.
    static func paragraph(_ text: String = "") -> NSTextField {
        let label = NSTextField(wrappingLabelWithString: text)
        label.isSelectable = false
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return label
    }
}

/// Top-left-origin `NSView` so scroll views start scrolled to the top.
final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}

/// Vertical `NSStackView` that constrains every arranged subview to match the stack's width.
@MainActor
func column(_ views: [NSView], spacing: CGFloat) -> NSStackView {
    let stack = NSStackView(views: views)
    stack.orientation = .vertical
    stack.alignment = .leading
    stack.spacing = spacing
    for view in views {
        view.translatesAutoresizingMaskIntoConstraints = false
        view.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
    }
    return stack
}

/// Horizontal `NSStackView` for side-by-side layout (combine with `spacer()` to push items apart).
@MainActor
func row(_ views: [NSView], spacing: CGFloat = 8) -> NSStackView {
    let stack = NSStackView(views: views)
    stack.orientation = .horizontal
    stack.distribution = .fill
    stack.spacing = spacing
    return stack
}

/// Flexible spacer view that expands horizontally inside a `row`.
@MainActor
func spacer() -> NSView {
    let view = NSView()
    view.setContentHuggingPriority(NSLayoutConstraint.Priority(1), for: .horizontal)
    view.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(1), for: .horizontal)
    return view
}

/// Pairs a caption label above a control and sets the control's accessibility label to match.
@MainActor
func captioned(_ caption: String, _ field: NSView) -> NSStackView {
    let label = NSTextField.caption(caption)
    if let field = field as? NSControl {
        field.setAccessibilityLabel(caption)
    }
    return column([label, field], spacing: 4)
}
