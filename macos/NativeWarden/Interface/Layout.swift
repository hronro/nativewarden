import AppKit

extension NSView {
    /// Makes this view fill `other`, which must be its superview or an ancestor.
    func pinEdges(to other: NSView, inset: CGFloat = 0) {
        translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            leadingAnchor.constraint(equalTo: other.leadingAnchor, constant: inset),
            trailingAnchor.constraint(equalTo: other.trailingAnchor, constant: -inset),
            topAnchor.constraint(equalTo: other.topAnchor, constant: inset),
            bottomAnchor.constraint(equalTo: other.bottomAnchor, constant: -inset),
        ])
    }

    /// The constraints that keep this view to a column in the middle of `other`: as wide as
    /// `other` less a margin on each side, and never wider than `limit`.
    ///
    /// How strongly the column asks to be as wide as the pane is the point. Asked for more
    /// strongly than a window holds on to its own size, "as wide as the pane" and "no wider
    /// than this" add up to "the pane is no wider than this", and the window gets a greatest
    /// width that nobody chose: it could not be dragged past it, and in full screen it did
    /// not fill the screen, with a toolbar above it that did. So the column asks strongly to
    /// stay inside the pane, and to fill it only as strongly as something that may not
    /// resize the window.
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

    /// Gives the view a name that tests and assistive tools can find it by.
    @discardableResult
    func named(_ name: String) -> Self {
        identifier = NSUserInterfaceItemIdentifier(name)
        setAccessibilityIdentifier(name)
        return self
    }
}

extension NSTextField {
    /// A small grey caption, the kind that sits above a field.
    static func caption(_ text: String) -> NSTextField {
        let label = NSTextField(labelWithString: text)
        label.font = .preferredFont(forTextStyle: .subheadline)
        label.textColor = .secondaryLabelColor
        return label
    }

    /// A label that wraps, for a sentence of any length.
    static func paragraph(_ text: String = "") -> NSTextField {
        let label = NSTextField(wrappingLabelWithString: text)
        label.isSelectable = false
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return label
    }
}

extension NSButton {
    /// A borderless button that shows only a symbol, such as the ones beside a field.
    static func symbol(
        _ symbol: Symbol, described description: String, target: AnyObject?, action: Selector
    ) -> NSButton {
        let button = NSButton(
            image: symbol.image(description) ?? NSImage(), target: target, action: action)
        button.isBordered = false
        button.toolTip = description
        button.setAccessibilityLabel(description)
        button.contentTintColor = .secondaryLabelColor
        return button
    }
}

/// A view whose origin is at the top, so that a scroll view starts at its beginning.
final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}

/// A stack of views one above the other, each as wide as the stack.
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

/// Views side by side. A `spacer()` among them takes up whatever room is left.
@MainActor
func row(_ views: [NSView], spacing: CGFloat = 8) -> NSStackView {
    let stack = NSStackView(views: views)
    stack.orientation = .horizontal
    stack.distribution = .fill
    stack.spacing = spacing
    return stack
}

/// An empty view that stretches, to push the views of a `row` apart.
@MainActor
func spacer() -> NSView {
    let view = NSView()
    view.setContentHuggingPriority(NSLayoutConstraint.Priority(1), for: .horizontal)
    view.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(1), for: .horizontal)
    return view
}

/// A field with its caption above it.
@MainActor
func captioned(_ caption: String, _ field: NSView) -> NSStackView {
    let label = NSTextField.caption(caption)
    if let field = field as? NSControl {
        field.setAccessibilityLabel(caption)
    }
    return column([label, field], spacing: 4)
}
