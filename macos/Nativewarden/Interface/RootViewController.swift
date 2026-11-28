import AppKit

/// Shows whichever of the three screens the core says is current.
final class RootViewController: NSViewController {
    private let core: Core
    private let pasteboard: NSPasteboard

    private var shownScreen: Screen?
    /// The screen that is showing, as a view controller.
    private(set) var current: NSViewController?

    init(core: Core, pasteboard: NSPasteboard = .general) {
        self.core = core
        self.pasteboard = pasteboard
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    /// The vault screen, if that is what is showing.
    var vault: VaultViewController? { current as? VaultViewController }

    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 920, height: 580))
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        update()
    }

    @objc private func coreDidChange() {
        update()
    }

    private func update() {
        let screen = core.snapshot.screen
        guard screen != shownScreen else { return }
        shownScreen = screen

        // A screen that goes takes what was typed into it along: a password above all.
        if let current {
            current.view.removeFromSuperview()
            current.removeFromParent()
        }
        let next: NSViewController =
            switch screen {
            case .loggedOut: LoginViewController(core: core)
            case .locked: UnlockViewController(core: core)
            case .unlocked: VaultViewController(core: core, pasteboard: pasteboard)
            }
        addChild(next)
        view.addSubview(next.view)
        next.view.pinEdges(to: view)
        current = next
    }
}
