import AppKit

/// Shows whichever of the three screens the core says is current.
final class RootViewController: NSViewController {
    private let core: Core
    private let clipboard: Clipboard
    private let deviceUnlocker: any DeviceUnlocker

    private var shownScreen: Screen?
    /// The screen that is showing, as a view controller.
    private(set) var current: NSViewController?

    init(core: Core, clipboard: Clipboard, deviceUnlocker: any DeviceUnlocker) {
        self.core = core
        self.clipboard = clipboard
        self.deviceUnlocker = deviceUnlocker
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

    /// Shows the screen the core says is current, if it is not showing already. The window
    /// asks for this before it puts up the toolbar that goes with the screen.
    func update() {
        let screen = core.snapshot.screen
        guard screen != shownScreen else { return }
        // A vault found locked when the app starts is one its owner has come back to. One
        // that was locked a moment ago, here, was locked on purpose.
        let wasJustStarted = shownScreen == nil
        shownScreen = screen

        // A screen that goes takes what was typed into it along: a password above all.
        if let current {
            current.view.removeFromSuperview()
            current.removeFromParent()
        }
        let next: NSViewController =
            switch screen {
            case .loggedOut: LoginViewController(core: core)
            case .locked:
                UnlockViewController(
                    core: core, deviceUnlocker: deviceUnlocker, asksAtOnce: wasJustStarted)
            case .unlocked: VaultViewController(core: core, clipboard: clipboard)
            }
        addChild(next)
        view.addSubview(next.view)
        next.view.pinEdges(to: view)
        current = next
    }
}
