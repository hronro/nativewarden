import AppKit

/// Root container view controller that swaps between the logged-out, locked, and unlocked
/// screens according to `core.snapshot.screen`.
final class RootViewController: NSViewController {
    private let core: Core
    private let clipboard: Clipboard
    private let deviceUnlocker: any DeviceUnlocker

    private var shownScreen: Screen?
    /// Currently displayed screen view controller.
    private(set) var current: NSViewController?

    init(core: Core, clipboard: Clipboard, deviceUnlocker: any DeviceUnlocker) {
        self.core = core
        self.clipboard = clipboard
        self.deviceUnlocker = deviceUnlocker
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view controller is created programmatically.")
    }

    /// Active vault split view controller, if the vault is currently unlocked.
    var vault: VaultViewController? { current as? VaultViewController }

    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 920, height: 580))
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        core.follow(self) { $0.update() }
        update()
    }

    /// Transitions to the screen reported by the core if it differs from the current one.
    /// Called by `MainWindowController` before attaching the vault toolbar.
    func update() {
        let screen = core.snapshot.screen
        guard screen != shownScreen else { return }
        // Distinguish launching into a locked vault from manually locking an unlocked vault.
        let wasJustStarted = shownScreen == nil
        shownScreen = screen

        // Remove the outgoing screen so any sensitive text fields (such as passwords) are freed.
        if let current {
            current.view.removeFromSuperview()
            current.removeFromParent()
        }
        let next: NSViewController =
            switch screen {
            case .loggedOut: LoginViewController(core: core)
            case .locked:
                UnlockViewController(
                    core: core, deviceUnlocker: deviceUnlocker, cameWithTheApp: wasJustStarted)
            case .unlocked: VaultViewController(core: core, clipboard: clipboard)
            }
        addChild(next)
        view.addSubview(next.view)
        next.view.pinEdges(to: view)
        current = next
    }
}
