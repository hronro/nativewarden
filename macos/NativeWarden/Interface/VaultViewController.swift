import AppKit

/// Three-column split view for the unlocked vault: sidebar, item list, and item detail/editor.
final class VaultViewController: NSSplitViewController {
    private let core: Core
    private let clipboard: Clipboard
    private let icons: IconStore
    let sidebar: SidebarViewController
    let list: ItemListViewController
    let detail: ItemDetailViewController
    /// Active item editor controller, present while `core.snapshot.editing != nil`.
    private(set) var editor: ItemEditorViewController?
    /// Container for the right-hand pane, swapping between `detail` and `editor`.
    private let pane = NSViewController()

    init(core: Core, clipboard: Clipboard) {
        self.core = core
        self.clipboard = clipboard
        icons = IconStore(core: core)
        sidebar = SidebarViewController(core: core)
        list = ItemListViewController(core: core, icons: icons)
        detail = ItemDetailViewController(core: core, clipboard: clipboard, icons: icons)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This view controller is created programmatically.")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        pane.view = NSView()
        pane.addChild(detail)
        pane.view.addSubview(detail.view)
        detail.view.pinEdges(to: pane.view)

        let sidebarItem = NSSplitViewItem(sidebarWithViewController: sidebar)
        sidebarItem.minimumThickness = 180
        sidebarItem.maximumThickness = 280
        sidebarItem.canCollapse = true
        let listItem = NSSplitViewItem(contentListWithViewController: list)
        listItem.minimumThickness = 230
        listItem.maximumThickness = 420
        listItem.canCollapse = false
        let paneItem = NSSplitViewItem(viewController: pane)
        paneItem.minimumThickness = 380
        addSplitViewItem(sidebarItem)
        addSplitViewItem(listItem)
        addSplitViewItem(paneItem)
        splitView.setAccessibilityLabel(String(localized: "Vault"))
        if !isHostingTests {
            splitView.autosaveName = "VaultColumns"
        }

        core.follow(self) { $0.update() }
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        // Set sensible default divider positions on first appearance.
        if splitView.autosaveName == nil || !hasPlacedDividers {
            hasPlacedDividers = true
            let total = splitView.bounds.width
            if total > 700, splitView.subviews.count == 3, splitView.subviews[0].frame.width > 260 {
                splitView.setPosition(200, ofDividerAt: 0)
                splitView.setPosition(200 + 280, ofDividerAt: 1)
            }
        }
    }

    private var hasPlacedDividers = false

    private func update() {
        let isEditing = core.snapshot.editing != nil
        if isEditing, editor == nil {
            let editor = ItemEditorViewController(core: core, clipboard: clipboard, icons: icons)
            pane.addChild(editor)
            pane.view.addSubview(editor.view)
            editor.view.pinEdges(to: pane.view)
            detail.view.isHidden = true
            self.editor = editor
        } else if !isEditing, let editor {
            // Discard the editor controller along with any unsaved text fields.
            editor.view.removeFromSuperview()
            editor.removeFromParent()
            self.editor = nil
            detail.view.isHidden = false
        }
    }
}
