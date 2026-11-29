import AppKit

/// The screen for an open vault: the places to look in, the items in the one being looked
/// at, and the item that is selected, or the editor while something is being edited.
final class VaultViewController: NSSplitViewController {
    private let core: Core
    private let clipboard: Clipboard
    private let icons: IconStore
    let sidebar: SidebarViewController
    let list: ItemListViewController
    let detail: ItemDetailViewController
    /// The editor, for as long as the core says one is open.
    private(set) var editor: ItemEditorViewController?
    /// What the right-hand side of the split shows: the selected item, with the editor over
    /// it while there is one.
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
        fatalError("This screen is made in code.")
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

        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        update()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        // Sensible widths the first time: a narrow sidebar, a list, and the rest for the item.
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

    @objc private func coreDidChange() {
        update()
    }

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
            // The editor goes, and takes along what was typed into it.
            editor.view.removeFromSuperview()
            editor.removeFromParent()
            self.editor = nil
            detail.view.isHidden = false
        }
    }
}
