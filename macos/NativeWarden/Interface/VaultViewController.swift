import AppKit

/// The screen for an open vault: the list of items beside the one that is selected, or
/// beside the editor while something is being edited.
final class VaultViewController: NSSplitViewController {
    private let core: Core
    let list: ItemListViewController
    let detail: ItemDetailViewController
    /// The editor, for as long as the core says one is open.
    private(set) var editor: ItemEditorViewController?
    /// What the right-hand side of the split shows: the selected item, with the editor over
    /// it while there is one.
    private let pane = NSViewController()

    init(core: Core, clipboard: Clipboard) {
        self.core = core
        list = ItemListViewController(core: core)
        detail = ItemDetailViewController(core: core, clipboard: clipboard)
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

        let listItem = NSSplitViewItem(contentListWithViewController: list)
        listItem.minimumThickness = 220
        listItem.maximumThickness = 420
        listItem.canCollapse = false
        let paneItem = NSSplitViewItem(viewController: pane)
        paneItem.minimumThickness = 360
        addSplitViewItem(listItem)
        addSplitViewItem(paneItem)
        if !isHostingTests {
            splitView.autosaveName = "VaultSplit"
        }

        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
        update()
    }

    @objc private func coreDidChange() {
        update()
    }

    private func update() {
        let isEditing = core.snapshot.editing != nil
        if isEditing, editor == nil {
            let editor = ItemEditorViewController(core: core)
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
