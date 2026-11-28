import AppKit

/// The screen for an open vault: the list of items beside the one that is selected.
final class VaultViewController: NSSplitViewController {
    let list: ItemListViewController
    let detail: ItemDetailViewController

    init(core: Core, pasteboard: NSPasteboard = .general) {
        list = ItemListViewController(core: core)
        detail = ItemDetailViewController(core: core, pasteboard: pasteboard)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("This screen is made in code.")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        let listItem = NSSplitViewItem(contentListWithViewController: list)
        listItem.minimumThickness = 220
        listItem.maximumThickness = 420
        listItem.canCollapse = false
        let detailItem = NSSplitViewItem(viewController: detail)
        detailItem.minimumThickness = 360
        addSplitViewItem(listItem)
        addSplitViewItem(detailItem)
        if !isHostingTests {
            splitView.autosaveName = "VaultSplit"
        }
    }
}
