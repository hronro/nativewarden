#pragma once

// Shared layout dimensions between MainWindow and VaultPage. The sidebar and item list
// belong to VaultPage, while the search box sits in MainWindow's title bar directly
// aligned with the item list below it.
namespace nw
{
    // Sidebar width on the left side of the window.
    constexpr double PaneWidth = 200;
    // Item list width next to the sidebar.
    constexpr double ListWidth = 320;
    // Horizontal inset for items in the list and the title-bar search box above it.
    constexpr double ListInset = 12;
    // Default initial window size in DIPs, wide enough for sidebar, list, and detail pane.
    constexpr int FirstWidth = 980;
    constexpr int FirstHeight = 720;
}
