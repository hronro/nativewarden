import AppKit

/// Caches decoded `NSImage` website icons fetched by the core.
///
/// Lookups never block: if an icon is not yet available, `image(forHost:)` returns `nil`,
/// and views retry when `Snapshot.iconsRevision` increments.
@MainActor
final class IconStore {
    private let core: Core
    private var images: [String: NSImage] = [:]
    /// Hosts that had no icon when queried, keyed to `iconsRevision` so we only retry after new
    /// icons arrive.
    private var missing: [String: UInt64] = [:]

    init(core: Core) {
        self.core = core
        core.follow(self) { $0.coreDidChange() }
    }

    /// Returns the cached website icon for `host`, or `nil` if unavailable or not yet fetched.
    func image(forHost host: String?) -> NSImage? {
        guard let host else { return nil }
        if let image = images[host] {
            return image
        }
        let arrivals = core.snapshot.iconsRevision
        if let askedAt = missing[host], askedAt == arrivals {
            return nil
        }
        // Treat unreadable or empty image data as missing.
        guard let data = core.icon(host: host), let image = NSImage(data: data), image.isValid,
            image.size.width > 0, image.size.height > 0
        else {
            missing[host] = arrivals
            return nil
        }
        missing[host] = nil
        images[host] = image
        return image
    }

    private func coreDidChange() {
        // Clear cached website icons whenever the vault is not unlocked.
        if core.snapshot.screen != .unlocked {
            images = [:]
            missing = [:]
        }
    }
}
