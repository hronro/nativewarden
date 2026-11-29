import AppKit

/// The icons of websites, as images ready to draw.
///
/// The core fetches them and keeps them; this turns the bytes it hands over into images, once
/// each. Asking never waits. An icon that is not there yet is `nil` for now, and when the
/// snapshot says one has arrived, whoever shows icons asks again.
@MainActor
final class IconStore {
    private let core: Core
    private var images: [String: NSImage] = [:]
    /// The hosts that had no icon when they were asked about, and what the snapshot's count
    /// of arrivals was then. They are worth asking about again once it has gone up.
    private var missing: [String: UInt64] = [:]

    init(core: Core) {
        self.core = core
        NotificationCenter.default.addObserver(
            self, selector: #selector(coreDidChange), name: .coreDidChange, object: core)
    }

    /// The icon of this host, if there is one and it has arrived.
    func image(forHost host: String?) -> NSImage? {
        guard let host else { return nil }
        if let image = images[host] {
            return image
        }
        let arrivals = core.snapshot.iconsRevision
        if let askedAt = missing[host], askedAt == arrivals {
            return nil
        }
        // Bytes that are no picture the system can read are as good as none.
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

    @objc private func coreDidChange() {
        // Which sites a vault has logins for is not kept in sight of a vault that is closed.
        if core.snapshot.screen != .unlocked {
            images = [:]
            missing = [:]
        }
    }
}
