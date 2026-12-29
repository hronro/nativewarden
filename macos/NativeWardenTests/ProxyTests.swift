import AppKit
import XCTest

@testable import NativeWarden

/// Offline tests for choosing a proxy in Settings, and for the warnings about one that fails.
/// Nothing is contacted: the proxies are closed ports on this Mac.
@MainActor
final class ProxyTests: XCTestCase {
    private var stage: Stage!
    private var settings: SettingsWindowController!
    private var core: Core { stage.core }

    override func setUp() async throws {
        stage = Stage(core: try makeCore(in: self))
    }

    override func tearDown() async throws {
        settings?.window?.close()
        settings = nil
        stage.close()
        stage = nil
    }

    private func openSettings() {
        settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: FakeTyping())
    }

    /// Finds a control in Settings, unless it is hidden.
    private func setting<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return settings.window?.contentView.flatMap(search)
    }

    private func type(_ text: String, into name: String) throws {
        try XCTUnwrap(setting(name, as: NSTextField.self), name).stringValue = text
    }

    private func click(_ name: String) throws {
        let button = try XCTUnwrap(setting(name, as: NSButton.self), name)
        XCTAssertTrue(button.isEnabled, name)
        button.performClick(nil)
    }

    private func choose(_ kind: String) throws {
        let popUp = try XCTUnwrap(setting("settings.proxy.kind", as: NSPopUpButton.self))
        popUp.selectItem(withTitle: kind)
        _ = popUp.sendAction(popUp.action, to: popUp.target)
    }

    /// A port nothing listens on: one the system just gave out, and got back.
    private func closedPort() throws -> UInt16 {
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(descriptor) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let isBound = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(descriptor, $0, size) == 0 && getsockname(descriptor, $0, &size) == 0
            }
        }
        XCTAssertTrue(isBound)
        return UInt16(bigEndian: address.sin_port)
    }

    func testAProxyIsChosenAndEnteredInSettingsWhileLoggedOut() throws {
        // Settings open while logged out, but only at the Proxy pane.
        XCTAssertFalse(core.snapshot.can.contains(.changeSettings))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.showSettings(_:))))
        openSettings()
        XCTAssertFalse(settings.canShow(.general))
        XCTAssertTrue(settings.canShow(.proxy))
        settings.show(.proxy)
        XCTAssertEqual(settings.window?.title, "Proxy")
        for item in try XCTUnwrap(settings.window?.toolbar?.items) {
            XCTAssertEqual(settings.validateToolbarItem(item), item.label == "Proxy", item.label)
        }

        // The system's proxy is what is used at first, with no fields to fill in.
        let button = { (mode: String) in
            try XCTUnwrap(self.setting("settings.proxy.\(mode)", as: NSButton.self))
        }
        XCTAssertEqual(try button("system").state, .on)
        XCTAssertEqual(try button("off").state, .off)
        XCTAssertNil(setting("settings.proxy.host"))
        XCTAssertNil(setting("settings.proxy.save"))
        render(try XCTUnwrap(settings.window), as: "settings-proxy-system")

        try click("settings.proxy.off")
        XCTAssertEqual(core.proxy.mode, .off)
        XCTAssertEqual(try button("system").state, .off)

        // Choosing a manual proxy shows its fields; nothing changes until one is saved.
        try click("settings.proxy.manual")
        XCTAssertEqual(core.proxy.mode, .manual)
        XCTAssertFalse(core.proxy.isInUse)
        XCTAssertNotNil(setting("settings.proxy.waiting"))
        let port = try XCTUnwrap(setting("settings.proxy.port", as: NSTextField.self))
        XCTAssertEqual(port.placeholderString, "8080")
        XCTAssertEqual(
            setting("settings.proxy.kind", as: NSPopUpButton.self)?.itemTitles,
            ["HTTP", "SOCKS 4", "SOCKS 5"])

        // SOCKS 4 has no user names and passwords.
        try choose("SOCKS 4")
        XCTAssertEqual(port.placeholderString, "1080")
        XCTAssertNil(setting("settings.proxy.username"))
        XCTAssertNil(setting("settings.proxy.password"))
        try choose("SOCKS 5")
        XCTAssertNotNil(setting("settings.proxy.username"))

        // What cannot be a proxy is refused, and stays in the fields to be corrected.
        try type("proxy.example", into: "settings.proxy.host")
        try type("ten", into: "settings.proxy.port")
        try type("alice", into: "settings.proxy.username")
        try type("s3cret", into: "settings.proxy.password")
        try click("settings.proxy.save")
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertNotNil(setting("settings.problem"))
        XCTAssertEqual(port.stringValue, "ten")
        XCTAssertEqual(
            setting("settings.proxy.password", as: NSTextField.self)?.stringValue, "s3cret")
        XCTAssertEqual(
            setting("settings.proxy.kind", as: NSPopUpButton.self)?.titleOfSelectedItem, "SOCKS 5")
        render(try XCTUnwrap(settings.window), as: "settings-proxy-refused")

        try type("1080", into: "settings.proxy.port")
        try click("settings.proxy.save")
        XCTAssertNil(core.snapshot.problem)
        XCTAssertNil(setting("settings.problem"))
        XCTAssertNil(setting("settings.proxy.waiting"))
        let saved = core.proxy
        XCTAssertTrue(saved.isInUse)
        XCTAssertEqual(saved.kind, .socks5)
        XCTAssertEqual([saved.host, saved.port, saved.username], ["proxy.example", "1080", "alice"])
        // The password is kept, but never shown again.
        XCTAssertTrue(saved.hasPassword)
        let password = try XCTUnwrap(setting("settings.proxy.password", as: NSTextField.self))
        XCTAssertEqual(password.stringValue, "")
        XCTAssertEqual(password.placeholderString, "Saved")
        render(try XCTUnwrap(settings.window), as: "settings-proxy-manual")

        // The proxy entered is kept while another choice is made, and used again at once.
        try click("settings.proxy.system")
        XCTAssertNil(setting("settings.proxy.host"))
        try click("settings.proxy.manual")
        XCTAssertTrue(core.proxy.isInUse)
        XCTAssertEqual(
            setting("settings.proxy.host", as: NSTextField.self)?.stringValue, "proxy.example")
    }

    func testAProxyThatIsDownIsWarnedAboutWithTheWayToItsSettings() throws {
        core.saveProxy(
            kind: .http, host: "127.0.0.1", port: String(try closedPort()), username: "",
            password: "")
        XCTAssertNil(core.snapshot.problem)
        XCTAssertNil(stage.find("login.proxy"))
        stage.type("https://vault.invalid", into: "login.server")
        stage.type("nobody@example.com", into: "login.email")
        stage.type("not a real password", into: "login.password")
        stage.click("login.submit")
        wait(for: core, toShow: "failed login") { $0.activity == .idle && $0.problem != nil }
        XCTAssertEqual(core.snapshot.problem?.kind, .manualProxy)
        XCTAssertEqual(stage.text("login.problem"), "Could not connect through your proxy.")
        XCTAssertEqual(stage.text("login.problemAdvice"), core.snapshot.problem?.advice)
        let button = try XCTUnwrap(stage.find("login.proxy", as: NSButton.self))
        XCTAssertEqual(button.action, #selector(AppDelegate.showProxySettings(_:)))
        XCTAssertTrue(stage.offers(#selector(AppDelegate.showProxySettings(_:))))
        stage.render(as: "login-proxy-problem")

        // Settings opened from there show the same warning, until another choice is made.
        openSettings()
        settings.show(.proxy)
        XCTAssertNotNil(setting("settings.problem"))
        try click("settings.proxy.system")
        XCTAssertNil(core.snapshot.problem)
        XCTAssertNil(setting("settings.problem"))
        XCTAssertNil(stage.find("login.proxy"))
    }

    func testTheSystemProxyIsWarnedAboutInWordsThatNameTheManualOne() throws {
        let problem = Problem(kind: .systemProxy, detail: "proxy authorization required")
        XCTAssertEqual(problem.summary, "Could not connect through the system proxy.")
        let advice = try XCTUnwrap(problem.advice)
        XCTAssertTrue(advice.contains("may be down"))
        XCTAssertTrue(advice.contains("user name and password"))
        XCTAssertTrue(advice.contains("manual proxy"))
        XCTAssertNil(Problem(kind: .network, detail: nil).advice)
    }
}
