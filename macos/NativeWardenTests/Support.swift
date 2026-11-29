import AppKit
import XCTest

@testable import NativeWarden

/// A core in a directory of its own, which is removed afterwards. It answers no command line:
/// that is the real app's to do, with the real vault.
@MainActor
func makeCore(in test: XCTestCase) throws -> Core {
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("nativewarden-tests-\(UUID().uuidString)", isDirectory: true)
    test.addTeardownBlock {
        try? FileManager.default.removeItem(at: directory)
    }
    return try Core(dataDirectory: directory, hostsAgent: false)
}

/// One of Bitwarden's own test accounts, as the core's tests use them: who it is, its keys as
/// a server stores them, and a small vault both encrypted and decrypted.
struct Vector {
    /// An account on the classic encryption.
    static let classic = "v1-pbkdf2-password"
    /// An account on Bitwarden's newer encryption, which is read and not written.
    static let newer = "v2-pbkdf2-blob"

    let contents: [String: Any]

    init(named name: String) throws {
        // The vectors are kept with the core's tests, three directories up from this file.
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/crates/nw-core/tests/vectors/bitwarden/users/\(name).json")
        let parsed = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
        contents = try XCTUnwrap(parsed as? [String: Any])
    }

    var account: [String: Any] { contents["account"] as? [String: Any] ?? [:] }
    var password: String { account["password"] as? String ?? "" }
}

/// A core whose vault is already there, and unlocked, with no server anywhere: one of
/// Bitwarden's test accounts, written into the data directory the way a login and a sync
/// would have left it. Unlocking and reading work from what is on disk. Anything that needs
/// the server finds that it is not there, which is worth testing too.
@MainActor
func makeUnlockedCore(in test: XCTestCase, vector name: String = Vector.classic) throws -> Core {
    let vector = try Vector(named: name)
    let account = vector.account
    let unlock = try XCTUnwrap(
        (vector.contents["unlockMethods"] as? [[String: Any]])?
            .compactMap { $0["masterPasswordUnlock"] as? [String: Any] }
            .compactMap { $0["master_password_unlock"] as? [String: Any] }
            .first)
    let userKey = try XCTUnwrap(unlock["masterKeyWrappedUserKey"] as? String)
    let state = try XCTUnwrap(account["accountCryptographicState"] as? [String: [String: Any]])
    let privateKey = try XCTUnwrap((state["V1"] ?? state["V2"])?["private_key"] as? String)
    let settings = try XCTUnwrap(account["kdf"] as? [String: [String: Any]])
    let kdf: [String: Any]
    if let pbkdf2 = settings["pBKDF2"] {
        kdf = ["kind": "pbkdf2", "iterations": pbkdf2["iterations"] ?? 0]
    } else {
        let argon2 = settings["argon2id"] ?? [:]
        kdf = [
            "kind": "argon2id", "iterations": argon2["iterations"] ?? 0,
            "memory_mib": argon2["memory"] ?? 0, "parallelism": argon2["parallelism"] ?? 0,
        ]
    }
    let vault = vector.contents["vault"] as? [String: Any] ?? [:]
    let encrypted = { (name: String) -> [Any] in
        (vault[name] as? [[String: Any]] ?? []).compactMap { $0["encrypted"] }
    }

    // Nothing listens on that port.
    let server = "http://127.0.0.1:9"
    let now = Int(Date().timeIntervalSince1970)
    let storedAccount: [String: Any] = [
        "server": ["base": server, "api": server + "/api", "identity": server + "/identity"],
        "email": account["email"] ?? "",
        "kdf": kdf,
        "protected_user_key": userKey,
        "protected_private_key": privateKey,
        "refresh_token": NSNull(),
        "access_token": "not a token",
        "access_token_expires_at": now + 86_400,
    ]
    let storedVault: [String: Any] = [
        "synced_at": now,
        "data": [
            "profile": [
                "id": account["userId"] ?? "", "email": account["email"] ?? "",
                "key": userKey, "privateKey": privateKey, "organizations": [Any](),
            ] as [String: Any],
            "folders": encrypted("folders"),
            "ciphers": encrypted("ciphers"),
        ] as [String: Any],
    ]

    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("nativewarden-tests-\(UUID().uuidString)", isDirectory: true)
    test.addTeardownBlock {
        try? FileManager.default.removeItem(at: directory)
    }
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    for (name, contents) in [("account.json", storedAccount), ("vault.json", storedVault)] {
        let file = directory.appendingPathComponent(name)
        try JSONSerialization.data(withJSONObject: contents).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    let core = try Core(dataDirectory: directory, hostsAgent: false)
    XCTAssertEqual(core.snapshot.screen, .locked)
    core.unlock(password: vector.password)
    test.wait(for: core, toShow: "the open vault") { snapshot in
        snapshot.screen == .unlocked && snapshot.activity == .idle
    }
    return core
}

extension XCTestCase {
    /// Waits, by being told of changes, until the core's snapshot satisfies `wanted`.
    @MainActor
    func wait(
        for core: Core, toShow what: String, timeout: TimeInterval = 30,
        file: StaticString = #filePath, line: UInt = #line,
        _ wanted: @escaping @MainActor (Snapshot) -> Bool
    ) {
        if wanted(core.snapshot) { return }
        let reached = expectation(description: what)
        // The observer is called on the main thread, where the notification is posted.
        nonisolated(unsafe) var isDone = false
        let observer = NotificationCenter.default.addObserver(
            forName: .coreDidChange, object: core, queue: nil
        ) { _ in
            MainActor.assumeIsolated {
                if !isDone, wanted(core.snapshot) {
                    isDone = true
                    reached.fulfill()
                }
            }
        }
        wait(for: [reached], timeout: timeout)
        NotificationCenter.default.removeObserver(observer)
        if !isDone {
            XCTFail("the core never showed \(what); it shows \(core.snapshot)", file: file, line: line)
        }
    }

    /// Whether the whole of `text` matches a regular expression. Swift's own `Regex` needs a
    /// newer system than the oldest the app runs on.
    func matches(_ text: String, _ pattern: String) -> Bool {
        text.range(of: "^(?:\(pattern))$", options: .regularExpression) != nil
    }

    /// Lets the main run loop turn for a moment, for layout and for work queued on it.
    @MainActor
    func settle(_ seconds: TimeInterval = 0.05) {
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
    }
}

/// The app as the real one puts itself together, delegate, window and all, around a core of
/// the test's own, and with a window that is never put on screen.
@MainActor
final class Stage {
    let core: Core
    let pasteboard: NSPasteboard
    /// What carries out the menu and toolbar commands.
    let delegate = AppDelegate()
    let controller: MainWindowController
    let window: NSWindow

    /// What stands in for Touch ID: a test has no finger, and must not ask the user for one.
    let device: FakeDeviceUnlocker

    init(core: Core, device: FakeDeviceUnlocker = FakeDeviceUnlocker()) {
        self.core = core
        self.device = device
        // Never the general pasteboard: that one is the user's.
        pasteboard = NSPasteboard(name: NSPasteboard.Name("nativewarden-tests-\(UUID().uuidString)"))
        delegate.start(with: core, pasteboard: pasteboard, deviceUnlocker: device)
        controller = delegate.mainWindow!
        window = controller.window!
        window.setFrame(NSRect(x: 0, y: 0, width: 1040, height: 680), display: false)
        // The pictures can be taken in the dark appearance as well, to look at both.
        if ProcessInfo.processInfo.environment["NW_RENDER_DARK"] == "1" {
            window.appearance = NSAppearance(named: .darkAqua)
        }
        window.layoutIfNeeded()
    }

    func close() {
        pasteboard.releaseGlobally()
        window.close()
    }

    /// Whether the menu item or toolbar button for a command would be enabled now.
    func offers(_ command: Selector) -> Bool {
        delegate.validateUserInterfaceItem(
            NSMenuItem(title: "", action: command, keyEquivalent: ""))
    }

    /// Types into the search field in the toolbar.
    func search(for text: String) {
        let field = controller.searchField
        field.stringValue = text
        _ = field.sendAction(field.action, to: field.target)
    }

    /// The view with this name, wherever it is in the window. Hidden views are not found.
    func find<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            for subview in view.subviews {
                if let match = search(subview) { return match }
            }
            return nil
        }
        return window.contentView.flatMap(search)
    }

    /// The text of the label or field with this name, or `nil` if it is not showing.
    func text(_ name: String) -> String? {
        find(name, as: NSTextField.self)?.stringValue
    }

    func type(_ text: String, into name: String, file: StaticString = #filePath, line: UInt = #line) {
        guard let field = find(name, as: NSTextField.self) else {
            return XCTFail("there is no field named \(name)", file: file, line: line)
        }
        field.stringValue = text
        // What a field tells its delegate when the user types.
        NotificationCenter.default.post(name: NSControl.textDidChangeNotification, object: field)
    }

    /// Types into the notes of an editor, which are a text view where the rest are fields.
    func type(
        _ text: String, intoNotes name: String, file: StaticString = #filePath, line: UInt = #line
    ) {
        guard let notes = find(name, as: NSTextView.self) else {
            return XCTFail("there are no notes named \(name)", file: file, line: line)
        }
        notes.string = text
        // What a text view tells its delegate when the user types.
        notes.delegate?.textDidChange?(
            Notification(name: NSText.didChangeNotification, object: notes))
    }

    /// Chooses from a pop-up button by what the choice says.
    func choose(
        _ title: String, from name: String, file: StaticString = #filePath, line: UInt = #line
    ) {
        guard let button = find(name, as: NSPopUpButton.self) else {
            return XCTFail("there is no pop-up button named \(name)", file: file, line: line)
        }
        XCTAssertTrue(button.isEnabled, "the pop-up \(name) is disabled", file: file, line: line)
        guard button.itemTitles.contains(title) else {
            return XCTFail("\(name) does not offer \(title)", file: file, line: line)
        }
        button.selectItem(withTitle: title)
        _ = button.sendAction(button.action, to: button.target)
    }

    /// The places the sidebar lists, in its order.
    func placesListed() -> [String] {
        controller.root.vault?.sidebar.placeLabels ?? []
    }

    /// The place that is selected in the sidebar, as the table shows it.
    func placeChosen() -> String? {
        guard let table = find("vault.sidebar", as: NSTableView.self), table.selectedRow >= 0,
            let cell = table.view(atColumn: 0, row: table.selectedRow, makeIfNecessary: true)
                as? NSTableCellView
        else { return nil }
        return cell.textField?.stringValue
    }

    /// Chooses a place in the sidebar, as a click on it does.
    func choosePlace(_ label: String, file: StaticString = #filePath, line: UInt = #line) {
        guard controller.root.vault?.sidebar.choosePlace(labelled: label) == true else {
            return XCTFail("the sidebar does not offer \(label)", file: file, line: line)
        }
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
    }

    /// Selects a row of the item list, as a click on it does.
    func selectItem(named name: String, file: StaticString = #filePath, line: UInt = #line) {
        guard let table = find("vault.list", as: NSTableView.self),
            let row = namesListed().firstIndex(of: name)
        else {
            return XCTFail("\(name) is not in the list", file: file, line: line)
        }
        table.selectRowIndexes([row], byExtendingSelection: false)
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
    }

    /// The names in the item list, read from the cells the table shows.
    func namesListed() -> [String] {
        guard let table = find("vault.list", as: NSTableView.self) else { return [] }
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        return (0..<table.numberOfRows).map { row in
            let cell = table.view(atColumn: 0, row: row, makeIfNecessary: true) as? NSTableCellView
            return cell?.textField?.stringValue ?? "?"
        }
    }

    func click(_ name: String, file: StaticString = #filePath, line: UInt = #line) {
        guard let button = find(name, as: NSButton.self) else {
            return XCTFail("there is no button named \(name)", file: file, line: line)
        }
        XCTAssertTrue(button.isEnabled, "the button \(name) is disabled", file: file, line: line)
        button.performClick(nil)
    }

    /// Saves a picture of the window's content, if the tests were asked for pictures by
    /// setting `NW_RENDER_DIR`. This is how the screens can be looked at without anything
    /// being put on, or captured from, the display.
    func render(as name: String) {
        // The view around the content draws the title bar and the toolbar.
        guard let directory = ProcessInfo.processInfo.environment["NW_RENDER_DIR"],
            !directory.isEmpty, let view = window.contentView?.superview ?? window.contentView
        else { return }
        window.layoutIfNeeded()
        view.layoutSubtreeIfNeeded()
        guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        // The sidebar's rows sit on the system's glass, and a picture taken of the window
        // from outside the window server leaves them out. They are drawn in on their own.
        if let table = find("vault.sidebar", as: NSTableView.self),
            let rows = table.bitmapImageRepForCachingDisplay(in: table.visibleRect),
            let context = NSGraphicsContext(bitmapImageRep: bitmap)
        {
            table.cacheDisplay(in: table.visibleRect, to: rows)
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = context
            rows.draw(in: table.convert(table.visibleRect, to: view))
            NSGraphicsContext.restoreGraphicsState()
        }
        let folder = URL(fileURLWithPath: directory, isDirectory: true)
        let url = folder.appendingPathComponent("\(name).png")
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try? bitmap.representation(using: .png, properties: [:])?.write(to: url)
    }
}

/// Saves a picture of a window that is not the main one, such as the settings, where
/// `NW_RENDER_DIR` asks for pictures.
@MainActor
func render(_ window: NSWindow, as name: String) {
    guard let directory = ProcessInfo.processInfo.environment["NW_RENDER_DIR"],
        !directory.isEmpty, let view = window.contentView?.superview ?? window.contentView
    else { return }
    window.layoutIfNeeded()
    view.layoutSubtreeIfNeeded()
    guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
    view.cacheDisplay(in: view.bounds, to: bitmap)
    let folder = URL(fileURLWithPath: directory, isDirectory: true)
    try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    try? bitmap.representation(using: .png, properties: [:])?
        .write(to: folder.appendingPathComponent("\(name).png"))
}

/// A device that proves its owner is there whenever a test says so.
///
/// It produces a secret of the right size and remembers which handle goes with it and which
/// proofs that was made for, as the Secure Enclave does, without an enclave, a finger or a
/// wrist.
@MainActor
final class FakeDeviceUnlocker: DeviceUnlocker {
    /// Why a proof cannot be given, when a test wants it not to be.
    var unavailable: [DeviceProof: String] = [:]
    /// What the next request for a secret meets, instead of the secret.
    var nextFailure: DeviceUnlockError?
    /// Whether the next secret is another than the one that was set up, as it would be if
    /// what was kept belonged to another key.
    var givesAnotherSecret = false
    /// What setting it up meets, instead of a secret.
    var nextEnrolmentFailure: DeviceUnlockError?
    /// How long the secret it makes is. The core wants thirty-two bytes or more.
    var secretLength = 32
    /// What each key was made for, in the order they were made.
    private(set) var enrolments: [Set<DeviceProof>] = []
    private(set) var reasons: [String] = []
    private var kept: [Data: (secret: Data, proofs: Set<DeviceProof>)] = [:]

    func unavailability(of proof: DeviceProof) -> String? {
        unavailable[proof]
    }

    func enroll(for proofs: Set<DeviceProof>) throws -> (secret: Data, handle: Data) {
        if let failure = nextEnrolmentFailure {
            nextEnrolmentFailure = nil
            throw failure
        }
        // As with the enclave: a key for the fingerprints there are cannot be made while
        // there is no telling which those are. A key for a watch needs no watch in reach.
        if proofs.contains(.fingerprint), let why = unavailable[.fingerprint] {
            throw DeviceUnlockError.failed(why)
        }
        enrolments.append(proofs)
        let secret = Data((0..<secretLength).map { _ in UInt8.random(in: 0...255) })
        let handle = Data("handle \(enrolments.count)".utf8)
        kept[handle] = (secret, proofs)
        return (secret, handle)
    }

    func proofs(for handle: Data) -> Set<DeviceProof> {
        kept[handle]?.proofs ?? []
    }

    func secret(for handle: Data, reason: String) async throws -> Data {
        reasons.append(reason)
        if let failure = nextFailure {
            nextFailure = nil
            throw failure
        }
        if givesAnotherSecret {
            return Data(repeating: 9, count: 32)
        }
        guard let kept = kept[handle] else {
            throw DeviceUnlockError.failed("no such handle")
        }
        // As with the enclave: a key none of whose proofs can be given does not answer,
        // and says so in the system's words.
        if kept.proofs.allSatisfy({ unavailable[$0] != nil }) {
            throw DeviceUnlockError.failed("Authentication failure.")
        }
        return kept.secret
    }
}
