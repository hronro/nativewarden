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

/// The SSH key item that is kept for tests: encrypted for the vault of `Vector.classic`,
/// where a test has no way to encrypt one itself. The core's own tests make the file and
/// check that it still reads. Its key guards nothing.
struct SshKeyFixture {
    let name: String
    let publicKey: String
    let fingerprint: String
    /// The item as a server would send it.
    let encrypted: Any

    init() throws {
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/crates/nw-core/tests/vectors/ssh-key-item.json")
        let parsed = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
        let contents = try XCTUnwrap(parsed as? [String: Any])
        name = try XCTUnwrap(contents["name"] as? String)
        publicKey = try XCTUnwrap(contents["public_key"] as? String)
        fingerprint = try XCTUnwrap(contents["fingerprint"] as? String)
        encrypted = try XCTUnwrap(contents["encrypted"])
    }

    /// The public key as SSH sends it: what follows the type's name, out of base64.
    var blob: Data {
        let encoded = publicKey.split(separator: " ").dropFirst().first.map(String.init) ?? ""
        return Data(base64Encoded: encoded) ?? Data()
    }
}

/// The logins that are kept for tests of filling them in: encrypted for the vault of
/// `Vector.classic`, where a test has no way to encrypt one itself. The core's own tests
/// make the file and say what is in it: a login for example.com with an authenticator key,
/// one for its admin pages only, one that asks for the master password again, one in the
/// trash, and one with a password and no username. Their passwords guard nothing.
enum FillLogins {
    static let example = "f1110000-0000-4000-8000-000000000001"
    static let guarded = "f1110000-0000-4000-8000-000000000003"
    static let router = "f1110000-0000-4000-8000-000000000005"

    /// The items as a server would send them.
    static func encrypted() throws -> [Any] {
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/crates/nw-core/tests/vectors/fill-logins.json")
        let parsed = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
        let contents = try XCTUnwrap(parsed as? [String: Any])
        return try XCTUnwrap(contents["encrypted"] as? [Any])
    }
}

/// A core whose vault is already there, and unlocked, with no server anywhere: one of
/// Bitwarden's test accounts, written into the data directory the way a login and a sync
/// would have left it. Unlocking and reading work from what is on disk. Anything that needs
/// the server finds that it is not there, which is worth testing too.
@MainActor
///
/// - Parameters:
///   - withFillLogins: Whether the vault also holds the logins that are kept for tests of
///     filling them in: see `FillLogins`.
///   - withSshKey: Whether the vault also holds the SSH key item that is kept for tests:
///     see `SshKeyFixture`.
///   - hostsAgent: Whether the core answers `nw` and, where the settings say so, `ssh`. Off
///     unless a test is about that, since it means sockets in the data directory.
///   - place: Told where the core keeps its files, for a test that looks at them.
func makeUnlockedCore(
    in test: XCTestCase, vector name: String = Vector.classic, withSshKey: Bool = false,
    withFillLogins: Bool = false,
    hostsAgent: Bool = false,
    told place: ((URL) -> Void)? = nil
) throws -> Core {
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
            "ciphers": encrypted("ciphers") + (withSshKey ? [try SshKeyFixture().encrypted] : [])
                + (withFillLogins ? try FillLogins.encrypted() : []),
        ] as [String: Any],
    ]

    // A socket's path may not be long, and the system's temporary directory already is, so
    // the directory's own name is kept short.
    let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("nw-\(UUID().uuidString.prefix(8))", isDirectory: true)
    test.addTeardownBlock {
        try? FileManager.default.removeItem(at: directory)
    }
    // A test that looks at the core's files is told where they are.
    place?(directory)
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    for (name, contents) in [("account.json", storedAccount), ("vault.json", storedVault)] {
        let file = directory.appendingPathComponent(name)
        try JSONSerialization.data(withJSONObject: contents).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    let core = try Core(dataDirectory: directory, hostsAgent: hostsAgent)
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
    /// The app's clipboard, which is on the test's own pasteboard.
    var clipboard: Clipboard { delegate.clipboard! }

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
    /// Whether the next request for a secret waits to be answered, as the system's prompt
    /// waits for a finger: until `release()`.
    var holdsNextAnswer = false
    private var held: CheckedContinuation<Void, Never>?

    /// Lets the request that is being held go on to its answer.
    func release() {
        held?.resume()
        held = nil
    }

    /// Whether a request is being held just now.
    var isHolding: Bool { held != nil }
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
        if holdsNextAnswer {
            holdsNextAnswer = false
            await withCheckedContinuation { held = $0 }
        }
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

/// A stand-in for the system's list of what is opened at login. A test must not add to
/// what the user's Mac opens.
@MainActor
final class FakeLoginItem: LoginItem {
    var unavailability: String?
    var isEnabled = false
    var note: String?
    /// What turning it on or off meets, instead of doing it.
    var nextFailure: (any Error)?
    private(set) var changes: [Bool] = []

    func setEnabled(_ enabled: Bool) throws {
        if let failure = nextFailure {
            nextFailure = nil
            throw failure
        }
        changes.append(enabled)
        isEnabled = enabled
    }
}

// MARK: Asking the SSH agent, as ssh does

/// A connection to the SSH agent's socket that speaks its protocol, for tests that ask as
/// `ssh` does. What it sends and reads are messages without the length that frames them.
final class SshAgentClient: @unchecked Sendable {
    private let descriptor: Int32

    /// Connects to the socket at `path`, or throws if nothing listens there.
    init(path: String) throws {
        descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let room = MemoryLayout.size(ofValue: address.sun_path)
        guard descriptor >= 0, bytes.count < room else {
            throw POSIXError(.ENAMETOOLONG)
        }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let length = socklen_t(MemoryLayout<sockaddr_un>.size)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, length)
            }
        }
        guard connected == 0 else {
            let code = POSIXErrorCode(rawValue: errno) ?? .ECONNREFUSED
            Darwin.close(descriptor)
            throw POSIXError(code)
        }
    }

    deinit {
        Darwin.close(descriptor)
    }

    /// Sends a message without waiting for the answer.
    func send(_ message: Data) {
        var framed = Self.length(message.count)
        framed.append(message)
        framed.withUnsafeBytes { _ = write(descriptor, $0.baseAddress, $0.count) }
    }

    /// Reads the answer to what was sent. Waits for it, so not on the main thread while the
    /// answer depends on something the main thread has yet to do. `nil` if the agent hung up.
    func receive() -> Data? {
        guard let length = read(count: 4) else { return nil }
        let count = length.reduce(0) { $0 << 8 | Int($1) }
        return read(count: count)
    }

    /// Sends a message and waits for its answer.
    func ask(_ message: Data) -> Data? {
        send(message)
        return receive()
    }

    /// Hangs up, as a program does that has given up waiting.
    func hangUp() {
        shutdown(descriptor, SHUT_RDWR)
    }

    private func read(count: Int) -> Data? {
        var data = Data(count: count)
        var filled = 0
        while filled < count {
            let got = data.withUnsafeMutableBytes {
                Darwin.read(descriptor, $0.baseAddress! + filled, count - filled)
            }
            guard got > 0 else { return nil }
            filled += got
        }
        return data
    }

    private static func length(_ count: Int) -> Data {
        Data([UInt8(count >> 24 & 0xff), UInt8(count >> 16 & 0xff), UInt8(count >> 8 & 0xff), UInt8(count & 0xff)])
    }

    /// A string as SSH writes one: its length in four bytes, then its bytes.
    static func string(_ bytes: Data) -> Data {
        var string = length(bytes.count)
        string.append(bytes)
        return string
    }

    static func string(_ text: String) -> Data {
        string(Data(text.utf8))
    }

    /// The request for the list of keys.
    static let list = Data([11])

    /// A request for a signature over `data` with the key whose public half is `blob`.
    static func sign(with blob: Data, _ data: Data) -> Data {
        var message = Data([13])
        message.append(string(blob))
        message.append(string(data))
        message.append(length(0))
        return message
    }

    /// What `ssh` tells the agent when it opens a connection to a server: which server,
    /// which connection, and whether the agent is being forwarded to that server, so that
    /// what follows comes from there.
    static func bind(forwarding: Bool) -> Data {
        var message = Data([27])
        message.append(string("session-bind@openssh.com"))
        for part in ["the server's key", "what names the connection", "the server's signature"] {
            message.append(string(part))
        }
        message.append(forwarding ? 1 : 0)
        return message
    }

    /// What `ssh` asks to have signed in order to log in as `user` with the key `blob`.
    static func login(as user: String, with blob: Data) -> Data {
        var data = string("what names the connection")
        data.append(50)
        for part in [user, "ssh-connection", "publickey"] {
            data.append(string(part))
        }
        data.append(1)
        data.append(string("ssh-ed25519"))
        data.append(string(blob))
        return data
    }

    /// What `ssh-keygen -Y sign` asks to have signed, for something of the kind `namespace`.
    static func sshsig(namespace: String) -> Data {
        var data = Data("SSHSIG".utf8)
        data.append(string(namespace))
        data.append(string(""))
        data.append(string("sha512"))
        data.append(string(Data(repeating: 7, count: 64)))
        return data
    }

    /// Whether an answer is a signature by an Ed25519 key.
    static func isSignature(_ answer: Data?) -> Bool {
        guard let answer, answer.first == 14 else { return false }
        var expected = Data([14])
        expected.append(length(4 + 11 + 4 + 64))
        expected.append(string("ssh-ed25519"))
        expected.append(length(64))
        return answer.count == expected.count + 64 && answer.starts(with: expected)
    }

    /// The answer that says no.
    static let failure = Data([5])
}

/// An answer from the SSH agent that is being waited for on another thread.
final class SshAnswer: @unchecked Sendable {
    private let lock = NSLock()
    private var answer: Data??

    fileprivate func arrived(_ data: Data?) {
        lock.lock()
        answer = .some(data)
        lock.unlock()
    }

    /// The answer, if it has come: `.some(nil)` if the agent hung up instead.
    var value: Data?? {
        lock.lock()
        defer { lock.unlock() }
        return answer
    }
}

extension SshAgentClient {
    /// Sends a message and reads the answer on another thread, as `ssh` waits while the
    /// user is asked.
    func askInBackground(_ message: Data) -> SshAnswer {
        let answer = SshAnswer()
        send(message)
        Thread.detachNewThread { [self] in
            answer.arrived(receive())
        }
        return answer
    }
}

extension XCTestCase {
    /// Connects to the SSH agent of a core that hosts one, once it listens.
    @MainActor
    func sshClient(for core: Core, file: StaticString = #filePath, line: UInt = #line) throws
        -> SshAgentClient
    {
        let path = core.sshSetup.address
        let deadline = Date().addingTimeInterval(20)
        while true {
            do {
                return try SshAgentClient(path: path)
            } catch {
                if Date() > deadline {
                    XCTFail("the SSH agent never started listening: \(error)", file: file, line: line)
                    throw error
                }
                RunLoop.main.run(until: Date().addingTimeInterval(0.02))
            }
        }
    }

    /// Waits, with the main thread free to do its work, until something has come to be so.
    /// What follows from a request to the SSH agent arriving happens in its own time, a
    /// little later on a busy machine, so a test says what it is waiting for and not how
    /// long.
    @MainActor
    func waitUntil(
        _ what: String, timeout: TimeInterval = 30, file: StaticString = #filePath,
        line: UInt = #line, _ isSo: () -> Bool
    ) {
        let deadline = Date().addingTimeInterval(timeout)
        while !isSo() {
            if Date() > deadline {
                XCTFail("never came to be so: \(what)", file: file, line: line)
                return
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
    }

    /// Waits, with the main thread free to do its work, for an answer from the SSH agent.
    @MainActor
    func value(
        of answer: SshAnswer, timeout: TimeInterval = 30, file: StaticString = #filePath,
        line: UInt = #line
    ) -> Data? {
        let deadline = Date().addingTimeInterval(timeout)
        while answer.value == nil {
            if Date() > deadline {
                XCTFail("the SSH agent never answered", file: file, line: line)
                return nil
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        return answer.value ?? nil
    }
}

/// The system's side of AutoFill as a test wants it: turned on or off, with a list of
/// suggestions that is only this one's. Nothing of the system's is asked or told.
@MainActor
final class FakeAutoFill: AutoFillSystem {
    var isAvailable = true
    var isListening: Bool?
    var enabled = true
    var canShowSettings = true
    /// What the list of suggestions was made, each time it was made something.
    private(set) var written: [[FillIdentity]] = []
    /// How often the list was emptied.
    private(set) var removals = 0
    /// How often the settings were asked for.
    private(set) var settingsShown = 0

    func isEnabled() async -> Bool { enabled }

    func replaceSuggestions(with identities: [FillIdentity]) async {
        written.append(identities)
    }

    func removeSuggestions() async {
        removals += 1
    }

    func showSettings() {
        settingsShown += 1
    }
}

/// The system's side of typing a login into another app, as a test wants it. Nothing of
/// the system's is asked or told: no shortcut is listened for, no permission asked, and
/// what is "typed" goes into a list here and nowhere else.
@MainActor
final class FakeTyping: TypingSystem {
    /// Whether the user has allowed the app to type into others.
    var isTrusted = true
    /// Whether the system gives the app the shortcut it asks for.
    var givesShortcut = true
    /// The places, among the things a login has to type, whose shortcut the system does
    /// not give the app.
    var refusedFields: Set<Int> = []
    /// Where what has the keyboard is on the screens, where the system says.
    var focused: CGRect?
    /// What is in front, and which apps are running.
    var inFront: TypingFront?
    var running: Set<pid_t> = []
    var changed: (@MainActor () -> Void)?
    /// The keyboard as it is laid out: an American one, until a test lays it out otherwise
    /// with `layOut`.
    private(set) var keyboard = KeyboardLayout.american
    var keyboardChanged: (@MainActor () -> Void)?
    /// Whether Control, Option, Shift or Command is held on the keyboard, as it is while a
    /// shortcut is being pressed.
    var modifiersAreDown = false

    /// What was asked of the system, in the order it was asked.
    private(set) var shortcuts: [TypingShortcut?] = []
    /// The shortcuts that were asked for, for the things a login has, each time some were.
    private(set) var fieldShortcuts: [[Int: TypingShortcut]] = []
    private(set) var trustAsked = 0
    private(set) var trustSettingsShown = 0
    private(set) var broughtForward: [pid_t] = []
    /// What was typed, each time something was.
    private(set) var typed: [String] = []
    /// What is listened for just now: the shortcut, and the ones for a login's fields.
    private(set) var listenedFor: TypingShortcut?
    private(set) var listenedForFields: [Int: TypingShortcut] = [:]
    private var pressed: (@MainActor () -> Void)?
    private var fieldPressed: (@MainActor (Int) -> Void)?
    private var waiting: [@MainActor (Bool) -> Void] = []

    func askToBeTrusted() {
        trustAsked += 1
    }

    func showTrustSettings() {
        trustSettingsShown += 1
    }

    func listen(for shortcut: TypingShortcut?, pressed: @escaping @MainActor () -> Void) -> Bool {
        shortcuts.append(shortcut)
        listenedFor = givesShortcut ? shortcut : nil
        self.pressed = listenedFor != nil ? pressed : nil
        return listenedFor != nil
    }

    func listen(
        forFields shortcuts: [Int: TypingShortcut], pressed: @escaping @MainActor (Int) -> Void
    ) -> Set<Int> {
        fieldShortcuts.append(shortcuts)
        listenedForFields = shortcuts.filter { !refusedFields.contains($0.key) }
        fieldPressed = listenedForFields.isEmpty ? nil : pressed
        return Set(listenedForFields.keys)
    }

    func whenModifiersAreUp(_ then: @escaping @MainActor (Bool) -> Void) {
        if modifiersAreDown {
            waiting.append(then)
        } else {
            then(true)
        }
    }

    func front() -> TypingFront? {
        inFront
    }

    func focusedFrame() -> CGRect? {
        focused
    }

    func isInFront(_ app: pid_t) -> Bool {
        inFront?.app == app
    }

    func isRunning(_ app: pid_t) -> Bool {
        running.contains(app)
    }

    func bringForward(_ app: pid_t) {
        broughtForward.append(app)
    }

    func type(_ text: [UInt16]) {
        typed.append(String(decoding: text, as: UTF16.self))
    }

    /// Presses the shortcut, as the user does, if it is listened for.
    func press() {
        pressed?()
    }

    /// Presses these keys, as the user does, wherever they are. The system tells the app
    /// if they are a shortcut it listens for, and which: the one that asks for a login,
    /// or the one for one of the things a login has. The keys that are held stay held
    /// until they are let go of. Says whether the app was told.
    @discardableResult
    func press(_ keys: TypingShortcut) -> Bool {
        modifiersAreDown = keys.control || keys.option || keys.shift || keys.command
        if keys == listenedFor, let pressed {
            pressed()
            return true
        }
        if let field = listenedForFields.first(where: { $0.value == keys })?.key, let fieldPressed {
            fieldPressed(field)
            return true
        }
        return false
    }

    /// Lets go of the keys that are held, and tells whatever waited for that.
    func letGo() {
        modifiersAreDown = false
        let waited = waiting
        waiting = []
        for then in waited {
            then(true)
        }
    }

    /// Has the keys that are held stay held for longer than is waited for.
    func holdTooLong() {
        let waited = waiting
        waiting = []
        for then in waited {
            then(false)
        }
    }

    /// Lays the keyboard out otherwise, and says so as the system does.
    func layOut(_ keyboard: KeyboardLayout) {
        self.keyboard = keyboard
        keyboardChanged?()
    }

    /// Puts another app in front, or none, and says so as the system does.
    func bring(_ front: TypingFront?) {
        inFront = front
        if let front {
            running.insert(front.app)
        }
        changed?()
    }

    /// Has an app quit, and says so as the system does.
    func quit(_ app: pid_t) {
        running.remove(app)
        if inFront?.app == app {
            inFront = nil
        }
        changed?()
    }
}

// MARK: Logging in without the screen

extension Core {
    /// Does one of the things the core asks about first, and says yes to the question: for
    /// a test that is about what happens then, and not about being asked.
    func meaning(_ command: (Core) -> Void) {
        command(self)
        if snapshot.confirm != nil {
            answerConfirm(true)
        }
    }

    /// Logs in as the login screen does: says where to, says that plain HTTP is meant in
    /// case that is what the address is, and sends who it is.
    func login(server: String, email: String, password: String) {
        setLoginServer(server)
        setLoginAllowsUnencrypted(true)
        login(email: email, password: password)
    }
}
