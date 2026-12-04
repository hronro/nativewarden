import AppKit
import AuthenticationServices
import XCTest

@testable import NativeWarden

/// Filling logins in where they are asked for: what the extension shows and gives, which
/// it asks the app for over a socket, and what the app tells the system.
///
/// The extension's view is the one the system would put up, driven here by a test in the
/// system's place. The app at the other end of the socket is a core of the test's own.
/// Nothing of the system's is asked or told.
@MainActor
final class AutoFillTests: XCTestCase {
    private var core: Core!
    private var socket: URL!
    private var password = ""
    private var outcomes: [FillViewController.Outcome] = []
    private var shown: FillViewController?
    private var window: NSWindow?

    /// A vault with the logins that are kept for these tests, open, and somewhere for the
    /// app and its extension to meet. Each test starts with this: waiting for the vault
    /// takes the main thread, which a set-up that the test runner awaits does not leave
    /// free.
    private func open() throws {
        core = try makeUnlockedCore(in: self, withFillLogins: true)
        password = try Vector(named: Vector.classic).password
        // A short path of its own, as the place the app shares with its extension is.
        socket = FileManager.default.temporaryDirectory
            .appendingPathComponent("nwf-\(UUID().uuidString.prefix(8)).sock")
        outcomes = []
    }

    override func tearDown() async throws {
        window?.close()
        window = nil
        shown = nil
        if let socket {
            try? FileManager.default.removeItem(at: socket)
        }
        core = nil
    }

    /// The app starts listening for its extension, which it does a moment after it is
    /// asked to.
    private func serve() {
        XCTAssertTrue(core.serveFills(at: socket, allowing: nil))
        waitUntil("the app listens") { FileManager.default.fileExists(atPath: self.socket.path) }
    }

    /// Asks for a login without anything being shown, as the system does first when a
    /// suggestion was chosen. `nil` is the answer that it takes the user.
    private func quietly(
        _ filler: Filler, _ wanted: FillViewController.Wanted, record: String
    ) -> FillViewController.Outcome? {
        final class Answer {
            var given: FillViewController.Outcome??
        }
        let answer = Answer()
        Task {
            answer.given = .some(
                await FillViewController.withoutInterface(
                    filler: filler, wanted: wanted, record: record))
        }
        waitUntil("the extension answers") { answer.given != nil }
        return answer.given ?? nil
    }

    /// A client as the extension makes one, for a page at `address` if there is one.
    private func filler(for address: String? = "https://www.example.com/login") throws -> Filler {
        let filler = try XCTUnwrap(Filler(socket: socket.path, peers: nil))
        if let address {
            filler.addTarget(address, isURL: true)
        }
        return filler
    }

    /// Puts up the extension's view as the system would, in a window that is never on
    /// screen, and starts it.
    @discardableResult
    private func show(
        _ filler: Filler, wanted: FillViewController.Wanted = .password, record: String? = nil,
        subject: String? = "www.example.com"
    ) -> FillViewController {
        let fill = FillViewController(
            filler: filler, wanted: wanted, record: record, subject: subject
        ) { [unowned self] outcome in
            outcomes.append(outcome)
        }
        let window = NSWindow(contentViewController: fill)
        window.isReleasedWhenClosed = false
        self.window?.close()
        self.window = window
        shown = fill
        fill.start()
        return fill
    }

    private func find<View: NSView>(_ name: String, as type: View.Type = View.self) -> View? {
        func search(_ view: NSView) -> View? {
            if view.isHidden { return nil }
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return shown.flatMap { search($0.view) }
    }

    private func text(_ name: String) -> String? {
        find(name, as: NSTextField.self)?.stringValue
    }

    private func settled(on screen: FillViewController.Screen, _ fill: FillViewController) {
        waitUntil("the extension shows \(screen)") { fill.screen == screen && !fill.isBusy }
    }

    private func type(_ text: String, into name: String) throws {
        let field = try XCTUnwrap(find(name, as: NSTextField.self))
        field.stringValue = text
        _ = field.sendAction(field.action, to: field.target)
    }

    private func click(_ name: String) throws {
        let button = try XCTUnwrap(find(name, as: NSButton.self))
        XCTAssertTrue(button.isEnabled, name)
        button.performClick(nil)
    }

    private func isCode(_ text: String?) -> Bool {
        text?.count == 6 && text?.allSatisfy(\.isNumber) == true
    }

    func testALoginForThePageIsChosenFromAListAndTheRestCanBeLookedFor() throws {
        try open()
        serve()
        let fill = show(try filler())
        settled(on: .list, fill)
        // The login for the site, by domain. The one for its admin pages is for those
        // only, and the one in the trash for nowhere.
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        XCTAssertEqual(fill.selected?.username, "me@example.com")
        XCTAssertEqual(text("fill.message"), "Logins for www.example.com")
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Fill")
        XCTAssertNil(find("fill.password"))
        XCTAssertNil(find("fill.empty"))
        if let window { render(window, as: "autofill-list") }

        // Looked for, a login is found anywhere in the vault.
        try type("guard", into: "fill.search")
        waitUntil("the search is answered") { fill.rows.map(\.name) == ["Guarded"] }
        XCTAssertEqual(fill.selected?.asksAgain, true)
        try type("no such thing", into: "fill.search")
        waitUntil("nothing is found") { fill.rows.isEmpty && !fill.isBusy }
        XCTAssertEqual(text("fill.empty"), "Nothing in your vault matches.")
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.isEnabled, false)
        try type("", into: "fill.search")
        waitUntil("the logins for the page are back") { fill.rows.map(\.name) == ["Example"] }

        // Chosen, it is handed over.
        try click("fill.primary")
        waitUntil("the login is given") { !self.outcomes.isEmpty }
        XCTAssertEqual(
            outcomes, [.password(username: "me@example.com", password: "example-password")])

        // A page there is no login for says so, and the vault can still be searched.
        let elsewhere = show(try filler(for: "https://example.net"), subject: "example.net")
        settled(on: .list, elsewhere)
        XCTAssertTrue(elsewhere.rows.isEmpty)
        XCTAssertEqual(
            text("fill.empty"),
            "No login in your vault is for this. Search to look through all of them.")
        if let window { render(window, as: "autofill-empty") }
        try click("fill.cancel")
        XCTAssertEqual(outcomes.last, .cancelled)
    }

    func testWhatIsTypedIntoTheSearchStaysWhileTheListFollowsIt() throws {
        try open()
        serve()
        let fill = show(try filler())
        settled(on: .list, fill)
        let field = try XCTUnwrap(find("fill.search", as: NSSearchField.self))
        let window = try XCTUnwrap(self.window)

        // Typed as someone types: into the editor a field is typed through, a key at a
        // time, with the list coming back in between. A search that came back used to
        // select everything in the field, and the next key then replaced it.
        func press(_ key: String) throws {
            if field.currentEditor() == nil {
                XCTAssertTrue(window.makeFirstResponder(field))
            }
            let editor = try XCTUnwrap(field.currentEditor() as? NSTextView)
            editor.insertText(key, replacementRange: NSRange(location: NSNotFound, length: 0))
            // A search field sends its search as it is typed into. In a window that is
            // not on screen it is sent for it.
            _ = field.sendAction(field.action, to: field.target)
        }
        // Long enough for the app to have answered and the list to have been shown again.
        func letTheListComeBack() {
            RunLoop.current.run(until: Date().addingTimeInterval(0.4))
        }
        try press("g")
        letTheListComeBack()
        XCTAssertEqual(field.stringValue, "g")
        try press("u")
        letTheListComeBack()
        XCTAssertEqual(field.stringValue, "gu")
        try press("a")
        XCTAssertEqual(field.stringValue, "gua")
        // And the list is the one for what was typed, not for the page any more.
        waitUntil("the login that has gua in it") { fill.rows.map(\.name) == ["Guarded"] }
        XCTAssertNotNil(field.currentEditor(), "and the cursor is still in the field")
    }

    func testTheCodeOfALoginThatWasFilledInIsOfferedByTheAppAfterwards() throws {
        try open()
        serve()
        XCTAssertNil(core.snapshot.code)
        let fill = show(try filler())
        settled(on: .list, fill)
        try click("fill.primary")
        waitUntil("the login is given") { !self.outcomes.isEmpty }
        XCTAssertEqual(
            outcomes, [.password(username: "me@example.com", password: "example-password")])
        // The system asked for the name and the password, and the login has a code as
        // well, which the site asks for on its next page as often as not. The extension
        // is gone by then, and has said what it filled the login in for: it is the app
        // that offers the code, where the user can have it typed or copy it.
        waitUntil("the app offers the code") { self.core.snapshot.code != nil }
        let offered = try XCTUnwrap(core.snapshot.code)
        XCTAssertEqual(offered.login, "Example")
        XCTAssertTrue(isCode(core.offeredCode(offer: offered.offer)?.code))

        // A login with no authenticator key has no code to offer, and leaves the offer
        // that stands as it is.
        let router = show(try filler(for: "http://192.168.1.1/login"), subject: "192.168.1.1")
        settled(on: .list, router)
        XCTAssertEqual(router.selected?.username, nil)
        try click("fill.primary")
        waitUntil("the login is given") { self.outcomes.count == 2 }
        XCTAssertEqual(outcomes.last, .password(username: "", password: "router-password"))
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        XCTAssertEqual(core.snapshot.code, offered)

        // Where the system then asks for the code by itself and is given it, there is no
        // more use for the offer, and it goes.
        let code = show(try filler(), wanted: .code)
        settled(on: .list, code)
        try click("fill.primary")
        waitUntil("the code is given") { self.outcomes.count == 3 }
        guard case .code(let given) = outcomes.last else {
            return XCTFail("no code was given")
        }
        XCTAssertTrue(isCode(given))
        waitUntil("the offer is over") { self.core.snapshot.code == nil }
    }

    func testALockedVaultIsUnlockedRightWhereTheLoginIsAskedFor() throws {
        try open()
        serve()
        core.lock()
        let fill = show(try filler())
        settled(on: .locked, fill)
        XCTAssertEqual(
            text("fill.message"),
            "Unlock the vault of \(core.snapshot.account?.email ?? "nobody").")
        XCTAssertNil(find("fill.list"))
        XCTAssertNil(find("fill.search"))
        // This vault is not set up to be unlocked with the device, so that is not offered.
        XCTAssertNil(find("fill.device"))
        if let window { render(window, as: "autofill-locked") }

        try type("not the password", into: "fill.password")
        waitUntil("the password is refused") { self.text("fill.problem") != nil && !fill.isBusy }
        XCTAssertEqual(fill.screen, .locked)
        XCTAssertEqual(text("fill.problem"), "That is not the master password.")
        XCTAssertEqual(core.snapshot.screen, .locked)

        // The right one opens the vault, for the app as well, and the logins are there.
        try type(password, into: "fill.password")
        settled(on: .list, fill)
        XCTAssertNil(find("fill.problem"))
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        waitUntil("the app's vault is open") { self.core.snapshot.screen == .unlocked }
    }

    func testAVaultThatOpensWithTheDeviceIsUnlockedByTheAppWhenTheSheetAsks() throws {
        try open()
        serve()
        // Set up as it is in Settings, with a device of the test's own, and with the part
        // of the app that answers the extension.
        let device = FakeDeviceUnlocker()
        var (secret, handle) = try device.enroll(for: [.fingerprint])
        core.enableDeviceUnlock(secret: secret, handle: handle, password: password)
        wait(for: core, toShow: "the device set up", timeout: 60) {
            $0.activity == .idle && $0.deviceUnlock
        }
        secret.resetBytes(in: 0..<secret.count)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        let unlocker = FillUnlocker(core: core, deviceUnlocker: device)
        core.lock()

        // The sheet asks for the device once without being told to, as the app's own lock
        // screen does. The owner calls it off: the vault stays locked, and the master
        // password is still asked for.
        device.nextFailure = .cancelled
        let fill = show(try filler())
        waitUntil("the device was asked") { device.reasons.count == 1 && !unlocker.isAsking }
        XCTAssertEqual(device.reasons, ["unlock your vault to fill in a login"])
        settled(on: .locked, fill)
        XCTAssertNotNil(find("fill.password"))
        XCTAssertEqual(
            find("fill.device", as: NSButton.self)?.title, "Use Touch ID or Apple Watch")
        if let window { render(window, as: "autofill-locked-device") }
        settle(1.5)
        XCTAssertEqual(device.reasons.count, 1, "it is not asked for again by itself")
        XCTAssertEqual(core.snapshot.screen, .locked)

        // Asked for with the button, the app has the device prove its owner is there and
        // opens the vault, and the sheet goes on without another word.
        try click("fill.device")
        settled(on: .list, fill)
        XCTAssertEqual(device.reasons.count, 2)
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        XCTAssertEqual(core.snapshot.screen, .unlocked)

        // A login that asks for the master password again is not opened by the device.
        try type("guard", into: "fill.search")
        waitUntil("the search is answered") { fill.rows.map(\.name) == ["Guarded"] }
        try click("fill.primary")
        settled(on: .asksAgain(FillLogins.guarded), fill)
        XCTAssertNil(find("fill.device"))
        XCTAssertEqual(device.reasons.count, 2)
    }

    func testTheSheetGoesOnByItselfWhenTheVaultIsUnlockedOrTheAppOpenedSomewhereElse() throws {
        try open()
        // Nothing listens: the app is not running, and the sheet says so.
        let fill = show(try filler())
        settled(on: .unreachable, fill)
        // The user opens the app themselves, and not with the sheet's button. It is
        // locked, and the sheet asks for the password, as the app's window would.
        core.lock()
        serve()
        settled(on: .locked, fill)
        XCTAssertNotNil(find("fill.password"))
        // They unlock it there, in the app. The sheet does not go on asking.
        core.unlock(password: password)
        settled(on: .list, fill)
        XCTAssertNil(find("fill.password"))
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        XCTAssertTrue(outcomes.isEmpty)
    }

    func testTheAppIsToldToStartWithoutAWindowByWordThatIsGoodForOneStart() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("nwq-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }

        // No word was left: the app starts as it does when the user opens it.
        XCTAssertFalse(FillPlace.takeQuietStart(in: directory))
        // The extension leaves word and starts the app, which takes it, once.
        FillPlace.askForQuietStart(in: directory)
        XCTAssertTrue(FillPlace.takeQuietStart(in: directory))
        XCTAssertFalse(FillPlace.takeQuietStart(in: directory))
        // Word that was left long ago, for a start that never came, is not for this one,
        // and is cleared away.
        FillPlace.askForQuietStart(in: directory)
        XCTAssertFalse(
            FillPlace.takeQuietStart(in: directory, now: Date().addingTimeInterval(600)))
        XCTAssertFalse(FillPlace.takeQuietStart(in: directory))
        // A build with no place to leave word in leaves none.
        FillPlace.askForQuietStart(in: nil)
        XCTAssertFalse(FillPlace.takeQuietStart(in: nil))
    }

    func testALoginThatAsksForTheMasterPasswordAgainGivesNothingWithoutIt() throws {
        try open()
        serve()
        // Chosen from a suggestion, it cannot be given without the user.
        XCTAssertNil(quietly(try filler(for: nil), .password, record: FillLogins.guarded))

        // So the system asks again, with leave to show something.
        let fill = show(try filler(for: nil), record: FillLogins.guarded, subject: "example.org")
        settled(on: .asksAgain(FillLogins.guarded), fill)
        XCTAssertEqual(text("fill.message"), "This login asks for your master password again.")
        if let window { render(window, as: "autofill-asks-again") }
        try type("not the password", into: "fill.password")
        waitUntil("the password is refused") { self.text("fill.problem") != nil && !fill.isBusy }
        XCTAssertEqual(fill.screen, .asksAgain(FillLogins.guarded))
        XCTAssertEqual(text("fill.problem"), "That is not the master password.")
        XCTAssertTrue(outcomes.isEmpty)
        try type(password, into: "fill.password")
        waitUntil("the login is given") { !self.outcomes.isEmpty }
        XCTAssertEqual(
            outcomes, [.password(username: "guarded@example.org", password: "guarded-password")])
    }

    func testASuggestionThatWasChosenIsGivenWithoutAnythingBeingShown() throws {
        try open()
        serve()
        let filler = try filler(for: nil)
        XCTAssertEqual(
            quietly(filler, .password, record: FillLogins.example),
            .password(username: "me@example.com", password: "example-password"))
        // Its code is offered by the app, as when the login was chosen from the list.
        waitUntil("the app offers the code") { self.core.snapshot.code?.login == "Example" }

        // On a system that asks for the code by itself, that is what it is given, and
        // the app offers it no longer.
        guard case .code(let code) = quietly(filler, .code, record: FillLogins.example) else {
            return XCTFail("no code was given")
        }
        XCTAssertTrue(isCode(code))
        waitUntil("the offer is over") { self.core.snapshot.code == nil }
        // A login without an authenticator key has none, and one that is gone is gone.
        XCTAssertEqual(quietly(filler, .code, record: FillLogins.router), .notFound)
        XCTAssertEqual(quietly(filler, .password, record: "no such item"), .notFound)

        // A locked vault takes the user, and so does an app that is not there.
        core.lock()
        XCTAssertNil(quietly(filler, .password, record: FillLogins.example))
        let nobody = try XCTUnwrap(Filler(socket: socket.path + ".nobody", peers: nil))
        XCTAssertNil(quietly(nobody, .password, record: FillLogins.example))
    }

    func testWithTheAppNotRunningItIsOfferedToBeOpenedAndThenAnswers() throws {
        try open()
        // Nothing listens yet.
        let fill = show(try filler())
        var opened = 0
        fill.openApp = { [unowned self] in
            opened += 1
            // The app starts, and listens.
            serve()
        }
        settled(on: .unreachable, fill)
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Open NativeWarden")
        XCTAssertTrue(text("fill.message")?.contains("is not running") == true)
        if let window { render(window, as: "autofill-not-running") }

        try click("fill.primary")
        settled(on: .list, fill)
        XCTAssertEqual(opened, 1)
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
    }

    func testEachEndAsksWhetherTheOtherIsItsOwnBeforeAWordIsSaid() throws {
        try open()
        /// What a check was asked about, from whichever thread the core asked on.
        final class Seen: @unchecked Sendable {
            private let lock = NSLock()
            private var tokens: [Data] = []
            private var welcome = true
            var last: Data? { lock.withLock { tokens.last } }
            var isWelcoming: Bool {
                get { lock.withLock { welcome } }
                set { lock.withLock { welcome = newValue } }
            }
            func asked(_ token: Data) -> Bool {
                lock.withLock {
                    tokens.append(token)
                    return welcome
                }
            }
        }
        let (app, extensionSide) = (Seen(), Seen())
        XCTAssertTrue(
            core.serveFills(at: socket, allowing: FillPeerChecker { app.asked($0) }))

        // Both say yes, and the two talk. Each was asked about the other first, and was
        // told what the system knows the other process by: here, this very process.
        let known = try XCTUnwrap(
            Filler(socket: socket.path, peers: FillPeerChecker { extensionSide.asked($0) }))
        known.addTarget("https://www.example.com/login", isURL: true)
        let fill = show(known)
        settled(on: .list, fill)
        XCTAssertEqual(fill.rows.map(\.name), ["Example"])
        for token in [app.last, extensionSide.last] {
            let token = try XCTUnwrap(token)
            XCTAssertEqual(token.count, 32)
            // The system takes the token for what it is, and says whose code runs there.
            var code: SecCode?
            let attributes = [kSecGuestAttributeAudit: token] as CFDictionary
            XCTAssertEqual(SecCodeCopyGuestWithAttributes(nil, attributes, [], &code), errSecSuccess)
            var onDisk: SecStaticCode?
            XCTAssertEqual(SecCodeCopyStaticCode(try XCTUnwrap(code), [], &onDisk), errSecSuccess)
            var path: CFURL?
            XCTAssertEqual(SecCodeCopyPath(try XCTUnwrap(onDisk), [], &path), errSecSuccess)
            XCTAssertEqual(
                (path as URL?)?.resolvingSymlinksInPath().path,
                Bundle.main.bundleURL.resolvingSymlinksInPath().path)
            // A copy that is built for the tests is signed by no team, and is nobody's own.
            XCTAssertFalse(
                FillPeer.isSigned(auditToken: token, byTeam: "ABCDE12345", as: "app.nativewarden"))
            // Nor is this process the other half of itself, whoever signed it: it goes by
            // its own name, and the other half by another.
            XCTAssertFalse(FillPeer.isOwn(auditToken: token))
            // The name is something the system does tell of this process, team or none:
            // it is taken for what it was signed as, and not for the other half.
            let name = try XCTUnwrap(FillPeer.own.identifier)
            XCTAssertEqual(name, Bundle.main.bundleIdentifier)
            XCTAssertTrue(FillPeer.meets("identifier \"\(name)\"", auditToken: token))
            XCTAssertFalse(
                FillPeer.meets(
                    "identifier \"\(FillPeer.counterpart(of: name))\"", auditToken: token))
        }

        // The extension does not know what answers. It says so, offers to open the app,
        // which takes the place of whatever is there, and has sent nothing: the password
        // that would be typed into it goes nowhere.
        extensionSide.isWelcoming = false
        let wary = try XCTUnwrap(
            Filler(socket: socket.path, peers: FillPeerChecker { extensionSide.asked($0) }))
        let refused = show(wary)
        settled(on: .untrusted, refused)
        XCTAssertEqual(find("fill.primary", as: NSButton.self)?.title, "Open NativeWarden")
        XCTAssertTrue(text("fill.message")?.contains("nothing was sent") == true)
        XCTAssertNil(find("fill.password"))
        if let window { render(window, as: "autofill-untrusted") }
        // The app comes, and is what it should be.
        var opened = 0
        refused.openApp = {
            opened += 1
            extensionSide.isWelcoming = true
        }
        try click("fill.primary")
        settled(on: .list, refused)
        XCTAssertEqual(opened, 1)

        // The app does not know what asks, and answers it nothing: to that process it is
        // as if the app were not running.
        app.isWelcoming = false
        let stranger = try XCTUnwrap(Filler(socket: socket.path, peers: nil))
        settled(on: .unreachable, show(stranger))
    }

    func testWhatMakesAProcessTheOtherHalfIsItsTeamAndItsName() {
        XCTAssertEqual(
            FillPeer.requirement(forTeam: "ABCDE12345", identifier: "app.nativewarden.autofill"),
            "anchor apple generic and identifier \"app.nativewarden.autofill\""
                + " and certificate leaf[subject.OU] = \"ABCDE12345\"")
        // Each half takes the other by its name: the extension's is the app's with a word
        // after it. The same team's other programs go by other names, and are not let in.
        XCTAssertEqual(FillPeer.counterpart(of: "app.nativewarden"), "app.nativewarden.autofill")
        XCTAssertEqual(FillPeer.counterpart(of: "app.nativewarden.autofill"), "app.nativewarden")
        XCTAssertEqual(FillPeer.counterpart(of: "org.example.fork"), "org.example.fork.autofill")
        // What is not a team's name, or a program's, is never written into a requirement.
        for notAName in ["", "ABC\" or anchor apple", "ABC DE", "ÄBCDE12345", "A/B"] {
            XCTAssertNil(
                FillPeer.requirement(forTeam: notAName, identifier: "app.nativewarden"), notAName)
            XCTAssertNil(
                FillPeer.requirement(forTeam: "ABCDE12345", identifier: notAName), notAName)
            XCTAssertFalse(
                FillPeer.isSigned(
                    auditToken: Data(count: 32), byTeam: notAName, as: "app.nativewarden"))
        }
        // Nor is something that is no process's token anybody's code.
        for token in [Data(), Data(count: 32)] {
            XCTAssertFalse(
                FillPeer.isSigned(auditToken: token, byTeam: "ABCDE12345", as: "app.nativewarden"))
            XCTAssertFalse(FillPeer.meets("identifier \"app.nativewarden\"", auditToken: token))
        }
        XCTAssertFalse(FillPeer.isOwn(auditToken: Data(count: 32)))
    }

    func testTheSystemIsToldWhereEachLoginBelongsWhileTheVaultIsOpen() throws {
        try open()
        let system = FakeAutoFill()
        let suggestions = FillSuggestions(core: core, system: system)
        waitUntil("the system is told") { !system.written.isEmpty }
        XCTAssertEqual(
            system.written.last,
            [
                FillIdentity(
                    id: FillLogins.example, service: "www.example.com", serviceIsURL: false,
                    username: "me@example.com", hasCode: true),
                FillIdentity(
                    id: "f1110000-0000-4000-8000-000000000002", service: "admin.example.com",
                    serviceIsURL: false, username: "admin", hasCode: false),
                FillIdentity(
                    id: FillLogins.guarded, service: "example.org", serviceIsURL: false,
                    username: "guarded@example.org", hasCode: false),
            ])

        // Locked, the suggestions stay as they are, and unlocked again they are the same,
        // which is not written twice.
        core.lock()
        settle(0.2)
        core.unlock(password: password)
        waitUntil("the vault is open") { self.core.snapshot.screen == .unlocked }
        settle(0.2)
        XCTAssertEqual(system.written.count, 1)
        XCTAssertEqual(system.removals, 0)
        // Unless the system may have lost them meanwhile, as it has when the app was
        // turned off there and on again.
        suggestions.update(forgettingWhatWasWritten: true)
        waitUntil("the system is told again") { system.written.count == 2 }

        // With nobody logged in there is nothing to suggest.
        core.meaning { $0.logOut() }
        waitUntil("the suggestions are gone") { system.removals == 1 }
        XCTAssertEqual(system.written.count, 2)
    }

    func testNothingIsToldToASystemThatTheAppIsNotTurnedOnIn() throws {
        try open()
        let off = FakeAutoFill()
        off.enabled = false
        let suggestions = FillSuggestions(core: core, system: off)
        settle(0.3)
        XCTAssertTrue(off.written.isEmpty)
        // Turned on, it is told the next time it is asked.
        off.enabled = true
        suggestions.update()
        waitUntil("the system is told") { off.written.count == 1 }

        // A copy of the app that cannot provide logins tells nobody anything.
        let unavailable = FakeAutoFill()
        unavailable.isAvailable = false
        _ = FillSuggestions(core: core, system: unavailable)
        settle(0.3)
        XCTAssertTrue(unavailable.written.isEmpty)
    }

    func testSettingsSayHowAutoFillStandsAndShowTheWayToTurnItOn() throws {
        try open()
        let stage = Stage(core: core)
        defer { stage.close() }
        func settings(with system: FakeAutoFill) -> SettingsWindowController {
            SettingsWindowController(
                core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard,
                loginItem: FakeLoginItem(), autoFill: system, typing: FakeTyping())
        }
        func find<View: NSView>(_ name: String, in window: NSWindow?, as type: View.Type) -> View? {
            func search(_ view: NSView) -> View? {
                if view.isHidden { return nil }
                if view.identifier?.rawValue == name, let match = view as? View { return match }
                return view.subviews.lazy.compactMap(search).first
            }
            return window?.contentView.flatMap(search)
        }
        func status(_ controller: SettingsWindowController) -> String? {
            find("settings.autoFill.status", in: controller.window, as: NSTextField.self)?.stringValue
        }

        // Turned off in the system's settings: said, with the way there.
        let off = FakeAutoFill()
        off.enabled = false
        let first = settings(with: off)
        defer { first.window?.close() }
        waitUntil("the settings say it is off") { status(first) == "Off" }
        let open = try XCTUnwrap(find("settings.autoFill.open", in: first.window, as: NSButton.self))
        XCTAssertEqual(open.title, "Turn On…")
        open.performClick(nil)
        XCTAssertEqual(off.settingsShown, 1)
        // Turned on there meanwhile, which is seen when the user comes back.
        off.enabled = true
        first.refreshAutoFill()
        waitUntil("the settings say it is on") { status(first) == "On" }
        XCTAssertEqual(open.title, "AutoFill Settings…")
        if let window = first.window { render(window, as: "settings-autofill") }

        // A copy of the app that was not built for it says that, and offers nothing.
        let none = FakeAutoFill()
        none.isAvailable = false
        let second = settings(with: none)
        defer { second.window?.close() }
        XCTAssertEqual(status(second), "Not in This Copy")
        XCTAssertNil(find("settings.autoFill.open", in: second.window, as: NSButton.self))
        XCTAssertTrue(
            find("settings.autoFill.note", in: second.window, as: NSTextField.self)?
                .stringValue.contains("built without AutoFill") == true)

        // One that could not start listening for its extension says that, whatever the
        // system's settings say: nothing would be filled in.
        let deaf = FakeAutoFill()
        deaf.isListening = false
        let third = settings(with: deaf)
        defer { third.window?.close() }
        XCTAssertEqual(status(third), "Not Working")
        XCTAssertTrue(
            find("settings.autoFill.note", in: third.window, as: NSTextField.self)?
                .stringValue.contains("could not start listening") == true)
    }

    func testWhatAsksIsNamedByItsHost() {
        let page = ASCredentialServiceIdentifier(
            identifier: "https://login.example.com/start?x=1", type: .URL)
        XCTAssertEqual(CredentialProviderViewController.subject(of: page), "login.example.com")
        let app = ASCredentialServiceIdentifier(identifier: "example.org", type: .domain)
        XCTAssertEqual(CredentialProviderViewController.subject(of: app), "example.org")
        // This copy of the app, built for tests, was not signed to provide logins, and
        // has no place to meet an extension in.
        XCTAssertFalse(SystemAutoFill().isAvailable)
    }
}
