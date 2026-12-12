import AppKit
import XCTest

@testable import NativeWarden

/// Offline tests for the login screen, system AutoFill opt-out, SF Symbols availability,
/// and verification code formatting.
@MainActor
final class ScreenTests: XCTestCase {
    private var stage: Stage!

    override func setUp() async throws {
        stage = Stage(core: try makeCore(in: self))
    }

    override func tearDown() async throws {
        stage.close()
        stage = nil
    }

    func testWithNobodyLoggedInTheAppAsksForAServerAnEmailAndAPassword() {
        XCTAssertEqual(stage.text("login.server"), Core.defaultServer)
        XCTAssertEqual(stage.text("login.email"), "")
        XCTAssertNotNil(stage.find("login.password", as: NSSecureTextField.self))
        XCTAssertEqual(stage.find("login.submit", as: NSButton.self)?.title, "Log In")

        // Two-step verification controls, errors, and warnings start hidden.
        XCTAssertNil(stage.find("login.code"))
        XCTAssertNil(stage.find("login.cancel"))
        XCTAssertNil(stage.find("login.problem"))
        XCTAssertNil(stage.find("login.serverWarning"))
        // The toolbar only appears once the vault is unlocked.
        XCTAssertNil(stage.window.toolbar)
        stage.render(as: "login")
    }

    func testAServerThatWouldTakeTheLoginUnencryptedIsWarnedAboutAndTakesSayingSo() throws {
        // 192.0.2.0/24 is reserved for documentation (RFC 5737), so nothing is contacted.
        stage.type("http://192.0.2.10", into: "login.server")
        XCTAssertNotNil(stage.find("login.serverWarning"))
        let box = try XCTUnwrap(stage.find("login.allowUnencrypted", as: NSButton.self))
        XCTAssertEqual(box.state, .off)
        stage.render(as: "login-plain-http")

        // Without checking the confirmation box, the core rejects plain HTTP immediately.
        stage.type("nobody@example.com", into: "login.email")
        stage.type("not a real password", into: "login.password")
        stage.click("login.submit")
        wait(for: stage.core, toShow: "plain HTTP rejection") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        XCTAssertEqual(stage.core.snapshot.problem?.kind, .invalidInput)
        XCTAssertTrue(
            stage.core.snapshot.problem?.detail?.contains("plain HTTP") == true,
            stage.core.snapshot.problem?.detail ?? "")
        XCTAssertEqual(stage.core.snapshot.screen, .loggedOut)

        // Checking the box updates the core's state and stays in sync with the snapshot.
        stage.click("login.allowUnencrypted")
        XCTAssertTrue(stage.core.snapshot.login.allowsUnencrypted)
        XCTAssertEqual(box.state, .on)

        // HTTPS and local loopback HTTP do not need a warning or confirmation checkbox.
        stage.type("https://vault.example.com", into: "login.server")
        XCTAssertNil(stage.find("login.serverWarning"))
        XCTAssertNil(stage.find("login.allowUnencrypted"))
        stage.type("http://localhost:8080", into: "login.server")
        XCTAssertNil(stage.find("login.serverWarning"))
        // Changing to a different plain HTTP server resets confirmation in the core.
        stage.type("http://192.0.2.11", into: "login.server")
        XCTAssertEqual(stage.find("login.allowUnencrypted", as: NSButton.self)?.state, .off)
        XCTAssertFalse(stage.core.snapshot.login.allowsUnencrypted)
    }

    func testALoginThatFailsSaysWhyAndLeavesTheFormAsItWas() {
        // Port 9 (discard) has nothing listening on loopback.
        stage.type("http://127.0.0.1:9", into: "login.server")
        stage.type("nobody@example.com", into: "login.email")
        stage.type("not a real password", into: "login.password")
        stage.click("login.submit")

        // Submit stays disabled while login is in progress to prevent duplicate requests.
        XCTAssertEqual(stage.find("login.submit", as: NSButton.self)?.isEnabled, false)

        wait(for: stage.core, toShow: "unreachable server error") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        // The headline comes from the client; the detail text below it comes from the core.
        XCTAssertEqual(stage.text("login.problem"), "Could not reach the server.")
        let detail = stage.text("login.problemDetail") ?? ""
        XCTAssertTrue(detail.contains("could not reach the server"), detail)
        XCTAssertEqual(stage.find("login.submit", as: NSButton.self)?.isEnabled, true)
        XCTAssertEqual(stage.text("login.email"), "nobody@example.com")
        XCTAssertEqual(stage.text("login.password"), "not a real password")
        stage.render(as: "login-problem")
    }

    func testAnEmptyFormIsAnsweredByTheCoreNotByTheShell() {
        // The client does not validate inputs locally; it submits and displays the core's error.
        stage.type("", into: "login.email")
        stage.click("login.submit")
        wait(for: stage.core, toShow: "validation error for empty form") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        XCTAssertEqual(stage.core.snapshot.problem?.kind, .invalidInput)
        XCTAssertEqual(stage.text("login.problem"), "Please check the information you entered.")
        XCTAssertEqual(stage.text("login.problemDetail"), stage.core.snapshot.problem?.detail)
        stage.render(as: "login-empty")
    }

    func testTheSystemsAutoFillIsKeptOutOfTheAppsOwnFields() throws {
        // NativeWarden provides credentials to other apps; macOS AutoFill should never offer
        // to fill NativeWarden's own fields. AppKit checks these defaults in memory, so they
        // are registered as false at startup without being persisted to user preferences.
        XCTAssertFalse(OwnFields.switches.isEmpty)
        for name in OwnFields.switches {
            XCTAssertEqual(UserDefaults.standard.object(forKey: name) as? Bool, false, name)
        }
        let written =
            Bundle.main.bundleIdentifier.flatMap {
                UserDefaults.standard.persistentDomain(forName: $0)
            } ?? [:]
        for name in OwnFields.switches {
            XCTAssertNil(written[name], "\(name) should not be persisted in preferences")
        }

        // Login form fields also omit `contentType` so macOS AutoFill ignores them.
        XCTAssertNil(stage.find("login.email", as: NSTextField.self)?.contentType)
        let password = try XCTUnwrap(stage.find("login.password", as: NSSecureTextField.self))
        XCTAssertNil(password.contentType)
    }

    func testEverySymbolTheAppDrawsWithExistsOnTheOldestSystemItRunsOn() throws {
        for symbol in Symbol.allCases {
            XCTAssertNotNil(symbol.image(""), "\(symbol.rawValue) is not a valid SF Symbol")
        }

        // Check Apple's SF Symbols availability plist to verify every symbol exists on our
        // minimum supported macOS version, not just on the Mac running the tests.
        let list = URL(
            fileURLWithPath:
                "/System/Library/CoreServices/CoreGlyphs.bundle/Contents/Resources/name_availability.plist"
        )
        guard let data = try? Data(contentsOf: list),
            let contents = try PropertyListSerialization.propertyList(from: data, format: nil)
                as? [String: Any],
            let releases = contents["symbols"] as? [String: String],
            let systems = contents["year_to_release"] as? [String: [String: String]]
        else {
            throw XCTSkip("CoreGlyphs availability plist is not available on this macOS version")
        }
        let oldest = try XCTUnwrap(
            Bundle.main.object(forInfoDictionaryKey: "LSMinimumSystemVersion") as? String)
        for symbol in Symbol.allCases {
            let release = try XCTUnwrap(releases[symbol.rawValue], symbol.rawValue)
            let arrived = try XCTUnwrap(systems[release]?["macOS"], release)
            XCTAssertNotEqual(
                arrived.compare(oldest, options: .numeric), .orderedDescending,
                "\(symbol.rawValue) requires macOS \(arrived), newer than deployment target \(oldest)")
        }
    }

    func testAVerificationCodeIsShownInTwoGroups() {
        // Verification code grouping is determined by the core.
        XCTAssertEqual(Core.grouped("123456"), "123 456")
        XCTAssertEqual(Core.grouped("12345678"), "1234 5678")
        XCTAssertEqual(Core.grouped("12345"), "12345")
        XCTAssertEqual(Core.grouped(""), "")
    }
}
