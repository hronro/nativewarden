import AppKit
import XCTest

@testable import NativeWarden

/// The screens, driven through their own controls, with no server to talk to.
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

        // Nothing of the second step, and nothing wrong yet.
        XCTAssertNil(stage.find("login.code"))
        XCTAssertNil(stage.find("login.cancel"))
        XCTAssertNil(stage.find("login.problem"))
        XCTAssertNil(stage.find("login.serverWarning"))
        // The toolbar belongs to an open vault.
        XCTAssertNil(stage.window.toolbar)
        stage.render(as: "login")
    }

    func testAServerThatWouldTakeTheLoginUnencryptedIsWarnedAboutAndTakesSayingSo() throws {
        // 192.0.2.0/24 is set aside for examples: nothing is there, and nothing is asked.
        stage.type("http://192.0.2.10", into: "login.server")
        XCTAssertNotNil(stage.find("login.serverWarning"))
        let box = try XCTUnwrap(stage.find("login.allowUnencrypted", as: NSButton.self))
        XCTAssertEqual(box.state, .off)
        stage.render(as: "login-plain-http")

        // Without the box ticked the core refuses, at once and before anything is sent.
        stage.type("nobody@example.com", into: "login.email")
        stage.type("not a real password", into: "login.password")
        stage.click("login.submit")
        wait(for: stage.core, toShow: "that plain HTTP takes saying so") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        XCTAssertEqual(stage.core.snapshot.problem?.kind, .invalidInput)
        XCTAssertTrue(
            stage.core.snapshot.problem?.message.contains("plain HTTP") == true,
            stage.core.snapshot.problem?.message ?? "")
        XCTAssertEqual(stage.core.snapshot.screen, .loggedOut)

        // The same address over TLS is fine, and so is plain HTTP to this Mac: no warning,
        // and no box to tick.
        box.state = .on
        stage.type("https://vault.example.com", into: "login.server")
        XCTAssertNil(stage.find("login.serverWarning"))
        XCTAssertNil(stage.find("login.allowUnencrypted"))
        stage.type("http://localhost:8080", into: "login.server")
        XCTAssertNil(stage.find("login.serverWarning"))
        // A yes to one address is not a yes to the next.
        stage.type("http://192.0.2.11", into: "login.server")
        XCTAssertEqual(stage.find("login.allowUnencrypted", as: NSButton.self)?.state, .off)
    }

    func testALoginThatFailsSaysWhyAndLeavesTheFormAsItWas() {
        // Nothing listens on that port.
        stage.type("http://127.0.0.1:9", into: "login.server")
        stage.type("nobody@example.com", into: "login.email")
        stage.type("not a real password", into: "login.password")
        stage.click("login.submit")

        // While it is under way the form cannot be sent a second time.
        XCTAssertEqual(stage.find("login.submit", as: NSButton.self)?.isEnabled, false)

        wait(for: stage.core, toShow: "that the server cannot be reached") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        // The sentence is the shell's; the particulars beneath it are the core's.
        XCTAssertEqual(stage.text("login.problem"), "The server could not be reached.")
        let detail = stage.text("login.problemDetail") ?? ""
        XCTAssertTrue(detail.contains("could not reach the server"), detail)
        XCTAssertEqual(stage.find("login.submit", as: NSButton.self)?.isEnabled, true)
        XCTAssertEqual(stage.text("login.email"), "nobody@example.com")
        XCTAssertEqual(stage.text("login.password"), "not a real password")
        stage.render(as: "login-problem")
    }

    func testAnEmptyFormIsAnsweredByTheCoreNotByTheShell() {
        // The shell does not judge what was typed. It asks, and shows what the core says.
        stage.type("", into: "login.email")
        stage.click("login.submit")
        wait(for: stage.core, toShow: "what is wrong with an empty form") { snapshot in
            snapshot.activity == .idle && snapshot.problem != nil
        }
        XCTAssertEqual(stage.core.snapshot.problem?.kind, .invalidInput)
        XCTAssertEqual(stage.text("login.problem"), "Something that was entered is not right.")
        XCTAssertEqual(stage.text("login.problemDetail"), stage.core.snapshot.problem?.message)
        stage.render(as: "login-empty")
    }

    func testTheMethodsOfferedForATwoStepLoginAreTheOnesThatCanBeUsed() {
        XCTAssertEqual(
            SecondStep.providers(toOfferFrom: [.authenticator, .email, .webAuthn, .duo]),
            [.authenticator, .email])
        XCTAssertEqual(SecondStep.providers(toOfferFrom: [.yubiKey]), [.yubiKey])
        // An account with none that can be used: they are listed all the same, so that the
        // user sees why the login goes no further.
        XCTAssertEqual(
            SecondStep.providers(toOfferFrom: [.webAuthn, .duo]), [.webAuthn, .duo])
    }

    func testTheSecondStepOfALoginFitsTheMethodChosen() {
        let both: [TwoFactorProvider] = [.authenticator, .email]

        let byApp = SecondStep(challenge: .twoFactor(both), offered: both, chosen: .authenticator)
        XCTAssertTrue(byApp.offersChoice)
        XCTAssertFalse(byApp.offersEmail, "an authenticator app needs nothing sent")
        XCTAssertTrue(byApp.takesCode)

        let byEmail = SecondStep(challenge: .twoFactor(both), offered: both, chosen: .email)
        XCTAssertTrue(byEmail.offersEmail)
        XCTAssertTrue(byEmail.takesCode)
        XCTAssertNotEqual(byEmail.instructions, byApp.instructions)

        // One method leaves nothing to choose.
        let only = SecondStep(
            challenge: .twoFactor([.authenticator]), offered: [.authenticator],
            chosen: .authenticator)
        XCTAssertFalse(only.offersChoice)

        // A method the core cannot use takes no code, and says so.
        let passkey = SecondStep(
            challenge: .twoFactor([.webAuthn]), offered: [.webAuthn], chosen: .webAuthn)
        XCTAssertFalse(passkey.takesCode)
        XCTAssertEqual(passkey.instructions, "This method is not supported yet.")

        // Verifying a new device has no methods: the server has already sent the code.
        let device = SecondStep(challenge: .deviceVerification, offered: [], chosen: nil)
        XCTAssertFalse(device.offersChoice)
        XCTAssertFalse(device.offersEmail)
        XCTAssertTrue(device.takesCode)
        XCTAssertFalse(device.instructions.isEmpty)
    }

    func testEverySymbolTheAppDrawsWithExistsOnTheOldestSystemItRunsOn() throws {
        for symbol in Symbol.allCases {
            XCTAssertNotNil(symbol.image(""), "\(symbol.rawValue) is not a system symbol")
        }

        // That says only that this Mac has them. The system also keeps a list of the version
        // each symbol arrived with, which is the nearest thing to trying the app on an old one.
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
            throw XCTSkip("this system does not say when its symbols arrived")
        }
        let oldest = try XCTUnwrap(
            Bundle.main.object(forInfoDictionaryKey: "LSMinimumSystemVersion") as? String)
        for symbol in Symbol.allCases {
            let release = try XCTUnwrap(releases[symbol.rawValue], symbol.rawValue)
            let arrived = try XCTUnwrap(systems[release]?["macOS"], release)
            XCTAssertNotEqual(
                arrived.compare(oldest, options: .numeric), .orderedDescending,
                "\(symbol.rawValue) arrived with macOS \(arrived), and the app runs on \(oldest)")
        }
    }

    func testOnlyWebAddressesAreOfferedToTheBrowser() {
        let address = ItemDetailViewController.webAddress
        XCTAssertEqual(address("https://github.com/login")?.host, "github.com")
        XCTAssertEqual(address(" http://example.com ")?.scheme, "http")
        // An item's address is data from the vault, and may name anything.
        XCTAssertNil(address("file:///etc/passwd"))
        XCTAssertNil(address("javascript:alert(1)"))
        XCTAssertNil(address("ssh://example.com"))
        XCTAssertNil(address("androidapp://com.example"))
        XCTAssertNil(address("example.com"))
        XCTAssertNil(address(""))
    }

    func testAVerificationCodeIsShownInTwoGroups() {
        XCTAssertEqual(ItemDetailViewController.grouped("123456"), "123 456")
        XCTAssertEqual(ItemDetailViewController.grouped("12345678"), "1234 5678")
        XCTAssertEqual(ItemDetailViewController.grouped("12345"), "12345")
        XCTAssertEqual(ItemDetailViewController.grouped(""), "")
    }
}
