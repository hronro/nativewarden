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
        XCTAssertEqual(stage.window.toolbar?.isVisible, false)
        stage.render(as: "login")
    }

    func testAServerThatWouldTakeTheLoginUnencryptedIsWarnedAbout() {
        stage.type("http://vault.example.com", into: "login.server")
        XCTAssertNotNil(stage.find("login.serverWarning"))
        stage.render(as: "login-plain-http")

        // The same address over TLS is fine, and so is plain HTTP to this Mac.
        stage.type("https://vault.example.com", into: "login.server")
        XCTAssertNil(stage.find("login.serverWarning"))
        stage.type("http://localhost:8080", into: "login.server")
        XCTAssertNil(stage.find("login.serverWarning"))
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

    func testOnlyWebAddressesAreOfferedToTheBrowser() {
        let address = ItemDetailViewController.webAddress
        XCTAssertEqual(address("https://github.com/login")?.host(), "github.com")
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
