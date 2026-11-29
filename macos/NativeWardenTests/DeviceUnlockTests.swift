import AppKit
import CryptoKit
import CryptoTokenKit
import LocalAuthentication
import XCTest

@testable import NativeWarden

/// Unlocking with the device, which on a Mac is Touch ID. A test has no finger, so something
/// stands in for the sensor; what is real here is everything around it: setting it up, what
/// the core keeps, the unlock screen, and what happens when it goes wrong.
@MainActor
final class DeviceUnlockTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }
    private var device: FakeDeviceUnlocker { stage.device }
    private var settings: SettingsWindowController!
    private var password = ""

    private func open() throws {
        password = try Vector(named: Vector.classic).password
        stage = Stage(core: try makeUnlockedCore(in: self))
        settings = SettingsWindowController(core: core, deviceUnlocker: stage.device)
    }

    override func tearDown() async throws {
        settings?.window?.close()
        settings = nil
        stage?.close()
        stage = nil
    }

    /// Whether the tests are running on a virtual Mac, as they do for GitHub.
    private static var isVirtualMachine: Bool {
        var present: Int32 = 0
        var size = MemoryLayout<Int32>.size
        return sysctlbyname("kern.hv_vmm_present", &present, &size, nil, 0) == 0 && present == 1
    }

    /// A control of the settings window, which is a window of its own.
    private func setting<View: NSView>(_ name: String, as type: View.Type) -> View? {
        func search(_ view: NSView) -> View? {
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return settings.window?.contentView.flatMap(search)
    }

    private func lock() {
        core.lock()
        settle()
        XCTAssertEqual(core.snapshot.screen, .locked)
    }

    func testTouchIDIsTurnedOnWithTheVaultOpenAndThenUnlocksIt() throws {
        try open()
        XCTAssertFalse(core.snapshot.deviceUnlock)
        let box = try XCTUnwrap(setting("settings.deviceUnlock", as: NSButton.self))
        XCTAssertEqual(box.title, "Unlock with Touch ID")
        XCTAssertEqual(box.state, .off)
        XCTAssertTrue(box.isEnabled)
        let note = try XCTUnwrap(setting("settings.deviceUnlockNote", as: NSTextField.self))
        XCTAssertTrue(note.stringValue.contains("Secure Enclave"), note.stringValue)

        // Turning it on asks nothing of the user: the device makes a secret, and the core
        // keeps the vault's key under it, and what the device needs to make it again.
        box.performClick(nil)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertNil(core.snapshot.problem)
        XCTAssertEqual(device.enrolments, 1)
        XCTAssertEqual(core.deviceUnlockHandle, Data("handle 1".utf8))
        XCTAssertEqual(box.state, .on)
        XCTAssertTrue(device.reasons.isEmpty)
        if let window = settings.window {
            render(window, as: "settings-touch-id")
        }

        // The locked vault offers it next to the master password.
        lock()
        let button = try XCTUnwrap(stage.find("unlock.device", as: NSButton.self))
        XCTAssertEqual(button.title, "Touch ID")
        XCTAssertTrue(button.isEnabled)
        XCTAssertNotNil(stage.find("unlock.password"))
        stage.render(as: "unlock-touch-id")

        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the device") { $0.screen == .unlocked }
        XCTAssertNil(core.snapshot.problem)
        // What the system is told the fingerprint is for.
        XCTAssertEqual(device.reasons, ["unlock your vault"])
        settle()
        XCTAssertEqual(stage.namesListed().count, 5)

        // Turned off again, it is not offered, and what was kept is gone.
        box.performClick(nil)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        lock()
        XCTAssertNil(stage.find("unlock.device"))
        XCTAssertNotNil(stage.find("unlock.password"))
    }

    func testWhenTouchIDDoesNotWorkTheMasterPasswordStillDoes() throws {
        try open()
        try XCTUnwrap(setting("settings.deviceUnlock", as: NSButton.self)).performClick(nil)
        lock()

        // Called off: nothing is said, and the vault stays locked.
        device.nextFailure = .cancelled
        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertNil(stage.find("unlock.deviceProblem"))
        XCTAssertNil(stage.find("unlock.problem"))
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.isEnabled, true)

        // It could not be done: why is said, and it can be tried again.
        device.nextFailure = .failed("Touch ID could not be used.")
        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertEqual(stage.text("unlock.deviceProblem"), "Touch ID could not be used.")
        stage.render(as: "unlock-touch-id-failed")

        // The device produced a secret, and it is not the one the key was kept under: the
        // core opens nothing, and says what to do.
        device.givesAnotherSecret = true
        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertNil(stage.find("unlock.deviceProblem"), "the last complaint is not left standing")
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertTrue(stage.text("unlock.problemDetail")?.contains("no longer opens the vault") ?? false)
        XCTAssertTrue(core.snapshot.deviceUnlock, "a wrong secret costs nothing")

        // The master password opens it as ever.
        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "the vault opened by the password", timeout: 60) {
            $0.screen == .unlocked && $0.activity == .idle
        }
        // And the device does again, once it produces the right secret.
        device.givesAnotherSecret = false
        lock()
        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the device") { $0.screen == .unlocked }
    }

    func testTouchIDIsOnlyOfferedWhereItCanBeUsed() throws {
        try open()
        let box = try XCTUnwrap(setting("settings.deviceUnlock", as: NSButton.self))
        let note = try XCTUnwrap(setting("settings.deviceUnlockNote", as: NSTextField.self))

        // A Mac that cannot do it just now says why, and offers nothing to turn on.
        device.unavailability = "No Touch ID sensor is available on this Mac just now."
        core.set(.lockTimeout, to: 300)  // any change makes the window look again
        XCTAssertFalse(box.isEnabled)
        XCTAssertEqual(note.stringValue, "No Touch ID sensor is available on this Mac just now.")

        // Set up while it could, and then the sensor goes away: the locked vault does not
        // offer what would not work, and it can still be turned off.
        device.unavailability = nil
        core.set(.lockTimeout, to: 3_600)
        XCTAssertTrue(box.isEnabled)
        box.performClick(nil)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        device.unavailability = "No Touch ID sensor is available on this Mac just now."
        lock()
        XCTAssertNil(stage.find("unlock.device"))
        let screen = try XCTUnwrap(stage.controller.root.current as? UnlockViewController)
        XCTAssertFalse(screen.offersDevice)
        screen.useDevice()
        settle(0.1)
        XCTAssertTrue(device.reasons.isEmpty, "nothing is asked of a device that cannot answer")
        XCTAssertTrue(box.isEnabled, "it can be turned off")
        // With the vault locked it cannot be turned on, only off.
        box.performClick(nil)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        device.unavailability = nil
        core.set(.lockTimeout, to: 300)
        XCTAssertFalse(box.isEnabled)
        XCTAssertEqual(note.stringValue, "Unlock the vault to turn this on.")

        // Logging out takes what was kept along.
        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "the open vault", timeout: 60) {
            $0.screen == .unlocked && $0.activity == .idle
        }
        box.performClick(nil)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        core.logOut()
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
    }

    /// Turning it on can fail, at the device or in the core. Then it is not on, the box
    /// says so, and the reason is left where the user is looking.
    func testWhenTouchIDCannotBeTurnedOnTheReasonIsShown() throws {
        try open()
        let box = try XCTUnwrap(setting("settings.deviceUnlock", as: NSButton.self))
        let note = try XCTUnwrap(setting("settings.deviceUnlockNote", as: NSTextField.self))

        // The device made no key.
        device.nextEnrolmentFailure = .failed("Touch ID could not be set up.")
        box.performClick(nil)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(note.stringValue, "Touch ID could not be set up.")
        XCTAssertNil(core.deviceUnlockHandle)

        // The device made a secret the core will not build on: too short to be one.
        device.secretLength = 8
        box.performClick(nil)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .off)
        XCTAssertFalse(note.stringValue.isEmpty)
        XCTAssertFalse(note.stringValue.contains("Secure Enclave"), note.stringValue)
        XCTAssertNil(core.deviceUnlockHandle)

        // And then it works, and the note is the usual one again.
        device.secretLength = 32
        box.performClick(nil)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .on)
        XCTAssertTrue(note.stringValue.contains("Secure Enclave"), note.stringValue)
    }

    /// Coming back to the app with the vault locked asks for a fingerprint without a click,
    /// and does so once. The system's prompt takes the app's place in front, and gives it
    /// back when it goes away, so asking on every return would put the prompt back in front
    /// of whoever had just called it off.
    func testAFingerprintIsAskedForUnpromptedOnlyOnce() throws {
        try open()
        try XCTUnwrap(setting("settings.deviceUnlock", as: NSButton.self)).performClick(nil)
        lock()
        let screen = try XCTUnwrap(stage.controller.root.current as? UnlockViewController)
        XCTAssertTrue(screen.asksUnprompted)

        device.nextFailure = .cancelled
        screen.askUnprompted()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertFalse(screen.isAskingDevice)

        // Called off. However often the app comes to the front again, it stays called off.
        screen.askUnprompted()
        screen.askUnprompted()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1)

        // The button is the user saying so, and always asks.
        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the device") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 2)

        // Locked again, there is a new screen, which asks once again; and one that was
        // first asked by the button does not ask by itself afterwards either.
        lock()
        let next = try XCTUnwrap(stage.controller.root.current as? UnlockViewController)
        XCTAssertFalse(next === screen)
        XCTAssertTrue(next.asksUnprompted)
        device.nextFailure = .failed("Touch ID could not be used.")
        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 3)
        next.askUnprompted()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 3)
        XCTAssertEqual(core.snapshot.screen, .locked)
    }

    /// A prompt that was called off is not a failure, and nothing is said about it. Which
    /// of the system's layers reports it is not fixed, so each is recognised, on top or as
    /// the cause of what is on top.
    func testACalledOffPromptIsRecognisedHoweverItIsReported() {
        func error(_ domain: String, _ code: Int, causedBy cause: NSError? = nil) -> NSError {
            NSError(
                domain: domain, code: code,
                userInfo: cause.map { [NSUnderlyingErrorKey: $0] } ?? [:])
        }
        let userCancel = error(LAError.errorDomain, LAError.Code.userCancel.rawValue)
        XCTAssertTrue(TouchID.isCancellation(userCancel))
        XCTAssertTrue(TouchID.isCancellation(LAError(.userCancel)))
        XCTAssertTrue(TouchID.isCancellation(LAError(.systemCancel)))
        XCTAssertTrue(TouchID.isCancellation(LAError(.appCancel)))
        XCTAssertTrue(TouchID.isCancellation(LAError(.userFallback)))
        XCTAssertTrue(
            TouchID.isCancellation(
                error(TKError.errorDomain, TKError.Code.canceledByUser.rawValue)))
        XCTAssertTrue(
            TouchID.isCancellation(error(NSOSStatusErrorDomain, Int(errSecUserCanceled))))
        // Underneath something else, and underneath that.
        let wrapped = error(TKError.errorDomain, TKError.Code.authenticationNeeded.rawValue,
            causedBy: userCancel)
        XCTAssertTrue(TouchID.isCancellation(wrapped))
        XCTAssertTrue(TouchID.isCancellation(error("Something", 1, causedBy: wrapped)))

        // What went wrong is not a calling off.
        XCTAssertFalse(TouchID.isCancellation(LAError(.authenticationFailed)))
        XCTAssertFalse(TouchID.isCancellation(LAError(.biometryLockout)))
        XCTAssertFalse(TouchID.isCancellation(LAError(.biometryNotEnrolled)))
        XCTAssertFalse(
            TouchID.isCancellation(
                error(TKError.errorDomain, TKError.Code.authenticationFailed.rawValue)))
        XCTAssertFalse(TouchID.isCancellation(error(NSOSStatusErrorDomain, Int(errSecAuthFailed))))
        XCTAssertFalse(TouchID.isCancellation(CryptoKitError.authenticationFailure))
        // The same number in another domain means something else.
        XCTAssertFalse(TouchID.isCancellation(error("Something", LAError.Code.userCancel.rawValue)))
        // A chain is followed a few layers down and no further, so one that never ends does.
        var deep = userCancel
        for layer in 0..<20 {
            deep = error("Layer", layer, causedBy: deep)
        }
        XCTAssertFalse(TouchID.isCancellation(deep))
    }

    /// The real thing, as far as it goes without a finger: a key in this Mac's Secure
    /// Enclave that is like the one Touch ID guards in every way but that, agreeing on the
    /// same secret from both sides. Where there is no enclave, as on the machines that run
    /// these tests for GitHub, there is nothing to try.
    func testTheSecureEnclaveAgreesOnTheSameSecretEveryTime() throws {
        let touchID = TouchID()
        XCTAssertEqual(touchID.name, "Touch ID")
        // It says whether it can be used, without asking anyone anything.
        _ = touchID.unavailability
        guard SecureEnclave.isAvailable else {
            XCTAssertNotNil(touchID.unavailability)
            throw XCTSkip("this machine has no Secure Enclave")
        }

        let secret: Data
        let handle: Data
        do {
            (secret, handle) = try TouchID.enroll(requiringFingerprint: false)
        } catch where Self.isVirtualMachine {
            // A virtual Mac can say it has an enclave and then not make a key in it.
            throw XCTSkip("this virtual machine's Secure Enclave made no key: \(error)")
        }
        XCTAssertEqual(secret.count, 32)
        XCTAssertEqual(try TouchID.secret(for: handle, reason: "test"), secret)
        XCTAssertEqual(try TouchID.secret(for: handle, reason: "test"), secret)
        // The secret is in neither part of what is kept.
        XCTAssertNil(handle.range(of: secret))
        XCTAssertNil(handle.range(of: Data(secret.base64EncodedString().utf8)))

        // Another key, another secret.
        let (other, otherHandle) = try TouchID.enroll(requiringFingerprint: false)
        XCTAssertNotEqual(other, secret)
        XCTAssertEqual(try TouchID.secret(for: otherHandle, reason: "test"), other)

        // What is not a handle is refused, and so is one whose key was meddled with.
        XCTAssertThrowsError(try TouchID.secret(for: Data("nonsense".utf8), reason: "test"))
        var fields = try XCTUnwrap(
            JSONSerialization.jsonObject(with: handle) as? [String: Any])
        fields["enclaveKey"] = Data(repeating: 1, count: 64).base64EncodedString()
        let meddled = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertThrowsError(try TouchID.secret(for: meddled, reason: "test")) { error in
            guard case DeviceUnlockError.failed = error else {
                return XCTFail("\(error)")
            }
        }
    }
}
