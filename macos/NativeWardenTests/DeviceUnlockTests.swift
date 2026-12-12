import AppKit
import CryptoKit
import CryptoTokenKit
import LocalAuthentication
import XCTest

@testable import NativeWarden

/// Tests for device unlock (Touch ID and Apple Watch): Settings enrollment, core key
/// storage, the lock screen UI, error handling, and Secure Enclave key derivation.
///
/// Biometric and Watch hardware prompts are faked in UI tests; Secure Enclave tests at the
/// bottom exercise the real enclave when running on supported hardware.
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
        settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: FakeTyping())
        // Device unlock settings live on the Security pane.
        settings.show(.security)
        // Enabling device unlock prompts for the master password; supply it via closure.
        typed = password
        passwordsAskedFor = 0
        settings.askForPassword = { [unowned self] _, answer in
            passwordsAskedFor += 1
            answer(typed)
        }
    }

    /// Password supplied when Settings prompts for the master password (`nil` simulates
    /// cancel), plus a count of how many times Settings prompted.
    private var typed: String?
    private var passwordsAskedFor = 0

    /// Toggles a device unlock checkbox and waits for the core to finish verifying the
    /// master password and updating enrollment.
    private func toggle(_ proof: DeviceProof) throws {
        try box(proof).performClick(nil)
        wait(for: core, toShow: "device unlock update complete", timeout: 60) { $0.activity == .idle }
        settle(0.05)
    }

    override func tearDown() async throws {
        settings?.window?.close()
        settings = nil
        stage?.close()
        stage = nil
    }

    /// Returns `true` when running inside a macOS VM (such as GitHub Actions runners).
    private static var isVirtualMachine: Bool {
        var present: Int32 = 0
        var size = MemoryLayout<Int32>.size
        return sysctlbyname("kern.hv_vmm_present", &present, &size, nil, 0) == 0 && present == 1
    }

    /// Finds a view by identifier inside the Settings window.
    private func setting<View: NSView>(_ name: String, as type: View.Type) -> View? {
        func search(_ view: NSView) -> View? {
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return settings.window?.contentView.flatMap(search)
    }

    /// Returns the Settings checkbox for enabling or disabling `proof`.
    private func box(_ proof: DeviceProof) throws -> NSButton {
        try XCTUnwrap(setting("settings.unlock.\(proof.rawValue)", as: NSButton.self))
    }

    /// Returns the explanatory text shown beneath the checkbox for `proof`.
    private func note(_ proof: DeviceProof) throws -> String {
        try XCTUnwrap(setting("settings.unlock.\(proof.rawValue).note", as: NSTextField.self))
            .stringValue
    }

    private func lock() {
        core.lock()
        settle()
        XCTAssertEqual(core.snapshot.screen, .locked)
    }

    private func lockScreen() throws -> UnlockViewController {
        try XCTUnwrap(stage.controller.root.current as? UnlockViewController)
    }

    private func unlockWithThePassword() {
        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "vault unlocked with password", timeout: 60) {
            $0.screen == .unlocked && $0.activity == .idle
        }
    }

    func testTouchIDIsTurnedOnWithTheVaultOpenAndThenUnlocksIt() throws {
        try open()
        XCTAssertFalse(core.snapshot.deviceUnlock)
        let box = try box(.fingerprint)
        XCTAssertEqual(box.title, "Unlock with Touch ID")
        XCTAssertEqual(box.state, .off)
        XCTAssertTrue(box.isEnabled)
        XCTAssertTrue(try note(.fingerprint).contains("Secure Enclave"))
        XCTAssertTrue(try note(.fingerprint).contains("Your master password always works."))

        // Enabling Touch ID requires confirming the master password even while unlocked.
        // Canceling the password prompt leaves device unlock disabled and skips enrollment.
        typed = nil
        try toggle(.fingerprint)
        XCTAssertEqual(passwordsAskedFor, 1)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertTrue(device.enrolments.isEmpty)
        XCTAssertEqual(box.state, .off, "checkbox should reflect core state, not the click")
        // A wrong master password leaves device unlock off and displays an error under the checkbox.
        typed = "not the master password"
        try toggle(.fingerprint)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(try note(.fingerprint), "Incorrect master password.")
        XCTAssertEqual(core.snapshot.problem?.kind, .wrongPassword)

        // With the correct password, enrollment generates a key without prompting Touch ID,
        // and the core stores the wrapped vault key and device handle.
        typed = password
        try toggle(.fingerprint)
        XCTAssertEqual(passwordsAskedFor, 3)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertNil(core.snapshot.problem)
        XCTAssertEqual(device.enrolments, [[.fingerprint], [.fingerprint]])
        XCTAssertEqual(core.deviceUnlockHandle, Data("handle 2".utf8))
        XCTAssertEqual(box.state, .on)
        XCTAssertEqual(try self.box(.watch).state, .off)
        XCTAssertTrue(device.reasons.isEmpty)

        // The lock screen now offers Touch ID alongside the master password.
        lock()
        let button = try XCTUnwrap(stage.find("unlock.device", as: NSButton.self))
        XCTAssertEqual(button.title, "Touch ID")
        XCTAssertTrue(button.isEnabled)
        XCTAssertNotNil(stage.find("unlock.password"))
        stage.render(as: "unlock-touch-id")

        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked with device") { $0.screen == .unlocked }
        XCTAssertNil(core.snapshot.problem)
        // Reason string passed to LocalAuthentication.
        XCTAssertEqual(device.reasons, ["unlock your vault"])
        settle()
        XCTAssertEqual(stage.namesListed().count, 5)

        // Disabling Touch ID removes the stored handle and does not require the master password.
        try toggle(.fingerprint)
        XCTAssertEqual(passwordsAskedFor, 3)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        lock()
        XCTAssertNil(stage.find("unlock.device"))
        XCTAssertNotNil(stage.find("unlock.password"))
    }

    /// Apple Watch unlock works on Macs without a Touch ID sensor (or in clamshell mode).
    func testAnAppleWatchUnlocksTheVaultOnAMacWithoutASensor() throws {
        try open()
        device.unavailable[.fingerprint] = "No Touch ID sensor is available on this Mac just now."
        settings.refreshDevice()
        XCTAssertFalse(try box(.fingerprint).isEnabled)
        XCTAssertEqual(
            try note(.fingerprint), "No Touch ID sensor is available on this Mac just now.")

        let box = try box(.watch)
        XCTAssertEqual(box.title, "Unlock with Apple Watch")
        XCTAssertEqual(box.state, .off)
        XCTAssertTrue(box.isEnabled)
        XCTAssertTrue(try note(.watch).contains("side button"))
        XCTAssertTrue(try note(.watch).contains("Your master password always works."))

        try toggle(.watch)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertNil(core.snapshot.problem)
        XCTAssertEqual(device.enrolments, [[.watch]])
        XCTAssertEqual(box.state, .on)
        XCTAssertEqual(try self.box(.fingerprint).state, .off)
        XCTAssertTrue(device.reasons.isEmpty, "enrolling Apple Watch should not prompt the watch")
        if let window = settings.window {
            render(window, as: "settings-apple-watch")
        }

        lock()
        let button = try XCTUnwrap(stage.find("unlock.device", as: NSButton.self))
        XCTAssertEqual(button.title, "Apple Watch")
        XCTAssertEqual(button.toolTip, "Unlock with Apple Watch")
        stage.render(as: "unlock-apple-watch")

        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked with Apple Watch") { $0.screen == .unlocked }
        XCTAssertNil(core.snapshot.problem)
        XCTAssertEqual(device.reasons, ["unlock your vault"])

        // The master password continues to work as well.
        lock()
        unlockWithThePassword()
    }

    /// Enabling both Touch ID and Apple Watch creates a single key accepting either method;
    /// each change to enabled methods rotates the key and invalidates the old handle.
    func testOneKeyAnswersToEveryProofThatIsOn() throws {
        try open()
        try toggle(.fingerprint)
        let first = try XCTUnwrap(core.deviceUnlockHandle)
        try toggle(.watch)
        XCTAssertEqual(device.enrolments, [[.fingerprint], [.fingerprint, .watch]])
        let second = try XCTUnwrap(core.deviceUnlockHandle)
        XCTAssertNotEqual(first, second)
        XCTAssertEqual(device.proofs(for: second), [.fingerprint, .watch])
        XCTAssertEqual(try box(.fingerprint).state, .on)
        XCTAssertEqual(try box(.watch).state, .on)
        XCTAssertTrue(device.reasons.isEmpty)
        if let window = settings.window {
            render(window, as: "settings-touch-id-and-watch")
        }

        // The button label reflects the primary usable method (Touch ID when both are
        // available; Apple Watch if the Touch ID sensor becomes unavailable).
        lock()
        let screen = try lockScreen()
        XCTAssertEqual(screen.offeredProofs, [.fingerprint, .watch])
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.title, "Touch ID")
        // Simulate Touch ID becoming unavailable (e.g., clamshell mode or external keyboard).
        device.unavailable[.fingerprint] = "No Touch ID sensor is available on this Mac just now."
        screen.appBecameActive()
        XCTAssertEqual(screen.usableProofs, [.watch])
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.title, "Apple Watch")
        device.unavailable[.fingerprint] = nil
        screen.appBecameActive()
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.title, "Touch ID")

        // While locked, neither option can be changed because rotating the key requires an
        // unlocked vault.
        settings.refreshDevice()
        XCTAssertFalse(try box(.fingerprint).isEnabled)
        XCTAssertFalse(try box(.watch).isEnabled)
        XCTAssertEqual(try note(.watch), "Unlock the vault to change this setting.")

        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked with device") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 1)
        settle()

        // Disabling Touch ID rotates to an Apple Watch-only key.
        XCTAssertTrue(try box(.fingerprint).isEnabled)
        try toggle(.fingerprint)
        XCTAssertEqual(device.enrolments.last, [.watch])
        XCTAssertEqual(try box(.fingerprint).state, .off)
        XCTAssertEqual(try box(.watch).state, .on)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        let third = try XCTUnwrap(core.deviceUnlockHandle)
        XCTAssertNotEqual(second, third)
        lock()
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.title, "Apple Watch")
        // Disabling the last remaining method also requires an unlocked vault.
        settings.refreshDevice()
        XCTAssertFalse(try box(.watch).isEnabled)
        XCTAssertEqual(try note(.watch), "Unlock the vault to change this setting.")
        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked with Apple Watch") { $0.screen == .unlocked }
        settle()
        XCTAssertTrue(try box(.watch).isEnabled)
        try toggle(.watch)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        lock()
        XCTAssertNil(stage.find("unlock.device"))
        XCTAssertEqual(try note(.watch), "Unlock the vault to enable this.")
    }

    /// Creating a Touch ID key fails when the sensor is unavailable. That must not leave
    /// half-applied settings or prevent the user from turning a method off.
    func testANewKeyThatCannotBeMadeLeavesNothingOnThatWasTurnedOff() throws {
        try open()
        try toggle(.fingerprint)
        let kept = try XCTUnwrap(core.deviceUnlockHandle)
        let gone = "No Touch ID sensor is available on this Mac just now."

        // Adding Apple Watch fails when the Touch ID sensor is unavailable (cannot create a
        // combined key); Apple Watch stays off, shows the error, and keeps the Touch ID key.
        device.unavailable[.fingerprint] = gone
        try toggle(.watch)
        XCTAssertEqual(try box(.watch).state, .off)
        XCTAssertEqual(try note(.watch), gone)
        XCTAssertEqual(try box(.fingerprint).state, .on)
        XCTAssertEqual(core.deviceUnlockHandle, kept)
        XCTAssertEqual(device.enrolments, [[.fingerprint]])

        // Enroll both methods while the sensor is available.
        device.unavailable[.fingerprint] = nil
        settings.refreshDevice()
        try toggle(.watch)
        XCTAssertEqual(device.enrolments.last, [.fingerprint, .watch])

        // Turning off Apple Watch while Touch ID is unavailable must still revoke the
        // combined key; because a Touch ID-only key cannot be enrolled right now, Touch ID
        // is disabled too and explains why.
        device.unavailable[.fingerprint] = gone
        settings.refreshDevice()
        XCTAssertTrue(try box(.watch).isEnabled)
        try toggle(.watch)
        XCTAssertEqual(try box(.watch).state, .off)
        XCTAssertEqual(try box(.fingerprint).state, .off)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        XCTAssertTrue(try note(.fingerprint).hasPrefix("Touch ID was also turned off"))
        XCTAssertTrue(try note(.fingerprint).hasSuffix(gone))
        lock()
        XCTAssertNil(stage.find("unlock.device"))
    }

    func testWhenTouchIDDoesNotWorkTheMasterPasswordStillDoes() throws {
        try open()
        try toggle(.fingerprint)
        lock()

        // User cancels the Touch ID prompt: show no error and stay locked.
        device.nextFailure = .cancelled
        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertNil(stage.find("unlock.deviceProblem"))
        XCTAssertNil(stage.find("unlock.problem"))
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.isEnabled, true)

        // Biometric authentication fails: display the error and keep the button enabled.
        device.nextFailure = .failed("Touch ID could not be used.")
        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertEqual(stage.text("unlock.deviceProblem"), "Touch ID could not be used.")
        stage.render(as: "unlock-touch-id-failed")

        // Mismatched secret from the device: the core rejects it with an error and clears
        // the previous device-level failure message.
        device.givesAnotherSecret = true
        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertNil(stage.find("unlock.deviceProblem"), "previous device error should be cleared")
        XCTAssertEqual(core.snapshot.problem?.kind, .invalidInput)
        XCTAssertTrue(stage.text("unlock.problemDetail")?.contains("no longer valid") ?? false)
        XCTAssertTrue(core.snapshot.deviceUnlock, "a wrong secret should not disable device unlock")

        // The master password still unlocks the vault.
        unlockWithThePassword()
        // Once the device returns the right secret again, Touch ID unlocks normally.
        device.givesAnotherSecret = false
        lock()
        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked with device") { $0.screen == .unlocked }
    }

    func testAProofIsOnlyAskedForWhereItCanBeGiven() throws {
        try open()
        let gone = "No Apple Watch that may approve for this Mac is in reach."

        // When Apple Watch is unavailable, disable its checkbox and explain why.
        device.unavailable[.watch] = gone
        settings.refreshDevice()
        XCTAssertFalse(try box(.watch).isEnabled)
        XCTAssertEqual(try note(.watch), gone)
        // Touch ID remains unaffected.
        XCTAssertTrue(try box(.fingerprint).isEnabled)

        // Enroll Apple Watch while available, then mark it out of range. Keep the unlock
        // button visible for predictability; clicking it still tries the device and shows
        // the clearer unavailability message on failure.
        device.unavailable[.watch] = nil
        settings.refreshDevice()
        XCTAssertTrue(try box(.watch).isEnabled)
        try toggle(.watch)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        device.unavailable[.watch] = gone
        lock()
        let screen = try lockScreen()
        XCTAssertEqual(screen.offeredProofs, [.watch])
        XCTAssertEqual(screen.usableProofs, [])
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.title, "Apple Watch")
        XCTAssertNil(stage.find("unlock.deviceProblem"))
        // Skip automatic prompting when no enrolled method is currently usable, without
        // consuming the one-shot auto-prompt state.
        core.notePresent()
        settle(0.1)
        XCTAssertTrue(device.reasons.isEmpty, "should not auto-prompt when method is unavailable")
        XCTAssertFalse(core.snapshot.asksDevice)

        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1, "explicit button click should always attempt unlock")
        XCTAssertEqual(stage.text("unlock.deviceProblem"), gone)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.isEnabled, true)

        // Availability checks are advisory; if the watch responds on retry, unlock succeeds.
        device.unavailable[.watch] = nil
        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked with Apple Watch") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 2)
        device.unavailable[.watch] = gone
        lock()
        XCTAssertNil(stage.find("unlock.deviceProblem"), "fresh lock screen should clear prior errors")

        // While locked, device unlock settings cannot be modified even directly through the core.
        device.unavailable[.watch] = gone
        settings.refreshDevice()
        XCTAssertFalse(try box(.watch).isEnabled)
        device.unavailable[.watch] = nil
        settings.refreshDevice()
        XCTAssertFalse(try box(.watch).isEnabled)
        XCTAssertEqual(try note(.watch), "Unlock the vault to change this setting.")
        XCTAssertEqual(try note(.fingerprint), "Unlock the vault to enable this.")
        // Direct core calls while locked must also be rejected.
        core.disableDeviceUnlock()
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertEqual(core.snapshot.problem?.kind, .locked)
        XCTAssertNotNil(stage.find("unlock.device"))

        // Once unlocked, Apple Watch can be toggled off and back on.
        unlockWithThePassword()
        XCTAssertTrue(try box(.watch).isEnabled, "should be enabled once unlocked")
        try toggle(.watch)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertTrue(try box(.watch).isEnabled, "should remain enabled to re-enable")
        try toggle(.watch)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        // Logging out clears the stored device unlock handle.
        core.meaning { $0.logOut() }
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        XCTAssertEqual(try box(.watch).state, .off)
    }

    /// Enrollment failures (from the device or the core) revert the checkbox and show the
    /// reason beneath it.
    func testWhenAProofCannotBeTurnedOnTheReasonIsShown() throws {
        try open()
        let box = try box(.fingerprint)

        // Device enrollment fails to create a key.
        device.nextEnrolmentFailure = .failed("Touch ID could not be set up.")
        try toggle(.fingerprint)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(try note(.fingerprint), "Touch ID could not be set up.")
        XCTAssertNil(core.deviceUnlockHandle)
        // The Apple Watch note remains unchanged.
        XCTAssertTrue(try note(.watch).contains("side button"))

        // Core rejects a secret that is too short (fewer than 32 bytes).
        device.secretLength = 8
        try toggle(.fingerprint)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .off)
        XCTAssertFalse(try note(.fingerprint).isEmpty)
        XCTAssertFalse(try note(.fingerprint).contains("Secure Enclave"))
        XCTAssertNil(core.deviceUnlockHandle)

        // Once enrollment succeeds, the default explanatory note returns.
        device.secretLength = 32
        try toggle(.fingerprint)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .on)
        XCTAssertTrue(try note(.fingerprint).contains("Secure Enclave"))
    }

    /// Returning to a locked app automatically prompts Touch ID at most once per lock cycle.
    /// Because the system auth dialog deactivates and reactivates the app, prompting on every
    /// activation would loop endlessly after a cancel.
    func testTheDeviceIsAskedUnpromptedOnlyOnce() throws {
        try open()
        try toggle(.fingerprint)
        lock()
        let screen = try lockScreen()
        // Locking manually does not immediately prompt for Touch ID.
        settle(0.1)
        XCTAssertFalse(core.snapshot.asksDevice)
        XCTAssertTrue(device.reasons.isEmpty)

        // Returning to the app triggers one automatic prompt.
        device.nextFailure = .cancelled
        core.notePresent()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertFalse(screen.isAskingDevice)

        // After cancellation, further app activations do not re-prompt automatically.
        core.notePresent()
        screen.appBecameActive()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1)

        // Clicking the unlock button explicitly always prompts.
        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked with device") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 2)

        // Locking again resets the state, and an explicit button attempt suppresses auto-prompt.
        lock()
        let next = try lockScreen()
        XCTAssertFalse(next === screen)
        device.nextFailure = .failed("Touch ID could not be used.")
        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 3)
        core.notePresent()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 3)
        XCTAssertEqual(core.snapshot.screen, .locked)

        // After unlocking and locking once more, returning to the app auto-prompts and unlocks.
        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked with device") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 4)
        lock()
        core.notePresent()
        wait(for: core, toShow: "vault unlocked on app activation") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 5)
    }

    /// Verifies that user/system cancellations from LocalAuthentication, CryptoTokenKit, and
    /// Security frameworks are recognized both directly and when wrapped as underlying errors.
    func testACalledOffPromptIsRecognisedHoweverItIsReported() {
        func error(_ domain: String, _ code: Int, causedBy cause: NSError? = nil) -> NSError {
            NSError(
                domain: domain, code: code,
                userInfo: cause.map { [NSUnderlyingErrorKey: $0] } ?? [:])
        }
        let userCancel = error(LAError.errorDomain, LAError.Code.userCancel.rawValue)
        XCTAssertTrue(EnclaveUnlocker.isCancellation(userCancel))
        XCTAssertTrue(EnclaveUnlocker.isCancellation(LAError(.userCancel)))
        XCTAssertTrue(EnclaveUnlocker.isCancellation(LAError(.systemCancel)))
        XCTAssertTrue(EnclaveUnlocker.isCancellation(LAError(.appCancel)))
        XCTAssertTrue(EnclaveUnlocker.isCancellation(LAError(.userFallback)))
        XCTAssertTrue(
            EnclaveUnlocker.isCancellation(
                error(TKError.errorDomain, TKError.Code.canceledByUser.rawValue)))
        XCTAssertTrue(
            EnclaveUnlocker.isCancellation(error(NSOSStatusErrorDomain, Int(errSecUserCanceled))))
        // Wrapped one or two levels deep in `NSUnderlyingErrorKey`.
        let wrapped = error(
            TKError.errorDomain, TKError.Code.authenticationNeeded.rawValue, causedBy: userCancel)
        XCTAssertTrue(EnclaveUnlocker.isCancellation(wrapped))
        XCTAssertTrue(EnclaveUnlocker.isCancellation(error("Something", 1, causedBy: wrapped)))

        // Actual authentication errors are not treated as cancellations.
        XCTAssertFalse(EnclaveUnlocker.isCancellation(LAError(.authenticationFailed)))
        XCTAssertFalse(EnclaveUnlocker.isCancellation(LAError(.biometryLockout)))
        XCTAssertFalse(EnclaveUnlocker.isCancellation(LAError(.biometryNotEnrolled)))
        XCTAssertFalse(
            EnclaveUnlocker.isCancellation(
                error(TKError.errorDomain, TKError.Code.authenticationFailed.rawValue)))
        XCTAssertFalse(
            EnclaveUnlocker.isCancellation(error(NSOSStatusErrorDomain, Int(errSecAuthFailed))))
        XCTAssertFalse(EnclaveUnlocker.isCancellation(CryptoKitError.authenticationFailure))
        // Matching numeric codes in unrelated error domains must not match.
        XCTAssertFalse(
            EnclaveUnlocker.isCancellation(error("Something", LAError.Code.userCancel.rawValue)))
        // Traversal depth is bounded so cyclic or overly deep error chains terminate.
        var deep = userCancel
        for layer in 0..<20 {
            deep = error("Layer", layer, causedBy: deep)
        }
        XCTAssertFalse(EnclaveUnlocker.isCancellation(deep))
    }

    /// Verifies Secure Enclave access-control flags match the selected methods and never
    /// fall back to the Mac's login password or `.biometryAny`.
    func testAKeyIsMadeForExactlyTheProofsThatAreOn() {
        let watch = SecAccessControlCreateFlags(rawValue: 1 << 5)
        XCTAssertEqual(EnclaveUnlocker.rule(requiring: []), [.privateKeyUsage])
        XCTAssertEqual(
            EnclaveUnlocker.rule(requiring: [.fingerprint]),
            [.privateKeyUsage, .biometryCurrentSet])
        XCTAssertEqual(EnclaveUnlocker.rule(requiring: [.watch]), [.privateKeyUsage, watch])
        XCTAssertEqual(
            EnclaveUnlocker.rule(requiring: [.fingerprint, .watch]),
            [.privateKeyUsage, .biometryCurrentSet, .or, watch])
        for proofs: Set<DeviceProof> in [[], [.fingerprint], [.watch], [.fingerprint, .watch]] {
            let rule = EnclaveUnlocker.rule(requiring: proofs)
            XCTAssertFalse(rule.contains(.devicePasscode), "\(proofs)")
            XCTAssertFalse(rule.contains(.userPresence), "\(proofs)")
            XCTAssertFalse(rule.contains(.biometryAny), "\(proofs)")
            XCTAssertFalse(rule.contains(.and), "\(proofs)")
        }
        XCTAssertEqual(DeviceProof.fingerprint.name, "Touch ID")
        XCTAssertEqual(DeviceProof.watch.name, "Apple Watch")
        XCTAssertEqual(Set<DeviceProof>([.watch, .fingerprint]).inOrder, [.fingerprint, .watch])
    }

    /// Exercises real Secure Enclave key agreement using an unconstrained test key (no
    /// biometric prompt required). Skipped on machines without a working Secure Enclave.
    func testTheSecureEnclaveAgreesOnTheSameSecretEveryTime() throws {
        let unlocker = EnclaveUnlocker()
        // Querying availability must succeed without prompting the user.
        for proof in DeviceProof.allCases {
            _ = unlocker.unavailability(of: proof)
        }
        guard SecureEnclave.isAvailable else {
            XCTAssertNotNil(unlocker.unavailability(of: .fingerprint))
            XCTAssertNotNil(unlocker.unavailability(of: .watch))
            throw XCTSkip("Secure Enclave is not available on this Mac")
        }

        let secret: Data
        let handle: Data
        do {
            (secret, handle) = try EnclaveUnlocker.enroll(requiring: [])
        } catch where Self.isVirtualMachine {
            // Virtual Macs can report Secure Enclave availability but fail key creation.
            throw XCTSkip("Secure Enclave key creation failed in VM: \(error)")
        }
        XCTAssertEqual(secret.count, 32)
        XCTAssertEqual(try EnclaveUnlocker.secret(for: handle, reason: "test"), secret)
        XCTAssertEqual(try EnclaveUnlocker.secret(for: handle, reason: "test"), secret)
        XCTAssertEqual(unlocker.proofs(for: handle), [])
        // The derived secret must not appear verbatim (raw or base64) in the handle.
        XCTAssertNil(handle.range(of: secret))
        XCTAssertNil(handle.range(of: Data(secret.base64EncodedString().utf8)))

        // Each enrollment produces a distinct secret.
        let (other, otherHandle) = try EnclaveUnlocker.enroll(requiring: [])
        XCTAssertNotEqual(other, secret)
        XCTAssertEqual(try EnclaveUnlocker.secret(for: otherHandle, reason: "test"), other)

        // Malformed handles and tampered enclave keys are rejected.
        XCTAssertThrowsError(try EnclaveUnlocker.secret(for: Data("nonsense".utf8), reason: "test"))
        XCTAssertEqual(unlocker.proofs(for: Data("nonsense".utf8)), [])
        var fields = try XCTUnwrap(
            JSONSerialization.jsonObject(with: handle) as? [String: Any])
        fields["enclaveKey"] = Data(repeating: 1, count: 64).base64EncodedString()
        let meddled = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertThrowsError(try EnclaveUnlocker.secret(for: meddled, reason: "test")) { error in
            guard case DeviceUnlockError.failed = error else {
                return XCTFail("\(error)")
            }
        }

        // Legacy handles without a `proofs` field default to Touch ID.
        fields = try XCTUnwrap(JSONSerialization.jsonObject(with: handle) as? [String: Any])
        fields["proofs"] = nil
        let early = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertEqual(unlocker.proofs(for: early), [.fingerprint])
        // Handles containing unknown proof types are rejected safely.
        fields["proofs"] = ["fingerprint", "retina"]
        let later = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertEqual(unlocker.proofs(for: later), [])
    }

    /// Enrolling an Apple Watch key creates the Secure Enclave key without prompting or
    /// requiring a paired watch to be in range (prompts only occur when using the key).
    func testAKeyForAWatchIsMadeWithoutAskingTheWatch() throws {
        guard SecureEnclave.isAvailable else {
            throw XCTSkip("Secure Enclave is not available on this Mac")
        }
        let secret: Data
        let handle: Data
        do {
            (secret, handle) = try EnclaveUnlocker.enroll(requiring: [.watch])
        } catch where Self.isVirtualMachine {
            throw XCTSkip("Secure Enclave key creation failed in VM: \(error)")
        }
        XCTAssertEqual(secret.count, 32)
        XCTAssertEqual(EnclaveUnlocker().proofs(for: handle), [.watch])
        XCTAssertNil(handle.range(of: secret))
        // Also verify enrollment through the public `DeviceUnlocker` entry point.
        let (again, anotherHandle) = try EnclaveUnlocker().enroll(for: [.watch])
        XCTAssertEqual(again.count, 32)
        XCTAssertNotEqual(again, secret)
        XCTAssertEqual(EnclaveUnlocker().proofs(for: anotherHandle), [.watch])
        // Public `enroll(for:)` must reject an empty set of proofs.
        XCTAssertThrowsError(try EnclaveUnlocker().enroll(for: []))
    }
}
