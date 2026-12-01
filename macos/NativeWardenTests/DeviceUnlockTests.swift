import AppKit
import CryptoKit
import CryptoTokenKit
import LocalAuthentication
import XCTest

@testable import NativeWarden

/// Unlocking with the device, which on a Mac is Touch ID or an Apple Watch. A test has
/// neither a finger nor a wrist, so something stands in for them; what is real here is
/// everything around them: setting it up, what the core keeps, the unlock screen, and what
/// happens when it goes wrong.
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
        // Turning a proof on takes the master password. The test gives it, as the user
        // would in a sheet.
        typed = password
        passwordsAskedFor = 0
        settings.askForPassword = { [unowned self] _, answer in
            passwordsAskedFor += 1
            answer(typed)
        }
    }

    /// What is typed when the settings ask for the master password, or `nil` to call the
    /// asking off, and how often they asked.
    private var typed: String?
    private var passwordsAskedFor = 0

    /// Clicks the box of a proof, and waits for what follows: the core checks the master
    /// password before it changes who can open the vault, which takes as long as unlocking.
    private func toggle(_ proof: DeviceProof) throws {
        try box(proof).performClick(nil)
        wait(for: core, toShow: "the proofs settled", timeout: 60) { $0.activity == .idle }
        settle(0.05)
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

    /// The box in the settings that turns a proof on and off.
    private func box(_ proof: DeviceProof) throws -> NSButton {
        try XCTUnwrap(setting("settings.unlock.\(proof.rawValue)", as: NSButton.self))
    }

    /// What is said under that box.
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
        wait(for: core, toShow: "the vault opened by the password", timeout: 60) {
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
        XCTAssertTrue(try note(.fingerprint).contains("The master password always works."))

        // Turning it on takes the master password, though the vault is open: this decides
        // who can open the vault from now on, and an open vault is not proof of who is
        // sitting at it. Called off, nothing is asked of the device and nothing is set up.
        typed = nil
        try toggle(.fingerprint)
        XCTAssertEqual(passwordsAskedFor, 1)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertTrue(device.enrolments.isEmpty)
        XCTAssertEqual(box.state, .off, "the box says what is so, not what was clicked")
        // With some other password the core sets nothing up, and the box says why.
        typed = "not the master password"
        try toggle(.fingerprint)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(try note(.fingerprint), "That is not the master password.")
        XCTAssertEqual(core.snapshot.problem?.kind, .wrongPassword)

        // With the right one, no finger is asked for: the device makes a secret, and the
        // core keeps the vault's key under it, and what the device needs to make it again.
        // (The key that was made for the attempt before was kept nowhere.)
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

        // Turned off again, it is not offered, and what was kept is gone. That narrows who
        // can open the vault, and takes no password.
        try toggle(.fingerprint)
        XCTAssertEqual(passwordsAskedFor, 3)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        lock()
        XCTAssertNil(stage.find("unlock.device"))
        XCTAssertNotNil(stage.find("unlock.password"))
    }

    /// A Mac with no sensor, or with its lid shut: the watch does what the finger cannot.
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
        XCTAssertTrue(try note(.watch).contains("The master password always works."))

        try toggle(.watch)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertNil(core.snapshot.problem)
        XCTAssertEqual(device.enrolments, [[.watch]])
        XCTAssertEqual(box.state, .on)
        XCTAssertEqual(try self.box(.fingerprint).state, .off)
        XCTAssertTrue(device.reasons.isEmpty, "turning it on asks nothing of the watch")
        if let window = settings.window {
            render(window, as: "settings-apple-watch")
        }

        lock()
        let button = try XCTUnwrap(stage.find("unlock.device", as: NSButton.self))
        XCTAssertEqual(button.title, "Apple Watch")
        XCTAssertEqual(button.toolTip, "Unlock with Apple Watch")
        stage.render(as: "unlock-apple-watch")

        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the watch") { $0.screen == .unlocked }
        XCTAssertNil(core.snapshot.problem)
        XCTAssertEqual(device.reasons, ["unlock your vault"])

        // And the master password opens it as ever.
        lock()
        unlockWithThePassword()
    }

    /// With both turned on there is still one key, which answers to either. So every change
    /// to what is on makes a new key, and what the old one was kept under is good no more.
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

        // The button is named for what can be done now. With both to hand that is the
        // finger, and the system's own prompt offers the watch as well.
        lock()
        let screen = try lockScreen()
        XCTAssertEqual(screen.offeredProofs, [.fingerprint, .watch])
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.title, "Touch ID")
        // The keyboard with the sensor is put away: it is the watch.
        device.unavailable[.fingerprint] = "No Touch ID sensor is available on this Mac just now."
        screen.appBecameActive()
        XCTAssertEqual(screen.usableProofs, [.watch])
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.title, "Apple Watch")
        device.unavailable[.fingerprint] = nil
        screen.appBecameActive()
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.title, "Touch ID")

        // With the vault locked neither can be turned off by itself, since that takes a new
        // key for the other, and a new key takes the open vault.
        settings.refreshDevice()
        XCTAssertFalse(try box(.fingerprint).isEnabled)
        XCTAssertFalse(try box(.watch).isEnabled)
        XCTAssertEqual(try note(.watch), "Unlock the vault to change this.")

        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the device") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 1)
        settle()

        // One is turned off: a key for the other alone.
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
        // The only one that is on is not turned off without the vault either: how the
        // vault is opened is changed by whoever has opened it.
        settings.refreshDevice()
        XCTAssertFalse(try box(.watch).isEnabled)
        XCTAssertEqual(try note(.watch), "Unlock the vault to change this.")
        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the watch") { $0.screen == .unlocked }
        settle()
        XCTAssertTrue(try box(.watch).isEnabled)
        try toggle(.watch)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        lock()
        XCTAssertNil(stage.find("unlock.device"))
        XCTAssertEqual(try note(.watch), "Unlock the vault to turn this on.")
    }

    /// A key that answers to a fingerprint cannot be made while the sensor is away. That
    /// must not keep something from being turned off, and must not turn anything on by
    /// halves.
    func testANewKeyThatCannotBeMadeLeavesNothingOnThatWasTurnedOff() throws {
        try open()
        try toggle(.fingerprint)
        let kept = try XCTUnwrap(core.deviceUnlockHandle)
        let gone = "No Touch ID sensor is available on this Mac just now."

        // The watch is to be added, and the key for both cannot be made: the watch is not
        // on, the reason is under its box, and the finger's key is the one it was.
        device.unavailable[.fingerprint] = gone
        try toggle(.watch)
        XCTAssertEqual(try box(.watch).state, .off)
        XCTAssertEqual(try note(.watch), gone)
        XCTAssertEqual(try box(.fingerprint).state, .on)
        XCTAssertEqual(core.deviceUnlockHandle, kept)
        XCTAssertEqual(device.enrolments, [[.fingerprint]])

        // Both on, then, while the sensor is there.
        device.unavailable[.fingerprint] = nil
        settings.refreshDevice()
        try toggle(.watch)
        XCTAssertEqual(device.enrolments.last, [.fingerprint, .watch])

        // The watch is to be turned off while the sensor is away. Off is off: the key that
        // answers to the watch goes, and since none can be made for the finger alone, that
        // is turned off with it, which is said.
        device.unavailable[.fingerprint] = gone
        settings.refreshDevice()
        XCTAssertTrue(try box(.watch).isEnabled)
        try toggle(.watch)
        XCTAssertEqual(try box(.watch).state, .off)
        XCTAssertEqual(try box(.fingerprint).state, .off)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        XCTAssertTrue(try note(.fingerprint).hasPrefix("Touch ID was turned off as well"))
        XCTAssertTrue(try note(.fingerprint).hasSuffix(gone))
        lock()
        XCTAssertNil(stage.find("unlock.device"))
    }

    func testWhenTouchIDDoesNotWorkTheMasterPasswordStillDoes() throws {
        try open()
        try toggle(.fingerprint)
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
        unlockWithThePassword()
        // And the device does again, once it produces the right secret.
        device.givesAnotherSecret = false
        lock()
        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the device") { $0.screen == .unlocked }
    }

    func testAProofIsOnlyAskedForWhereItCanBeGiven() throws {
        try open()
        let gone = "No Apple Watch that may approve for this Mac is in reach."

        // A Mac that cannot do it just now says why, and offers nothing to turn on.
        device.unavailable[.watch] = gone
        settings.refreshDevice()
        XCTAssertFalse(try box(.watch).isEnabled)
        XCTAssertEqual(try note(.watch), gone)
        // The other is none the worse for it.
        XCTAssertTrue(try box(.fingerprint).isEnabled)

        // Set up while it could, and then the watch is left at home. The locked vault still
        // has the button, since a button that came and went would leave the user guessing.
        // Pressing it asks the device all the same, which is the one that knows, and when
        // that fails says why in words of more use than the system's.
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
        // It is not asked unprompted: the core is told that it cannot be just now. That
        // does not use up the once it is, which is the core's to keep: whoever comes back
        // with the watch on is asked then.
        core.notePresent()
        settle(0.1)
        XCTAssertTrue(device.reasons.isEmpty, "nobody is bothered with what cannot work")
        XCTAssertFalse(core.snapshot.asksDevice)

        stage.click("unlock.device")
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1, "the button always asks")
        XCTAssertEqual(stage.text("unlock.deviceProblem"), gone)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertEqual(stage.find("unlock.device", as: NSButton.self)?.isEnabled, true)

        // What the system says beforehand is a guess. If the watch answers after all, the
        // vault opens.
        device.unavailable[.watch] = nil
        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the watch") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 2)
        device.unavailable[.watch] = gone
        lock()
        XCTAssertNil(stage.find("unlock.deviceProblem"), "a new screen starts with nothing said")

        // With the vault locked it is not changed, on or off, with the watch away or to
        // hand: how the vault is opened is changed by whoever has opened it.
        device.unavailable[.watch] = gone
        settings.refreshDevice()
        XCTAssertFalse(try box(.watch).isEnabled)
        device.unavailable[.watch] = nil
        settings.refreshDevice()
        XCTAssertFalse(try box(.watch).isEnabled)
        XCTAssertEqual(try note(.watch), "Unlock the vault to change this.")
        XCTAssertEqual(try note(.fingerprint), "Unlock the vault to turn this on.")
        // A shell that turned it off all the same is refused by the core.
        core.disableDeviceUnlock()
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertEqual(core.snapshot.problem?.kind, .locked)
        XCTAssertNotNil(stage.find("unlock.device"))

        // Opened, it is turned off, and on again.
        unlockWithThePassword()
        XCTAssertTrue(try box(.watch).isEnabled, "the open vault lets it be turned off")
        try toggle(.watch)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertTrue(try box(.watch).isEnabled, "and on")
        try toggle(.watch)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        // Logging out takes what was kept along.
        core.meaning { $0.logOut() }
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertNil(core.deviceUnlockHandle)
        XCTAssertEqual(try box(.watch).state, .off)
    }

    /// Turning it on can fail, at the device or in the core. Then it is not on, the box
    /// says so, and the reason is left where the user is looking.
    func testWhenAProofCannotBeTurnedOnTheReasonIsShown() throws {
        try open()
        let box = try box(.fingerprint)

        // The device made no key.
        device.nextEnrolmentFailure = .failed("Touch ID could not be set up.")
        try toggle(.fingerprint)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(try note(.fingerprint), "Touch ID could not be set up.")
        XCTAssertNil(core.deviceUnlockHandle)
        // The other box has nothing to do with it.
        XCTAssertTrue(try note(.watch).contains("side button"))

        // The device made a secret the core will not build on: too short to be one.
        device.secretLength = 8
        try toggle(.fingerprint)
        XCTAssertFalse(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .off)
        XCTAssertFalse(try note(.fingerprint).isEmpty)
        XCTAssertFalse(try note(.fingerprint).contains("Secure Enclave"))
        XCTAssertNil(core.deviceUnlockHandle)

        // And then it works, and the note is the usual one again.
        device.secretLength = 32
        try toggle(.fingerprint)
        XCTAssertTrue(core.snapshot.deviceUnlock)
        XCTAssertEqual(box.state, .on)
        XCTAssertTrue(try note(.fingerprint).contains("Secure Enclave"))
    }

    /// Coming back to the app with the vault locked asks the device without a click, and
    /// does so once. The system's prompt takes the app's place in front, and gives it back
    /// when it goes away, so asking on every return would put the prompt back in front of
    /// whoever had just called it off.
    func testTheDeviceIsAskedUnpromptedOnlyOnce() throws {
        try open()
        try toggle(.fingerprint)
        lock()
        let screen = try lockScreen()
        // Whoever locked the vault is still sitting there, and is asked nothing.
        settle(0.1)
        XCTAssertFalse(core.snapshot.asksDevice)
        XCTAssertTrue(device.reasons.isEmpty)

        // Coming to the app is what asks, when the core says so.
        device.nextFailure = .cancelled
        core.notePresent()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1)
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertFalse(screen.isAskingDevice)

        // Called off. However often the app comes to the front again, it stays called off.
        core.notePresent()
        screen.appBecameActive()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1)

        // The button is the user saying so, and always asks.
        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the device") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 2)

        // Locked again, there is a new screen, which asks once again; and one that was
        // first asked by the button does not ask by itself afterwards either.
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

        // And locked once more, coming back asks once more, and opens the vault.
        stage.click("unlock.device")
        wait(for: core, toShow: "the vault opened by the device") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 4)
        lock()
        core.notePresent()
        wait(for: core, toShow: "the vault opened for coming back") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons.count, 5)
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
        // Underneath something else, and underneath that.
        let wrapped = error(
            TKError.errorDomain, TKError.Code.authenticationNeeded.rawValue, causedBy: userCancel)
        XCTAssertTrue(EnclaveUnlocker.isCancellation(wrapped))
        XCTAssertTrue(EnclaveUnlocker.isCancellation(error("Something", 1, causedBy: wrapped)))

        // What went wrong is not a calling off.
        XCTAssertFalse(EnclaveUnlocker.isCancellation(LAError(.authenticationFailed)))
        XCTAssertFalse(EnclaveUnlocker.isCancellation(LAError(.biometryLockout)))
        XCTAssertFalse(EnclaveUnlocker.isCancellation(LAError(.biometryNotEnrolled)))
        XCTAssertFalse(
            EnclaveUnlocker.isCancellation(
                error(TKError.errorDomain, TKError.Code.authenticationFailed.rawValue)))
        XCTAssertFalse(
            EnclaveUnlocker.isCancellation(error(NSOSStatusErrorDomain, Int(errSecAuthFailed))))
        XCTAssertFalse(EnclaveUnlocker.isCancellation(CryptoKitError.authenticationFailure))
        // The same number in another domain means something else.
        XCTAssertFalse(
            EnclaveUnlocker.isCancellation(error("Something", LAError.Code.userCancel.rawValue)))
        // A chain is followed a few layers down and no further, so one that never ends does.
        var deep = userCancel
        for layer in 0..<20 {
            deep = error("Layer", layer, causedBy: deep)
        }
        XCTAssertFalse(EnclaveUnlocker.isCancellation(deep))
    }

    /// The rule each key is made with says which proofs it answers to, and the enclave is
    /// what keeps to it. The Mac's own password is in none of them.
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

    /// The real thing, as far as it goes without a finger or a wrist: a key in this Mac's
    /// Secure Enclave that is like the ones that ask in every way but that, agreeing on the
    /// same secret from both sides. Where there is no enclave there is nothing to try.
    func testTheSecureEnclaveAgreesOnTheSameSecretEveryTime() throws {
        let unlocker = EnclaveUnlocker()
        // It says whether each proof can be given, without asking anyone anything.
        for proof in DeviceProof.allCases {
            _ = unlocker.unavailability(of: proof)
        }
        guard SecureEnclave.isAvailable else {
            XCTAssertNotNil(unlocker.unavailability(of: .fingerprint))
            XCTAssertNotNil(unlocker.unavailability(of: .watch))
            throw XCTSkip("this machine has no Secure Enclave")
        }

        let secret: Data
        let handle: Data
        do {
            (secret, handle) = try EnclaveUnlocker.enroll(requiring: [])
        } catch where Self.isVirtualMachine {
            // A virtual Mac can say it has an enclave and then not make a key in it.
            throw XCTSkip("this virtual machine's Secure Enclave made no key: \(error)")
        }
        XCTAssertEqual(secret.count, 32)
        XCTAssertEqual(try EnclaveUnlocker.secret(for: handle, reason: "test"), secret)
        XCTAssertEqual(try EnclaveUnlocker.secret(for: handle, reason: "test"), secret)
        XCTAssertEqual(unlocker.proofs(for: handle), [])
        // The secret is in neither part of what is kept.
        XCTAssertNil(handle.range(of: secret))
        XCTAssertNil(handle.range(of: Data(secret.base64EncodedString().utf8)))

        // Another key, another secret.
        let (other, otherHandle) = try EnclaveUnlocker.enroll(requiring: [])
        XCTAssertNotEqual(other, secret)
        XCTAssertEqual(try EnclaveUnlocker.secret(for: otherHandle, reason: "test"), other)

        // What is not a handle is refused, and so is one whose key was meddled with.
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

        // A handle from before there was a choice of proofs is one for a fingerprint.
        fields = try XCTUnwrap(JSONSerialization.jsonObject(with: handle) as? [String: Any])
        fields["proofs"] = nil
        let early = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertEqual(unlocker.proofs(for: early), [.fingerprint])
        // And one that names a proof this version has not heard of is not read at all.
        fields["proofs"] = ["fingerprint", "retina"]
        let later = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertEqual(unlocker.proofs(for: later), [])
    }

    /// A key that answers to a watch is made without a watch being asked, or even being
    /// there: nothing is asked of anyone until the key is used, which no test does.
    func testAKeyForAWatchIsMadeWithoutAskingTheWatch() throws {
        guard SecureEnclave.isAvailable else {
            throw XCTSkip("this machine has no Secure Enclave")
        }
        let secret: Data
        let handle: Data
        do {
            (secret, handle) = try EnclaveUnlocker.enroll(requiring: [.watch])
        } catch where Self.isVirtualMachine {
            throw XCTSkip("this virtual machine's Secure Enclave made no key: \(error)")
        }
        XCTAssertEqual(secret.count, 32)
        XCTAssertEqual(EnclaveUnlocker().proofs(for: handle), [.watch])
        XCTAssertNil(handle.range(of: secret))
        // Through the front door as well, where the app comes in.
        let (again, anotherHandle) = try EnclaveUnlocker().enroll(for: [.watch])
        XCTAssertEqual(again.count, 32)
        XCTAssertNotEqual(again, secret)
        XCTAssertEqual(EnclaveUnlocker().proofs(for: anotherHandle), [.watch])
        // Nothing to turn on is not a key that asks for nothing.
        XCTAssertThrowsError(try EnclaveUnlocker().enroll(for: []))
    }
}
