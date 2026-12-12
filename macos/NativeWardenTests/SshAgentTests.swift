import AppKit
import XCTest

@testable import NativeWarden

/// Tests for the macOS SSH agent integration: Settings, signing approval prompts, Touch ID
/// authorization, forwarded-agent warnings, and per-host SSH config export.
///
/// Requests are sent over the real Unix domain socket using the OpenSSH agent protocol
/// against an offline test vault containing an SSH key fixture.
@MainActor
final class SshAgentTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }
    private var device: FakeDeviceUnlocker { stage.device }
    private var settings: SettingsWindowController!
    private var key: SshKeyFixture!
    private var password = ""

    /// Approval prompts presented to the user along with each prompt's response callback.
    private var asked: [(request: SshRequest, answer: (Bool) -> Void)] = []
    /// Number of approval prompts dismissed before the user responded.
    private var takenAway = 0

    private func open(agent: Bool = true) throws {
        key = try SshKeyFixture()
        password = try Vector(named: Vector.classic).password
        stage = Stage(core: try makeUnlockedCore(in: self, withSshKey: true, hostsAgent: true))
        settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: FakeTyping())
        // SSH Agent has its own Settings pane.
        settings.show(.ssh)
        // Intercept approval sheets instead of presenting modal UI in tests.
        stage.controller.sshRequests?.ask = { [unowned self] request, _, answer in
            asked.append((request, answer))
            return { [unowned self] in takenAway += 1 }
        }
        if agent {
            core.set(.sshAgent, to: 1)
        }
        // Supply the master password automatically when enabling Touch ID.
        settings.askForPassword = { [unowned self] _, answer in answer(password) }
    }

    /// Enables Touch ID unlock through the Settings UI.
    private func turnOnTouchID() throws {
        try XCTUnwrap(setting("settings.unlock.fingerprint", as: NSButton.self)).performClick(nil)
        wait(for: core, toShow: "Touch ID enabled", timeout: 60) {
            $0.activity == .idle && $0.deviceUnlock
        }
    }

    override func tearDown() async throws {
        settings?.window?.close()
        settings = nil
        stage?.close()
        stage = nil
        asked = []
        takenAway = 0
    }

    private func setting<View: NSView>(_ name: String, as type: View.Type) -> View? {
        func search(_ view: NSView) -> View? {
            if view.identifier?.rawValue == name, let match = view as? View { return match }
            return view.subviews.lazy.compactMap(search).first
        }
        return settings.window?.contentView.flatMap(search)
    }

    /// Opens a fresh agent connection and requests a `git` SSH login signature.
    private func askToLogIn(fromAnotherMachine: Bool = false) throws -> (
        client: SshAgentClient, answer: SshAnswer
    ) {
        let client = try sshClient(for: core)
        if fromAnotherMachine {
            // Send the OpenSSH session-bind message that marks a forwarded agent connection.
            _ = client.ask(SshAgentClient.bind(forwarding: true))
        }
        let request = SshAgentClient.sign(
            with: key.blob, SshAgentClient.login(as: "git", with: key.blob))
        return (client, client.askInBackground(request))
    }

    /// Waits until an SSH signing request appears in the core snapshot.
    private func waitForRequest() -> SshRequest? {
        wait(for: core, toShow: "pending SSH request") { $0.sshRequest != nil }
        return core.snapshot.sshRequest
    }

    private func waitForNoRequest() {
        wait(for: core, toShow: "SSH request cleared") { $0.sshRequest == nil }
        settle(0.1)
    }

    /// Waits until `count` approval sheets have been requested.
    private func waitForQuestions(_ count: Int, file: StaticString = #filePath, line: UInt = #line) {
        waitUntil("\(count) approval prompt(s)", file: file, line: line) { asked.count >= count }
        XCTAssertEqual(asked.count, count, file: file, line: line)
    }

    private func lock() {
        core.lock()
        settle()
        XCTAssertEqual(core.snapshot.screen, .locked)
    }

    func testTheAgentIsTurnedOnInSettingsWhichSayHowToUseIt() throws {
        try open(agent: false)
        let box = try XCTUnwrap(setting("settings.sshAgent", as: NSButton.self))
        let ask = try XCTUnwrap(setting("settings.sshAgentAsk", as: NSPopUpButton.self))
        XCTAssertEqual(box.title, "Use vault SSH keys with ssh and git")
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(
            ask.itemTitles, ["Every Time", "Once per Unlock", "Never"])
        XCTAssertEqual(ask.titleOfSelectedItem, "Every Time")
        XCTAssertFalse(ask.isEnabled, "approval policy popup should be disabled while agent is off")

        // Socket path and copyable shell/config snippets are shown even when the agent is
        // disabled so the user can configure `ssh` ahead of time.
        let setup = core.sshSetup
        XCTAssertTrue(setup.address.hasSuffix("/ssh-agent.sock"), setup.address)
        XCTAssertEqual(
            setting("settings.ssh.address", as: NSTextField.self)?.stringValue, setup.address)
        try XCTUnwrap(setting("settings.ssh.copyShell", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage.pasteboard.string(forType: .string), setup.shell)
        XCTAssertTrue(setup.shell.hasPrefix("export SSH_AUTH_SOCK="), setup.shell)
        XCTAssertTrue(setup.shell.contains(setup.address))
        XCTAssertNil(stage.pasteboard.string(forType: .concealed), "shell snippet is not a secret")
        try XCTUnwrap(setting("settings.ssh.copyConfig", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage.pasteboard.string(forType: .string), setup.config)
        XCTAssertEqual(setup.config, "Host *\n    IdentityAgent \"\(setup.address)\"\n")

        // When disabled, no socket is listening.
        XCTAssertFalse(FileManager.default.fileExists(atPath: setup.address))
        XCTAssertThrowsError(try SshAgentClient(path: setup.address))

        // Enabling the agent starts the socket immediately and serves the vault's SSH key.
        box.performClick(nil)
        XCTAssertEqual(core.setting(.sshAgent).value, 1)
        XCTAssertEqual(box.state, .on)
        XCTAssertTrue(ask.isEnabled)
        let client = try sshClient(for: core)
        var listed = Data([12, 0, 0, 0, 1])
        listed.append(SshAgentClient.string(key.blob))
        listed.append(SshAgentClient.string(key.name))
        XCTAssertEqual(client.ask(SshAgentClient.list), listed)
        if let window = settings.window {
            render(window, as: "settings-ssh-agent")
        }

        // Changing the approval policy takes effect immediately.
        ask.selectItem(at: 2)
        ask.sendAction(ask.action, to: ask.target)
        XCTAssertEqual(core.setting(.sshAgentAsk).value, 2)
        XCTAssertEqual(ask.titleOfSelectedItem, "Never")
        let signed = client.askInBackground(
            SshAgentClient.sign(with: key.blob, SshAgentClient.login(as: "git", with: key.blob)))
        XCTAssertTrue(SshAgentClient.isSignature(value(of: signed)))
        XCTAssertTrue(asked.isEmpty, "policy set to Never should not prompt")

        // Disabling the agent stops the listener and removes the socket file.
        box.performClick(nil)
        XCTAssertEqual(core.setting(.sshAgent).value, 0)
        XCTAssertFalse(ask.isEnabled)
        let deadline = Date().addingTimeInterval(20)
        while FileManager.default.fileExists(atPath: setup.address), Date() < deadline {
            settle(0.02)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: setup.address))
    }

    func testTheUserIsAskedWhetherAKeyMayBeUsedAndTheAnswerDecides() throws {
        try open()

        // Client requests a signature and blocks while the app displays the approval prompt.
        let first = try askToLogIn()
        let request = try XCTUnwrap(waitForRequest())
        XCTAssertEqual(request.keyName, "Deploy key")
        XCTAssertEqual(request.fingerprint, key.fingerprint)
        XCTAssertEqual(request.use, .login(user: "git"))
        // The connecting peer process is this test host.
        XCTAssertEqual(request.process, "NativeWarden")
        XCTAssertFalse(request.isForwarded)
        XCTAssertTrue(request.needsApproval)
        waitForQuestions(1)
        XCTAssertEqual(asked.first?.request, request)
        XCTAssertTrue(device.reasons.isEmpty, "Touch ID is not enabled and should not be prompted")
        XCTAssertNil(first.answer.value, "SSH client should still be waiting for a response")

        asked[0].answer(true)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: first.answer)))
        waitForNoRequest()
        XCTAssertEqual(takenAway, 0, "answered prompt should not be treated as dismissed")

        // Under "Every Time", a second request prompts again; denying returns SSH failure.
        let second = try askToLogIn()
        let again = try XCTUnwrap(waitForRequest())
        XCTAssertNotEqual(again.id, request.id)
        waitForQuestions(2)
        asked[1].answer(false)
        XCTAssertEqual(value(of: second.answer), SshAgentClient.failure)
        waitForNoRequest()

        // If the SSH client disconnects while waiting, dismiss the pending approval prompt.
        let third = try askToLogIn()
        _ = try XCTUnwrap(waitForRequest())
        waitForQuestions(3)
        third.client.hangUp()
        waitForNoRequest()
        waitUntil("approval prompt dismissed") { takenAway == 1 }
        // A late response for a canceled request is ignored safely.
        asked[2].answer(true)
        settle(0.1)
        XCTAssertNil(core.snapshot.sshRequest)

        // Git commit/tag signing requests are identified as `.git`.
        let client = try sshClient(for: core)
        let signing = client.askInBackground(
            SshAgentClient.sign(with: key.blob, SshAgentClient.sshsig(namespace: "git")))
        XCTAssertEqual(try XCTUnwrap(waitForRequest()).use, .git)
        waitForQuestions(4)
        asked[3].answer(true)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: signing)))
    }

    func testAFingerprintIsTheAnswerWhereTouchIDUnlocksTheVault() throws {
        try open()
        try turnOnTouchID()

        // With Touch ID enabled, biometric approval satisfies the request without a dialog.
        let first = try askToLogIn()
        XCTAssertTrue(SshAgentClient.isSignature(value(of: first.answer)))
        // The LocalAuthentication reason identifies the requester, action, and key name.
        XCTAssertEqual(
            device.reasons,
            ["allow “NativeWarden” to log in to a server as “git” with the SSH key “Deploy key”"])
        XCTAssertTrue(asked.isEmpty, "Touch ID approval should not show a confirmation sheet")
        waitForNoRequest()

        // Canceling Touch ID denies the signing request.
        device.nextFailure = .cancelled
        let second = try askToLogIn()
        XCTAssertEqual(value(of: second.answer), SshAgentClient.failure)
        XCTAssertEqual(device.reasons.count, 2)
        XCTAssertTrue(asked.isEmpty)
        waitForNoRequest()

        // A Touch ID hardware/system failure falls back to an explicit confirmation dialog.
        device.nextFailure = .failed("Touch ID could not be used.")
        let third = try askToLogIn()
        let request = try XCTUnwrap(waitForRequest())
        waitForQuestions(1)
        XCTAssertEqual(device.reasons.count, 3)
        XCTAssertEqual(asked.map(\.request), [request])
        XCTAssertNil(third.answer.value)
        asked[0].answer(true)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: third.answer)))
        XCTAssertEqual(device.reasons.count, 3, "device should be prompted once per request")
    }

    func testARequestThatCameBehindAnotherIsAskedAboutWhenThatOneIsDone() throws {
        try open()
        try turnOnTouchID()

        // Hold the first Touch ID prompt open, cancel the first SSH client, and start a
        // second request while the first prompt is still active. Only one prompt runs at a time.
        device.holdsNextAnswer = true
        let first = try askToLogIn()
        waitUntil("first device prompt active") { self.device.isHolding }
        first.client.hangUp()
        waitForNoRequest()
        let second = try askToLogIn()
        let waiting = try XCTUnwrap(waitForRequest())
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1, "only one device prompt should be active at a time")
        XCTAssertNil(second.answer.value)

        // Completing the stale first prompt must not approve the second request; instead,
        // the queued second request now triggers its own Touch ID prompt.
        device.release()
        waitUntil("second device prompt shown") { self.device.reasons.count == 2 }
        XCTAssertTrue(SshAgentClient.isSignature(value(of: second.answer)))
        XCTAssertEqual(core.snapshot.sshRequest?.id == waiting.id, false)
        XCTAssertTrue(asked.isEmpty, "should prompt via Touch ID rather than falling back to a sheet")
    }

    func testWhatAnotherMachineAsksIsPutInWordsAndAFingerprintIsNoAnswer() throws {
        try open()
        try turnOnTouchID()
        // Set approval policy to Never (applies only to local processes on this Mac).
        core.set(.sshAgentAsk, to: 2)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: try askToLogIn().answer)))
        XCTAssertTrue(asked.isEmpty)
        XCTAssertTrue(device.reasons.isEmpty)

        // Forwarded requests from remote machines always require an explicit dialog prompt
        // (never Touch ID alone) so the user can read the forwarding warning.
        let forwarded = try askToLogIn(fromAnotherMachine: true)
        let request = try XCTUnwrap(waitForRequest())
        XCTAssertTrue(request.isForwarded)
        XCTAssertTrue(request.needsApproval)
        XCTAssertTrue(request.inWords)
        waitForQuestions(1)
        XCTAssertEqual(asked.map(\.request), [request])
        XCTAssertTrue(device.reasons.isEmpty)
        XCTAssertNil(forwarded.answer.value)
        asked[0].answer(true)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: forwarded.answer)))
        waitForNoRequest()

        // While locked, a forwarded request displays a warning on the lock screen. Unlocking
        // with Touch ID only opens the vault and still presents the confirmation dialog.
        lock()
        // Cancel the initial auto-prompt so we can inspect the lock screen text.
        device.nextFailure = .cancelled
        let waiting = try askToLogIn(fromAnotherMachine: true)
        let second = try XCTUnwrap(waitForRequest())
        waitUntil("device unlock prompted") { !device.reasons.isEmpty }
        XCTAssertEqual(device.reasons, ["unlock your vault"])
        let screen = try XCTUnwrap(stage.controller.root.current as? UnlockViewController)
        waitUntil("device unlock canceled") { !screen.isAskingDevice }
        waitUntil("lock screen displays pending SSH request") {
            stage.find("unlock.sshRequest") != nil
        }
        let note = try XCTUnwrap(stage.text("unlock.sshRequest"))
        XCTAssertTrue(note.contains("review and approve using the SSH key"), note)
        XCTAssertTrue(note.contains("another computer"), note)
        XCTAssertEqual(core.snapshot.screen, .locked)

        stage.click("unlock.device")
        wait(for: core, toShow: "vault unlocked") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons, ["unlock your vault", "unlock your vault"])
        waitForQuestions(2)
        XCTAssertEqual(asked.last?.request, second)
        XCTAssertNil(waiting.answer.value, "unlocking with Touch ID should not approve forwarded request")
        asked[1].answer(false)
        XCTAssertEqual(value(of: waiting.answer), SshAgentClient.failure)
        XCTAssertEqual(device.reasons.count, 2)
    }

    func testALockedVaultSaysWhatIsWaitingAndUnlockingIsNotYetAYes() throws {
        try open()
        lock()
        XCTAssertNil(stage.find("unlock.sshRequest"))

        // Public keys stay advertised while locked, so signing requests surface on the lock screen.
        let waiting = try askToLogIn()
        let request = try XCTUnwrap(waitForRequest())
        XCTAssertTrue(request.needsApproval)
        waitUntil("lock screen displays pending SSH request") {
            stage.find("unlock.sshRequest") != nil
        }
        let note = try XCTUnwrap(stage.text("unlock.sshRequest"))
        XCTAssertTrue(note.contains("wants to log in to a server as “git”"), note)
        // Without device unlock, unlocking with the master password leads to the approval dialog.
        XCTAssertTrue(
            note.contains("Unlock the vault to review and approve using the SSH key “Deploy key”"),
            note)
        XCTAssertTrue(asked.isEmpty, "approval sheet should not appear while vault is locked")
        stage.render(as: "unlock-ssh-request")

        // Unlocking with the master password opens the vault, then presents the approval dialog.
        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "vault unlocked", timeout: 60) {
            $0.screen == .unlocked && $0.activity == .idle
        }
        waitForQuestions(1)
        XCTAssertEqual(asked.map(\.request), [request])
        XCTAssertNil(waiting.answer.value)
        asked[0].answer(true)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: waiting.answer)))
        waitForNoRequest()

        // A pending request can be denied while locked, clearing the lock-screen notice.
        lock()
        let refused = try askToLogIn()
        let second = try XCTUnwrap(waitForRequest())
        waitUntil("lock screen displays pending SSH request") {
            stage.find("unlock.sshRequest") != nil
        }
        core.answer(sshRequest: second.id, allow: false)
        XCTAssertEqual(value(of: refused.answer), SshAgentClient.failure)
        waitForNoRequest()
        XCTAssertNil(stage.find("unlock.sshRequest"))

        // With policy set to Never, unlocking automatically fulfills the waiting request.
        // Changing the policy itself is rejected while the vault is locked.
        core.set(.sshAgentAsk, to: 2)
        XCTAssertEqual(core.snapshot.problem?.kind, .locked)
        XCTAssertEqual(core.setting(.sshAgentAsk).value, 0)
        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "vault unlocked", timeout: 60) {
            $0.screen == .unlocked && $0.activity == .idle
        }
        core.set(.sshAgentAsk, to: 2)
        XCTAssertEqual(core.setting(.sshAgentAsk).value, 2)
        lock()
        let released = try askToLogIn()
        XCTAssertFalse(try XCTUnwrap(waitForRequest()).needsApproval)
        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        XCTAssertTrue(SshAgentClient.isSignature(value(of: released.answer, timeout: 60)))
        XCTAssertEqual(asked.count, 1, "no additional approval sheet should appear")
    }

    func testOneFingerprintUnlocksTheVaultAndAnswersWhatWasWaitingForIt() throws {
        try open()
        try turnOnTouchID()
        lock()
        XCTAssertTrue(device.reasons.isEmpty)

        // A local SSH request on a locked vault prompts Touch ID with the request details,
        // unlocking the vault and approving the signature in a single step.
        let waiting = try askToLogIn()
        XCTAssertTrue(SshAgentClient.isSignature(value(of: waiting.answer)))
        XCTAssertEqual(
            device.reasons,
            ["allow “NativeWarden” to log in to a server as “git” with the SSH key “Deploy key”"])
        XCTAssertEqual(core.snapshot.screen, .unlocked)
        XCTAssertTrue(asked.isEmpty)
        waitForNoRequest()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1, "should not re-prompt Touch ID after approval")

        // Canceling Touch ID leaves the vault locked and the request waiting, without
        // automatically re-prompting for the same request.
        lock()
        device.nextFailure = .cancelled
        let second = try askToLogIn()
        let request = try XCTUnwrap(waitForRequest())
        waitUntil("device prompted for SSH request") { device.reasons.count == 2 }
        let screen = try XCTUnwrap(stage.controller.root.current as? UnlockViewController)
        waitUntil("device prompt canceled") { !screen.isAskingDevice }
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 2, "should auto-prompt once per request")
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertEqual(core.snapshot.sshRequest, request)
        XCTAssertNil(second.answer.value)
        XCTAssertNotNil(stage.find("unlock.sshRequest"))
        // Clicking the Touch ID button explicitly unlocks and approves the waiting request.
        stage.click("unlock.device")
        XCTAssertTrue(SshAgentClient.isSignature(value(of: second.answer)))
        XCTAssertEqual(device.reasons.count, 3)
        XCTAssertTrue(asked.isEmpty)
    }

    func testAnSSHKeyItemHelpsToSetSSHUpForOneServer() throws {
        try open(agent: false)
        stage.selectItem(named: "Deploy key")
        settle()
        let detail = try XCTUnwrap(core.snapshot.detail)
        XCTAssertEqual(detail.kind, .sshKey)
        let setup = try XCTUnwrap(core.sshHostSetup(itemID: detail.id))
        XCTAssertEqual(setup.fileName, "deploy-key.pub")
        XCTAssertEqual(setup.publicKey, "\(key.publicKey) Deploy key\n")
        stage.render(as: "item-ssh-key")

        // Copy the per-host `~/.ssh/config` snippet (with a placeholder hostname).
        stage.click("detail.ssh.copyConfig")
        let config = try XCTUnwrap(stage.pasteboard.string(forType: .string))
        XCTAssertEqual(config, setup.config)
        XCTAssertEqual(
            config,
            "Host example.com\n    IdentityAgent \"\(core.sshSetup.address)\"\n"
                + "    IdentityFile ~/.ssh/deploy-key.pub\n    IdentitiesOnly yes\n")
        XCTAssertNil(stage.pasteboard.string(forType: .concealed))

        // Save the matching `.pub` file (public key only, never the private key).
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("nw-keys-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let viewer = try XCTUnwrap(stage.controller.root.vault?.detail)
        var suggested: SshHostSetup?
        viewer.choosePublicKeyDestination = { setup, _, answer in
            suggested = setup
            answer(folder.appendingPathComponent(setup.fileName))
        }
        stage.click("detail.ssh.savePublicKey")
        XCTAssertEqual(suggested?.fileName, "deploy-key.pub")
        // The save panel defaults to `~/.ssh` as provided by the core.
        XCTAssertEqual(suggested?.folder?.lastPathComponent, ".ssh")
        let saved = try String(
            contentsOf: folder.appendingPathComponent("deploy-key.pub"), encoding: .utf8)
        XCTAssertEqual(saved, "\(key.publicKey) Deploy key\n")
        XCTAssertFalse(saved.contains("PRIVATE"))
        // Canceling the save panel writes nothing.
        viewer.choosePublicKeyDestination = { _, _, answer in answer(nil) }
        try FileManager.default.removeItem(at: folder.appendingPathComponent("deploy-key.pub"))
        stage.click("detail.ssh.savePublicKey")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), [])

        // Non-SSH items do not show SSH setup controls.
        let login = try XCTUnwrap(stage.namesListed().first { $0 != "Deploy key" })
        stage.selectItem(named: login)
        settle()
        XCTAssertNil(stage.find("detail.ssh.copyConfig"))
        XCTAssertNil(stage.find("detail.ssh.savePublicKey"))
        XCTAssertNil(core.sshHostSetup(itemID: try XCTUnwrap(core.snapshot.detail).id))
    }

    func testTheQuestionSaysWhoWantsTheKeyAndWhatFor() {
        func request(
            _ use: SshUse, process: String? = "ssh", parent: String? = "git",
            forwarded: Bool = false, asksAfterUnlock: Bool? = nil
        ) -> SshRequest {
            SshRequest(
                id: 1, itemID: "an-id", keyName: "Deploy key", fingerprint: "SHA256:abc", use: use,
                process: process, parent: parent, isForwarded: forwarded, needsApproval: true,
                inWords: forwarded, asksAfterUnlock: asksAfterUnlock ?? forwarded)
        }
        XCTAssertEqual(
            request(.login(user: "git")).purpose,
            "“ssh” (started by “git”) wants to log in to a server as “git”.")
        XCTAssertEqual(
            request(.login(user: ""), parent: nil).purpose, "“ssh” wants to log in to a server.")
        XCTAssertEqual(
            request(.git, process: "ssh-keygen", parent: "git").purpose,
            "“ssh-keygen” (started by “git”) wants to sign a Git commit or tag.")
        // The core includes the parent process only when it differs from the requester.
        XCTAssertEqual(
            request(.signature(namespace: "file"), parent: nil).purpose,
            "“ssh” wants to sign data in the “file” namespace.")
        XCTAssertEqual(
            request(.unknown, process: nil, parent: "zsh").purpose,
            "An application on this Mac wants to create a signature for an unspecified purpose.")
        XCTAssertNil(request(.git).forwardedWarning)
        // Touch ID reason strings complete the system prefix "NativeWarden is trying to…".
        XCTAssertEqual(
            request(.git).proofReason,
            "allow “ssh” (started by “git”) to sign a Git commit or tag with the SSH key “Deploy key”")
        XCTAssertEqual(
            request(.login(user: "root"), parent: nil).proofReason,
            "allow “ssh” to log in to a server as “root” with the SSH key “Deploy key”")
        XCTAssertEqual(
            request(.unknown, process: nil, parent: nil).proofReason,
            "allow an application on this Mac to create a signature with the SSH key “Deploy key”")
        // Lock-screen notices explain whether unlocking approves immediately or prompts next,
        // and include a warning for forwarded requests.
        XCTAssertTrue(
            request(.git, asksAfterUnlock: false).waitingNote
                .contains("Unlock the vault to allow using the SSH key"))
        let asked = request(.git, asksAfterUnlock: true).waitingNote
        XCTAssertTrue(asked.contains("review and approve using the SSH key"), asked)
        XCTAssertFalse(asked.contains("another computer"), asked)
        let fromAfar = request(.git, forwarded: true).waitingNote
        XCTAssertTrue(fromAfar.contains("review and approve using the SSH key"), fromAfar)
        XCTAssertTrue(fromAfar.contains("another computer"), fromAfar)

        let prompt = NSAlert.sshRequestPrompt(request(.login(user: "root")))
        XCTAssertEqual(prompt.messageText, "Allow use of SSH key “Deploy key”?")
        // Default button is Deny so pressing Return by accident never approves key usage.
        XCTAssertEqual(prompt.buttons.map(\.title), ["Deny", "Allow"])
        XCTAssertEqual(prompt.buttons.map(\.keyEquivalent), ["\r", ""])
        XCTAssertEqual(
            prompt.informativeText,
            "“ssh” (started by “git”) wants to log in to a server as “root”.\n\nSHA256:abc")
        XCTAssertEqual(prompt.alertStyle, .warning)

        // Forwarded requests use `.critical` alert style and warn about the remote machine.
        let forwarded = NSAlert.sshRequestPrompt(request(.login(user: "root"), forwarded: true))
        XCTAssertTrue(forwarded.informativeText.contains("another computer"))
        XCTAssertTrue(forwarded.informativeText.contains("SSH agent forwarding"))
        XCTAssertEqual(forwarded.alertStyle, .critical)
    }
}
