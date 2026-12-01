import AppKit
import XCTest

@testable import NativeWarden

/// The SSH agent, as the app is its face: turning it on, being asked whether a key may be
/// used, and setting `ssh` up to use one.
///
/// The asking is done as `ssh` does it, over the agent's own socket, so everything between
/// that socket and the button the user presses is the real thing. The vault is one of
/// Bitwarden's test accounts with an SSH key item added, on disk, with no server anywhere.
@MainActor
final class SshAgentTests: XCTestCase {
    private var stage: Stage!
    private var core: Core { stage.core }
    private var device: FakeDeviceUnlocker { stage.device }
    private var settings: SettingsWindowController!
    private var key: SshKeyFixture!
    private var password = ""

    /// The questions that were put to the user as a sheet, and for each how to answer it.
    private var asked: [(request: SshRequest, answer: (Bool) -> Void)] = []
    /// How many of those questions were taken away again unanswered.
    private var takenAway = 0

    private func open(agent: Bool = true) throws {
        key = try SshKeyFixture()
        password = try Vector(named: Vector.classic).password
        stage = Stage(core: try makeUnlockedCore(in: self, withSshKey: true, hostsAgent: true))
        settings = SettingsWindowController(
            core: core, deviceUnlocker: stage.device, clipboard: stage.clipboard,
            loginItem: FakeLoginItem(), autoFill: FakeAutoFill(), typing: FakeTyping())
        // A test has no sheet to press a button on. It is handed the question instead.
        stage.controller.sshRequests?.ask = { [unowned self] request, _, answer in
            asked.append((request, answer))
            return { [unowned self] in takenAway += 1 }
        }
        if agent {
            core.set(.sshAgent, to: 1)
        }
        // Turning Touch ID on takes the master password, which the test gives.
        settings.askForPassword = { [unowned self] _, answer in answer(password) }
    }

    /// Turns on unlocking with a fingerprint, in the settings, as the user would.
    private func turnOnTouchID() throws {
        try XCTUnwrap(setting("settings.unlock.fingerprint", as: NSButton.self)).performClick(nil)
        wait(for: core, toShow: "Touch ID set up", timeout: 60) {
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

    /// Asks the agent to sign a login as `git` with the key, on a connection of its own.
    private func askToLogIn(fromAnotherMachine: Bool = false) throws -> (
        client: SshAgentClient, answer: SshAnswer
    ) {
        let client = try sshClient(for: core)
        if fromAnotherMachine {
            // What ssh says first on a connection it forwards the agent over.
            _ = client.ask(SshAgentClient.bind(forwarding: true))
        }
        let request = SshAgentClient.sign(
            with: key.blob, SshAgentClient.login(as: "git", with: key.blob))
        return (client, client.askInBackground(request))
    }

    /// Waits until a request is waiting for the user.
    private func waitForRequest() -> SshRequest? {
        wait(for: core, toShow: "a request to use the key") { $0.sshRequest != nil }
        return core.snapshot.sshRequest
    }

    private func waitForNoRequest() {
        wait(for: core, toShow: "no request waiting") { $0.sshRequest == nil }
        settle(0.1)
    }

    /// Waits until this many questions have been put to the user as a sheet.
    private func waitForQuestions(_ count: Int, file: StaticString = #filePath, line: UInt = #line) {
        waitUntil("\(count) questions asked", file: file, line: line) { asked.count >= count }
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
        XCTAssertEqual(box.title, "Let ssh and git use the SSH keys in the vault")
        XCTAssertEqual(box.state, .off)
        XCTAssertEqual(
            ask.itemTitles, ["Every Time", "The First Time After Unlocking", "Never"])
        XCTAssertEqual(ask.titleOfSelectedItem, "Every Time")
        XCTAssertFalse(ask.isEnabled, "when it asks is a question only while it is on")

        // Where it listens, and the lines that point ssh there, are there to be copied
        // whether or not it is on: the user sets ssh up once.
        let setup = core.sshSetup
        XCTAssertTrue(setup.address.hasSuffix("/ssh-agent.sock"), setup.address)
        XCTAssertEqual(
            setting("settings.ssh.address", as: NSTextField.self)?.stringValue, setup.address)
        try XCTUnwrap(setting("settings.ssh.copyShell", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage.pasteboard.string(forType: .string), setup.shell)
        XCTAssertTrue(setup.shell.hasPrefix("export SSH_AUTH_SOCK="), setup.shell)
        XCTAssertTrue(setup.shell.contains(setup.address))
        XCTAssertNil(stage.pasteboard.string(forType: .concealed), "it is no secret")
        try XCTUnwrap(setting("settings.ssh.copyConfig", as: NSButton.self)).performClick(nil)
        XCTAssertEqual(stage.pasteboard.string(forType: .string), setup.config)
        XCTAssertEqual(setup.config, "Host *\n    IdentityAgent \"\(setup.address)\"\n")

        // Off, nothing listens.
        XCTAssertFalse(FileManager.default.fileExists(atPath: setup.address))
        XCTAssertThrowsError(try SshAgentClient(path: setup.address))

        // Turned on, it listens at once, and lists the vault's key under the item's name.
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

        // When it asks is chosen here and holds at once.
        ask.selectItem(at: 2)
        ask.sendAction(ask.action, to: ask.target)
        XCTAssertEqual(core.setting(.sshAgentAsk).value, 2)
        XCTAssertEqual(ask.titleOfSelectedItem, "Never")
        let signed = client.askInBackground(
            SshAgentClient.sign(with: key.blob, SshAgentClient.login(as: "git", with: key.blob)))
        XCTAssertTrue(SshAgentClient.isSignature(value(of: signed)))
        XCTAssertTrue(asked.isEmpty, "set never to ask, nothing is asked")

        // Turned off, it stops listening.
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

        // ssh asks, somewhere else, and waits. The app says what it is asked.
        let first = try askToLogIn()
        let request = try XCTUnwrap(waitForRequest())
        XCTAssertEqual(request.keyName, "Deploy key")
        XCTAssertEqual(request.fingerprint, key.fingerprint)
        XCTAssertEqual(request.use, .login(user: "git"))
        // The program at the other end of the socket is the one these tests run in.
        XCTAssertEqual(request.process, "NativeWarden")
        XCTAssertFalse(request.isForwarded)
        XCTAssertTrue(request.needsApproval)
        waitForQuestions(1)
        XCTAssertEqual(asked.first?.request, request)
        XCTAssertTrue(device.reasons.isEmpty, "Touch ID is not set up, and is not asked")
        XCTAssertNil(first.answer.value, "ssh is still waiting")

        asked[0].answer(true)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: first.answer)))
        waitForNoRequest()
        XCTAssertEqual(takenAway, 0, "an answered question is not taken away")

        // Every time means the next one is asked about as well. This time the answer is no.
        let second = try askToLogIn()
        let again = try XCTUnwrap(waitForRequest())
        XCTAssertNotEqual(again.id, request.id)
        waitForQuestions(2)
        asked[1].answer(false)
        XCTAssertEqual(value(of: second.answer), SshAgentClient.failure)
        waitForNoRequest()

        // A program that gives up takes its question with it.
        let third = try askToLogIn()
        _ = try XCTUnwrap(waitForRequest())
        waitForQuestions(3)
        third.client.hangUp()
        waitForNoRequest()
        waitUntil("the question taken away") { takenAway == 1 }
        // An answer that comes too late changes nothing.
        asked[2].answer(true)
        settle(0.1)
        XCTAssertNil(core.snapshot.sshRequest)

        // Signing for git is said to be that.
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

        // The proof is asked for in so many words, and giving it is the yes. What stands in
        // for the sensor here answers at once, so the request is gone as soon as it came.
        let first = try askToLogIn()
        XCTAssertTrue(SshAgentClient.isSignature(value(of: first.answer)))
        // All the system's prompt says is this sentence, so who asks and what for are in it.
        XCTAssertEqual(
            device.reasons,
            ["let “NativeWarden” log in to a server as “git” with the SSH key “Deploy key”"])
        XCTAssertTrue(asked.isEmpty, "no second question in a sheet")
        waitForNoRequest()

        // Calling it off is the no.
        device.nextFailure = .cancelled
        let second = try askToLogIn()
        XCTAssertEqual(value(of: second.answer), SshAgentClient.failure)
        XCTAssertEqual(device.reasons.count, 2)
        XCTAssertTrue(asked.isEmpty)
        waitForNoRequest()

        // Touch ID failing is not a no: the question is put in words instead, once.
        device.nextFailure = .failed("Touch ID could not be used.")
        let third = try askToLogIn()
        let request = try XCTUnwrap(waitForRequest())
        waitForQuestions(1)
        XCTAssertEqual(device.reasons.count, 3)
        XCTAssertEqual(asked.map(\.request), [request])
        XCTAssertNil(third.answer.value)
        asked[0].answer(true)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: third.answer)))
        XCTAssertEqual(device.reasons.count, 3, "the device is asked once for each request")
    }

    func testARequestThatCameBehindAnotherIsAskedAboutWhenThatOneIsDone() throws {
        try open()
        try turnOnTouchID()

        // The system's prompt stays up until a finger comes. Meanwhile whoever asked gives
        // up, and something else asks: with a prompt up already, no second one is raised.
        device.holdsNextAnswer = true
        let first = try askToLogIn()
        waitUntil("the device asked about the first") { self.device.isHolding }
        first.client.hangUp()
        waitForNoRequest()
        let second = try askToLogIn()
        let waiting = try XCTUnwrap(waitForRequest())
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1, "one prompt at a time")
        XCTAssertNil(second.answer.value)

        // The old prompt is answered at last. It was about a request that is gone, so it
        // is the yes to nothing; and the one that came behind it is asked about in its
        // turn, which it used not to be until something else happened.
        device.release()
        waitUntil("the device asked about the second") { self.device.reasons.count == 2 }
        XCTAssertTrue(SshAgentClient.isSignature(value(of: second.answer)))
        XCTAssertEqual(core.snapshot.sshRequest?.id == waiting.id, false)
        XCTAssertTrue(asked.isEmpty, "and not in words: the device had not been asked about it")
    }

    func testWhatAnotherMachineAsksIsPutInWordsAndAFingerprintIsNoAnswer() throws {
        try open()
        try turnOnTouchID()
        // Set never to ask, which is about programs on this Mac.
        core.set(.sshAgentAsk, to: 2)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: try askToLogIn().answer)))
        XCTAssertTrue(asked.isEmpty)
        XCTAssertTrue(device.reasons.isEmpty)

        // A request that comes over a forwarded connection is asked about all the same,
        // and in words: the device is not asked, since a touch says nothing about having
        // read where this comes from.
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

        // With the vault locked, the lock screen says that unlocking is not yet the yes,
        // and what there is to be wary of. A fingerprint opens the vault and no more: its
        // prompt says nothing of the key, and the question follows.
        lock()
        // What stands in for the sensor answers at once; calling the first asking off
        // leaves the lock screen there to be read.
        device.nextFailure = .cancelled
        let waiting = try askToLogIn(fromAnotherMachine: true)
        let second = try XCTUnwrap(waitForRequest())
        waitUntil("the device asked to unlock") { !device.reasons.isEmpty }
        XCTAssertEqual(device.reasons, ["unlock your vault"])
        let screen = try XCTUnwrap(stage.controller.root.current as? UnlockViewController)
        waitUntil("the asking called off") { !screen.isAskingDevice }
        waitUntil("the lock screen saying what is waiting") {
            stage.find("unlock.sshRequest") != nil
        }
        let note = try XCTUnwrap(stage.text("unlock.sshRequest"))
        XCTAssertTrue(note.contains("to be asked whether it may use the SSH key"), note)
        XCTAssertTrue(note.contains("another computer"), note)
        XCTAssertEqual(core.snapshot.screen, .locked)

        stage.click("unlock.device")
        wait(for: core, toShow: "the open vault") { $0.screen == .unlocked }
        XCTAssertEqual(device.reasons, ["unlock your vault", "unlock your vault"])
        waitForQuestions(2)
        XCTAssertEqual(asked.last?.request, second)
        XCTAssertNil(waiting.answer.value, "the fingerprint was not the yes")
        asked[1].answer(false)
        XCTAssertEqual(value(of: waiting.answer), SshAgentClient.failure)
        XCTAssertEqual(device.reasons.count, 2)
    }

    func testALockedVaultSaysWhatIsWaitingAndUnlockingIsNotYetAYes() throws {
        try open()
        lock()
        XCTAssertNil(stage.find("unlock.sshRequest"))

        // The key is still offered, so ssh asks, and the lock screen says what for.
        let waiting = try askToLogIn()
        let request = try XCTUnwrap(waitForRequest())
        XCTAssertTrue(request.needsApproval)
        waitUntil("the lock screen saying what is waiting") {
            stage.find("unlock.sshRequest") != nil
        }
        let note = try XCTUnwrap(stage.text("unlock.sshRequest"))
        XCTAssertTrue(note.contains("wants to log in to a server as “git”"), note)
        // Nothing here unlocks the vault with the device, so unlocking only leads to the
        // question, and the note says so.
        XCTAssertTrue(
            note.contains("Unlock the vault to be asked whether it may use the SSH key “Deploy key”"),
            note)
        XCTAssertTrue(asked.isEmpty, "there is nothing to say yes to while it is locked")
        stage.render(as: "unlock-ssh-request")

        // The master password unlocks, and then the question is asked: knowing the
        // password is not the same as having read what it was for.
        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "the open vault", timeout: 60) {
            $0.screen == .unlocked && $0.activity == .idle
        }
        waitForQuestions(1)
        XCTAssertEqual(asked.map(\.request), [request])
        XCTAssertNil(waiting.answer.value)
        asked[0].answer(true)
        XCTAssertTrue(SshAgentClient.isSignature(value(of: waiting.answer)))
        waitForNoRequest()

        // Left locked, with the answer no, it is refused, and the note goes.
        lock()
        let refused = try askToLogIn()
        let second = try XCTUnwrap(waitForRequest())
        waitUntil("the lock screen saying what is waiting") {
            stage.find("unlock.sshRequest") != nil
        }
        core.answer(sshRequest: second.id, allow: false)
        XCTAssertEqual(value(of: refused.answer), SshAgentClient.failure)
        waitForNoRequest()
        XCTAssertNil(stage.find("unlock.sshRequest"))

        // Set never to ask, unlocking is all a request waits for. It is set with the vault
        // open: a locked one lets no setting be changed, and least of all this one.
        core.set(.sshAgentAsk, to: 2)
        XCTAssertEqual(core.snapshot.problem?.kind, .locked)
        XCTAssertEqual(core.setting(.sshAgentAsk).value, 0)
        stage.type(password, into: "unlock.password")
        stage.click("unlock.submit")
        wait(for: core, toShow: "the open vault", timeout: 60) {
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
        XCTAssertEqual(asked.count, 1, "nothing more was asked")
    }

    func testOneFingerprintUnlocksTheVaultAndAnswersWhatWasWaitingForIt() throws {
        try open()
        try turnOnTouchID()
        lock()
        XCTAssertTrue(device.reasons.isEmpty)

        // ssh asks. The lock screen asks for the fingerprint, saying what it is for, and
        // the one proof opens the vault and allows the key.
        let waiting = try askToLogIn()
        XCTAssertTrue(SshAgentClient.isSignature(value(of: waiting.answer)))
        XCTAssertEqual(
            device.reasons,
            ["let “NativeWarden” log in to a server as “git” with the SSH key “Deploy key”"])
        XCTAssertEqual(core.snapshot.screen, .unlocked)
        XCTAssertTrue(asked.isEmpty)
        waitForNoRequest()
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 1, "and is not asked for again afterwards")

        // Called off, the vault stays locked and the request goes on waiting for the
        // master password. The device is not asked a second time for the same request.
        lock()
        device.nextFailure = .cancelled
        let second = try askToLogIn()
        let request = try XCTUnwrap(waitForRequest())
        waitUntil("the device asked about the request") { device.reasons.count == 2 }
        let screen = try XCTUnwrap(stage.controller.root.current as? UnlockViewController)
        waitUntil("the asking called off") { !screen.isAskingDevice }
        settle(0.2)
        XCTAssertEqual(device.reasons.count, 2, "once for each request")
        XCTAssertEqual(core.snapshot.screen, .locked)
        XCTAssertEqual(core.snapshot.sshRequest, request)
        XCTAssertNil(second.answer.value)
        XCTAssertNotNil(stage.find("unlock.sshRequest"))
        // The button is the user saying so, and does both.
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

        // The lines for ssh's configuration, with a stand-in for the server.
        stage.click("detail.ssh.copyConfig")
        let config = try XCTUnwrap(stage.pasteboard.string(forType: .string))
        XCTAssertEqual(config, setup.config)
        XCTAssertEqual(
            config,
            "Host example.com\n    IdentityAgent \"\(core.sshSetup.address)\"\n"
                + "    IdentityFile ~/.ssh/deploy-key.pub\n    IdentitiesOnly yes\n")
        XCTAssertNil(stage.pasteboard.string(forType: .concealed))

        // And the file those lines name: the public half, which is no secret.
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
        // Where the panel starts is the folder the lines look in, which the core names.
        XCTAssertEqual(suggested?.folder?.lastPathComponent, ".ssh")
        let saved = try String(
            contentsOf: folder.appendingPathComponent("deploy-key.pub"), encoding: .utf8)
        XCTAssertEqual(saved, "\(key.publicKey) Deploy key\n")
        XCTAssertFalse(saved.contains("PRIVATE"))
        // Asked where, and told nowhere, nothing is written.
        viewer.choosePublicKeyDestination = { _, _, answer in answer(nil) }
        try FileManager.default.removeItem(at: folder.appendingPathComponent("deploy-key.pub"))
        stage.click("detail.ssh.savePublicKey")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), [])

        // An item of another kind has no key to set up.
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
            "“ssh”, started by “git”, wants to log in to a server as “git”.")
        XCTAssertEqual(
            request(.login(user: ""), parent: nil).purpose, "“ssh” wants to log in to a server.")
        XCTAssertEqual(
            request(.git, process: "ssh-keygen", parent: "git").purpose,
            "“ssh-keygen”, started by “git”, wants to sign a commit or a tag for git.")
        // The core names the program that started the one that asks only where that says
        // more: one called the same is not named, and the core's own tests say so.
        XCTAssertEqual(
            request(.signature(namespace: "file"), parent: nil).purpose,
            "“ssh” wants to sign something of the kind “file”.")
        XCTAssertEqual(
            request(.unknown, process: nil, parent: "zsh").purpose,
            "A program on this Mac wants a signature, and does not say what for.")
        XCTAssertNil(request(.git).forwardedWarning)
        // What a fingerprint is asked for says as much, in the one sentence there is room
        // for: it finishes "NativeWarden is trying to…".
        XCTAssertEqual(
            request(.git).proofReason,
            "let “ssh”, started by “git”, sign a commit or a tag for git with the SSH key “Deploy key”")
        XCTAssertEqual(
            request(.login(user: "root"), parent: nil).proofReason,
            "let “ssh” log in to a server as “root” with the SSH key “Deploy key”")
        XCTAssertEqual(
            request(.unknown, process: nil, parent: nil).proofReason,
            "let a program on this Mac make a signature with the SSH key “Deploy key”")
        // Where the request waits for the vault to be unlocked, the note says what
        // unlocking comes to, which the core says: the yes, or only the question. One from
        // another machine says that as well.
        XCTAssertTrue(
            request(.git, asksAfterUnlock: false).waitingNote
                .contains("Unlock the vault to let it use the SSH key"))
        let asked = request(.git, asksAfterUnlock: true).waitingNote
        XCTAssertTrue(asked.contains("to be asked whether it may use the SSH key"), asked)
        XCTAssertFalse(asked.contains("another computer"), asked)
        let fromAfar = request(.git, forwarded: true).waitingNote
        XCTAssertTrue(fromAfar.contains("to be asked whether it may use the SSH key"), fromAfar)
        XCTAssertTrue(fromAfar.contains("another computer"), fromAfar)

        let prompt = NSAlert.sshRequestPrompt(request(.login(user: "root")))
        XCTAssertEqual(prompt.messageText, "Allow the SSH key “Deploy key” to be used?")
        // The question comes up over whatever was being done. Return says no, as Escape
        // does, and yes takes a click.
        XCTAssertEqual(prompt.buttons.map(\.title), ["Deny", "Allow"])
        XCTAssertEqual(prompt.buttons.map(\.keyEquivalent), ["\r", ""])
        XCTAssertEqual(
            prompt.informativeText,
            "“ssh”, started by “git”, wants to log in to a server as “root”.\n\nSHA256:abc")
        XCTAssertEqual(prompt.alertStyle, .warning)

        // From another machine, that is said, and the question looks the part.
        let forwarded = NSAlert.sshRequestPrompt(request(.login(user: "root"), forwarded: true))
        XCTAssertTrue(forwarded.informativeText.contains("another computer"))
        XCTAssertTrue(forwarded.informativeText.contains("forwards your SSH agent"))
        XCTAssertEqual(forwarded.alertStyle, .critical)
    }
}
