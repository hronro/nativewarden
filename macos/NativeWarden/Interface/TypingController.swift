import AppKit

/// Sees a request to type a login into another app through: from the shortcut being
/// pressed there, to the login's fields being typed one at a time where the user's
/// cursor is.
///
/// What it has is the mechanism: listening for the shortcut, saying which window was in
/// front, showing what the core says of the request, and typing what the core hands over.
/// Which logins are for a window, when the user is asked which they mean, what a login has
/// to type and which shortcut types which of it, what a window is remembered by, that the
/// shortcut again puts the list away, and that nothing is handed over before the vault is
/// open and a login that asks for the master password has been given it, are the core's.
///
/// What the core's stages come to here:
///
/// - the vault is locked: the app's own window comes forward at its lock screen, which
///   says what is waiting;
/// - the user is to say which login, or give the master password for one, or nothing typed
///   would reach the window: a small window that takes the keyboard asks or says so;
/// - the login is there to be typed: a panel that floats over everything and takes
///   neither the keyboard nor the front lists what the login has, with a button for each.
///   The app the shortcut was pressed in is put back in front, and a button types its
///   field there, where the cursor is, while that app is the one in front. So does the
///   shortcut the core has for each, which is listened for while the panel is up, and
///   only then: it is how the panel is used from the keyboard.
///
/// It also shows a login's code where the core offers one: after the login was filled in
/// somewhere that had no place for the code, by the browser extension or by AutoFill. That
/// is a panel of the same kind, put beside the fields the login went into, with the code
/// and two buttons, one that copies it and one that types it where the cursor is, in
/// whichever app is in front. Each has a shortcut,
/// which the core says and which is listened for while that panel is up. The two panels
/// are never up together, which is the core's doing, so the shortcuts of one are never
/// taken for the other's.
@MainActor
final class TypingController {
    private let core: Core
    private let system: any TypingSystem
    /// Where the code goes when it is copied: the app's own clipboard, which marks it as
    /// a secret and takes it off again.
    private let clipboard: Clipboard
    /// Shows the app's main window, in front, where the vault is unlocked.
    private let showLockScreen: () -> Void

    /// The window that asks, and the panel that lists what there is to type.
    let chooser = TypingChooserController()
    let panel = TypingPanelController()
    /// The panel a login's code is offered in.
    let codePanel = CodePanelController()
    /// Where the pointer is, for that panel to be put next to. A test says where.
    var pointer: () -> CGPoint? = { NSEvent.mouseLocation }

    /// Puts the window that asks in front of everything, with the keyboard. A test's
    /// window is never put on the user's screen.
    var present: (NSWindow) -> Void = { window in
        NSApp.activate(ignoringOtherApps: true)
        window.center()
        window.makeKeyAndOrderFront(nil)
    }
    /// Puts the panel over everything without taking the keyboard or the front.
    var float: (NSWindow) -> Void = { window in
        window.orderFrontRegardless()
    }

    /// The request that is being seen through, and what was in front when it was made.
    private(set) var target: (request: UInt64, front: TypingFront)?
    /// The request the lock screen was shown for, and the one whose app was put back in
    /// front once its login was there to be typed.
    private var shownLockFor: UInt64?
    private var gaveBackFor: UInt64?
    /// What the settings were when the shortcut was last looked at, and what was then
    /// listened for: the system is asked again only for another shortcut.
    private var appliedSettings: UInt64?
    private var listenedFor: TypingShortcut??
    /// Whether the system gave the app the shortcut, where the settings have it listen
    /// for one. `nil` while logins are not typed.
    private(set) var listens: Bool?
    /// The shortcuts that are listened for while the panel is up, for the things the
    /// login has, by their places, and the places whose shortcut the system gave. `nil`
    /// while there is no panel, and none is listened for.
    private var fieldShortcuts: [Int: TypingShortcut]?
    private var fieldsGiven: Set<Int> = []
    /// The same for what is done with a code while it is offered. They are listened for
    /// as the shortcuts for a login's fields are, each under the place it has here.
    private var codeShortcuts: [OfferedCode.Use: TypingShortcut]?
    private var codeGiven: Set<OfferedCode.Use> = []
    private static let codeUses: [OfferedCode.Use] = [.type, .copy]

    init(
        core: Core, system: any TypingSystem, clipboard: Clipboard,
        showLockScreen: @escaping () -> Void
    ) {
        self.core = core
        self.system = system
        self.clipboard = clipboard
        self.showLockScreen = showLockScreen
        if isHostingTests {
            present = { _ in }
            float = { _ in }
        }
        chooser.onSearch = { [weak core] in core?.typingSearch($0) }
        chooser.onChoose = { [weak core] in core?.typingChoose(itemID: $0, remember: $1) }
        chooser.onPassword = { [weak core] in core?.typingPassword($0) }
        chooser.onCancel = { [weak core] in core?.typingCancel() }
        chooser.onOpenSettings = { [weak system] in system?.showTrustSettings() }
        panel.onType = { [weak self] in self?.type(field: $0) }
        panel.onClose = { [weak core] in core?.typingCancel() }
        codePanel.code = { [weak core] in core?.offeredCode(offer: $0) }
        codePanel.onType = { [weak self] in self?.useCode(.type) }
        codePanel.onCopy = { [weak self] in self?.useCode(.copy) }
        codePanel.onClose = { [weak core] in core?.dismissCode() }
        system.changed = { [weak self] in self?.appsChanged() }
        system.keyboardChanged = { [weak self] in self?.keyboardChanged() }
        core.follow(self) { $0.update() }
        update()
    }

    /// Listens for the shortcut the settings have, or for none where logins are not
    /// typed. Done again whenever a setting has changed, and when the settings ask.
    func listen() {
        let wanted = core.setting(.autotype).value != 0 ? core.typingShortcut : nil
        listenedFor = .some(wanted)
        let isListening = system.listen(for: wanted) { [weak self] in
            self?.shortcutPressed()
        }
        listens = wanted == nil ? nil : isListening
    }

    /// The shortcut was pressed: the core is told what is in front, and says what follows.
    func shortcutPressed() {
        guard let front = system.front() else { return }
        // What is typed reaches no other app until the user has allowed it, which the
        // core is told: it then has the app say so, and nothing else.
        let request = core.typeInto(
            title: front.title, program: front.program, reachable: system.isTrusted)
        guard request != 0 else {
            // Nothing is asked for: logins are not typed just now, or this was the
            // shortcut again in the window whose login is listed, which puts the list
            // away. The core has said which, and what there is to show is drawn.
            update()
            return
        }
        target = (request, front)
        shownLockFor = nil
        gaveBackFor = nil
        update()
    }

    private func update() {
        let snapshot = core.snapshot
        if appliedSettings != snapshot.settingsRevision {
            appliedSettings = snapshot.settingsRevision
            // A setting has changed, which need not have been one of these two.
            let wanted = core.setting(.autotype).value != 0 ? core.typingShortcut : nil
            if listenedFor != .some(wanted) {
                listen()
            }
        }
        // One panel gives up its shortcuts before the other takes its own: the system
        // has one set of them at a time.
        if snapshot.code == nil {
            hideCodePanel()
        }
        updateTyping(snapshot)
        if let offered = snapshot.code {
            showCode(offered)
        }
    }

    private func updateTyping(_ snapshot: Snapshot) {
        // Only the request that was made here, for the app it is known to be for.
        guard let target, let typing = snapshot.typing, typing.request == target.request else {
            // The question is over without a login to type: the user said no, or it was
            // left too long. This app came forward to ask it, and where it is still the
            // one in front, the app it asked for goes back there, with the keyboard.
            if chooser.isShown, let target, system.front() == nil,
                system.isRunning(target.front.app)
            {
                system.bringForward(target.front.app)
            }
            chooser.hide()
            hidePanel()
            return
        }
        switch typing.stage {
        case .unlock:
            chooser.hide()
            hidePanel()
            if shownLockFor != typing.request {
                shownLockFor = typing.request
                showLockScreen()
            }
        case .choose, .password, .unreachable:
            hidePanel()
            let wasShown = chooser.isShown
            chooser.show(typing, isChecking: snapshot.activity == .verifying)
            if !wasShown {
                present(chooser.window)
            }
        case .fields:
            chooser.hide()
            let wasShown = panel.isShown
            panel.show(
                typing, app: target.front.name, canType: system.isInFront(target.front.app),
                shortcuts: listenForFields(of: typing), beside: target.front.windowFrame)
            if !wasShown {
                float(panel.window)
            }
            // This app came forward to ask something, or to be unlocked. The app that
            // is typed into goes back in front, for the cursor to be put where the
            // first thing goes.
            if gaveBackFor != typing.request {
                gaveBackFor = typing.request
                if !system.isInFront(target.front.app) {
                    system.bringForward(target.front.app)
                }
            }
        }
    }

    /// Another app has come in front, or one has quit. What is typed goes to whatever is
    /// in front, so the panel's buttons are for use only while that is the app the
    /// request was made in, and a request whose app has gone is over.
    private func appsChanged() {
        if codePanel.isShown {
            codePanel.setCanType(system.front() != nil)
        }
        guard let target, core.snapshot.typing?.request == target.request else { return }
        if !system.isRunning(target.front.app) {
            core.typingCancel()
        } else {
            panel.setCanType(system.isInFront(target.front.app))
        }
    }

    /// Takes the panel off the screen, and listens no longer for the shortcuts that go
    /// with it: they are other apps' to use again.
    private func hidePanel() {
        panel.hide()
        guard fieldShortcuts != nil else { return }
        fieldShortcuts = nil
        fieldsGiven = []
        _ = system.listen(forFields: [:]) { _ in }
    }

    /// Listens for the shortcut the core has for each of the things the login has, while
    /// the panel lists them, and returns the ones the system gave, which are the ones the
    /// panel draws. The system is asked again only for other shortcuts.
    private func listenForFields(of typing: Typing) -> [Int: TypingShortcut] {
        var wanted: [Int: TypingShortcut] = [:]
        for field in typing.fields.indices {
            wanted[field] = core.typingFieldShortcut(field)
        }
        if fieldShortcuts != wanted {
            fieldShortcuts = wanted
            fieldsGiven = system.listen(forFields: wanted) { [weak self] in
                self?.type(field: $0)
            }
        }
        return wanted.filter { fieldsGiven.contains($0.key) }
    }

    /// The keyboard is laid out otherwise than it was. A shortcut is listened for by
    /// where its key is, so each is listened for anew, where its key is now.
    private func keyboardChanged() {
        listen()
        if let fieldShortcuts {
            fieldsGiven = system.listen(forFields: fieldShortcuts) { [weak self] in
                self?.type(field: $0)
            }
        } else if let codeShortcuts {
            listenForCode(codeShortcuts)
        }
        update()
    }

    // MARK: A login's code, offered once the login was filled in

    /// Shows the code the core offers, in its panel, and listens for the shortcuts that
    /// go with it.
    private func showCode(_ offered: OfferedCode) {
        let wasShown = codePanel.isShown
        // Beside the fields the login went into, which the browser extension says. What
        // fills logins in for the system does not: there the field that was filled in is
        // the one with the keyboard, which the system is asked for. And where neither is
        // known, where the pointer is.
        codePanel.show(
            offered, shortcuts: listenForCode(of: offered), canType: system.front() != nil,
            beside: wasShown ? nil : offered.near ?? system.focusedFrame(),
            near: wasShown ? nil : pointer())
        if !wasShown {
            float(codePanel.window)
        }
    }

    /// Takes that panel off the screen, and listens no longer for the shortcuts that go
    /// with it.
    private func hideCodePanel() {
        codePanel.hide()
        guard codeShortcuts != nil else { return }
        codeShortcuts = nil
        codeGiven = []
        _ = system.listen(forFields: [:]) { _ in }
    }

    /// Listens for the shortcut the core has for each thing that is done with the code,
    /// while the panel shows it, and returns the ones the system gave, which are the ones
    /// the panel draws. The system is asked again only for other shortcuts.
    private func listenForCode(of offered: OfferedCode) -> [OfferedCode.Use: TypingShortcut] {
        var wanted: [OfferedCode.Use: TypingShortcut] = [:]
        for use in Self.codeUses where use == .copy || offered.types {
            wanted[use] = core.codeShortcut(use)
        }
        if codeShortcuts != wanted {
            codeShortcuts = wanted
            listenForCode(wanted)
        }
        return wanted.filter { codeGiven.contains($0.key) }
    }

    private func listenForCode(_ wanted: [OfferedCode.Use: TypingShortcut]) {
        var byPlace: [Int: TypingShortcut] = [:]
        for (place, use) in Self.codeUses.enumerated() {
            byPlace[place] = wanted[use]
        }
        let given = system.listen(forFields: byPlace) { [weak self] place in
            guard Self.codeUses.indices.contains(place) else { return }
            self?.useCode(Self.codeUses[place])
        }
        codeGiven = Set(given.compactMap { Self.codeUses.indices.contains($0) ? Self.codeUses[$0] : nil })
    }

    /// Copies the code, or types it where the cursor is. A button of the panel asks for
    /// it, and so does its shortcut. Either is the end of the offer, which is the core's
    /// to say: the code is taken from it only at the moment it is used.
    private func useCode(_ use: OfferedCode.Use) {
        guard let offered = core.snapshot.code, codePanel.isShown else { return }
        let offer = offered.offer
        switch use {
        case .copy:
            if let code = core.takeCodeToCopy(offer: offer) {
                clipboard.copy(code, isSecret: true)
            }
        case .type:
            guard offered.types else { return }
            // What is typed reaches no other app until the user has allowed it. They
            // are shown where that is done, and the offer stands.
            guard system.isTrusted else { return system.showTrustSettings() }
            // It is typed into the app that is in front, which is never this one.
            guard system.front() != nil else { return codePanel.setCanType(false) }
            // A shortcut is pressed with keys held that make a command of whatever is
            // typed with them. So the keys are let go of first, and the code is not
            // taken from the core until they have been.
            system.whenModifiersAreUp { [weak self] areUp in
                guard areUp, let self, self.system.front() != nil,
                    self.core.snapshot.code?.offer == offer,
                    var text = self.core.takeCodeToType(offer: offer)
                else { return }
                self.system.type(text)
                // What was typed is not kept: this copy is written over.
                for index in text.indices {
                    text[index] = 0
                }
            }
        }
    }

    /// Types one of the things the login has, where the cursor is, in the app the request
    /// was made in: that app is the one in front, or nothing is taken and nothing typed.
    /// A button of the panel asks for it, and so does the shortcut for its row.
    ///
    /// A shortcut is pressed with keys held that make a command of whatever is typed with
    /// them. So the keys are let go of first, and nothing is taken from the core until
    /// they have been: a secret does not wait here.
    private func type(field: Int) {
        guard let target, canType(into: target) else { return }
        let request = target.request
        system.whenModifiersAreUp { [weak self] areUp in
            guard areUp else { return }
            self?.typeNow(request: request, field: field)
        }
    }

    /// Whether something of this request's login is typed just now: the login is listed,
    /// and the app it is for is the one in front. Where that app is not, the panel says
    /// what to do.
    private func canType(into target: (request: UInt64, front: TypingFront)) -> Bool {
        guard let typing = core.snapshot.typing, typing.request == target.request,
            typing.stage == .fields
        else { return false }
        guard system.isInFront(target.front.app) else {
            panel.setCanType(false)
            return false
        }
        return true
    }

    /// Types it, once no key is held. It is looked at again whether it is still to be
    /// typed: another app may have come in front meanwhile, or the request be over.
    private func typeNow(request: UInt64, field: Int) {
        guard let target, target.request == request, canType(into: target),
            var text = core.takeTyping(request: request, field: field)
        else { return }
        system.type(text)
        // What was typed is not kept: this copy is written over.
        for index in text.indices {
            text[index] = 0
        }
    }
}

// MARK: - Words

extension Typing.Field {
    /// What the field is called, where the panel lists it: the app's word for the ones
    /// every login has, and its owner's for one of the item's own.
    var title: String {
        switch kind {
        case .username: String(localized: "Username")
        case .password: String(localized: "Password")
        case .code: String(localized: "Verification Code")
        case .custom: label
        }
    }
}

extension Typing {
    /// What is said where the vault is locked and the request waits for that to change.
    var waitingNote: String {
        String(localized: "Unlock the vault to type a login into “\(window)”.")
    }
}
