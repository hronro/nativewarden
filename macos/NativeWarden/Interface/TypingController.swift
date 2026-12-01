import AppKit

/// Sees a request to type a login into another app through: from the shortcut being
/// pressed there, to the login's fields being typed one at a time where the user's
/// cursor is.
///
/// What it has is the mechanism: listening for the shortcut, saying which window was in
/// front, showing what the core says of the request, and typing what the core hands over.
/// Which logins are for a window, when the user is asked which they mean, what a login has
/// to type, and that nothing is handed over before the vault is open and a login that asks
/// for the master password has been given it, are the core's.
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
///   field there, where the cursor is, while that app is the one in front.
@MainActor
final class TypingController {
    private let core: Core
    private let system: any TypingSystem
    /// Shows the app's main window, in front, where the vault is unlocked.
    private let showLockScreen: () -> Void

    /// The window that asks, and the panel that lists what there is to type.
    let chooser = TypingChooserController()
    let panel = TypingPanelController()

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

    init(core: Core, system: any TypingSystem, showLockScreen: @escaping () -> Void) {
        self.core = core
        self.system = system
        self.showLockScreen = showLockScreen
        if isHostingTests {
            present = { _ in }
            float = { _ in }
        }
        chooser.onSearch = { [weak core] in core?.typingSearch($0) }
        chooser.onChoose = { [weak core] in core?.typingChoose(itemID: $0) }
        chooser.onPassword = { [weak core] in core?.typingPassword($0) }
        chooser.onCancel = { [weak core] in core?.typingCancel() }
        chooser.onOpenSettings = { [weak system] in system?.showTrustSettings() }
        panel.onType = { [weak self] in self?.type(field: $0) }
        panel.onClose = { [weak core] in core?.typingCancel() }
        system.changed = { [weak self] in self?.appsChanged() }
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
        guard request != 0 else { return }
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
            panel.hide()
            return
        }
        switch typing.stage {
        case .unlock:
            chooser.hide()
            panel.hide()
            if shownLockFor != typing.request {
                shownLockFor = typing.request
                showLockScreen()
            }
        case .choose, .password, .unreachable:
            panel.hide()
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
                beside: target.front.windowFrame)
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
        guard let target, core.snapshot.typing?.request == target.request else { return }
        if !system.isRunning(target.front.app) {
            core.typingCancel()
        } else {
            panel.setCanType(system.isInFront(target.front.app))
        }
    }

    /// Types one of the things the login has, where the cursor is, in the app the request
    /// was made in: that app is the one in front, or nothing is taken and nothing typed.
    private func type(field: Int) {
        guard let target, let typing = core.snapshot.typing, typing.request == target.request,
            typing.stage == .fields
        else { return }
        guard system.isInFront(target.front.app) else {
            panel.setCanType(false)
            return
        }
        guard var text = core.takeTyping(request: target.request, field: field) else { return }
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
