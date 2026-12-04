import CNativeWarden
import Foundation

/// How things stand between what fills logins in and the app that holds the vault.
enum FillerState: Equatable, Sendable {
    /// Nothing answers: the app is not running.
    case unreachable
    /// The app answers and is another version than this, as it is between an update and
    /// the next time the app is started.
    case incompatible
    case loggedOut
    case locked
    case unlocked
    /// Something answers where the app is expected, and it is not the app: it was not
    /// signed by whoever signed this. Nothing was said to it.
    case untrusted
}

/// A login that can be offered. Nothing in it is secret.
struct FillCandidate: Equatable, Sendable {
    let id: String
    let name: String
    let username: String?
    /// Whether it asks for the master password again before it gives anything.
    let asksAgain: Bool
}

/// What is filled in.
struct FillCredential: Sendable {
    let username: String
    let password: String
    /// The authenticator's code for now, for a login that has an authenticator key.
    let code: String?
}

/// Why the app gave nothing.
enum FillProblem: Error, Equatable, Sendable {
    /// The item asks for the master password again.
    case passwordRequired
    case wrongPassword
    case locked
    case notFound
    /// The app did not answer.
    case unreachable
    /// Anything else, in the app's words where it had some.
    case other(String)
}

/// A client of the app that holds the vault, for what fills logins in: the app's AutoFill
/// extension, which the system keeps in a sandbox of its own, with no vault and no keys.
/// Everything it knows it asks the app, over a socket in the one directory the two share.
///
/// What is asked and what is answered is the core's: this wraps its C functions. They wait
/// for the app, and unlocking takes as long as it does anywhere, so each is run off the
/// main thread, one at a time.
final class Filler: @unchecked Sendable {
    // The core locks around its own state; the pointer never changes.
    private let pointer: OpaquePointer
    private let queue = DispatchQueue(label: "app.nativewarden.filler")

    /// What says whether whatever answers at the socket is the app. Kept for as long as
    /// the core may ask it.
    private let peers: FillPeerChecker?

    /// A client of the app that listens at `socket`. Nothing is connected yet. With
    /// `peers`, nothing is sent to whatever answers there until that has said it is the app.
    init?(socket: String, peers: FillPeerChecker?) {
        let made =
            if let peers {
                nw_filler_new(socket, FillPeerChecker.function, peers.context)
            } else {
                nw_filler_new(socket, nil, nil)
            }
        guard let made else { return nil }
        pointer = made
        self.peers = peers
    }

    deinit {
        nw_filler_free(pointer)
    }

    /// Says what asks for a login: a page's address, or a domain an app belongs to.
    func addTarget(_ value: String, isURL: Bool) {
        nw_filler_add_target(pointer, value, isURL)
    }

    private func run<T: Sendable>(_ work: @escaping @Sendable (OpaquePointer) -> T) async -> T {
        await withCheckedContinuation { continuation in
            queue.async { [self] in
                continuation.resume(returning: work(pointer))
            }
        }
    }

    private static func taken(_ text: UnsafeMutablePointer<CChar>?) -> String? {
        guard let text else { return nil }
        defer { nw_string_free(text) }
        return String(cString: text)
    }

    private static func problem(_ code: NwProblem, on pointer: OpaquePointer) -> FillProblem {
        switch code {
        case NW_PROBLEM_PASSWORD_REQUIRED: .passwordRequired
        case NW_PROBLEM_WRONG_PASSWORD: .wrongPassword
        case NW_PROBLEM_LOCKED: .locked
        case NW_PROBLEM_NOT_FOUND: .notFound
        case NW_PROBLEM_NETWORK: .unreachable
        default: .other(taken(nw_filler_message(pointer)) ?? "")
        }
    }

    /// Asks the app how things stand.
    func state() async -> FillerState {
        await run { Self.state(nw_filler_state($0)) }
    }

    private static func state(_ state: NwFillerState) -> FillerState {
        switch state {
        case NW_FILLER_STATE_INCOMPATIBLE: .incompatible
        case NW_FILLER_STATE_LOGGED_OUT: .loggedOut
        case NW_FILLER_STATE_LOCKED: .locked
        case NW_FILLER_STATE_UNLOCKED: .unlocked
        case NW_FILLER_STATE_UNTRUSTED: .untrusted
        default: .unreachable
        }
    }

    /// The email address of the account the app has open, as it last said.
    func account() async -> String? {
        await run { Self.taken(nw_filler_account($0)) }
    }

    /// Whether the vault can be unlocked with the device, with Touch ID for one, as the
    /// app said when it was last asked how things stand.
    func offersDeviceUnlock() async -> Bool {
        await run { nw_filler_device_unlock($0) }
    }

    /// Asks the app to unlock the vault with the device. It is the app that has the
    /// device prove its owner is there: nothing of that comes through here. Nil if the app
    /// was asked, which is not yet the vault being open.
    func askDeviceUnlock() async -> FillProblem? {
        await run { pointer in
            let problem = nw_filler_ask_device_unlock(pointer)
            return problem == NW_PROBLEM_NONE ? nil : Self.problem(problem, on: pointer)
        }
    }

    /// Unlocks the app's vault with the master password. Nil if it is open now.
    func unlock(password: String) async -> FillProblem? {
        await run { pointer in
            let problem = nw_filler_unlock(pointer, password)
            return problem == NW_PROBLEM_NONE ? nil : Self.problem(problem, on: pointer)
        }
    }

    /// Waits for the app to be there after it was asked to start, and says how things
    /// stand once it is. How long is waited, the core decides.
    func waitForApp() async -> FillerState {
        await run { Self.state(nw_filler_wait_for_app($0)) }
    }

    /// The logins to offer, by name: those for what asks, or, with `search`, those anywhere
    /// in the vault that it finds. With `withCode`, only those that have a verification
    /// code. Nil if the app gave none, as it does not while locked.
    func candidates(search: String = "", withCode: Bool = false) async -> [FillCandidate]? {
        await run { pointer in
            guard let list = nw_filler_candidates(pointer, search, withCode) else { return nil }
            defer { nw_fill_candidates_free(list) }
            return (0..<nw_fill_candidates_count(list)).map { index in
                FillCandidate(
                    id: String(cString: nw_fill_candidates_id(list, index)),
                    name: String(cString: nw_fill_candidates_name(list, index)),
                    username: nw_fill_candidates_username(list, index).map { String(cString: $0) },
                    asksAgain: nw_fill_candidates_reprompt(list, index))
            }
        }
    }

    /// The login with this id, to be filled in. `password` is the master password, for an
    /// item that asks for it again. `wanted` says what it is filled in for. Filled in for
    /// its username and password, a login that has a code has the code offered by the app
    /// to the user afterwards, for the page that asks for it next: the app shows it, not
    /// this, which is gone by then. Filled in for its code, the app offers it no longer.
    func credential(
        id: String, password: String? = nil, wanted: FillViewController.Wanted
    ) async -> Result<FillCredential, FillProblem> {
        await run { pointer in
            var problem = NW_PROBLEM_NONE
            let filledFor = wanted == .code ? NW_FILL_WANTED_CODE : NW_FILL_WANTED_PASSWORD
            guard let given = nw_filler_credential(pointer, id, password, filledFor, &problem)
            else {
                return .failure(Self.problem(problem, on: pointer))
            }
            defer { nw_fill_credential_free(given) }
            return .success(
                FillCredential(
                    username: String(cString: nw_fill_credential_username(given)),
                    password: String(cString: nw_fill_credential_password(given)),
                    code: nw_fill_credential_code(given).map { String(cString: $0) }))
        }
    }
}
