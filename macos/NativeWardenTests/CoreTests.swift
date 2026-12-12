import XCTest

@testable import NativeWarden

/// Holds a weak reference to verify deallocation.
private struct Weak<Object: AnyObject> {
    weak var object: Object?
}

/// Tests for the Swift-to-Rust `Core` bridge: state snapshots arrive on the main thread
/// as Swift values, and commands return immediately. Core business logic is tested in Rust.
@MainActor
final class CoreTests: XCTestCase {
    func testANewCoreIsLoggedOutWithNothingToShow() throws {
        let core = try makeCore(in: self)
        let snapshot = core.snapshot
        XCTAssertEqual(snapshot.screen, .loggedOut)
        XCTAssertEqual(snapshot.activity, .idle)
        XCTAssertNil(snapshot.problem)
        XCTAssertNil(snapshot.challenge)
        XCTAssertNil(snapshot.account)
        XCTAssertNil(snapshot.lastSync)
        XCTAssertEqual(snapshot.search, "")
        XCTAssertTrue(snapshot.items.isEmpty)
        XCTAssertNil(snapshot.detail)
    }

    func testTheCoreHoldsWhereALoginGoesAndWhetherItMayGoInTheClear() throws {
        XCTAssertEqual(Core.defaultServer, "https://vault.bitwarden.com")
        let core = try makeCore(in: self)
        // Defaults to Bitwarden's hosted server, which uses HTTPS and needs no warning.
        XCTAssertEqual(core.snapshot.login.server, Core.defaultServer)
        XCTAssertFalse(core.snapshot.login.warnsUnencrypted)

        // Plain HTTP to a remote host triggers a warning and requires explicit confirmation.
        core.setLoginServer("http://vault.example.com")
        XCTAssertEqual(core.snapshot.login.server, "http://vault.example.com")
        XCTAssertTrue(core.snapshot.login.warnsUnencrypted)
        XCTAssertFalse(core.snapshot.login.allowsUnencrypted)
        core.setLoginAllowsUnencrypted(true)
        XCTAssertTrue(core.snapshot.login.allowsUnencrypted)
        // Confirming one URL does not carry over to a different URL.
        core.setLoginServer("http://vault.example.org")
        XCTAssertTrue(core.snapshot.login.warnsUnencrypted)
        XCTAssertFalse(core.snapshot.login.allowsUnencrypted)

        // Loopback addresses and empty strings do not trigger the plain HTTP warning.
        for address in ["http://127.0.0.1:8181", ""] {
            core.setLoginServer(address)
            XCTAssertFalse(core.snapshot.login.warnsUnencrypted, address)
        }
        // No two-step verification controls are active before a challenge arrives.
        XCTAssertFalse(core.snapshot.login.takesCode)
        XCTAssertFalse(core.snapshot.login.offersMethods)
        XCTAssertFalse(core.snapshot.login.offersEmailCode)
    }

    func testACommandReturnsAtOnceAndItsFailureArrivesOnTheMainThread() throws {
        let core = try makeCore(in: self)
        let before = core.snapshot.revision

        // Port 9 (discard) has nothing listening on loopback.
        let started = Date()
        core.login(server: "http://127.0.0.1:9", email: "nobody@example.com", password: "x")
        XCTAssertLessThan(Date().timeIntervalSince(started), 0.5, "command must not block")
        // Activity updates to `.loggingIn` immediately.
        XCTAssertEqual(core.snapshot.activity, .loggingIn)

        wait(for: core, toShow: "network error when server is unreachable") { snapshot in
            XCTAssertTrue(Thread.isMainThread)
            return snapshot.activity == .idle && snapshot.problem?.kind == .network
        }
        XCTAssertEqual(core.snapshot.screen, .loggedOut)
        XCTAssertGreaterThan(core.snapshot.revision, before)
        // The core provides a detailed error message, and the status bar reflects the problem.
        XCTAssertFalse(core.snapshot.problem?.detail?.isEmpty ?? true)
        XCTAssertEqual(core.snapshot.status, .problem)
    }

    func testWhatTheUserTypesInTheSearchFieldIsInTheSnapshotAtOnce() throws {
        let core = try makeCore(in: self)
        core.setSearch("mail")
        XCTAssertEqual(core.snapshot.search, "mail")
        core.setSearch("")
        XCTAssertEqual(core.snapshot.search, "")
    }

    func testThereIsNothingToRevealInAVaultThatIsNotOpen() throws {
        let core = try makeCore(in: self)
        XCTAssertNil(core.reveal(itemID: "no-such-item", field: 0))
        XCTAssertNil(core.authenticatorCode(itemID: "no-such-item"))
        core.select(itemID: "no-such-item")
        XCTAssertNil(core.snapshot.detail)
    }

    func testACoreCanBeLetGoOfWithWorkUnderWay() throws {
        var core: Core? = try makeCore(in: self)
        core?.login(server: "http://127.0.0.1:9", email: "nobody@example.com", password: "x")
        let released = Weak(object: core)
        core = nil
        XCTAssertNil(released.object)
        // Let any main-thread callbacks queued by the core run safely after deallocation.
        settle(0.3)
    }
}
