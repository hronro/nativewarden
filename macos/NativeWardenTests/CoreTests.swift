import XCTest

@testable import NativeWarden

/// Holds an object without keeping it alive, to see whether it has gone.
private struct Weak<Object: AnyObject> {
    weak var object: Object?
}

/// The bridge to the Rust core: that its state arrives as Swift values, on the main thread,
/// and that commands return at once. What the core decides is tested in the core.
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
        // The form starts at Bitwarden's own service, which is nothing to warn about.
        XCTAssertEqual(core.snapshot.login.server, Core.defaultServer)
        XCTAssertFalse(core.snapshot.login.warnsUnencrypted)

        // Plain HTTP to another machine is warned about, and is meant only once that is said.
        core.setLoginServer("http://vault.example.com")
        XCTAssertEqual(core.snapshot.login.server, "http://vault.example.com")
        XCTAssertTrue(core.snapshot.login.warnsUnencrypted)
        XCTAssertFalse(core.snapshot.login.allowsUnencrypted)
        core.setLoginAllowsUnencrypted(true)
        XCTAssertTrue(core.snapshot.login.allowsUnencrypted)
        // A yes to one address is not a yes to the next.
        core.setLoginServer("http://vault.example.org")
        XCTAssertTrue(core.snapshot.login.warnsUnencrypted)
        XCTAssertFalse(core.snapshot.login.allowsUnencrypted)

        // This Mac is not across a network, and what is no address is not warned about.
        for address in ["http://127.0.0.1:8181", ""] {
            core.setLoginServer(address)
            XCTAssertFalse(core.snapshot.login.warnsUnencrypted, address)
        }
        // With no login waiting for a code there is none to take.
        XCTAssertFalse(core.snapshot.login.takesCode)
        XCTAssertFalse(core.snapshot.login.offersMethods)
        XCTAssertFalse(core.snapshot.login.offersEmailCode)
    }

    func testACommandReturnsAtOnceAndItsFailureArrivesOnTheMainThread() throws {
        let core = try makeCore(in: self)
        let before = core.snapshot.revision

        // Nothing listens on that port.
        let started = Date()
        core.login(server: "http://127.0.0.1:9", email: "nobody@example.com", password: "x")
        XCTAssertLessThan(Date().timeIntervalSince(started), 0.5, "a command must not block")
        // That it is under way shows at once, without waiting to be told.
        XCTAssertEqual(core.snapshot.activity, .loggingIn)

        wait(for: core, toShow: "that the server cannot be reached") { snapshot in
            XCTAssertTrue(Thread.isMainThread)
            return snapshot.activity == .idle && snapshot.problem?.kind == .network
        }
        XCTAssertEqual(core.snapshot.screen, .loggedOut)
        XCTAssertGreaterThan(core.snapshot.revision, before)
        // How it could not be reached says more than that it could not, which the core
        // says, and with nothing else going on that is what the line for the vault shows.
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
        // Whatever the core had queued for the main thread runs now, and finds nobody home.
        settle(0.3)
    }
}
