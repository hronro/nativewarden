import AppKit
import XCTest

@testable import NativeWarden

/// `nw`, the command line, which the app is handed out with: it is inside the app, beside
/// the app's own program, and is a client of the same core.
///
/// What is run here is `nw --version`, which says which version it is and touches nothing:
/// no profile, no agent, no server.
@MainActor
final class CommandLineTests: XCTestCase {
    func testTheAppComesWithTheCommandLineAndTheTwoAreOneVersion() throws {
        let app = Bundle(for: AppDelegate.self)
        let nw = try XCTUnwrap(
            app.url(forAuxiliaryExecutable: "nw"), "the command line is inside the app")
        XCTAssertEqual(nw.deletingLastPathComponent().lastPathComponent, "MacOS")
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: nw.path))

        let process = Process()
        process.executableURL = nw
        process.arguments = ["--version"]
        let output = Pipe()
        process.standardOutput = output
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        let said = String(
            decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self
        ).trimmingCharacters(in: .whitespacesAndNewlines)
        // The version the command line was built with is the core's, as cargo has it,
        // and the app asks the core for its own: neither has one of its own.
        XCTAssertEqual(said, "nw \(Core.version)")
    }
}
