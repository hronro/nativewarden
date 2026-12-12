import AppKit
import XCTest

@testable import NativeWarden

/// Verifies the bundled `nw` CLI executable shipped inside the app bundle alongside the
/// main binary.
///
/// Runs `nw --version`, which prints its version without touching any profile, agent, or
/// server.
@MainActor
final class CommandLineTests: XCTestCase {
    func testTheAppComesWithTheCommandLineAndTheTwoAreOneVersion() throws {
        let app = Bundle(for: AppDelegate.self)
        let nw = try XCTUnwrap(
            app.url(forAuxiliaryExecutable: "nw"), "bundled nw CLI should exist inside the app")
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
        // Both `nw` and the app report the single version defined in the Rust core.
        XCTAssertEqual(said, "nw \(Core.version)")
    }
}
