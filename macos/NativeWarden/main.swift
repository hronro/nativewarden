import AppKit

// Unit tests run inside the app bundle as a host process. Detect XCTest so tests can create
// isolated cores in temporary directories without touching the real vault, agent socket, or
// saved user preferences (such as window frame autosave state).
let isHostingTests =
    NSClassFromString("XCTestCase") != nil
    || ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil

// Disable macOS AutoFill overlays inside NativeWarden's own text fields before creating any UI.
OwnFields.keepAutoFillOut()

let application = NSApplication.shared
let delegate: any NSApplicationDelegate = isHostingTests ? TestHostDelegate() : AppDelegate()
application.delegate = delegate
application.run()

/// Minimal app delegate used when hosting unit tests.
final class TestHostDelegate: NSObject, NSApplicationDelegate {}
