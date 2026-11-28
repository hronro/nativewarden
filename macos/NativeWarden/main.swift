import AppKit

// The unit tests run inside the app. They bring cores of their own, in directories of their
// own, and must not find the real one already running here with the user's vault and
// answering the user's command line. Nor may they leave anything in the user's preferences,
// which is why the window forgets its size and place while this is set.
let isHostingTests =
    NSClassFromString("XCTestCase") != nil
    || ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil

let application = NSApplication.shared
let delegate: any NSApplicationDelegate = isHostingTests ? TestHostDelegate() : AppDelegate()
application.delegate = delegate
application.run()

/// The app's delegate while it is only a host for the unit tests: it does nothing.
final class TestHostDelegate: NSObject, NSApplicationDelegate {}
