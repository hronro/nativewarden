import AppKit
import XCTest

@testable import NativeWarden

/// The app's icon, which is made from the one drawing in `icons/` and taken from there by
/// the project: nothing of it is kept with the app's sources.
///
/// What these show is that the app that was built carries it and says which it is. What
/// it looks like is the drawing's business, and is not held to anything here.
///
/// And the other thing an app is known by, its version, which it takes from the core.
@MainActor
final class IconTests: XCTestCase {
    func testTheAppSaysWhichIconIsItsOwnAndCarriesIt() throws {
        let app = Bundle(for: AppDelegate.self)
        XCTAssertEqual(app.object(forInfoDictionaryKey: "CFBundleIconName") as? String, "AppIcon")
        let file = try XCTUnwrap(app.object(forInfoDictionaryKey: "CFBundleIconFile") as? String)
        XCTAssertNotNil(
            app.url(forResource: file, withExtension: "icns"),
            "the file the Finder and the Dock take the icon from")
        XCTAssertNotNil(app.image(forResource: "AppIcon"))
    }

    /// The app has no version of its own. The one it says is the core's, which is written
    /// in one place: the project reads it there before each build, and the bundle has its
    /// three numbers, which is all a bundle's version may be.
    func testTheAppsVersionIsTheCoresAndNoOther() throws {
        let cores = Core.version
        XCTAssertFalse(cores.isEmpty)
        let numbers = String(cores.prefix { $0.isNumber || $0 == "." })
        XCTAssertEqual(numbers.split(separator: ".").count, 3, "a version begins with three numbers: \(cores)")
        let app = Bundle(for: AppDelegate.self)
        XCTAssertEqual(app.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, numbers)
        // Where the app says which version it is, it says the whole of it.
        XCTAssertEqual(AppDelegate.aboutOptions[.applicationVersion] as? String, cores)
    }

    func testTheIconHasRoomAroundItAsAMacsIconsDo() throws {
        // A Mac's icon does not fill its canvas: the tile sits in the middle with room
        // around it, which is how it comes to be level with the icons beside it. So the
        // corners of the canvas are empty, and its middle is not.
        let icon = try XCTUnwrap(Bundle(for: AppDelegate.self).image(forResource: "AppIcon"))
        let side = 64
        let canvas = try XCTUnwrap(
            NSBitmapImageRep(
                bitmapDataPlanes: nil, pixelsWide: side, pixelsHigh: side, bitsPerSample: 8,
                samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                bytesPerRow: 0, bitsPerPixel: 0))
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: canvas)
        icon.draw(in: NSRect(x: 0, y: 0, width: side, height: side))
        NSGraphicsContext.restoreGraphicsState()
        let solid = { (x: Int, y: Int) in canvas.colorAt(x: x, y: y)?.alphaComponent ?? -1 }
        for (x, y) in [(0, 0), (side - 1, 0), (0, side - 1), (side - 1, side - 1), (2, 2)] {
            XCTAssertEqual(solid(x, y), 0, accuracy: 0.01, "the corner at \(x), \(y)")
        }
        XCTAssertEqual(solid(side / 2, side / 2), 1, accuracy: 0.01)
        // The tile takes 824 of 1024 across, so a tenth of the way in is still outside it
        // on a straight edge's middle, and a fifth of the way in is inside.
        XCTAssertEqual(solid(side / 2, 3), 0, accuracy: 0.01)
        XCTAssertEqual(solid(side / 2, side / 5), 1, accuracy: 0.01)
    }
}
