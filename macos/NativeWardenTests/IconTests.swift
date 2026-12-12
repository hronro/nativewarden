import AppKit
import XCTest

@testable import NativeWarden

/// Tests for the app icon (generated from `icons/source.svg`) and the bundle version
/// (sourced from `core/Cargo.toml`).
///
/// These verify that the built app bundle includes the icon and matches the core version;
/// the artwork itself is outside the scope of these tests.
@MainActor
final class IconTests: XCTestCase {
    func testTheAppSaysWhichIconIsItsOwnAndCarriesIt() throws {
        let app = Bundle(for: AppDelegate.self)
        XCTAssertEqual(app.object(forInfoDictionaryKey: "CFBundleIconName") as? String, "AppIcon")
        let file = try XCTUnwrap(app.object(forInfoDictionaryKey: "CFBundleIconFile") as? String)
        XCTAssertNotNil(
            app.url(forResource: file, withExtension: "icns"),
            "bundle should contain the .icns icon file for Finder and the Dock")
        XCTAssertNotNil(app.image(forResource: "AppIcon"))
    }

    /// Verifies that the app bundle's short version matches `Core.version` (a three-part
    /// semantic version read from `core/Cargo.toml` during the build).
    func testTheAppsVersionIsTheCoresAndNoOther() throws {
        let cores = Core.version
        let numbers = cores.split(separator: ".", omittingEmptySubsequences: false)
        XCTAssertEqual(numbers.count, 3, "expected a three-part version: \(cores)")
        XCTAssertTrue(numbers.allSatisfy { !$0.isEmpty && $0.allSatisfy(\.isNumber) }, "expected numeric version components: \(cores)")
        let app = Bundle(for: AppDelegate.self)
        XCTAssertEqual(app.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, cores)
    }

    func testTheIconHasRoomAroundItAsAMacsIconsDo() throws {
        // macOS app icons leave transparent padding around the rounded-square tile so they
        // align visually with neighboring icons. Check that the corners are transparent and
        // the center is opaque.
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
            XCTAssertEqual(solid(x, y), 0, accuracy: 0.01, "corner at (\(x), \(y)) should be transparent")
        }
        XCTAssertEqual(solid(side / 2, side / 2), 1, accuracy: 0.01)
        // The tile spans 824 of 1024 px, so 10% inward along an edge midpoint is still
        // transparent padding, while 20% inward is opaque.
        XCTAssertEqual(solid(side / 2, 3), 0, accuracy: 0.01)
        XCTAssertEqual(solid(side / 2, side / 5), 1, accuracy: 0.01)
    }
}
