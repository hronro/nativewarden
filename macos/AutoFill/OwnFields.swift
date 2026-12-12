import Foundation

/// Disables macOS system AutoFill suggestions inside NativeWarden's own text fields.
///
/// Without this, macOS offers AutoFill popovers beneath NativeWarden's master password prompts
/// and item editor fields. AppKit does not provide a public per-field opt-out API, so we register
/// the process-wide `UserDefaults` flags that AppKit checks once when the first text field
/// becomes first responder (verified on macOS 12.6 and macOS 27). Registering defaults takes
/// effect in memory for the lifetime of the process without writing to the preferences file.
enum OwnFields {
    /// `UserDefaults` keys checked by AppKit's AutoFill heuristic controller across macOS versions.
    static let switches = ["NSAutoFillHeuristicsEnabled", "NSAutoFillHeuristicControllerEnabled"]

    /// Must be called before any text field becomes first responder, as AppKit caches the value.
    static func keepAutoFillOut(of defaults: UserDefaults = .standard) {
        defaults.register(defaults: Dictionary(uniqueKeysWithValues: switches.map { ($0, false) }))
    }
}
