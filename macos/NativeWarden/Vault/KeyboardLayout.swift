import Carbon.HIToolbox
import Foundation

/// Maps letters and digits to physical macOS virtual key codes for the active keyboard layout.
///
/// Global hotkeys are registered by physical key code rather than character label. On non-US
/// layouts (such as AZERTY, QWERTZ, or Dvorak), a letter sits at a different physical key than on
/// a US QWERTY keyboard, so shortcuts need to map through the active layout.
///
/// This type handles key code translation only; shortcut definitions and validation live in the
/// core.
struct KeyboardLayout: Equatable, Sendable {
    /// Physical key code for each uppercase Latin letter and digit (bijective).
    let keyCodes: [Character: Int]

    /// Returns the physical key code for a letter or digit, or `nil` for any other character.
    func keyCode(for character: Character) -> Int? {
        keyCodes[character]
    }

    /// Returns the letter or digit mapped to `keyCode`, or `nil` if unmapped.
    func character(for keyCode: Int) -> Character? {
        keyCodes.first { $0.value == keyCode }?.key
    }

    /// Standard US QWERTY layout matching the Carbon `kVK_ANSI_*` constants.
    static let american = KeyboardLayout(keyCodes: [
        "A": kVK_ANSI_A, "B": kVK_ANSI_B, "C": kVK_ANSI_C, "D": kVK_ANSI_D, "E": kVK_ANSI_E,
        "F": kVK_ANSI_F, "G": kVK_ANSI_G, "H": kVK_ANSI_H, "I": kVK_ANSI_I, "J": kVK_ANSI_J,
        "K": kVK_ANSI_K, "L": kVK_ANSI_L, "M": kVK_ANSI_M, "N": kVK_ANSI_N, "O": kVK_ANSI_O,
        "P": kVK_ANSI_P, "Q": kVK_ANSI_Q, "R": kVK_ANSI_R, "S": kVK_ANSI_S, "T": kVK_ANSI_T,
        "U": kVK_ANSI_U, "V": kVK_ANSI_V, "W": kVK_ANSI_W, "X": kVK_ANSI_X, "Y": kVK_ANSI_Y,
        "Z": kVK_ANSI_Z,
        "0": kVK_ANSI_0, "1": kVK_ANSI_1, "2": kVK_ANSI_2, "3": kVK_ANSI_3, "4": kVK_ANSI_4,
        "5": kVK_ANSI_5, "6": kVK_ANSI_6, "7": kVK_ANSI_7, "8": kVK_ANSI_8, "9": kVK_ANSI_9,
    ])

    /// All valid shortcut characters (A–Z, 0–9) in order.
    static let characters: [Character] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

    /// Physical key codes in the main keyboard block (excluding the numeric keypad, whose digits
    /// are distinct from top-row shortcut digits).
    static let keys = Array(0...kVK_ANSI_Grave)

    /// Builds a `KeyboardLayout` by querying what character each physical key produces.
    ///
    /// Unshifted keys are preferred; if a character is not produced unshifted (such as digits on
    /// French AZERTY), shifted keys are checked next. Any remaining unmapped characters fall back
    /// to their US QWERTY key code if unclaimed. When multiple keys produce the same character,
    /// the US QWERTY position wins, then the lowest key code.
    ///
    /// - Parameter typed: Closure returning the uppercase character produced by `keyCode` with or
    ///   without Shift, or `nil` for non-character or multi-character outputs.
    static func reading(_ typed: (_ keyCode: Int, _ withShift: Bool) -> Character?) -> KeyboardLayout {
        var keyCodes: [Character: Int] = [:]
        var taken: Set<Int> = []
        for withShift in [false, true] {
            // Query each physical key once per shift state.
            let types = Dictionary(
                uniqueKeysWithValues: keys.compactMap { key in
                    typed(key, withShift).map { (key, $0) }
                })
            for character in characters where keyCodes[character] == nil {
                let usual = american.keyCodes[character]
                let key =
                    usual.flatMap { types[$0] == character && !taken.contains($0) ? $0 : nil }
                    ?? keys.first { types[$0] == character && !taken.contains($0) }
                if let key {
                    keyCodes[character] = key
                    taken.insert(key)
                }
            }
        }
        for character in characters where keyCodes[character] == nil {
            if let usual = american.keyCodes[character], !taken.contains(usual) {
                keyCodes[character] = usual
                taken.insert(usual)
            }
        }
        return KeyboardLayout(keyCodes: keyCodes)
    }

    /// Returns the active ASCII-capable keyboard layout, falling back to US QWERTY if unavailable.
    @MainActor
    static func current() -> KeyboardLayout {
        guard let source = TISCopyCurrentASCIICapableKeyboardLayoutInputSource()?.takeRetainedValue()
        else { return .american }
        return reading(source) ?? .american
    }

    /// Reads the character mapping from a Carbon input source, or returns `nil` if it has no
    /// Unicode keyboard layout data.
    @MainActor
    static func reading(_ source: TISInputSource) -> KeyboardLayout? {
        guard let property = TISGetInputSourceProperty(source, kTISPropertyUnicodeKeyLayoutData)
        else { return nil }
        // Keep `source` alive while reading its unretained layout data buffer.
        let data = Unmanaged<CFData>.fromOpaque(property).takeUnretainedValue()
        guard let bytes = CFDataGetBytePtr(data) else { return nil }
        let keyboard = UInt32(LMGetKbdType())
        return withExtendedLifetime(source) {
            bytes.withMemoryRebound(to: UCKeyboardLayout.self, capacity: 1) { layout in
                reading { keyCode, withShift in
                    var deadKeys: UInt32 = 0
                    var length = 0
                    var units = [UniChar](repeating: 0, count: 4)
                    // UCKeyTranslate expects Carbon modifier flags shifted right by 8 bits.
                    let held = UInt32(withShift ? shiftKey >> 8 : 0)
                    let status = UCKeyTranslate(
                        layout, UInt16(keyCode), UInt16(kUCKeyActionDisplay), held, keyboard,
                        OptionBits(kUCKeyTranslateNoDeadKeysMask), &deadKeys, units.count,
                        &length, &units)
                    guard status == noErr, length > 0 else { return nil }
                    let capital = String(utf16CodeUnits: units, count: length).uppercased()
                    return capital.count == 1 ? capital.first : nil
                }
            }
        }
    }
}
