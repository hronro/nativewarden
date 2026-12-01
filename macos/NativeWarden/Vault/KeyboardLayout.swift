import Carbon.HIToolbox
import Foundation

/// Which key of the keyboard is the one for each letter and digit, as the keyboard is laid
/// out.
///
/// The system knows a key by a number for where it is, and not for what is printed on it,
/// and a shortcut is listened for by that number. Where the keys are laid out as a French
/// or a German keyboard has them, or as Dvorak does, the key for a letter is not where an
/// American keyboard has it, and a shortcut that is written with that letter is pressed
/// where the letter is.
///
/// This is the mechanism of saying which key that is. Which letters and digits make a
/// shortcut, and which shortcut there is, are the core's.
struct KeyboardLayout: Equatable, Sendable {
    /// The key for each letter and digit, by the system's number for where the key is.
    /// The letters are capitals. No two of them have the same key.
    let keyCodes: [Character: Int]

    /// The key for a letter or a digit. `nil` for anything else.
    func keyCode(for character: Character) -> Int? {
        keyCodes[character]
    }

    /// The letter or the digit a key is the one for. `nil` for every other key.
    func character(for keyCode: Int) -> Character? {
        keyCodes.first { $0.value == keyCode }?.key
    }

    /// Where an American keyboard has each letter and digit, which is what the system
    /// names its numbers for the keys after.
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

    /// The letters and digits a shortcut's key can be, in their order.
    static let characters: [Character] = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

    /// The keys that type something, in the main part of a keyboard: its letters, its
    /// digits and its signs. The number pad is left out, whose digits are not the ones a
    /// shortcut is written with.
    static let keys = Array(0...kVK_ANSI_Grave)

    /// A layout, from what each key types on it.
    ///
    /// The key for a letter or a digit is the one that types it with nothing held. Where
    /// none does, it is the one that types it with Shift held, which is where a French
    /// keyboard has its digits. And where there is no such key either, it is where an
    /// American keyboard has it, if that key is not another's already. Where several keys
    /// type the same, the one where an American keyboard has it is taken, and else the
    /// first.
    ///
    /// - Parameter typed: What a key types, by its number, with Shift held or not: as a
    ///   capital, for a letter. `nil` for a key that types nothing, or more than one
    ///   character.
    static func reading(_ typed: (_ keyCode: Int, _ withShift: Bool) -> Character?) -> KeyboardLayout {
        var keyCodes: [Character: Int] = [:]
        var taken: Set<Int> = []
        for withShift in [false, true] {
            // Read once, and not again for each letter that is looked for.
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

    /// The keyboard as it is laid out now: the layout the user has chosen, or, where that
    /// one types no Latin letters, the one the system falls back on for them. An American
    /// keyboard where the system does not say.
    ///
    /// It only asks the system, and changes nothing.
    @MainActor
    static func current() -> KeyboardLayout {
        guard let source = TISCopyCurrentASCIICapableKeyboardLayoutInputSource()?.takeRetainedValue()
        else { return .american }
        return reading(source) ?? .american
    }

    /// One of the system's layouts, as the system describes what its keys type. `nil` for
    /// a way of typing that is no layout of keys.
    @MainActor
    static func reading(_ source: TISInputSource) -> KeyboardLayout? {
        guard let property = TISGetInputSourceProperty(source, kTISPropertyUnicodeKeyLayoutData)
        else { return nil }
        // The description belongs to the source, which is held on to while it is read.
        let data = Unmanaged<CFData>.fromOpaque(property).takeUnretainedValue()
        guard let bytes = CFDataGetBytePtr(data) else { return nil }
        let keyboard = UInt32(LMGetKbdType())
        return withExtendedLifetime(source) {
            bytes.withMemoryRebound(to: UCKeyboardLayout.self, capacity: 1) { layout in
                reading { keyCode, withShift in
                    var deadKeys: UInt32 = 0
                    var length = 0
                    var units = [UniChar](repeating: 0, count: 4)
                    // The keys that are held, as this interface counts them: the system's
                    // older numbers for them, less their lowest eight bits.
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
