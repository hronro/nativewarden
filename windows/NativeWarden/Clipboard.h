#pragma once

// Putting text on the clipboard, which is the system's.
namespace nw
{
    // Copies text, and returns whether it is on the clipboard now: it is not if another
    // program would not let go of the clipboard. A secret is kept out of the clipboard's
    // history and off the user's other devices, and is taken off again after
    // `clearAfterSeconds`, if that is not zero and it is still what is on the clipboard
    // then. How long is the core's to say. Called on the thread the interface is drawn on.
    bool Copy(std::wstring_view text, bool isSecret, uint32_t clearAfterSeconds);

    // Takes a secret that is waiting for its time off the clipboard now, if it is still
    // what is there. For when the app is closed: a secret does not outlive the app that
    // was going to take it off.
    void TakeSecretOff();
}
