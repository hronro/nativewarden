#pragma once

// System clipboard helpers.
namespace nw
{
    // Copies `text` to the Windows clipboard, returning false if another app holds the
    // clipboard lock. When `isSecret` is true, excludes the value from Windows clipboard
    // history and cloud sync, and clears it after `clearAfterSeconds` (if non-zero and
    // still unchanged). Must be called on the UI thread.
    bool Copy(std::wstring_view text, bool isSecret, uint32_t clearAfterSeconds);

    // Immediately clears a pending copied secret if it is still on the clipboard.
    // Called on app exit so secrets do not outlive the clear timer.
    void TakeSecretOff();
}
