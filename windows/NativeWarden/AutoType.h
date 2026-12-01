#pragma once

#include "nativewarden.h"

// Typing a login into another program's window: what this side does of it. The shortcut
// that asks for it, which window was in front and where the keyboard was in it, and the
// typing itself, key by key as a person's would arrive.
//
// Which logins are for a window, when to ask first and what to type are the core's to
// say. Nothing here decides any of it.
namespace nw
{
    // The shortcut, as it is said to a person: Ctrl+Alt+B.
    std::wstring TypingShortcut();

    // Says what is called when the shortcut is pressed, on the thread that listens.
    void WhenTypingShortcutPressed(std::function<void()> pressed);
    // Listens for the shortcut, wherever on the desktop it is pressed, or no longer does,
    // on the thread this is called on. Returns whether it is listened for afterwards:
    // Windows gives a shortcut to one program at a time, and another may have this one.
    // Asking for what is already so changes nothing, and says how it stands.
    bool ListenForTypingShortcut(bool listens);

    // The window that was in front when the shortcut was pressed, as the core is told of it.
    struct TypingTarget
    {
        HWND window{ nullptr };
        std::wstring title;
        // The file of the program the window belongs to, if Windows says.
        std::wstring program;
        // What has the keyboard in it: a field for text, one for a password, or something
        // that is not known to take text.
        NwTypingFocus focus{ NW_TYPING_FOCUS_UNKNOWN };
        // Whether keys typed here reach it. Windows keeps them from a program that runs
        // with more rights than this one, as one started as administrator does.
        bool reachable{ true };
    };

    // Finds the window that is in front now, and calls `then` with it on this thread, a
    // moment later: where the keyboard is in it is asked of the program it belongs to,
    // which takes as long as that program does, and is given up on before long. Nothing
    // for no window, and for a window of this app's own.
    void FindTypingTarget(std::function<void(std::optional<TypingTarget>)> then);

    // One thing to type: the key that goes to the next field, or characters, as Windows
    // has them. The characters are kept in one place, which is written over when this is
    // let go of, and are not copied on the way there.
    struct TypedKey
    {
        bool isTab{ false };
        std::vector<wchar_t> text;

        TypedKey() = default;
        TypedKey(TypedKey&&) noexcept = default;
        TypedKey& operator=(TypedKey&&) noexcept = default;
        TypedKey(TypedKey const&) = delete;
        TypedKey& operator=(TypedKey const&) = delete;
        ~TypedKey()
        {
            SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
        }
    };
    // What the core hands over to type, which is UTF-8, as the keys it is typed with.
    TypedKey TypedText(char const* text);

    // Puts a window back in front, waits for whoever pressed the shortcut to have let go
    // of its keys, and calls `then` on this thread with whether the window is in front.
    void PutBackInFront(HWND window, std::function<void(bool)> then);

    // Types into the window, for as long as it is the one in front: what is typed goes
    // where the keyboard is, and that is in the window in front, whichever it is. Calls
    // `then` on this thread with whether all of it was typed.
    void TypeInto(HWND window, std::vector<TypedKey> keys, std::function<void(bool)> then);
}
