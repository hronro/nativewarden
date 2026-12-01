#pragma once

#include "nativewarden.h"

// Typing a login into another program's window: what this side does of it. The shortcut
// that asks for it, which window was in front, and the typing itself, key by key as a
// person's would arrive.
//
// Which logins are for a window, what a login has to type and when to ask which login is
// meant are the core's to say. Nothing here decides any of it.
namespace nw
{
    // A shortcut as the core has it, a number, put the way it is said to a person:
    // Ctrl+Alt+B.
    std::wstring ShortcutWords(uint32_t shortcut);

    // Says what is called when the shortcut is pressed, on the thread that listens.
    void WhenTypingShortcutPressed(std::function<void()> pressed);
    // Listens for a shortcut, wherever on the desktop it is pressed, or no longer does,
    // on the thread this is called on. Returns whether it is listened for afterwards:
    // Windows gives a shortcut to one program at a time, and another may have this one.
    // Asking for what is already so changes nothing, and says how it stands.
    bool ListenForTypingShortcut(bool listens, uint32_t shortcut);

    // Listens for the shortcuts that type the things a login has from the keyboard: one
    // for each place in the list, zero for a place that has none, in place of whatever
    // was listened for before, and for none with an empty list. `pressed` is called with
    // the place, on the thread this is called on. Says for each whether Windows gave it.
    std::vector<bool> ListenForFieldShortcuts(std::vector<uint32_t> const& shortcuts, std::function<void(size_t)> pressed);

    // The window that was in front when the shortcut was pressed, as the core is told of it.
    struct TypingTarget
    {
        HWND window{ nullptr };
        std::wstring title;
        // The file of the program the window belongs to, if Windows says.
        std::wstring program;
        // Whether keys typed here reach it. Windows keeps them from a program that runs
        // with more rights than this one, as one started as administrator does.
        bool reachable{ true };
    };

    // The window that is in front now. Nothing for no window, and for a window of this
    // app's own.
    std::optional<TypingTarget> FindTypingTarget();

    // Characters to type, as Windows has them. They are kept in one place, which is
    // written over when this is let go of, and are not copied on the way there.
    struct TypedText
    {
        std::vector<wchar_t> text;

        TypedText() = default;
        TypedText(TypedText&&) noexcept = default;
        TypedText& operator=(TypedText&&) noexcept = default;
        TypedText(TypedText const&) = delete;
        TypedText& operator=(TypedText const&) = delete;
        ~TypedText()
        {
            SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
        }
    };
    // What the core hands over to type, which is UTF-8, as the keys it is typed with.
    TypedText Typed(char const* text);

    // Puts a window back in front, waits for whoever pressed the shortcut to have let go
    // of its keys, and calls `then` on this thread with whether the window is in front.
    void PutBackInFront(HWND window, std::function<void(bool)> then);

    // Types into the window, for as long as it is the one in front: what is typed goes
    // where the keyboard is, and that is in the window in front, whichever it is. Calls
    // `then` on this thread with whether all of it was typed.
    void TypeInto(HWND window, TypedText text, std::function<void(bool)> then);

    // Makes a window one that is not the one in front: clicking in it leaves the
    // keyboard where it was, in the window the person is typing into. It stays over the
    // other windows and has no button on the taskbar. Windows is told so three ways:
    // by what kind of window it is, by the answer to its asking whether a click makes
    // the window the one in front, and, where the window is made that all the same, as
    // what draws in it may make it, by `inFrontAnyway` being called to put that right.
    void KeepOutOfFront(HWND window, std::function<void()> inFrontAnyway);
}
