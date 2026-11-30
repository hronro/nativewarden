#pragma once

#include "nativewarden.h"

// The words. The core says what there is to say, by kinds and by numbers; how it is put to
// the user, and in which language, is the app's, and is kept in Strings\<language>\Resources.resw.
namespace nw
{
    // The text kept under a name.
    winrt::hstring Word(std::wstring_view name);
    // The same, with `{0}` in it replaced.
    winrt::hstring Word(std::wstring_view name, std::wstring_view inserted);

    // What went wrong, in a sentence.
    winrt::hstring Summary(NwProblem problem);
    // What a two-step method is called, and what to tell the user to do for it.
    winrt::hstring Name(NwTwoFactorProvider provider);
    winrt::hstring Instructions(NwTwoFactorProvider provider);

    // What a kind of item is called, one of it and several, and the picture for it: a
    // glyph of the system's icon font.
    winrt::hstring Name(NwItemKind kind);
    winrt::hstring Plural(NwItemKind kind);
    winrt::hstring Glyph(NwItemKind kind);
    // What a place to look in is called where the core gives it no name of its own, the
    // picture for it, and what to say where it has nothing.
    winrt::hstring Name(NwScope scope, NwItemKind kind);
    winrt::hstring Glyph(NwScope scope, NwItemKind kind);
    winrt::hstring EmptyWord(NwScope scope, NwItemKind kind);
    // The heading over a part of the list of places, or nothing for a part without one.
    winrt::hstring Heading(NwPlaceSection section);
    // What a field is called, where the user gave it no name, and the heading its group
    // goes under, or nothing for the group without one.
    winrt::hstring Label(NwFieldRole role);
    winrt::hstring Title(NwFieldGroup group);
    // A field's value put in words, for the kinds of value that are not shown as they are.
    winrt::hstring Shown(std::wstring_view value, NwValueKind kind);
    // What the app is busy with.
    winrt::hstring Name(NwActivity activity);
    // A moment, given in seconds since 1970, as the system writes a day and a time of day
    // here; and a size in bytes, as the system writes one.
    winrt::hstring Moment(int64_t seconds);
    winrt::hstring Size(int64_t bytes);
    // The question for what the core asks before it does something that cannot be taken
    // back: its title, what it says, and what the buttons that say yes and no are called.
    // `subject` is what it would be done to, by name.
    struct Question
    {
        winrt::hstring title;
        winrt::hstring body;
        winrt::hstring yes;
        winrt::hstring no;
    };
    Question Asked(NwConfirm what, std::wstring_view subject);
}
