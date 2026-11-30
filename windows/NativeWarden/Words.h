#pragma once

#include "nativewarden.h"

// The words. The core says what there is to say, by kinds and by numbers; how it is put to
// the user, and in which language, is the app's, and is kept in Strings\<language>\Resources.resw.
namespace nw
{
    // One of the styles the app keeps in its resources, or the system's, by name.
    winrt::Microsoft::UI::Xaml::Style Styled(wchar_t const* name);
    // The text kept under a name.
    winrt::hstring Word(std::wstring_view name);
    // The same, with `{0}` in it replaced.
    winrt::hstring Word(std::wstring_view name, std::wstring_view inserted);
    // The same, with `{0}`, `{1}` and so on replaced, each by the text at that place.
    winrt::hstring Word(std::wstring_view name, std::initializer_list<std::wstring_view> inserted);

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

    // The editor's words. What it is called over an item of a kind, new or not; what a
    // field is called where it is edited; what one of the things a field can be is called
    // where it is chosen, and what choosing none of them is called; what adding a field of
    // a kind is called; and what a way of matching an address is called.
    winrt::hstring EditorTitle(NwItemKind kind, bool isNew);
    winrt::hstring EditingLabel(NwFieldRole role);
    winrt::hstring ChoiceLabel(NwFieldRole role, std::wstring_view choice);
    winrt::hstring NoChoiceLabel(NwFieldRole role);
    winrt::hstring AddLabel(NwFieldRole role);
    winrt::hstring Name(NwUriMatch matching);
    // What is said of a request to use one of the vault's SSH keys, as the snapshot has
    // it: what it is wanted for, as a sentence that begins with who is asking; and what is
    // said of it where the vault is locked and the request waits for that to change.
    winrt::hstring SshPurpose(NwSnapshot const* snapshot);
    winrt::hstring SshWaiting(NwSnapshot const* snapshot);
    // What a setting is called, and what one of the values it can have is called.
    winrt::hstring Title(NwSetting setting);
    winrt::hstring Value(NwSetting setting, uint64_t value);
    // A name for a kind of item or of field that is not shown to anybody: what a control
    // made for it is named after, so that a test and a screen reader's script can find it.
    std::wstring_view Tag(NwItemKind kind);
    std::wstring_view Tag(NwFieldRole role);
}
