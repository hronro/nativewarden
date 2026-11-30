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
}
