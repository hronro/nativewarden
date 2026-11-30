#include "pch.h"
#include "LogOut.h"

#include "Core.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;

namespace nw
{
    winrt::fire_and_forget AskToLogOut(XamlRoot root)
    {
        auto core = Shared();
        if (!core || !root)
        {
            co_return;
        }
        auto email = core->Take().Email();

        ContentDialog question;
        question.XamlRoot(root);
        question.Title(box_value(Word(L"LogOutTitle")));
        // An address can be long, and the body is where there is room for one.
        question.Content(box_value(email.empty() ? Word(L"LogOutBody") : Word(L"LogOutBodyFor", email)));
        question.PrimaryButtonText(Word(L"LogOutConfirm"));
        question.CloseButtonText(Word(L"Cancel"));
        // Return says no: what a yes removes is not put back by a keystroke.
        question.DefaultButton(ContentDialogButton::Close);

        if (co_await question.ShowAsync() == ContentDialogResult::Primary)
        {
            core->Logout();
        }
    }
}
