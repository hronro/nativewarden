#include "pch.h"
#include "LoginPage.xaml.h"
#if __has_include("LoginPage.g.cpp")
#include "LoginPage.g.cpp"
#endif

#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Input;

namespace winrt::NativeWarden::implementation
{
    LoginPage::~LoginPage()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void LoginPage::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        // The address the form starts with is the one the core holds.
        Server().Text(m_core->Take().LoginServer());
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void LoginPage::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
    }

    // What the user does

    void LoginPage::OnSubmit(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        SubmitForm();
    }

    void LoginPage::OnEnter(KeyboardAccelerator const&, KeyboardAcceleratorInvokedEventArgs const& args)
    {
        args.Handled(true);
        if (Submit().IsEnabled())
        {
            SubmitForm();
        }
    }

    void LoginPage::SubmitForm()
    {
        if (!m_core)
        {
            return;
        }
        if (m_core->Take().Challenge() == NW_CHALLENGE_NONE)
        {
            // Where the login goes, and whether it may go unencrypted, the core has already.
            m_core->Login(Email().Text(), Password().Password());
        }
        else
        {
            m_core->AnswerCode(Code().Text());
        }
    }

    void LoginPage::OnCancel(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->CancelLogin();
        }
    }

    void LoginPage::OnSendEmailCode(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->RequestEmailCode();
        }
    }

    void LoginPage::OnMethodChanged(Windows::Foundation::IInspectable const&, SelectionChangedEventArgs const&)
    {
        // Nothing is chosen while the list is being filled.
        auto index = Method().SelectedIndex();
        if (m_core && index >= 0)
        {
            m_core->ChooseTwoFactor(static_cast<size_t>(index));
        }
    }

    void LoginPage::OnServerChanged(Windows::Foundation::IInspectable const&, TextChangedEventArgs const&)
    {
        if (m_core)
        {
            m_core->SetLoginServer(Server().Text());
        }
    }

    void LoginPage::OnAllowUnencryptedChanged(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            auto ticked = AllowUnencrypted().IsChecked();
            m_core->SetLoginAllowsUnencrypted(ticked && ticked.Value());
        }
    }

    // What the core says

    void LoginPage::Update()
    {
        auto snapshot = m_core->Take();
        if (snapshot.Screen() != NW_SCREEN_LOGGED_OUT)
        {
            // Somebody is logged in now, and the window is about to show another screen.
            return;
        }
        auto challenge = snapshot.Challenge();
        if (!m_hasShown || challenge != m_shownChallenge)
        {
            m_hasShown = true;
            m_shownChallenge = challenge;
            StartStep(snapshot);
        }

        auto problem = snapshot.Problem();
        if (problem == NW_PROBLEM_NONE)
        {
            ProblemBar().IsOpen(false);
        }
        else
        {
            ProblemBar().Title(nw::Summary(problem));
            ProblemBar().Message(snapshot.ProblemDetail());
            ProblemBar().IsOpen(true);
        }
        UpdateControls(snapshot);
    }

    // Lays the form out for a step that has just begun: the first, or the one for a code.
    void LoginPage::StartStep(nw::Snapshot const& snapshot)
    {
        auto challenge = snapshot.Challenge();
        Code().Text(L"");
        // Which of the account's methods to list, the core has already decided.
        Method().Items().Clear();
        if (challenge == NW_CHALLENGE_TWO_FACTOR)
        {
            for (auto provider : snapshot.TwoFactorProviders())
            {
                Method().Items().Append(box_value(nw::Name(provider)));
            }
        }

        auto isFirst = challenge == NW_CHALLENGE_NONE;
        Credentials().Visibility(isFirst ? Visibility::Visible : Visibility::Collapsed);
        Challenge().Visibility(isFirst ? Visibility::Collapsed : Visibility::Visible);
        Cancel().Visibility(isFirst ? Visibility::Collapsed : Visibility::Visible);
        FocusFirstField(challenge);
    }

    // Brings the controls in line with what is going on and with how the core says the form
    // stands.
    void LoginPage::UpdateControls(nw::Snapshot const& snapshot)
    {
        auto challenge = snapshot.Challenge();
        auto isBusy = snapshot.Activity() == NW_ACTIVITY_LOGGING_IN;
        // The first step has nothing to wait for: it is sent as it is.
        auto takesCode = true;
        if (challenge == NW_CHALLENGE_NONE)
        {
            // Whether the address is one to warn about, and whether that was said to be
            // meant, are the core's: a yes is for one address and one login.
            ServerWarning().Visibility(snapshot.LoginWarnsUnencrypted() ? Visibility::Visible : Visibility::Collapsed);
            AllowUnencrypted().IsChecked(snapshot.LoginAllowsUnencrypted());
        }
        else
        {
            if (challenge == NW_CHALLENGE_TWO_FACTOR)
            {
                auto methods = snapshot.TwoFactorProviders();
                auto chosen = snapshot.TwoFactorChosen();
                if (chosen < methods.size())
                {
                    if (Method().SelectedIndex() != static_cast<int32_t>(chosen))
                    {
                        Method().SelectedIndex(static_cast<int32_t>(chosen));
                    }
                    Instructions().Text(nw::Instructions(methods[chosen]));
                }
            }
            else
            {
                Instructions().Text(nw::Word(L"LoginDeviceVerification"));
            }
            Method().Visibility(snapshot.LoginOffersMethods() ? Visibility::Visible : Visibility::Collapsed);
            SendEmailCode().Visibility(snapshot.LoginOffersEmailCode() ? Visibility::Visible : Visibility::Collapsed);
            takesCode = snapshot.LoginTakesCode();
        }

        Submit().Content(box_value(nw::Word(challenge == NW_CHALLENGE_NONE ? L"LoginSubmit" : L"LoginContinue")));
        Busy().IsActive(isBusy);
        Server().IsEnabled(!isBusy);
        AllowUnencrypted().IsEnabled(!isBusy);
        Email().IsEnabled(!isBusy);
        Password().IsEnabled(!isBusy);
        Method().IsEnabled(!isBusy);
        SendEmailCode().IsEnabled(!isBusy);
        Cancel().IsEnabled(!isBusy);
        Code().IsEnabled(!isBusy && takesCode);
        Submit().IsEnabled(!isBusy && takesCode);
    }

    void LoginPage::FocusFirstField(NwChallenge challenge)
    {
        if (challenge != NW_CHALLENGE_NONE)
        {
            Code().Focus(FocusState::Programmatic);
        }
        else if (Email().Text().empty())
        {
            Email().Focus(FocusState::Programmatic);
        }
        else
        {
            Password().Focus(FocusState::Programmatic);
        }
    }
}
