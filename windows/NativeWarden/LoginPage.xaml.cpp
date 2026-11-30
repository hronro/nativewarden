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
        Server().Text(nw::Core::DefaultServer());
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
        switch (m_core->Take().Challenge())
        {
        case NW_CHALLENGE_NONE:
        {
            // Whether the box is ticked is all that is passed on. The box is only there to be
            // ticked for an address the core says is plain HTTP, and the core is what refuses
            // the login without it.
            auto ticked = AllowUnencrypted().IsChecked();
            auto allowed = ServerWarning().Visibility() == Visibility::Visible && ticked && ticked.Value();
            m_core->Login(Server().Text(), Email().Text(), Password().Password(), allowed);
            break;
        }
        case NW_CHALLENGE_TWO_FACTOR:
            if (auto chosen = Chosen())
            {
                m_core->AnswerTwoFactor(*chosen, Code().Text());
            }
            break;
        case NW_CHALLENGE_DEVICE_VERIFICATION:
            m_core->AnswerDeviceVerification(Code().Text());
            break;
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
        if (m_core)
        {
            UpdateControls(m_core->Take());
        }
    }

    void LoginPage::OnServerChanged(Windows::Foundation::IInspectable const&, TextChangedEventArgs const&)
    {
        if (m_core)
        {
            UpdateServerWarning(m_core->Take().Challenge());
        }
    }

    // What the core says

    std::optional<NwTwoFactorProvider> LoginPage::Chosen()
    {
        auto index = Method().SelectedIndex();
        if (index < 0 || static_cast<size_t>(index) >= m_offered.size())
        {
            return std::nullopt;
        }
        return m_offered[static_cast<size_t>(index)];
    }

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
        m_offered = challenge == NW_CHALLENGE_TWO_FACTOR ? snapshot.TwoFactorProviders() : std::vector<NwTwoFactorProvider>{};
        Method().Items().Clear();
        for (auto provider : m_offered)
        {
            Method().Items().Append(box_value(nw::Name(provider)));
        }
        if (!m_offered.empty())
        {
            Method().SelectedIndex(0);
        }

        auto isFirst = challenge == NW_CHALLENGE_NONE;
        Credentials().Visibility(isFirst ? Visibility::Visible : Visibility::Collapsed);
        Challenge().Visibility(isFirst ? Visibility::Collapsed : Visibility::Visible);
        Cancel().Visibility(isFirst ? Visibility::Collapsed : Visibility::Visible);
        UpdateServerWarning(challenge);
        FocusFirstField(challenge);
    }

    // Brings the controls in line with what is going on, and with the method chosen for a
    // two-step login.
    void LoginPage::UpdateControls(nw::Snapshot const& snapshot)
    {
        auto challenge = snapshot.Challenge();
        auto isBusy = snapshot.Activity() == NW_ACTIVITY_LOGGING_IN;
        // Not for a method the core cannot finish a login with.
        auto takesCode = true;
        if (challenge == NW_CHALLENGE_TWO_FACTOR)
        {
            auto chosen = Chosen();
            Instructions().Text(chosen ? nw::Instructions(*chosen) : hstring{});
            Method().Visibility(m_offered.size() > 1 ? Visibility::Visible : Visibility::Collapsed);
            SendEmailCode().Visibility(chosen == NW_TWO_FACTOR_PROVIDER_EMAIL ? Visibility::Visible : Visibility::Collapsed);
            takesCode = chosen && nw::Core::CanComplete(*chosen);
        }
        else if (challenge == NW_CHALLENGE_DEVICE_VERIFICATION)
        {
            Instructions().Text(nw::Word(L"LoginDeviceVerification"));
            Method().Visibility(Visibility::Collapsed);
            SendEmailCode().Visibility(Visibility::Collapsed);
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

    void LoginPage::UpdateServerWarning(NwChallenge challenge)
    {
        auto isPlain = challenge == NW_CHALLENGE_NONE && nw::Core::IsUnencrypted(Server().Text());
        ServerWarning().Visibility(isPlain ? Visibility::Visible : Visibility::Collapsed);
        if (!isPlain)
        {
            // A yes to one address is not a yes to the next one that is typed.
            AllowUnencrypted().IsChecked(false);
        }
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
