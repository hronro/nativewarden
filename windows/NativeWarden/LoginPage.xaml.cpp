#include "pch.h"
#include "LoginPage.xaml.h"
#if __has_include("LoginPage.g.cpp")
#include "LoginPage.g.cpp"
#endif

#include "Desktop.h"
#include "ProxyOptions.xaml.h"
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
        // Render the app icon at 72px.
        Emblem().Source(nw::AppIconPicture(72));
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        // Populate the initial server URL from core state.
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

    // User actions

    void LoginPage::OnSubmit(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        SubmitForm();
    }

    void LoginPage::OnEnter(KeyboardAccelerator const&, KeyboardAcceleratorInvokedEventArgs const& args)
    {
        if (m_isChoosingProxy)
        {
            // Enter belongs to the dialog over this page.
            return;
        }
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
            // Server URL and unencrypted-connection approval are already synced to the core.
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
        // Ignore selection changes while the list is empty or being populated.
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

    winrt::fire_and_forget LoginPage::OnProxySettings(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        auto alive = get_strong();
        ScrollViewer scroll;
        scroll.HorizontalScrollMode(ScrollMode::Disabled);
        scroll.Content(NativeWarden::ProxyOptions{});
        ContentDialog choice;
        choice.XamlRoot(XamlRoot());
        choice.Title(box_value(nw::Word(L"SettingsProxy")));
        choice.Content(scroll);
        choice.CloseButtonText(nw::Word(L"ProxyDialogClose"));
        m_isChoosingProxy = true;
        try
        {
            co_await choice.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // Another ContentDialog is already open; the link is still there afterwards.
        }
        m_isChoosingProxy = false;
    }

    // Core state updates

    void LoginPage::Update()
    {
        auto snapshot = m_core->Take();
        if (snapshot.Screen() != NW_SCREEN_LOGGED_OUT)
        {
            // Logged in; MainWindow is about to switch away from this page.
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
            ProblemBar().Message(nw::Explanation(problem, snapshot.ProblemDetail()));
            ProblemBar().IsOpen(true);
        }
        UpdateControls(snapshot);
    }

    // Configures the form layout when transitioning to a new step (credentials or challenge).
    void LoginPage::StartStep(nw::Snapshot const& snapshot)
    {
        auto challenge = snapshot.Challenge();
        Code().Text(L"");
        // Populate the two-step methods selected by the core.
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

    // Synchronizes control visibility and enabled states with the current snapshot.
    void LoginPage::UpdateControls(nw::Snapshot const& snapshot)
    {
        auto challenge = snapshot.Challenge();
        auto isBusy = snapshot.Activity() == NW_ACTIVITY_LOGGING_IN;
        // Credentials step can always be submitted unless busy.
        auto takesCode = true;
        if (challenge == NW_CHALLENGE_NONE)
        {
            // Unencrypted warning and override state are managed by the core per server/attempt.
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
        ProxySettings().IsEnabled(!isBusy);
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
