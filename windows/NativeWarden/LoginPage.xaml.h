#pragma once

#include "LoginPage.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // Login screen: server URL, email, master password, and two-step verification.
    // The core manages the login step, errors, unencrypted-server warning state,
    // available two-step methods, and code entry eligibility; this page renders that
    // state and forwards user input.
    struct LoginPage : LoginPageT<LoginPage>
    {
        LoginPage()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~LoginPage();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnSubmit(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCancel(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnSendEmailCode(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnMethodChanged(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const&);
        void OnServerChanged(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Controls::TextChangedEventArgs const&);
        void OnAllowUnencryptedChanged(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        winrt::fire_and_forget OnProxySettings(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnEnter(Microsoft::UI::Xaml::Input::KeyboardAccelerator const&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const&);

    private:
        void Update();
        void StartStep(nw::Snapshot const& snapshot);
        void UpdateControls(nw::Snapshot const& snapshot);
        void SubmitForm();
        void FocusFirstField(NwChallenge challenge);

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // True while the dialog with the choice of proxy is open.
        bool m_isChoosingProxy{ false };
        // Challenge step currently laid out in the form.
        bool m_hasShown{ false };
        NwChallenge m_shownChallenge{ NW_CHALLENGE_NONE };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct LoginPage : LoginPageT<LoginPage, implementation::LoginPage>
    {
    };
}
