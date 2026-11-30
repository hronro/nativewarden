#pragma once

#include "LoginPage.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // Logging in: the server, the email address and the master password, and then the code
    // if the server wants one. Which step it is at, which methods there are for a code and
    // what went wrong are the core's to say.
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
        void OnEnter(Microsoft::UI::Xaml::Input::KeyboardAccelerator const&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const&);

    private:
        void Update();
        void StartStep(nw::Snapshot const& snapshot);
        void UpdateControls(nw::Snapshot const& snapshot);
        void UpdateServerWarning(NwChallenge challenge);
        void SubmitForm();
        void FocusFirstField(NwChallenge challenge);
        // The method that is chosen for the code, where there are methods to choose from.
        std::optional<NwTwoFactorProvider> Chosen();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // The step the form is laid out for, once it has been laid out.
        bool m_hasShown{ false };
        NwChallenge m_shownChallenge{ NW_CHALLENGE_NONE };
        // The methods the core said to offer for the code, in its order.
        std::vector<NwTwoFactorProvider> m_offered;
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct LoginPage : LoginPageT<LoginPage, implementation::LoginPage>
    {
    };
}
