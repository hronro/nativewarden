#pragma once

#include "LoginPage.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // Logging in: the server, the email address and the master password, and then the code
    // if the server wants one. Which step it is at, what went wrong, and how the form
    // stands are the core's to say: whether the address is one to warn about and whether
    // that was said to be meant, which methods there are for a code and which is chosen,
    // and whether a code can be entered at all. This draws that, and passes on what is
    // typed and chosen.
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
        void OnEnter(Microsoft::UI::Xaml::Input::KeyboardAccelerator const&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const&);

    private:
        void Update();
        void StartStep(nw::Snapshot const& snapshot);
        void UpdateControls(nw::Snapshot const& snapshot);
        void SubmitForm();
        void FocusFirstField(NwChallenge challenge);

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // The step the form is laid out for, once it has been laid out.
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
