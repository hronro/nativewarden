#pragma once

#include "UnlockPage.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // The locked vault: whose it is, and the master password to open it with.
    struct UnlockPage : UnlockPageT<UnlockPage>
    {
        UnlockPage()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~UnlockPage();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnSubmit(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLogOut(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnEnter(Microsoft::UI::Xaml::Input::KeyboardAccelerator const&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const&);

    private:
        void Update();
        void SubmitForm();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Whether the vault was being unlocked when this was last drawn.
        bool m_wasBusy{ false };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct UnlockPage : UnlockPageT<UnlockPage, implementation::UnlockPage>
    {
    };
}
