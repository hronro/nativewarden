#pragma once

#include "UnlockPage.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // The locked vault: whose it is, and the master password to open it with, or Windows
    // Hello where the vault has been set up to be opened that way.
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
        void OnUseDevice(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnEnter(Microsoft::UI::Xaml::Input::KeyboardAccelerator const&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const&);

    private:
        void Update();
        void SubmitForm();
        // Has Windows Hello make the secret that opens the vault, and tells the core how
        // it went, whichever way it went. `wasPressed` is whether the user asked for this
        // with the button: what went wrong is said to whoever asked, and not to someone
        // who was asked without having said so.
        void AskDevice(bool wasPressed);
        void ShowDeviceButton(bool isOffered, bool isBusy);
        bool m_isAskingDevice{ false };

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
