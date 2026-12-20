#pragma once

#include "UnlockPage.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // Locked vault screen: displays the account info and unlocks via master password or
    // Windows Hello (when enabled).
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
        // Moves the focus to the password box now if the window is in front, or else once it
        // comes to the front.
        void TakeFocus();
        uint32_t m_waitingForFront{ 0 };
        // Prompts Windows Hello to derive the unlock secret and reports the outcome to the
        // core. `wasPressed` indicates an explicit button click, in which case errors are
        // surfaced inline rather than failing silently.
        void AskDevice(bool wasPressed);
        void ShowDeviceButton(bool isOffered, bool isBusy);
        bool m_isAskingDevice{ false };

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Tracks whether an unlock attempt was in progress on the previous render.
        bool m_wasBusy{ false };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct UnlockPage : UnlockPageT<UnlockPage, implementation::UnlockPage>
    {
    };
}
