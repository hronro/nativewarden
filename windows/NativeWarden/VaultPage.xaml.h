#pragma once

#include "VaultPage.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // The open vault. What is in it is not drawn yet: this says that it is open, and has
    // the two ways out of it.
    struct VaultPage : VaultPageT<VaultPage>
    {
        VaultPage()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~VaultPage();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLock(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLogOut(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void Update();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct VaultPage : VaultPageT<VaultPage, implementation::VaultPage>
    {
    };
}
