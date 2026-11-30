#pragma once

#include "App.xaml.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    struct App : AppT<App>
    {
        App();

        void OnLaunched(Microsoft::UI::Xaml::LaunchActivatedEventArgs const&);

    private:
        // Brings the icon in the notification area in line with the setting for it, which
        // the core keeps: there or not there. While it is to be there the app stays when
        // its window is closed, to be found again by the icon or by being started again.
        void ApplyStatusIcon();
        void ShowWindow();
        void Quit();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
        bool m_staysWithoutWindow{ false };
        bool m_isQuitting{ false };
    };
}
