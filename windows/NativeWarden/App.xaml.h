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
        std::shared_ptr<nw::Core> m_core;
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
    };
}
