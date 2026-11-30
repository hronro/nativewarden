#pragma once

#include "MainWindow.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    struct MainWindow : MainWindowT<MainWindow>
    {
        MainWindow()
        {
            // Xaml objects should not call InitializeComponent during construction.
            // See https://github.com/microsoft/cppwinrt/tree/master/nuget#initializecomponent
        }
        ~MainWindow();

        void InitializeComponent();

        // Shows the screen the core says is showing, now and after every change.
        void Follow(std::shared_ptr<nw::Core> core);
        // Says that the core could not be opened, and why.
        void ShowCoreProblem(std::wstring const& problem);

    private:
        void Update();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // The screen that is on show, once one is.
        bool m_isShowing{ false };
        NwScreen m_shown{ NW_SCREEN_LOGGED_OUT };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
