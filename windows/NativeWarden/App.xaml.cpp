#include "pch.h"
#include "App.xaml.h"
#include "MainWindow.xaml.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace winrt::NativeWarden::implementation
{
    App::App()
    {
        // Xaml objects should not call InitializeComponent during construction.
        // See https://github.com/microsoft/cppwinrt/tree/master/nuget#initializecomponent
    }

    void App::OnLaunched([[maybe_unused]] LaunchActivatedEventArgs const& e)
    {
        std::wstring problem;
        m_core = nw::Core::Open(problem);
        nw::Share(m_core);

        auto window = make<MainWindow>();
        auto shown = get_self<MainWindow>(window);
        if (m_core)
        {
            shown->Follow(m_core);
        }
        else
        {
            shown->ShowCoreProblem(problem);
        }
        m_window = window;
        m_window.Activate();
    }
}
