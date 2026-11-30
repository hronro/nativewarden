#include "pch.h"
#include "MainWindow.xaml.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace winrt::NativeWarden::implementation
{
    MainWindow::~MainWindow()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void MainWindow::Follow(std::shared_ptr<nw::Core> core)
    {
        m_core = std::move(core);
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void MainWindow::ShowCoreProblem(std::wstring const& problem)
    {
        Status().Text(L"NativeWarden could not start: " + problem);
    }

    // Which screen is showing is the core's to say. This draws it.
    void MainWindow::Update()
    {
        auto snapshot = m_core->Take();
        switch (snapshot.Screen())
        {
        case NW_SCREEN_LOGGED_OUT:
            Status().Text(L"Nobody is logged in.");
            break;
        case NW_SCREEN_LOCKED:
            Status().Text(L"The vault is locked.");
            break;
        case NW_SCREEN_UNLOCKED:
            Status().Text(L"The vault is open.");
            break;
        }
    }
}
