#include "pch.h"
#include "MainWindow.xaml.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif

#include "LoginPage.xaml.h"
#include "UnlockPage.xaml.h"
#include "VaultPage.xaml.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;

namespace winrt::NativeWarden::implementation
{
    MainWindow::~MainWindow()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void MainWindow::InitializeComponent()
    {
        MainWindowT::InitializeComponent();
        // The window's own title bar, in the window's material, in place of the system's.
        ExtendsContentIntoTitleBar(true);
        SetTitleBar(AppTitleBar());
    }

    void MainWindow::Follow(std::shared_ptr<nw::Core> core)
    {
        m_core = std::move(core);
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void MainWindow::ShowCoreProblem(std::wstring const& problem)
    {
        InfoBar bar;
        bar.Severity(InfoBarSeverity::Error);
        bar.IsClosable(false);
        bar.Title(nw::Word(L"CoreProblem"));
        bar.Message(problem);
        bar.IsOpen(true);
        bar.HorizontalAlignment(HorizontalAlignment::Center);
        bar.VerticalAlignment(VerticalAlignment::Center);
        Screen().Content(bar);
    }

    // Which screen is showing is the core's to say. A screen is made when the core comes to
    // it and let go of when the core leaves it; what is on it follows the core by itself.
    void MainWindow::Update()
    {
        auto screen = m_core->Take().Screen();
        if (m_isShowing && screen == m_shown)
        {
            return;
        }
        m_isShowing = true;
        m_shown = screen;
        switch (screen)
        {
        case NW_SCREEN_LOGGED_OUT:
            Screen().Content(make<LoginPage>());
            break;
        case NW_SCREEN_LOCKED:
            Screen().Content(make<UnlockPage>());
            break;
        case NW_SCREEN_UNLOCKED:
            Screen().Content(make<VaultPage>());
            break;
        }
    }
}
