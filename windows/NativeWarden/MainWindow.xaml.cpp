#include "pch.h"
#include "MainWindow.xaml.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif

#include "LogOut.h"
#include "LoginPage.xaml.h"
#include "UnlockPage.xaml.h"
#include "VaultPage.xaml.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Input;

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

    // What the user does in the title bar

    void MainWindow::OnSearchChanged(AutoSuggestBox const& sender, AutoSuggestBoxTextChangedEventArgs const& args)
    {
        // Only what was typed is told to the core: what the core says was typed is put here
        // by `Update`, and is not news to it.
        if (m_core && args.Reason() == AutoSuggestionBoxTextChangeReason::UserInput)
        {
            m_core->SetSearch(sender.Text());
        }
    }

    void MainWindow::OnFind(KeyboardAccelerator const&, KeyboardAcceleratorInvokedEventArgs const& args)
    {
        if (Search().Visibility() == Visibility::Visible)
        {
            args.Handled(true);
            Search().Focus(FocusState::Keyboard);
        }
    }

    void MainWindow::OnSync(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Sync();
        }
    }

    void MainWindow::OnLock(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Lock();
        }
    }

    void MainWindow::OnLogOut(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        nw::AskToLogOut(Content().XamlRoot());
    }

    // Which screen is showing is the core's to say. A screen is made when the core comes to
    // it and let go of when the core leaves it; what is on it follows the core by itself.
    void MainWindow::Update()
    {
        auto snapshot = m_core->Take();
        auto screen = snapshot.Screen();

        // The search and the account are an open vault's. Whether each thing in the
        // account's menu can be done just now is the core's to say.
        auto isOpen = screen == NW_SCREEN_UNLOCKED;
        Search().Visibility(isOpen ? Visibility::Visible : Visibility::Collapsed);
        AccountButton().Visibility(isOpen ? Visibility::Visible : Visibility::Collapsed);
        if (isOpen)
        {
            if (Search().Text() != snapshot.Search())
            {
                Search().Text(snapshot.Search());
            }
            AccountName().Text(snapshot.Email());
            AccountSync().IsEnabled(snapshot.Can(NW_COMMAND_SYNC));
            AccountLock().IsEnabled(snapshot.Can(NW_COMMAND_LOCK));
            AccountLogOut().IsEnabled(snapshot.Can(NW_COMMAND_LOG_OUT));
        }

        if (m_isShowing && screen == m_shown)
        {
            return;
        }
        m_isShowing = true;
        m_shown = screen;
        if (!isOpen)
        {
            // What was searched for was searched for in a vault that is no longer open.
            Search().Text(L"");
        }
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
