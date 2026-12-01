#include "pch.h"
#include "App.xaml.h"
#include "MainWindow.xaml.h"
#include "Clipboard.h"
#include "Desktop.h"
#include "Startup.h"
#include "Tray.h"
#include "Words.h"

#include <winrt/Microsoft.UI.Windowing.h>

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
        // One copy of the app for a profile: a second start brings the first one forward,
        // or tells it to end, and has nothing more to do itself.
        if (!nw::BecomeTheOnlyOne())
        {
            Exit();
            return;
        }
        if (nw::WasStartedToQuit())
        {
            // Started to end the app, and there was none running to end.
            nw::StopListening();
            Exit();
            return;
        }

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
        nw::MainWindowIs(m_window);
        if (m_core)
        {
            nw::TellOfLeavingAndComing(m_core);
        }

        // What the icon in the notification area and another start of the app ask for.
        nw::Requests requests;
        requests.open = [this] { ShowWindow(); };
        requests.lock = [this]
        {
            if (m_core)
            {
                m_core->Lock();
            }
        };
        requests.canLock = [this] { return m_core && m_core->Take().Can(NW_COMMAND_LOCK); };
        requests.quit = [this] { Quit(); };
        nw::ListenForRequests(std::move(requests));
        if (m_core)
        {
            m_following = m_core->Follow([this] { ApplyStatusIcon(); });
        }
        ApplyStatusIcon();

        // Closing the window ends the app, unless it keeps an icon to be found by: then the
        // window only goes, and the app goes on holding the vault for `nw` and for `ssh`.
        m_window.AppWindow().Closing([this](auto&&, Microsoft::UI::Windowing::AppWindowClosingEventArgs const& args)
        {
            if (m_staysWithoutWindow && !m_isQuitting)
            {
                args.Cancel(true);
                m_window.AppWindow().Hide();
            }
        });
        // A secret the app copied goes with it.
        m_window.Closed([](auto&&, auto&&)
        {
            nw::TakeSecretOff();
            nw::StopListening();
        });
        // Started by Windows as its user signed in, with an icon to be found by, the app
        // starts there and keeps its window to itself until it is asked for. Whether it
        // does is the core's to say, of an app its user did not start. What could not be
        // opened has something to say, and says it in its window whoever started it.
        if (m_core && m_core->StartsQuietly(!nw::WasStartedAtSignIn()))
        {
            return;
        }
        m_window.Activate();
    }

    void App::ApplyStatusIcon()
    {
        // Whether there is an icon is a setting the core keeps. Showing it is this app's.
        auto wants = m_core && m_core->Setting(NW_SETTING_STATUS_ICON) != 0;
        nw::TrayWords words{ std::wstring{ nw::Word(L"TrayTip") }, std::wstring{ nw::Word(L"TrayOpen") },
                             std::wstring{ nw::Word(L"TrayLock") }, std::wstring{ nw::Word(L"TrayQuit") } };
        nw::ShowTrayIcon(wants, words);
        m_staysWithoutWindow = wants;
    }

    void App::ShowWindow()
    {
        if (m_window)
        {
            m_window.AppWindow().Show();
            nw::ComeForward();
        }
    }

    void App::Quit()
    {
        m_isQuitting = true;
        if (m_window)
        {
            m_window.Close();
        }
    }
}
