#include "pch.h"
#include "App.xaml.h"
#include "MainWindow.xaml.h"
#include "AutoType.h"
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
            m_picker = std::make_unique<nw::TypingPicker>(m_core);
            nw::WhenTypingShortcutPressed([this] { TypingShortcutPressed(); });
            m_following = m_core->Follow([this]
            {
                ApplyStatusIcon();
                ApplyTypingShortcut();
                FollowTyping();
            });
        }
        ApplyStatusIcon();
        ApplyTypingShortcut();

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
        m_window.Closed([this](auto&&, auto&&)
        {
            nw::TakeSecretOff();
            nw::StopListening();
            nw::ListenForTypingShortcut(false);
            // The window that asks which login to type goes with this one: the app ends
            // when its last window has gone.
            m_picker.reset();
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

    void App::ApplyTypingShortcut()
    {
        // Whether logins are typed into other programs is a setting the core keeps.
        // Listening for the shortcut is this app's.
        nw::ListenForTypingShortcut(m_core && m_core->Setting(NW_SETTING_AUTOTYPE) != 0);
    }

    void App::TypingShortcutPressed()
    {
        nw::FindTypingTarget([this](std::optional<nw::TypingTarget> target)
        {
            if (!target || !m_core || m_isQuitting)
            {
                return;
            }
            auto wasPutAway = !IsWindowVisible(nw::MainWindowHandle());
            auto request = m_core->TypeInto(target->title, target->program, target->focus, target->reachable);
            if (request == 0)
            {
                return;
            }
            m_typingRequest = request;
            m_typingWindow = target->window;
            m_wasPutAway = wasPutAway;
            FollowTyping();
        });
    }

    void App::FollowTyping()
    {
        if (!m_core || !m_picker)
        {
            return;
        }
        auto snapshot = m_core->Take();
        auto request = snapshot.TypingRequest();
        // Only the request this app made, in the window it knows of.
        auto stage = request == m_typingRequest ? snapshot.TypingStage() : NW_TYPING_STAGE_NONE;
        switch (stage)
        {
        case NW_TYPING_STAGE_UNLOCK:
            // The vault is locked, and the lock screen says what waits for it.
            m_picker->Hide();
            if (m_unlockShownFor != request)
            {
                m_unlockShownFor = request;
                ShowWindow();
            }
            break;
        case NW_TYPING_STAGE_CHOOSE:
        case NW_TYPING_STAGE_PASSWORD:
        case NW_TYPING_STAGE_UNREACHABLE:
            m_picker->Show(snapshot, m_typingWindow);
            break;
        case NW_TYPING_STAGE_READY:
            m_picker->Hide();
            if (m_typedFor != request)
            {
                m_typedFor = request;
                Type(request);
            }
            break;
        default:
            m_picker->Hide();
            break;
        }
    }

    void App::Type(uint64_t request)
    {
        auto into = m_typingWindow;
        // A window of the app's that was put away, and came back for the vault to be
        // unlocked, goes again: whoever asked is on their way back to where they were.
        if (m_wasPutAway && m_staysWithoutWindow && m_window && IsWindowVisible(nw::MainWindowHandle()))
        {
            m_window.AppWindow().Hide();
        }
        nw::PutBackInFront(into, [this, request, into](bool isInFront)
        {
            if (!m_core)
            {
                return;
            }
            if (!isInFront)
            {
                // The window has gone, or would not come back: nothing is typed anywhere.
                m_core->TypingCancel();
                return;
            }
            // Taken now, with the window in front, and typed at once.
            auto keys = m_core->TakeTyping(request);
            if (!keys.empty())
            {
                nw::TypeInto(into, std::move(keys), [](bool) {});
            }
        });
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
