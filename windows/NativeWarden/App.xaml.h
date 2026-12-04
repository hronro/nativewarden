#pragma once

#include "App.xaml.g.h"
#include "Core.h"
#include "CodePanel.h"
#include "TypingPanel.h"
#include "TypingPicker.h"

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

        // Typing a login into another program's window. Whether the shortcut for it is
        // listened for, and which it is, are settings the core keeps. Pressed, the core
        // is told which window was in front, and what it then says of the request is
        // shown here: the lock screen, the window that asks which login is meant, or the
        // one that lists what the login has to type. Which of them, and what is typed,
        // is the core's to say.
        void ApplyTypingShortcut();
        void TypingShortcutPressed();
        void FollowTyping();
        void GoBackToTypingWindow();
        std::unique_ptr<nw::TypingPicker> m_picker;
        std::unique_ptr<nw::TypingPanel> m_panel;
        // The window a login's code is offered in, once the login was filled in
        // somewhere that had no place for the code. Whether one is offered is the core's
        // to say.
        std::unique_ptr<nw::CodePanel> m_code;
        // The request that is being seen through: the window it was made in, which is
        // where its login is typed, and whether the app's own window was put away then.
        uint64_t m_typingRequest{ 0 };
        HWND m_typingWindow{ nullptr };
        bool m_wasPutAway{ false };
        // The requests the lock screen was shown for, and that the window they were
        // made in was gone back to for.
        uint64_t m_unlockShownFor{ 0 };
        uint64_t m_wentBackFor{ 0 };

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
        bool m_staysWithoutWindow{ false };
        bool m_isQuitting{ false };
    };
}
