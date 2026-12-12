#pragma once

#include "Core.h"

namespace nw
{
    // Floating auto-type panel displayed beside the target window, listing the selected
    // login's fields (username, password, TOTP code, custom fields) with a Type button
    // for each.
    //
    // Never takes foreground focus so keyboard focus stays in the target app's input field
    // while the user clicks buttons or presses field shortcuts. The core provides the field
    // list and text to type; this panel renders them and monitors the target window.
    class TypingPanel
    {
    public:
        explicit TypingPanel(std::shared_ptr<Core> core);
        ~TypingPanel();
        TypingPanel(TypingPanel const&) = delete;
        TypingPanel& operator=(TypingPanel const&) = delete;

        // Displays or updates the panel from the snapshot. New requests are positioned
        // next to `target`.
        void Show(Snapshot const& snapshot, HWND target);
        void Hide();
        bool IsShown() const noexcept { return m_isShown; }

    private:
        void Build();
        // Positions the panel beside the target window (`isBeside == true`) or resizes
        // it in place to fit its current rows.
        void Place(bool isBeside);
        void ShowFields(Snapshot const& snapshot);
        // Polls whether the target window still exists and is in the foreground; cancels
        // the request if closed, or disables Type buttons while another window is active.
        void LookAtTarget();
        void Type(size_t index);
        void SetDragRegion();
        HWND Handle() const;

        std::shared_ptr<Core> m_core;
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Grid m_header{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_login{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_close{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::StackPanel m_rows{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_hint{ nullptr };
        // Status message for "remember this window" if requested.
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_remembered{ nullptr };
        std::vector<winrt::Microsoft::UI::Xaml::Controls::Button> m_buttons;
        winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer m_watch{ nullptr };

        // Rendered field signatures to avoid rebuilding rows unnecessarily.
        std::vector<std::wstring> m_listed;
        uint64_t m_request{ 0 };
        HWND m_target{ nullptr };
        std::wstring m_targetTitle;
        bool m_isShown{ false };
        bool m_isTargetInFront{ false };
        // GetTickCount64() timestamp when another window first took focus (0 while target is active).
        uint64_t m_awaySince{ 0 };
        bool m_isGoing{ false };
    };
}
