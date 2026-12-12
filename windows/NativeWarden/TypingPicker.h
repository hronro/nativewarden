#pragma once

#include "Core.h"

namespace nw
{
    // Interactive auto-type dialog shown when an auto-type request needs user input:
    // choosing a login, entering the master password for a reprompt-protected login, or
    // explaining that the target window cannot be typed into (e.g., elevated). Once a
    // login is ready to type, TypingPanel takes over without stealing focus.
    //
    // Appears always-on-top on the target monitor, takes keyboard focus, and dismisses
    // automatically when canceled or focus moves away. All candidate matching and state
    // transitions are owned by the core.
    class TypingPicker
    {
    public:
        explicit TypingPicker(std::shared_ptr<Core> core);
        ~TypingPicker();
        TypingPicker(TypingPicker const&) = delete;
        TypingPicker& operator=(TypingPicker const&) = delete;

        // Displays or updates the picker from the snapshot, centered on `beside`'s monitor.
        void Show(Snapshot const& snapshot, HWND beside);
        void Hide();
        bool IsShown() const noexcept { return m_isShown; }

    private:
        void Build();
        void Place(HWND beside);
        void ShowLogins(Snapshot const& snapshot);
        void GiveKeyboard();
        void MoveSelection(int by);
        void Choose();
        void GivePassword();
        void Cancel();
        HWND Handle() const;

        std::shared_ptr<Core> m_core;
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_into{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::InfoBar m_caution{ nullptr };
        // Login selection stage.
        winrt::Microsoft::UI::Xaml::Controls::Grid m_choosing{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBox m_search{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::ListView m_logins{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_empty{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_choose{ nullptr };
        // Optional "remember this window" checkbox and editable match pattern.
        winrt::Microsoft::UI::Xaml::Controls::StackPanel m_remembering{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::CheckBox m_remember{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBox m_rememberWords{ nullptr };
        // Inline validation error if the core rejects the match pattern.
        winrt::Microsoft::UI::Xaml::Controls::InfoBar m_problem{ nullptr };
        // Default pattern suggested by the core (seeded once so user edits are preserved).
        std::wstring m_offered;
        // Master password reprompt stage.
        winrt::Microsoft::UI::Xaml::Controls::StackPanel m_asking{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_askedFor{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::PasswordBox m_masterPassword{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::InfoBar m_wrong{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_submit{ nullptr };
        // Unreachable target window stage (e.g. elevated process).
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_unreachable{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_cancel{ nullptr };

        // Listed login IDs in display order.
        std::vector<std::wstring> m_ids;
        uint64_t m_request{ 0 };
        NwTypingStage m_stage{ NW_TYPING_STAGE_NONE };
        bool m_isShown{ false };
        // Guard to ignore programmatic text/selection changes while syncing from snapshot.
        bool m_isDrawing{ false };
        // True during teardown so Closing allows the window to actually close.
        bool m_isGoing{ false };
        uint32_t m_whenLeft{ 0 };
    };
}
