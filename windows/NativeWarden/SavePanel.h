#pragma once

#include "Core.h"

namespace nw
{
    // Floating prompt offering to save or update a login submitted in a browser.
    //
    // Appears always-on-top beside the submitted form fields without stealing focus, so
    // the user can keep browsing and either click Save/Update or dismiss it. Displays the
    // site, username, primary action button (Save or Update), optional Edit / Never buttons
    // for new logins, and a close button to dismiss without saving.
    //
    // If updating an existing login that requires master password reprompt, the panel
    // displays a master password field and allows activation only when the user focuses it.
    // All offer state, eligibility, and password verification are managed by the core; the
    // submitted password itself never leaves the core.
    class SavePanel
    {
    public:
        // `showEditor` brings the main window to the foreground after opening the offered
        // login in the item editor.
        SavePanel(std::shared_ptr<Core> core, std::function<void()> showEditor);
        ~SavePanel();
        SavePanel(SavePanel const&) = delete;
        SavePanel& operator=(SavePanel const&) = delete;

        // Displays or updates the prompt from the snapshot. New offers are positioned next
        // to the submitted fields (or near the cursor if unknown), avoiding `taken` if
        // another floating panel is already visible.
        void Show(Snapshot const& snapshot, std::optional<RECT> const& taken = std::nullopt);
        void Hide();
        bool IsShown() const noexcept { return m_isShown; }
        // Current screen rectangle while visible, so sibling panels can avoid overlapping it.
        std::optional<RECT> Frame() const;

    private:
        void Build();
        // Computes the desired panel height in DIPs and resizes the window in place.
        int Tall();
        void Fit();
        // Submits the save/update request (with master password if required) and updates
        // the primary button's enabled state.
        void Save();
        void EnableSaving();
        // Tracks the last foreground window from another process so focus can be restored
        // if this panel becomes active.
        void Look();
        void SetDragRegion();
        HWND Handle() const;

        std::shared_ptr<Core> m_core;
        std::function<void()> m_showEditor;
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Grid m_header{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_title{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_close{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_site{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_username{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_what{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_problem{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::StackPanel m_asking{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::PasswordBox m_password{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_wrong{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::ProgressRing m_busy{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_save{ nullptr };
        // Shown for new logins: open in editor or never prompt for this site.
        winrt::Microsoft::UI::Xaml::Controls::Button m_edit{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_never{ nullptr };
        winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer m_watch{ nullptr };

        uint64_t m_offer{ 0 };
        // Core state cached from the last snapshot.
        bool m_asks{ false };
        bool m_isSaving{ false };
        // Most recent foreground window belonging to another process.
        HWND m_target{ nullptr };
        bool m_isShown{ false };
        // True once XAML content has loaded and layout measurements are accurate.
        bool m_isLoaded{ false };
        bool m_isGoing{ false };
    };
}
