#pragma once

#include "Core.h"

namespace nw
{
    // The small window a login's code is offered in, once the login was filled in
    // somewhere that had no place for the code: by the browser extension, at a page with
    // no field for one. A website asks for the code on its next page as often as not, and
    // the extension is gone by then.
    //
    // It shows the code, large enough to read across, with how long it has left, and two
    // buttons: one copies the code, and one types it where the cursor is, in the window
    // that is in front. Each also has a shortcut, listened for wherever it is pressed
    // while this is there and written out beside its button: this is never the window in
    // front, and that is how it is used from the keyboard.
    //
    // When a code is offered, whether it can be typed, which shortcut does what, and when
    // the offer is over are the core's. This shows what the core says, beside the fields
    // the login went into, and asks for the code again each time one has run out.
    class CodePanel
    {
    public:
        explicit CodePanel(std::shared_ptr<Core> core);
        ~CodePanel();
        CodePanel(CodePanel const&) = delete;
        CodePanel& operator=(CodePanel const&) = delete;

        // Draws the offer the snapshot has. One it has not shown yet is shown beside the
        // fields the login went into, or where the pointer is where those are not known.
        void Show(Snapshot const& snapshot);
        void Hide();
        bool IsShown() const noexcept { return m_isShown; }

    private:
        void Build();
        // Puts it beside the fields, as the browser said where they are, or where the
        // pointer is, wholly on that screen.
        void Place(std::optional<RECT> const& fields);
        // Asks the core for the code as it is now, and shows it.
        void ShowCode();
        // Looks at what is in front and at how long the code has left.
        void Look();
        void Listen();
        void Use(NwCodeUse use);
        void SetDragRegion();
        HWND Handle() const;

        std::shared_ptr<Core> m_core;
        winrt::Microsoft::UI::Xaml::Window m_window{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Grid m_header{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_login{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_close{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_code{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::ProgressRing m_left{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_copy{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_type{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_copyKeys{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_typeKeys{ nullptr };
        winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer m_watch{ nullptr };

        uint64_t m_offer{ 0 };
        bool m_types{ false };
        // The shortcuts that are listened for, to listen again only for others.
        std::vector<uint32_t> m_listened;
        // The window of another program that was last in front: where the code is typed.
        HWND m_target{ nullptr };
        // When the code that is shown runs out, by the clock that counts from when
        // Windows started, and how long a code lasts in all, in seconds.
        uint64_t m_runsOut{ 0 };
        uint32_t m_period{ 30 };
        bool m_isShown{ false };
        bool m_isGoing{ false };
    };
}
