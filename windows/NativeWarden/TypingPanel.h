#pragma once

#include "Core.h"

namespace nw
{
    // The small window that lists what a login has to type, beside the window it is
    // typed into: its user name, its password, a one-time code, the fields of its own.
    // Each has a button that types that one thing, where the cursor is.
    //
    // It is never the window in front. Clicking in it leaves the keyboard where it was,
    // in the field its user put the cursor in, which is where what is typed goes. Going
    // from one field to the next is theirs to do, in the other program.
    //
    // What a login has to type, and what each is typed as, are the core's. This lists
    // what the core says, types into the window the request was made in while that is
    // the one in front, and says when the request is over.
    class TypingPanel
    {
    public:
        explicit TypingPanel(std::shared_ptr<Core> core);
        ~TypingPanel();
        TypingPanel(TypingPanel const&) = delete;
        TypingPanel& operator=(TypingPanel const&) = delete;

        // Draws what the snapshot says the login of the request has. A request it has
        // not shown yet is shown beside the window that is typed into.
        void Show(Snapshot const& snapshot, HWND target);
        void Hide();
        bool IsShown() const noexcept { return m_isShown; }

    private:
        void Build();
        // Puts it beside the window that is typed into, as tall as what it lists
        // takes. Or only makes it that tall, where it is.
        void Place(bool isBeside);
        void ShowFields(Snapshot const& snapshot);
        // Looks whether the window that is typed into is the one in front, and still
        // there: the buttons are for use while it is, and the request is over when it
        // has gone.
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
        // How remembering the login for the window went, where that was asked for.
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_remembered{ nullptr };
        std::vector<winrt::Microsoft::UI::Xaml::Controls::Button> m_buttons;
        winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer m_watch{ nullptr };

        // What is listed, to draw it again only when it is something else.
        std::vector<std::wstring> m_listed;
        uint64_t m_request{ 0 };
        HWND m_target{ nullptr };
        std::wstring m_targetTitle;
        bool m_isShown{ false };
        bool m_isTargetInFront{ false };
        // When another window was first seen in front, by the clock that counts from
        // when Windows started. Zero while the window that is typed into is.
        uint64_t m_awaySince{ 0 };
        bool m_isGoing{ false };
    };
}
