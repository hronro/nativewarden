#pragma once

#include "Core.h"

namespace nw
{
    // The small window that a request to type a login is seen through in, where there is
    // something to ask or to say: which login is meant, the master password for one that
    // asks for it, or that nothing typed would reach the window. What the login then has
    // to type is listed in another, which does not take the keyboard: see TypingPanel.
    //
    // It comes up over whatever is in front, on the screen that is on, takes the keyboard,
    // and goes when the request does. It draws what the core says of the request and
    // passes on what is chosen. Which logins there are to choose from, why the user is
    // asked, and what a choice comes to are the core's.
    class TypingPicker
    {
    public:
        explicit TypingPicker(std::shared_ptr<Core> core);
        ~TypingPicker();
        TypingPicker(TypingPicker const&) = delete;
        TypingPicker& operator=(TypingPicker const&) = delete;

        // Draws what the snapshot says of the request. A request it has not shown yet
        // is shown on the screen that `beside` is on, and given the keyboard.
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
        // Choosing a login.
        winrt::Microsoft::UI::Xaml::Controls::Grid m_choosing{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBox m_search{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::ListView m_logins{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_empty{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_choose{ nullptr };
        // Remembering the login for the window: whether to, and by what. The core
        // offers the words, and says whether what was made of them will do.
        winrt::Microsoft::UI::Xaml::Controls::StackPanel m_remembering{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::CheckBox m_remember{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBox m_rememberWords{ nullptr };
        // Why the core would not have those words, said where they were entered.
        winrt::Microsoft::UI::Xaml::Controls::InfoBar m_problem{ nullptr };
        // The words that were offered, to put them in the box once and leave it alone.
        std::wstring m_offered;
        // The master password, for a login that asks for it.
        winrt::Microsoft::UI::Xaml::Controls::StackPanel m_asking{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_askedFor{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::PasswordBox m_masterPassword{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::InfoBar m_wrong{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_submit{ nullptr };
        // A window nothing would reach.
        winrt::Microsoft::UI::Xaml::Controls::TextBlock m_unreachable{ nullptr };
        winrt::Microsoft::UI::Xaml::Controls::Button m_cancel{ nullptr };

        // The ids of the logins that are listed, in their order.
        std::vector<std::wstring> m_ids;
        uint64_t m_request{ 0 };
        NwTypingStage m_stage{ NW_TYPING_STAGE_NONE };
        bool m_isShown{ false };
        // Set while the window is drawn from the core, so that what changes in it is
        // not taken for the user's doing.
        bool m_isDrawing{ false };
        // Set as the app ends, which is when the window is closed for good.
        bool m_isGoing{ false };
        uint32_t m_whenLeft{ 0 };
    };
}
