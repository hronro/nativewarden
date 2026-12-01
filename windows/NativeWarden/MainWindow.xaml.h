#pragma once

#include "MainWindow.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    struct MainWindow : MainWindowT<MainWindow>
    {
        MainWindow()
        {
            // Xaml objects should not call InitializeComponent during construction.
            // See https://github.com/microsoft/cppwinrt/tree/master/nuget#initializecomponent
        }
        ~MainWindow();

        void InitializeComponent();

        // Shows the screen the core says is showing, now and after every change.
        void Follow(std::shared_ptr<nw::Core> core);
        // Says that the core could not be opened, and why.
        void ShowCoreProblem(std::wstring const& problem);

        void OnSearchChanged(Microsoft::UI::Xaml::Controls::AutoSuggestBox const&, Microsoft::UI::Xaml::Controls::AutoSuggestBoxTextChangedEventArgs const&);
        void OnFind(Microsoft::UI::Xaml::Input::KeyboardAccelerator const&, Microsoft::UI::Xaml::Input::KeyboardAcceleratorInvokedEventArgs const&);
        void OnSync(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLock(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLogOut(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void Update();
        // Puts to the user what the core asks before it does something that cannot be
        // taken back, in the system's dialog, and passes the answer on. When to ask, and
        // about what, is the core's to say; a question goes when what it was about does.
        void FollowConfirm(nw::Snapshot const& snapshot);
        winrt::fire_and_forget Ask(NwConfirm what, std::wstring subject);

        // Tells the user what the core has for them to be told, in the system's dialog,
        // and tells the core once it has been read. What there is to tell, and when, is
        // the core's to say: that the settings were reset, because their file had been
        // changed by something other than this app.
        void FollowNotice(nw::Snapshot const& snapshot);
        winrt::fire_and_forget Tell(NwNotice notice);
        Microsoft::UI::Xaml::Controls::ContentDialog m_notice{ nullptr };
        // Looks again shortly at what the core asks and has to tell, when the screen was
        // not free for a dialog.
        void LookAgainShortly();

        // Puts to the user a request to use one of the vault's SSH keys, the way the core
        // says to put it, and passes the answer on. Whether to ask, how, and what follows
        // from the answer are the core's to say.
        void FollowSshRequest(nw::Snapshot const& snapshot);
        winrt::fire_and_forget AskAboutKey(uint64_t request, hstring title, hstring body);
        // The request the window last came forward for, the one a question is up for, and
        // the one Windows Hello is being asked about.
        uint64_t m_noticedRequest{ 0 };
        uint64_t m_askedRequest{ 0 };
        uint64_t m_helloRequest{ 0 };
        Microsoft::UI::Xaml::Controls::ContentDialog m_keyQuestion{ nullptr };

        // The question that is on the screen, while one is, and what it asks.
        Microsoft::UI::Xaml::Controls::ContentDialog m_question{ nullptr };
        NwConfirm m_asked{ NW_CONFIRM_NONE };
        std::wstring m_askedOf;
        // Puts the question again, when the screen was not free for it.
        Microsoft::UI::Dispatching::DispatcherQueueTimer m_askAgain{ nullptr };

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // The screen that is on show, once one is.
        bool m_isShowing{ false };
        NwScreen m_shown{ NW_SCREEN_LOGGED_OUT };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
