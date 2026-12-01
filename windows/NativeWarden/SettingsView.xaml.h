#pragma once

#include "SettingsView.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // The settings. Which there are, what kind of thing each is, what it is set to and
    // which values to offer for it are the core's to say, and a change is the core's to
    // make and to keep. This draws a row for each and passes on what is chosen.
    struct SettingsView : SettingsViewT<SettingsView>
    {
        SettingsView()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~SettingsView();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void Update();
        void Rebuild();
        // A heading, and the card of rows under it.
        Microsoft::UI::Xaml::Controls::StackPanel AddGroup(wchar_t const* word);
        // One setting, as a row of a card: what it is called, and the control it is chosen with.
        void AddSetting(Microsoft::UI::Xaml::Controls::StackPanel const& rows, NwSetting setting);
        // What points `ssh` at the agent: where it listens, and lines to copy.
        void AddAgentSetup(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        // A password as the settings make one just now, to see what they come to.
        void AddExample(Microsoft::UI::Xaml::Controls::StackPanel const& rows);

        // Windows Hello as a way into the vault. Whether the vault can be opened with the
        // device is the core's to say and to change; what this adds is the device, which
        // only this side can ask: Hello makes the secret the core keeps the vault's key
        // under. Turning it on takes the master password, which the core checks.
        void AddDeviceUnlock(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void ShowDeviceUnlock();
        // Asks Windows whether it has a Hello set up, and draws the row again when it
        // has said. Asked whenever the settings are come to: it may have been set up, or
        // taken away, in Windows Settings meanwhile.
        void AskWhetherHelloIsSetUp();
        uint32_t m_comeBackTo{ 0 };
        int64_t m_shown{ 0 };
        void FollowDeviceUnlock(nw::Snapshot const& snapshot);
        winrt::fire_and_forget TurnDeviceUnlockOn();
        void TurnDeviceUnlockOff();
        void SayDeviceUnlockProblem(hstring const& why);
        Microsoft::UI::Xaml::Controls::ToggleSwitch m_helloSwitch{ nullptr };
        Microsoft::UI::Xaml::Controls::TextBlock m_helloNote{ nullptr };
        Microsoft::UI::Xaml::Controls::HyperlinkButton m_helloLink{ nullptr };
        Microsoft::UI::Xaml::Controls::InfoBar m_helloProblem{ nullptr };
        // Whether Windows has Hello set up, once it has said.
        std::optional<bool> m_helloIsSetUp;
        // Set while the switch is put where the core says it is, so that this is not
        // taken for the user's doing; while Hello is being asked; and while the core
        // checks the master password that came with a new key.
        bool m_isShowingHello{ false };
        bool m_isAskingHello{ false };
        bool m_isEnabling{ false };
        // What went wrong the last time, which stays said until it is tried again.
        hstring m_helloWhyNot;
        // The key that was made for what the core is checking: forgotten if it comes to nothing.
        std::vector<uint8_t> m_pendingKey;

        // What goes with typing logins into other programs: the shortcut, which is
        // chosen by pressing it; how it is used; and word of it where Windows would not
        // give the app the shortcut. Which keys make a shortcut is the core's to say.
        void AddTypingShortcut(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void AddTypingNotes(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void ShowShortcutButton();
        Microsoft::UI::Xaml::Controls::Button m_shortcutButton{ nullptr };
        // Set while the next keys that are pressed on the button are the new shortcut.
        bool m_isTakingShortcut{ false };

        // Starting with Windows, which Windows keeps and shows in its own settings: this
        // asks it to, shows how it stands there, and leads to those settings where the
        // user turned it off in them. Whether the app then starts without a window is
        // the core's to say.
        void AddStartup(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void ShowStartup();
        Microsoft::UI::Xaml::Controls::ToggleSwitch m_startupSwitch{ nullptr };
        Microsoft::UI::Xaml::Controls::TextBlock m_startupNote{ nullptr };
        Microsoft::UI::Xaml::Controls::HyperlinkButton m_startupLink{ nullptr };
        Microsoft::UI::Xaml::Controls::InfoBar m_startupProblem{ nullptr };
        bool m_isShowingStartup{ false };
        hstring m_startupWhyNot;

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        bool m_isBuilding{ false };
        bool m_hasBuilt{ false };
        uint64_t m_revision{ 0 };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct SettingsView : SettingsViewT<SettingsView, implementation::SettingsView>
    {
    };
}
