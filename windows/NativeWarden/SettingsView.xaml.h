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
