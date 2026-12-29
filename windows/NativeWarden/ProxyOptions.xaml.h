#pragma once

#include "ProxyOptions.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // Choice of proxy. The system's proxy and none are used as soon as they are chosen; a
    // proxy entered here is used once it is saved, when the core has checked what was typed.
    struct ProxyOptions : ProxyOptionsT<ProxyOptions>
    {
        ProxyOptions()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~ProxyOptions();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnModeChosen(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnKindChosen(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const&);
        void OnFieldKey(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const&);
        void OnSave(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void Update();
        void Save();
        // Shows the fields that the chosen kind of proxy has.
        void ShowKind();
        NwProxyKind ChosenKind();
        // Radio buttons paired with the choice each stands for.
        std::vector<std::pair<NwProxyMode, Microsoft::UI::Xaml::Controls::RadioButton>> Modes();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Guard flag while programmatically updating controls so events aren't re-sent.
        bool m_isShowing{ false };
        // ProxyForm::revision that the fields were last filled in for.
        std::optional<uint64_t> m_revision;
        // Problem that was already there when the form opened, and so isn't about it unless it
        // is about the proxy.
        NwProblem m_earlier{ NW_PROBLEM_NONE };
        hstring m_earlierDetail;
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct ProxyOptions : ProxyOptionsT<ProxyOptions, implementation::ProxyOptions>
    {
    };
}
