#pragma once

#include "GeneratorOptions.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // Reusable password-generator options control. Subscribes directly to the core to
    // keep length and character-class settings synchronized and show validation errors.
    struct GeneratorOptions : GeneratorOptionsT<GeneratorOptions>
    {
        GeneratorOptions()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~GeneratorOptions();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLengthChosen(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const&);
        void OnKindChosen(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void Update();
        // Syncs UI controls to the current core settings.
        void ShowChoices(bool canChange);
        // Applies a setting change and displays any validation error from the core.
        void Choose(NwSetting setting, uint64_t value);
        // Checkboxes paired with their corresponding core settings in display order.
        std::vector<std::pair<NwSetting, Microsoft::UI::Xaml::Controls::CheckBox>> Kinds();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Guard flag while programmatically updating controls so events aren't re-sent.
        bool m_isShowing{ false };
        bool m_hasShown{ false };
        bool m_canChange{ false };
        uint64_t m_revision{ 0 };
        // Length choices currently populated in the combo box.
        std::vector<uint64_t> m_lengths;
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct GeneratorOptions : GeneratorOptionsT<GeneratorOptions, implementation::GeneratorOptions>
    {
    };
}
