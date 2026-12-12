#include "pch.h"
#include "GeneratorOptions.xaml.h"
#if __has_include("GeneratorOptions.g.cpp")
#include "GeneratorOptions.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>

#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace winrt::NativeWarden::implementation
{
    GeneratorOptions::~GeneratorOptions()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    std::vector<std::pair<NwSetting, CheckBox>> GeneratorOptions::Kinds()
    {
        return {
            { NW_SETTING_GENERATOR_UPPERCASE, Uppercase() },
            { NW_SETTING_GENERATOR_LOWERCASE, Lowercase() },
            { NW_SETTING_GENERATOR_DIGITS, Digits() },
            { NW_SETTING_GENERATOR_SYMBOLS, Symbols() },
            { NW_SETTING_GENERATOR_AVOID_AMBIGUOUS, AvoidAmbiguous() },
        };
    }

    void GeneratorOptions::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        auto length = nw::Title(NW_SETTING_GENERATOR_LENGTH);
        LengthLabel().Text(length);
        AutomationProperties::SetName(Length(), length);
        m_isShowing = true;
        for (auto const& [setting, box] : Kinds())
        {
            box.Content(box_value(nw::Title(setting)));
        }
        m_isShowing = false;
        // Clear any validation banner left over from a previous display.
        Refused().IsOpen(false);
        Refused().Visibility(Visibility::Collapsed);
        m_hasShown = false;
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void GeneratorOptions::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
    }

    void GeneratorOptions::Update()
    {
        if (!m_core)
        {
            return;
        }
        // Refresh whenever the settings revision or editability changes.
        auto snapshot = m_core->Take();
        auto revision = nw_snapshot_settings_revision(snapshot.get());
        auto canChange = snapshot.Can(NW_COMMAND_CHANGE_SETTINGS);
        if (!m_hasShown || revision != m_revision || canChange != m_canChange)
        {
            m_revision = revision;
            ShowChoices(canChange);
        }
    }

    void GeneratorOptions::ShowChoices(bool canChange)
    {
        m_isShowing = true;
        m_canChange = canChange;
        // Only rebuild the length list when the available choices change to avoid
        // disrupting an open dropdown.
        auto lengths = m_core->SettingChoices(NW_SETTING_GENERATOR_LENGTH);
        if (!m_hasShown || lengths != m_lengths)
        {
            m_lengths = std::move(lengths);
            Length().Items().Clear();
            for (auto length : m_lengths)
            {
                Length().Items().Append(box_value(nw::Value(NW_SETTING_GENERATOR_LENGTH, length)));
            }
        }
        auto length = m_core->Setting(NW_SETTING_GENERATOR_LENGTH);
        int32_t at = -1;
        for (size_t index = 0; index < m_lengths.size(); ++index)
        {
            if (m_lengths[index] == length)
            {
                at = static_cast<int32_t>(index);
                break;
            }
        }
        if (Length().SelectedIndex() != at)
        {
            Length().SelectedIndex(at);
        }
        Length().IsEnabled(canChange);
        for (auto const& [setting, box] : Kinds())
        {
            auto is = m_core->Setting(setting) != 0;
            auto shown = box.IsChecked() && box.IsChecked().Value();
            if (shown != is)
            {
                box.IsChecked(is);
            }
            box.IsEnabled(canChange);
        }
        m_hasShown = true;
        m_isShowing = false;
    }

    void GeneratorOptions::Choose(NwSetting setting, uint64_t value)
    {
        if (m_isShowing || !m_core || m_core->Setting(setting) == value)
        {
            return;
        }
        m_core->SetSetting(setting, value);
        // If the core rejected the change (e.g., disabling the last character class),
        // show its error inline and revert the control state.
        auto snapshot = m_core->Take();
        auto problem = snapshot.Problem();
        auto refused = problem != NW_PROBLEM_NONE;
        if (refused)
        {
            Refused().Title(nw::Summary(problem));
            Refused().Message(snapshot.ProblemDetail());
        }
        Refused().Visibility(refused ? Visibility::Visible : Visibility::Collapsed);
        Refused().IsOpen(refused);
        ShowChoices(snapshot.Can(NW_COMMAND_CHANGE_SETTINGS));
    }

    void GeneratorOptions::OnLengthChosen(Windows::Foundation::IInspectable const&, SelectionChangedEventArgs const&)
    {
        auto at = Length().SelectedIndex();
        if (at >= 0 && static_cast<size_t>(at) < m_lengths.size())
        {
            Choose(NW_SETTING_GENERATOR_LENGTH, m_lengths[at]);
        }
    }

    void GeneratorOptions::OnKindChosen(Windows::Foundation::IInspectable const& sender, RoutedEventArgs const&)
    {
        if (m_isShowing)
        {
            return;
        }
        for (auto const& [setting, box] : Kinds())
        {
            if (box == sender)
            {
                Choose(setting, box.IsChecked() && box.IsChecked().Value() ? 1 : 0);
                return;
            }
        }
    }
}
