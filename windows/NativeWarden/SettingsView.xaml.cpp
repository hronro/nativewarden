#include "pch.h"
#include "SettingsView.xaml.h"
#if __has_include("SettingsView.g.cpp")
#include "SettingsView.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>

#include "Clipboard.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace winrt::NativeWarden::implementation
{
    SettingsView::~SettingsView()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void SettingsView::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void SettingsView::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
        m_hasBuilt = false;
    }

    void SettingsView::Update()
    {
        // Drawn again when the core says a setting has changed, whoever changed it.
        auto revision = nw_snapshot_settings_revision(m_core->Take().get());
        if (!m_hasBuilt || revision != m_revision)
        {
            m_revision = revision;
            Rebuild();
        }
    }

    void SettingsView::Rebuild()
    {
        m_isBuilding = true;
        Rows().Children().Clear();

        TextBlock title;
        title.Text(nw::Word(L"SettingsTitle"));
        title.Style(nw::Styled(L"TitleTextBlockStyle"));
        title.Margin(Thickness{ 0, 0, 0, 12 });
        Rows().Children().Append(title);

        // The groups are this app's, as its window is. What is in a row is the core's.
        auto security = AddGroup(L"SettingsSecurity");
        AddSetting(security, NW_SETTING_LOCK_TIMEOUT);
        AddSetting(security, NW_SETTING_LOCK_WHEN_AWAY);
        AddSetting(security, NW_SETTING_CLEAR_CLIPBOARD);

        auto vault = AddGroup(L"SettingsVault");
        AddSetting(vault, NW_SETTING_SYNC_INTERVAL);
        AddSetting(vault, NW_SETTING_WEBSITE_ICONS);

        auto generator = AddGroup(L"SettingsGenerator");
        AddSetting(generator, NW_SETTING_GENERATOR_LENGTH);
        AddSetting(generator, NW_SETTING_GENERATOR_LOWERCASE);
        AddSetting(generator, NW_SETTING_GENERATOR_UPPERCASE);
        AddSetting(generator, NW_SETTING_GENERATOR_DIGITS);
        AddSetting(generator, NW_SETTING_GENERATOR_SYMBOLS);
        AddSetting(generator, NW_SETTING_GENERATOR_AVOID_AMBIGUOUS);
        AddExample(generator);

        // The SSH agent: whether there is one, when it asks, and, while there is one,
        // what points `ssh` at it. Where it listens and what the lines are, the core says.
        auto agent = AddGroup(L"SettingsSshAgent");
        AddSetting(agent, NW_SETTING_SSH_AGENT);
        AddSetting(agent, NW_SETTING_SSH_AGENT_ASK);
        if (m_core->Setting(NW_SETTING_SSH_AGENT) != 0)
        {
            AddAgentSetup(agent);
        }

        auto app = AddGroup(L"SettingsApp");
        AddSetting(app, NW_SETTING_STATUS_ICON);

        m_isBuilding = false;
        m_hasBuilt = true;
    }

    void SettingsView::AddAgentSetup(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        StackPanel texts;
        texts.Padding(Thickness{ 16, 12, 16, 12 });
        texts.Spacing(8);
        TextBlock caption;
        caption.Text(nw::Word(L"SshListensAt"));
        caption.Style(nw::Styled(L"FieldLabel"));
        texts.Children().Append(caption);
        TextBlock address;
        address.Text(m_core->SshSetup(NW_SSH_SETUP_ADDRESS));
        address.Style(nw::Styled(L"FieldValueFixed"));
        AutomationProperties::SetAutomationId(address, L"SshAddress");
        texts.Children().Append(address);

        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(8);
        auto copies = [this, &buttons](wchar_t const* word, wchar_t const* id, NwSshSetup part)
        {
            Button copy;
            copy.Content(box_value(nw::Word(word)));
            AutomationProperties::SetAutomationId(copy, id);
            copy.Click([this, part](auto&&, auto&&)
            {
                if (m_core)
                {
                    nw::Copy(m_core->SshSetup(part), false, 0);
                }
            });
            buttons.Children().Append(copy);
        };
        copies(L"SshCopyShell", L"SshCopyShell", NW_SSH_SETUP_SHELL);
        copies(L"SshCopyConfig", L"SshCopyConfig", NW_SSH_SETUP_CONFIG);
        texts.Children().Append(buttons);
        rows.Children().Append(texts);
    }

    StackPanel SettingsView::AddGroup(wchar_t const* word)
    {
        TextBlock heading;
        heading.Text(nw::Word(word));
        heading.Style(nw::Styled(L"BodyStrongTextBlockStyle"));
        heading.Margin(Thickness{ 0, 16, 0, 4 });
        Rows().Children().Append(heading);
        StackPanel rows;
        Border card;
        card.Style(nw::Styled(L"FieldCard"));
        card.Child(rows);
        Rows().Children().Append(card);
        return rows;
    }

    void SettingsView::AddSetting(StackPanel const& rows, NwSetting setting)
    {
        if (rows.Children().Size() > 0)
        {
            Border divider;
            divider.Style(nw::Styled(L"FieldDivider"));
            rows.Children().Append(divider);
        }
        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        auto called = nw::Title(setting);
        TextBlock name;
        name.Text(called);
        name.TextWrapping(TextWrapping::Wrap);
        name.VerticalAlignment(VerticalAlignment::Center);
        line.Children().Append(name);

        auto id = hstring{ L"Setting" + std::to_wstring(static_cast<uint32_t>(setting)) };
        auto value = m_core->Setting(setting);
        // What a setting is chosen with follows from what kind of thing the core says it is.
        if (nw_setting_kind(setting) == NW_SETTING_KIND_YES_OR_NO)
        {
            ToggleSwitch box;
            box.IsOn(value != 0);
            box.MinWidth(0);
            box.VerticalAlignment(VerticalAlignment::Center);
            AutomationProperties::SetAutomationId(box, id);
            AutomationProperties::SetName(box, called);
            box.Toggled([this, setting](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                if (!m_isBuilding && m_core)
                {
                    m_core->SetSetting(setting, sender.as<ToggleSwitch>().IsOn() ? 1 : 0);
                }
            });
            Grid::SetColumn(box, 1);
            line.Children().Append(box);
        }
        else
        {
            // One of the values the core offers, each called what this app calls it.
            ComboBox box;
            box.MinWidth(200);
            box.VerticalAlignment(VerticalAlignment::Center);
            auto values = std::make_shared<std::vector<uint64_t>>(m_core->SettingChoices(setting));
            for (size_t at = 0; at < values->size(); ++at)
            {
                box.Items().Append(box_value(nw::Value(setting, (*values)[at])));
                if ((*values)[at] == value)
                {
                    box.SelectedIndex(static_cast<int32_t>(at));
                }
            }
            AutomationProperties::SetAutomationId(box, id);
            AutomationProperties::SetName(box, called);
            box.SelectionChanged([this, setting, values](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                auto at = sender.as<ComboBox>().SelectedIndex();
                if (!m_isBuilding && m_core && at >= 0 && static_cast<size_t>(at) < values->size())
                {
                    m_core->SetSetting(setting, (*values)[at]);
                }
            });
            Grid::SetColumn(box, 1);
            line.Children().Append(box);
        }
        rows.Children().Append(line);
    }

    void SettingsView::AddExample(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        StackPanel texts;
        TextBlock caption;
        caption.Text(nw::Word(L"SettingsExample"));
        caption.Style(nw::Styled(L"FieldLabel"));
        texts.Children().Append(caption);
        TextBlock example;
        example.Style(nw::Styled(L"FieldValueFixed"));
        example.Text(m_core->GeneratePassword().value_or(std::wstring{}));
        AutomationProperties::SetAutomationId(example, L"GeneratorExample");
        texts.Children().Append(example);
        line.Children().Append(texts);

        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(8);
        buttons.VerticalAlignment(VerticalAlignment::Center);
        Button another;
        another.Content(box_value(nw::Word(L"SettingsAnother")));
        AutomationProperties::SetAutomationId(another, L"GeneratorAnother");
        another.Click([this, example](auto&&, auto&&)
        {
            if (m_core)
            {
                example.Text(m_core->GeneratePassword().value_or(std::wstring{}));
            }
        });
        buttons.Children().Append(another);
        // The example is a password like any other, to use: copied as a secret is.
        Button copy;
        copy.Content(box_value(nw::Word(L"ActionCopy")));
        AutomationProperties::SetAutomationId(copy, L"GeneratorCopy");
        copy.Click([this, example](auto&&, auto&&)
        {
            if (m_core)
            {
                nw::Copy(example.Text(), true, m_core->ClearClipboardSeconds());
            }
        });
        buttons.Children().Append(copy);
        Grid::SetColumn(buttons, 1);
        line.Children().Append(buttons);
        rows.Children().Append(line);
    }
}
