#include "pch.h"
#include "SettingsView.xaml.h"
#if __has_include("SettingsView.g.cpp")
#include "SettingsView.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>

#include <winrt/Microsoft.UI.Input.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.Core.h>

#include "AutoType.h"
#include "Clipboard.h"
#include "Desktop.h"
#include "Hello.h"
#include "Startup.h"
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
        nw::NoLongerWhenComeBackTo(m_comeBackTo);
    }

    void SettingsView::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_following = m_core->Follow([this] { Update(); });
        // What Windows has set up may change while the settings are not looked at: when
        // they are put on the screen in place of the vault, and when the app is come back
        // to from somewhere else, Windows is asked again.
        m_comeBackTo = nw::WhenComeBackTo([this]
        {
            AskWhetherHelloIsSetUp();
            ShowStartup();
        });
        m_shown = RegisterPropertyChangedCallback(UIElement::VisibilityProperty(), [this](auto&&, auto&&)
        {
            AskWhetherHelloIsSetUp();
            ShowStartup();
        });
        Update();
    }

    void SettingsView::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
        nw::NoLongerWhenComeBackTo(std::exchange(m_comeBackTo, 0));
        UnregisterPropertyChangedCallback(UIElement::VisibilityProperty(), std::exchange(m_shown, 0));
        m_hasBuilt = false;
        m_helloSwitch = nullptr;
        m_startupSwitch = nullptr;
        m_shortcutButton = nullptr;
        m_isTakingShortcut = false;
    }

    void SettingsView::Update()
    {
        // Drawn again when the core says a setting has changed, whoever changed it.
        auto snapshot = m_core->Take();
        auto revision = nw_snapshot_settings_revision(snapshot.get());
        if (!m_hasBuilt || revision != m_revision)
        {
            m_revision = revision;
            Rebuild();
        }
        FollowDeviceUnlock(snapshot);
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
        AddDeviceUnlock(security);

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

        // Typing a login into another program's window, with a shortcut. Whether it is
        // done is the core's setting. The shortcut is this app's.
        auto typing = AddGroup(L"SettingsTyping");
        AddSetting(typing, NW_SETTING_AUTOTYPE);
        AddTypingShortcut(typing);
        AddTypingNotes(typing);

        // Browsers have an extension for this app, which asks the app for the logins of
        // the page it is called at. Whether it is answered is the core's setting, and
        // telling the browsers where the app is, is the core's to do as well. A copy of
        // the app that is a package cannot tell them yet, and says so.
        auto browsers = AddGroup(L"SettingsBrowsers");
        if (!nw::IsPackage())
        {
            AddSetting(browsers, NW_SETTING_BROWSER);
            // How the extension fills in is the core's setting too.
            AddSetting(browsers, NW_SETTING_BROWSER_FILLS_AT_ONCE);
        }
        TextBlock browsersNote;
        browsersNote.Text(nw::Word(nw::IsPackage() ? L"SettingBrowserPackaged" : L"SettingBrowserNote"));
        browsersNote.Style(nw::Styled(L"FieldLabel"));
        browsersNote.TextWrapping(TextWrapping::Wrap);
        browsersNote.Margin(nw::IsPackage() ? Thickness{ 16, 12, 16, 12 } : Thickness{ 16, 0, 16, 12 });
        AutomationProperties::SetAutomationId(browsersNote, L"SettingBrowserNote");
        browsers.Children().Append(browsersNote);

        auto app = AddGroup(L"SettingsApp");
        AddSetting(app, NW_SETTING_STATUS_ICON);
        AddStartup(app);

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

    void SettingsView::AddDeviceUnlock(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        auto called = nw::Word(L"HelloSetting");
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock name;
        name.Text(called);
        name.TextWrapping(TextWrapping::Wrap);
        texts.Children().Append(name);
        m_helloNote = TextBlock{};
        m_helloNote.Style(nw::Styled(L"FieldLabel"));
        m_helloNote.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(m_helloNote, L"SettingHelloNote");
        texts.Children().Append(m_helloNote);
        // Where Windows has no Hello to ask, the way to where it is set up.
        m_helloLink = HyperlinkButton{};
        m_helloLink.Content(box_value(nw::Word(L"HelloSettingOpen")));
        m_helloLink.Padding(Thickness{ 0, 4, 0, 0 });
        m_helloLink.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_helloLink, L"SettingHelloOpen");
        m_helloLink.Click([](auto&&, auto&&)
        {
            Windows::System::Launcher::LaunchUriAsync(Windows::Foundation::Uri{ L"ms-settings:signinoptions" });
        });
        texts.Children().Append(m_helloLink);
        line.Children().Append(texts);

        m_helloSwitch = ToggleSwitch{};
        m_helloSwitch.MinWidth(0);
        m_helloSwitch.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_helloSwitch, L"SettingHello");
        AutomationProperties::SetName(m_helloSwitch, called);
        m_helloSwitch.Toggled([this](Windows::Foundation::IInspectable const& sender, auto&&)
        {
            if (m_isShowingHello || !m_core)
            {
                return;
            }
            auto wantsOn = sender.as<ToggleSwitch>().IsOn();
            // Until it is so, the switch says what is so and not what was pressed.
            ShowDeviceUnlock();
            if (wantsOn)
            {
                TurnDeviceUnlockOn();
            }
            else
            {
                TurnDeviceUnlockOff();
            }
        });
        Grid::SetColumn(m_helloSwitch, 1);
        line.Children().Append(m_helloSwitch);
        rows.Children().Append(line);

        // What went wrong, said where it happened. It is not there at all until then.
        m_helloProblem = InfoBar{};
        m_helloProblem.Severity(InfoBarSeverity::Error);
        m_helloProblem.IsClosable(false);
        m_helloProblem.Margin(Thickness{ 16, 0, 16, 12 });
        m_helloProblem.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_helloProblem, L"SettingHelloProblem");
        rows.Children().Append(m_helloProblem);

        ShowDeviceUnlock();
        AskWhetherHelloIsSetUp();
    }

    void SettingsView::AskWhetherHelloIsSetUp()
    {
        // Nobody is asked for a row that is not on the screen.
        if (!m_core || !m_helloSwitch || Visibility() != Visibility::Visible)
        {
            return;
        }
        // Whether Windows has Hello set up is for Windows to say, and it says it later.
        nw::HelloIsSetUp([weak = get_weak()](bool isSetUp)
        {
            if (auto self = weak.get())
            {
                self->m_helloIsSetUp = isSetUp;
                self->ShowDeviceUnlock();
            }
        });
    }

    void SettingsView::ShowDeviceUnlock()
    {
        if (!m_core || !m_helloSwitch)
        {
            return;
        }
        auto isOn = m_core->Take().DeviceUnlock();
        auto isBusy = m_isAskingHello || m_isEnabling;
        // It can always be turned off. It can be turned on where there is a Hello to ask.
        auto canBeSetUp = m_helloIsSetUp.value_or(false);
        m_isShowingHello = true;
        m_helloSwitch.IsOn(isOn);
        m_isShowingHello = false;
        m_helloSwitch.IsEnabled(!isBusy && (isOn || canBeSetUp));
        auto isMissing = !isOn && m_helloIsSetUp.has_value() && !canBeSetUp;
        m_helloNote.Text(nw::Word(isMissing ? L"HelloSettingNotSetUp" : L"HelloSettingNote"));
        m_helloLink.Visibility(isMissing ? Visibility::Visible : Visibility::Collapsed);
        if (m_helloProblem)
        {
            auto hasProblem = !m_helloWhyNot.empty();
            m_helloProblem.Title(nw::Word(L"HelloSettingProblem"));
            m_helloProblem.Message(m_helloWhyNot);
            m_helloProblem.Visibility(hasProblem ? Visibility::Visible : Visibility::Collapsed);
            m_helloProblem.IsOpen(hasProblem);
        }
    }

    void SettingsView::SayDeviceUnlockProblem(hstring const& why)
    {
        m_helloWhyNot = why;
        ShowDeviceUnlock();
    }

    // The core has been given a new key and the master password, and checks the password
    // in the background. When it has, the vault can be opened with Hello, or it cannot
    // and the core says why: the key that was made for it is then of no use to anyone.
    void SettingsView::FollowDeviceUnlock(nw::Snapshot const& snapshot)
    {
        if (m_isEnabling && snapshot.Activity() != NW_ACTIVITY_VERIFYING)
        {
            m_isEnabling = false;
            auto key = std::exchange(m_pendingKey, {});
            if (!snapshot.DeviceUnlock())
            {
                nw::HelloForgetKey(std::move(key));
                auto problem = snapshot.Problem();
                m_helloWhyNot = problem == NW_PROBLEM_WRONG_PASSWORD ? nw::Word(L"AskPasswordWrong") : nw::Summary(problem);
            }
        }
        ShowDeviceUnlock();
    }

    winrt::fire_and_forget SettingsView::TurnDeviceUnlockOn()
    {
        auto alive = get_strong();
        SayDeviceUnlockProblem(L"");

        // Who can open the vault from now on is not changed on the strength of its being
        // open: the master password is asked for, there and then, and the core checks it.
        StackPanel content;
        content.Spacing(12);
        TextBlock says;
        says.Text(nw::Word(L"HelloPasswordBody"));
        says.TextWrapping(TextWrapping::Wrap);
        content.Children().Append(says);
        PasswordBox password;
        AutomationProperties::SetAutomationId(password, L"HelloPassword");
        AutomationProperties::SetName(password, nw::Word(L"AskPasswordTitle"));
        content.Children().Append(password);

        ContentDialog question;
        question.XamlRoot(XamlRoot());
        question.Title(box_value(nw::Word(L"AskPasswordTitle")));
        question.Content(content);
        question.PrimaryButtonText(nw::Word(L"AskPasswordConfirm"));
        question.CloseButtonText(nw::Word(L"Cancel"));
        question.DefaultButton(ContentDialogButton::Primary);
        auto answer = ContentDialogResult::None;
        try
        {
            answer = co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // The screen is not free for a dialog just now. Nothing was changed.
            co_return;
        }
        if (answer != ContentDialogResult::Primary || !m_core)
        {
            co_return;
        }

        m_isAskingHello = true;
        ShowDeviceUnlock();
        nw::HelloMakeKey([weak = get_weak(), typed = std::wstring{ password.Password() }](nw::HelloAnswer const& made) mutable
        {
            auto self = weak.get();
            if (self && self->m_core)
            {
                self->m_isAskingHello = false;
                switch (made.answer)
                {
                case NW_DEVICE_ANSWER_PROVED:
                    // The core has the rest: it checks the password, and keeps the
                    // vault's key under the secret if it is the right one.
                    self->m_pendingKey = made.handle;
                    self->m_isEnabling = true;
                    self->m_core->EnableDeviceUnlock(made.secret, made.handle, typed);
                    break;
                case NW_DEVICE_ANSWER_DECLINED:
                    // Called off, which is nothing to remark on.
                    break;
                case NW_DEVICE_ANSWER_UNAVAILABLE:
                    self->m_helloIsSetUp = false;
                    break;
                default:
                    self->m_helloWhyNot = hstring{ made.problem };
                    break;
                }
                self->ShowDeviceUnlock();
            }
            else if (made.answer == NW_DEVICE_ANSWER_PROVED)
            {
                // Nobody is left to use the key that was made.
                nw::HelloForgetKey(made.handle);
            }
            SecureZeroMemory(typed.data(), typed.size() * sizeof(wchar_t));
        });
    }

    void SettingsView::TurnDeviceUnlockOff()
    {
        // Off is off, with nothing asked. The key Hello kept for it goes with it.
        m_helloWhyNot.clear();
        auto key = m_core->DeviceUnlockHandle();
        m_core->DisableDeviceUnlock();
        if (key)
        {
            nw::HelloForgetKey(std::move(*key));
        }
        ShowDeviceUnlock();
    }

    void SettingsView::AddTypingShortcut(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        auto called = nw::Word(L"SettingAutotypeShortcut");
        TextBlock name;
        name.Text(called);
        name.TextWrapping(TextWrapping::Wrap);
        name.VerticalAlignment(VerticalAlignment::Center);
        line.Children().Append(name);

        // The shortcut is shown on a button. Pressed, the button takes the next keys
        // that are pressed on it for the new one, which the core takes or refuses.
        m_shortcutButton = Button{};
        m_shortcutButton.MinWidth(200);
        m_shortcutButton.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_shortcutButton, L"SettingAutotypeShortcut");
        m_isTakingShortcut = false;
        ShowShortcutButton();
        m_shortcutButton.Click([this](auto&&, auto&&)
        {
            m_isTakingShortcut = !m_isTakingShortcut;
            ShowShortcutButton();
        });
        m_shortcutButton.LostFocus([this](auto&&, auto&&)
        {
            if (m_isTakingShortcut)
            {
                m_isTakingShortcut = false;
                ShowShortcutButton();
            }
        });
        m_shortcutButton.PreviewKeyDown([this](auto&&, Input::KeyRoutedEventArgs const& args)
        {
            using Windows::System::VirtualKey;
            if (!m_isTakingShortcut || !m_core)
            {
                return;
            }
            auto key = args.Key();
            auto isHeld = [](VirtualKey which)
            {
                using Windows::UI::Core::CoreVirtualKeyStates;
                return (Microsoft::UI::Input::InputKeyboardSource::GetKeyStateForCurrentThread(which) & CoreVirtualKeyStates::Down)
                    == CoreVirtualKeyStates::Down;
            };
            args.Handled(true);
            if (key == VirtualKey::Escape)
            {
                m_isTakingShortcut = false;
                ShowShortcutButton();
                return;
            }
            // The keys that are held with the one that counts are waited through.
            auto number = static_cast<uint32_t>(key);
            auto isLetterOrDigit = (number >= 'A' && number <= 'Z') || (number >= '0' && number <= '9');
            if (!isLetterOrDigit)
            {
                return;
            }
            uint32_t shortcut = number;
            shortcut |= isHeld(VirtualKey::Control) ? NW_SHORTCUT_CONTROL : 0;
            shortcut |= isHeld(VirtualKey::Menu) ? NW_SHORTCUT_ALT : 0;
            shortcut |= isHeld(VirtualKey::Shift) ? NW_SHORTCUT_SHIFT : 0;
            shortcut |= (isHeld(VirtualKey::LeftWindows) || isHeld(VirtualKey::RightWindows)) ? NW_SHORTCUT_META : 0;
            m_isTakingShortcut = false;
            // Whether these keys make a shortcut is the core's to say. Taken or not, it
            // has the settings drawn again, with what is so.
            m_core->SetTypingShortcut(shortcut);
            ShowShortcutButton();
        });
        Grid::SetColumn(m_shortcutButton, 1);
        line.Children().Append(m_shortcutButton);
        rows.Children().Append(line);
    }

    void SettingsView::ShowShortcutButton()
    {
        if (!m_core || !m_shortcutButton)
        {
            return;
        }
        auto words = nw::ShortcutWords(m_core->TypingShortcut());
        m_shortcutButton.Content(box_value(m_isTakingShortcut ? nw::Word(L"SettingAutotypeShortcutPress") : hstring{ words }));
        // Said to a screen reader as it is shown: what the shortcut is, or that it waits.
        AutomationProperties::SetName(
            m_shortcutButton,
            m_isTakingShortcut ? nw::Word(L"SettingAutotypeShortcutPress") : nw::Word(L"SettingAutotypeShortcutNamed", words));
        m_shortcutButton.IsEnabled(m_core->Take().Can(NW_COMMAND_CHANGE_SETTINGS));
    }

    void SettingsView::AddTypingNotes(StackPanel const& rows)
    {
        auto shortcut = m_core->TypingShortcut();
        TextBlock how;
        how.Text(nw::Word(L"SettingAutotypeNote"));
        how.Style(nw::Styled(L"FieldLabel"));
        how.TextWrapping(TextWrapping::Wrap);
        how.Margin(Thickness{ 16, 0, 16, 12 });
        AutomationProperties::SetAutomationId(how, L"SettingAutotypeNote");
        rows.Children().Append(how);

        // Windows gives a shortcut to one program at a time. Asked for here as the app
        // asks for it, which changes nothing where it is listened for already.
        auto isOn = m_core->Setting(NW_SETTING_AUTOTYPE) != 0;
        if (isOn && !nw::ListenForTypingShortcut(true, shortcut))
        {
            InfoBar taken;
            taken.Severity(InfoBarSeverity::Warning);
            taken.IsClosable(false);
            taken.Title(nw::Word(L"SettingAutotypeTaken", nw::ShortcutWords(shortcut)));
            taken.Message(nw::Word(L"SettingAutotypeTakenNote"));
            taken.Margin(Thickness{ 16, 0, 16, 12 });
            taken.IsOpen(true);
            AutomationProperties::SetAutomationId(taken, L"SettingAutotypeTaken");
            rows.Children().Append(taken);
        }
    }

    void SettingsView::AddStartup(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);

        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnSpacing(16);
        line.MinHeight(56);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        auto called = nw::Word(L"StartupSetting");
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock name;
        name.Text(called);
        name.TextWrapping(TextWrapping::Wrap);
        texts.Children().Append(name);
        m_startupNote = TextBlock{};
        m_startupNote.Style(nw::Styled(L"FieldLabel"));
        m_startupNote.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(m_startupNote, L"SettingStartupNote");
        texts.Children().Append(m_startupNote);
        // Where the user turned it off in Windows' settings, the way to them.
        m_startupLink = HyperlinkButton{};
        m_startupLink.Content(box_value(nw::Word(L"StartupSettingOpen")));
        m_startupLink.Padding(Thickness{ 0, 4, 0, 0 });
        m_startupLink.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_startupLink, L"SettingStartupOpen");
        m_startupLink.Click([](auto&&, auto&&) { nw::ShowWindowsStartupSettings(); });
        texts.Children().Append(m_startupLink);
        line.Children().Append(texts);

        m_startupSwitch = ToggleSwitch{};
        m_startupSwitch.MinWidth(0);
        m_startupSwitch.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_startupSwitch, L"SettingStartup");
        AutomationProperties::SetName(m_startupSwitch, called);
        m_startupSwitch.Toggled([this](Windows::Foundation::IInspectable const& sender, auto&&)
        {
            if (m_isShowingStartup || !m_core)
            {
                return;
            }
            // It is a setting of the app's like the others, though Windows keeps it: not
            // changed unless the core says a setting can be.
            m_startupWhyNot.clear();
            if (m_core->Take().Can(NW_COMMAND_CHANGE_SETTINGS))
            {
                if (auto why = nw::StartWithWindows(sender.as<ToggleSwitch>().IsOn()))
                {
                    m_startupWhyNot = hstring{ *why };
                }
            }
            // The switch says what is so, and not what was pressed.
            ShowStartup();
        });
        Grid::SetColumn(m_startupSwitch, 1);
        line.Children().Append(m_startupSwitch);
        rows.Children().Append(line);

        // What went wrong, said where it happened. It is not there at all until then.
        m_startupProblem = InfoBar{};
        m_startupProblem.Severity(InfoBarSeverity::Error);
        m_startupProblem.IsClosable(false);
        m_startupProblem.Margin(Thickness{ 16, 0, 16, 12 });
        m_startupProblem.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_startupProblem, L"SettingStartupProblem");
        rows.Children().Append(m_startupProblem);

        ShowStartup();
    }

    void SettingsView::ShowStartup()
    {
        if (!m_core || !m_startupSwitch)
        {
            return;
        }
        // Asked of Windows each time: it can be changed in Windows' settings as well.
        auto stands = nw::HowStartingWithWindowsStands();
        auto isOffInWindows = stands == nw::StartingWithWindows::OffInWindows;
        m_isShowingStartup = true;
        // An entry the user turned off in Windows' settings is still the app's asking to
        // be started: the switch is on, and what is beside it says why nothing starts.
        m_startupSwitch.IsOn(stands != nw::StartingWithWindows::Off);
        m_isShowingStartup = false;
        m_startupSwitch.IsEnabled(m_core->Take().Can(NW_COMMAND_CHANGE_SETTINGS));
        hstring note;
        if (isOffInWindows)
        {
            note = nw::Word(L"StartupSettingOffInWindows");
        }
        else if (m_core->StartsQuietly(false))
        {
            note = nw::Word(L"StartupSettingQuiet");
        }
        m_startupNote.Text(note);
        m_startupNote.Visibility(note.empty() ? Visibility::Collapsed : Visibility::Visible);
        m_startupLink.Visibility(isOffInWindows ? Visibility::Visible : Visibility::Collapsed);
        if (m_startupProblem)
        {
            auto hasProblem = !m_startupWhyNot.empty();
            m_startupProblem.Title(nw::Word(L"StartupSettingProblem"));
            m_startupProblem.Message(m_startupWhyNot);
            m_startupProblem.Visibility(hasProblem ? Visibility::Visible : Visibility::Collapsed);
            m_startupProblem.IsOpen(hasProblem);
        }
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
