#include "pch.h"
#include "TypingPanel.h"

#include <microsoft.ui.xaml.window.h>
#include <shellscalingapi.h>
#include <winrt/Microsoft.UI.Input.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Windows.Graphics.h>

#include "AutoType.h"
#include "Desktop.h"
#include "Words.h"

#pragma comment(lib, "shcore.lib")

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace nw
{
    namespace
    {
        // The window's size, in the units a layout is measured in.
        constexpr int Width = 360;
        constexpr int HeaderHeight = 44;
        constexpr int RowHeight = 54;
        // The space around the rows.
        constexpr int Margins = 22;
        // The lines under them that are there only at times: what to do while another
        // window is in front, and how remembering the login for the window went.
        constexpr int HintHeight = 44;
        constexpr int RememberedHeight = 40;
        // How long another window is in front before the list says so, in milliseconds.
        constexpr ULONGLONG SaidAfter = 400;

        // What stands for something that is not shown.
        constexpr wchar_t Concealed[] = L"••••••••";
    }

    TypingPanel::TypingPanel(std::shared_ptr<Core> core) : m_core(std::move(core))
    {
    }

    TypingPanel::~TypingPanel()
    {
        // The window goes with the app: one that was left would keep the app running.
        m_isGoing = true;
        m_isShown = false;
        ListenForFieldShortcuts({}, nullptr);
        if (m_watch)
        {
            m_watch.Stop();
        }
        if (m_window)
        {
            m_window.Close();
            m_window = nullptr;
        }
    }

    HWND TypingPanel::Handle() const
    {
        HWND handle = nullptr;
        if (m_window)
        {
            if (auto native = m_window.try_as<::IWindowNative>())
            {
                native->get_WindowHandle(&handle);
            }
        }
        return handle;
    }

    void TypingPanel::Build()
    {
        m_window = Window{};
        m_window.Title(Word(L"TypingTitle"));
        // No title bar and no button on the taskbar, a border of the system's, the
        // system's own see-through material behind it, and over the other windows.
        auto presenter = Microsoft::UI::Windowing::OverlappedPresenter::CreateForDialog();
        presenter.IsAlwaysOnTop(true);
        presenter.SetBorderAndTitleBar(true, false);
        m_window.AppWindow().SetPresenter(presenter);
        m_window.AppWindow().IsShownInSwitchers(false);
        m_window.SystemBackdrop(Media::DesktopAcrylicBackdrop{});
        // And never the window in front: what is clicked in it is clicked without the
        // keyboard leaving the window that is typed into.
        KeepOutOfFront(Handle(), [this]
        {
            // Made the window in front all the same: the window that is typed into is
            // put back there, with its cursor where it was. A moment later, once Windows
            // has done with making this one the window in front: put right in the
            // middle of that, no window is left in front at all.
            m_window.DispatcherQueue().TryEnqueue([this]
            {
                if (m_isShown && m_target && IsWindow(m_target) && GetForegroundWindow() == Handle())
                {
                    PutInFront(m_target);
                }
            });
        });
        m_window.AppWindow().Closing([this](auto&&, Microsoft::UI::Windowing::AppWindowClosingEventArgs const& args)
        {
            if (!m_isGoing)
            {
                args.Cancel(true);
                if (m_core)
                {
                    m_core->TypingCancel();
                }
            }
        });

        Grid root;
        root.Padding(Thickness{ 14, 6, 10, 12 });
        for (int rows = 0; rows < 4; ++rows)
        {
            RowDefinition row;
            row.Height(GridLengthHelper::Auto());
            root.RowDefinitions().Append(row);
        }
        AutomationProperties::SetAutomationId(root, L"TypingPanel");

        // Whose login it is, which is also what the window is moved by, and the button
        // that says it is done with.
        m_header = Grid{};
        m_header.Height(HeaderHeight);
        m_header.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        m_header.ColumnDefinitions().Append(narrow);
        m_login = TextBlock{};
        m_login.Style(Styled(L"BodyStrongTextBlockStyle"));
        m_login.TextTrimming(TextTrimming::CharacterEllipsis);
        m_login.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_login, L"TypingPanelLogin");
        m_header.Children().Append(m_login);
        m_close = Button{};
        FontIcon cross;
        cross.Glyph(L"");
        cross.FontSize(10);
        m_close.Content(cross);
        m_close.Padding(Thickness{ 9, 9, 9, 9 });
        m_close.IsTabStop(false);
        m_close.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_close, L"TypingPanelClose");
        AutomationProperties::SetName(m_close, Word(L"TypingPanelClose"));
        ToolTipService::SetToolTip(m_close, box_value(Word(L"TypingPanelClose")));
        m_close.Click([this](auto&&, auto&&)
        {
            if (m_core)
            {
                m_core->TypingCancel();
            }
        });
        Grid::SetColumn(m_close, 1);
        m_header.Children().Append(m_close);
        m_header.SizeChanged([this](auto&&, auto&&) { SetDragRegion(); });
        root.Children().Append(m_header);

        m_rows = StackPanel{};
        m_rows.Spacing(2);
        Grid::SetRow(m_rows, 1);
        root.Children().Append(m_rows);

        // Why the buttons are not to be used, while the other window is not in front.
        // Nothing while it is: how the list is used is said in the settings, and each
        // row says what types it.
        m_hint = TextBlock{};
        m_hint.Style(Styled(L"FieldLabel"));
        m_hint.TextWrapping(TextWrapping::Wrap);
        m_hint.MaxLines(2);
        m_hint.TextTrimming(TextTrimming::CharacterEllipsis);
        m_hint.Margin(Thickness{ 0, 8, 4, 0 });
        m_hint.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_hint, L"TypingPanelHint");
        Grid::SetRow(m_hint, 2);
        root.Children().Append(m_hint);

        // How remembering the login for the window went, where that was asked for.
        m_remembered = TextBlock{};
        m_remembered.Style(Styled(L"FieldLabel"));
        m_remembered.TextWrapping(TextWrapping::Wrap);
        m_remembered.Margin(Thickness{ 0, 8, 4, 0 });
        m_remembered.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_remembered, L"TypingPanelRemembered");
        Grid::SetRow(m_remembered, 3);
        root.Children().Append(m_remembered);

        m_window.Content(root);

        m_watch = m_window.DispatcherQueue().CreateTimer();
        m_watch.Interval(std::chrono::milliseconds{ 250 });
        m_watch.Tick([this](auto&&, auto&&) { LookAtTarget(); });
    }

    void TypingPanel::SetDragRegion()
    {
        // The part of the window it is moved by: across the top, short of the button.
        auto root = m_window.Content().try_as<FrameworkElement>();
        if (!root || !root.XamlRoot())
        {
            return;
        }
        auto scale = root.XamlRoot().RasterizationScale();
        auto width = (m_header.ActualWidth() + 14 - m_close.ActualWidth()) * scale;
        Windows::Graphics::RectInt32 top{ 0, 0, static_cast<int32_t>(width > 0 ? width : 0), static_cast<int32_t>((HeaderHeight + 6) * scale) };
        auto source = Microsoft::UI::Input::InputNonClientPointerSource::GetForWindowId(m_window.AppWindow().Id());
        std::vector<Windows::Graphics::RectInt32> regions{ top };
        source.SetRegionRects(Microsoft::UI::Input::NonClientRegionKind::Caption, regions);
    }

    void TypingPanel::Place(bool isBeside)
    {
        // Beside the window that is typed into, where there is room on its screen: to
        // its right, or to its left, and else in the corner of the screen. Or, where
        // only what it says has changed, as tall as that takes and where it is: its
        // user may have moved it.
        auto on = isBeside ? (m_target && IsWindow(m_target) ? m_target : GetForegroundWindow()) : Handle();
        auto monitor = MonitorFromWindow(on, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO described{};
        described.cbSize = sizeof(described);
        if (!GetMonitorInfoW(monitor, &described))
        {
            return;
        }
        UINT across = 96;
        UINT down = 96;
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &across, &down);
        auto rows = static_cast<int>(m_listed.size());
        auto width = MulDiv(Width, static_cast<int>(across), 96);
        auto says = m_remembered && m_remembered.Visibility() == Visibility::Visible ? RememberedHeight : 0;
        auto hints = m_hint && m_hint.Visibility() == Visibility::Visible ? HintHeight : 0;
        auto height = MulDiv(HeaderHeight + rows * RowHeight + Margins + says + hints, static_cast<int>(down), 96);
        auto gap = MulDiv(10, static_cast<int>(across), 96);
        auto const& area = described.rcWork;
        height = (std::min)(height, static_cast<int>(area.bottom - area.top));
        if (!isBeside)
        {
            auto at = m_window.AppWindow().Position();
            m_window.AppWindow().MoveAndResize(Windows::Graphics::RectInt32{ at.X, at.Y, width, height });
            return;
        }
        RECT beside{};
        auto left = area.right - width - gap;
        auto top = area.top + gap;
        if (m_target && GetWindowRect(m_target, &beside))
        {
            top = std::clamp(static_cast<int>(beside.top), static_cast<int>(area.top), static_cast<int>(area.bottom) - height);
            if (beside.right + gap + width <= area.right)
            {
                left = beside.right + gap;
            }
            else if (beside.left - gap - width >= area.left)
            {
                left = beside.left - gap - width;
            }
        }
        m_window.AppWindow().MoveAndResize(Windows::Graphics::RectInt32{ left, top, width, height });
    }

    void TypingPanel::ShowFields(Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto count = nw_snapshot_typing_field_count(raw);
        // What each row says: what it is, and what it holds where that is shown.
        std::vector<std::wstring> listed;
        std::vector<std::pair<std::wstring, std::wstring>> rows;
        std::vector<uint32_t> shortcuts;
        for (size_t at = 0; at < count; ++at)
        {
            std::wstring label;
            switch (nw_snapshot_typing_field_kind(raw, at))
            {
            case NW_TYPED_FIELD_USERNAME: label = Word(L"TypingFieldUsername"); break;
            case NW_TYPED_FIELD_PASSWORD: label = Word(L"TypingFieldPassword"); break;
            case NW_TYPED_FIELD_CODE: label = Word(L"TypingFieldCode"); break;
            default: label = Wide(nw_snapshot_typing_field_label(raw, at)); break;
            }
            auto shown = nw_snapshot_typing_field_shown(raw, at);
            auto value = shown ? Wide(shown) : std::wstring{ Concealed };
            // The shortcut that types it from the keyboard, which the core says: drawn
            // again when it is another.
            auto shortcut = m_core->TypingFieldShortcut(at);
            shortcuts.push_back(shortcut);
            listed.push_back(label + L"\n" + value + L"\n" + std::to_wstring(shortcut));
            rows.emplace_back(std::move(label), std::move(value));
        }
        if (listed == m_listed && m_buttons.size() == count)
        {
            return;
        }
        m_listed = std::move(listed);
        m_rows.Children().Clear();
        m_buttons.clear();
        // Listened for while the list is there, and typed as the buttons type. Windows
        // may not give every one of them: a place whose shortcut it would not give has
        // none shown.
        auto given = ListenForFieldShortcuts(shortcuts, [this](size_t at) { Type(at); });
        for (size_t at = 0; at < count; ++at)
        {
            auto const& [label, value] = rows[at];
            auto number = std::to_wstring(at);
            Grid row;
            row.MinHeight(RowHeight - 2);
            row.ColumnSpacing(10);
            row.ColumnDefinitions().Append(ColumnDefinition{});
            for (int more = 0; more < 2; ++more)
            {
                ColumnDefinition narrow;
                narrow.Width(GridLengthHelper::Auto());
                row.ColumnDefinitions().Append(narrow);
            }
            // The keys that type it, where Windows gave them: written out in full, as a
            // menu writes the keys of a command beside it.
            if (at < given.size() && given[at])
            {
                TextBlock keys;
                keys.Text(ShortcutWords(shortcuts[at]));
                keys.Style(Styled(L"FieldLabel"));
                keys.VerticalAlignment(VerticalAlignment::Center);
                AutomationProperties::SetAutomationId(keys, hstring{ L"TypingFieldKey" + number });
                Grid::SetColumn(keys, 1);
                row.Children().Append(keys);
            }
            StackPanel texts;
            texts.VerticalAlignment(VerticalAlignment::Center);
            TextBlock called;
            called.Text(label);
            called.Style(Styled(L"FieldLabel"));
            called.TextTrimming(TextTrimming::CharacterEllipsis);
            AutomationProperties::SetAutomationId(called, hstring{ L"TypingFieldLabel" + number });
            texts.Children().Append(called);
            TextBlock holds;
            holds.Text(value);
            holds.TextTrimming(TextTrimming::CharacterEllipsis);
            AutomationProperties::SetAutomationId(holds, hstring{ L"TypingFieldValue" + number });
            texts.Children().Append(holds);
            row.Children().Append(texts);
            Button type;
            type.Content(box_value(Word(L"TypingType")));
            type.VerticalAlignment(VerticalAlignment::Center);
            // Never the one the keyboard is at: this window does not have the keyboard.
            type.IsTabStop(false);
            AutomationProperties::SetAutomationId(type, hstring{ L"TypingType" + number });
            AutomationProperties::SetName(type, Word(L"TypingTypeNamed", label));
            type.Click([this, at](auto&&, auto&&) { Type(at); });
            Grid::SetColumn(type, 2);
            row.Children().Append(type);
            m_rows.Children().Append(row);
            m_buttons.push_back(type);
        }
    }

    void TypingPanel::Show(Snapshot const& snapshot, HWND target)
    {
        if (!m_window)
        {
            Build();
        }
        auto request = snapshot.TypingRequest();
        auto isAnother = request != m_request || !m_isShown;
        auto rowsBefore = m_listed.size();
        m_request = request;
        m_target = target;
        m_targetTitle = snapshot.TypingWindow();
        m_login.Text(Wide(nw_snapshot_typing_login(snapshot.get())));
        ShowFields(snapshot);
        // How remembering the login for this window went, where it was asked for: the
        // words it is remembered by, or why it could not be. The login is typed either way.
        auto raw = snapshot.get();
        auto saidBefore = m_remembered.Visibility() == Visibility::Visible;
        auto remembered = Wide(nw_snapshot_typing_remembered(raw));
        auto problem = nw_snapshot_typing_remember_problem(raw);
        if (!remembered.empty())
        {
            m_remembered.Text(Word(L"TypingRemembered", remembered));
        }
        else if (problem != NW_PROBLEM_NONE)
        {
            m_remembered.Text(Word(L"TypingNotRemembered", Summary(problem)));
        }
        auto says = !remembered.empty() || problem != NW_PROBLEM_NONE;
        m_remembered.Visibility(says ? Visibility::Visible : Visibility::Collapsed);
        if (isAnother)
        {
            // A list that is new says nothing yet of a window that is not in front.
            m_hint.Visibility(Visibility::Collapsed);
            m_awaySince = 0;
        }
        if (isAnother || rowsBefore != m_listed.size() || says != saidBefore)
        {
            Place(isAnother);
        }
        if (!m_isShown)
        {
            m_isShown = true;
            // Shown without being made the window in front.
            m_window.AppWindow().Show(false);
            m_watch.Start();
        }
        LookAtTarget();
    }

    void TypingPanel::Hide()
    {
        if (!m_isShown)
        {
            return;
        }
        m_isShown = false;
        m_request = 0;
        m_target = nullptr;
        m_watch.Stop();
        // The shortcuts of its places are listened for only while it is there, and are
        // asked for again with the next list.
        ListenForFieldShortcuts({}, nullptr);
        m_listed.clear();
        m_window.AppWindow().Hide();
    }

    void TypingPanel::LookAtTarget()
    {
        if (!m_isShown || !m_core)
        {
            return;
        }
        if (!m_target || !IsWindow(m_target))
        {
            // The window that was to be typed into has gone, and the request with it.
            m_core->TypingCancel();
            return;
        }
        // This window being in front for a moment, as it may be while it is clicked
        // in, is not another window having come in front, and neither is no window
        // being in front, as it is for a moment between two.
        auto front = GetForegroundWindow();
        m_isTargetInFront = front == m_target || front == Handle() || front == nullptr;
        for (auto const& type : m_buttons)
        {
            type.IsEnabled(m_isTargetInFront);
        }
        // While another window is in front, the list says what to do about it, and is
        // that much taller. Otherwise it says nothing. It is said once it has been so
        // for a moment: the window is not in front for less than that while another
        // hands the front back to it, as the one that asks which login is meant does.
        auto now = GetTickCount64();
        if (m_isTargetInFront)
        {
            m_awaySince = 0;
        }
        else if (m_awaySince == 0)
        {
            m_awaySince = now;
        }
        auto hints = !m_isTargetInFront && now - m_awaySince >= SaidAfter;
        if (hints)
        {
            m_hint.Text(Word(L"TypingPanelHint", m_targetTitle));
        }
        if (hints != (m_hint.Visibility() == Visibility::Visible))
        {
            m_hint.Visibility(hints ? Visibility::Visible : Visibility::Collapsed);
            Place(false);
        }
    }

    void TypingPanel::Type(size_t index)
    {
        // Only into the window the request was made in, and only while it is the one in
        // front: what is typed goes wherever the keyboard is.
        LookAtTarget();
        if (!m_core || !m_target || !m_isTargetInFront)
        {
            return;
        }
        // The window is made sure of first, and what to type is taken once it is the
        // one in front, and typed at once.
        PutBackInFront(m_target, [core = m_core, request = m_request, target = m_target, index](bool isInFront)
        {
            if (!isInFront)
            {
                return;
            }
            if (auto text = core->TakeTyping(request, index))
            {
                TypeInto(target, std::move(*text), [](bool) {});
            }
        });
    }
}
