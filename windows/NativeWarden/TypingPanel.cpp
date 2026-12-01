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
        constexpr int Width = 340;
        constexpr int HeaderHeight = 44;
        constexpr int RowHeight = 54;
        // The space around the rows, and the two lines under them that say how it is used.
        constexpr int Margins = 76;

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
        for (auto height : { GridLengthHelper::Auto(), GridLengthHelper::Auto(), GridLengthHelper::Auto() })
        {
            RowDefinition row;
            row.Height(height);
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
        m_hint = TextBlock{};
        m_hint.Style(Styled(L"FieldLabel"));
        m_hint.TextWrapping(TextWrapping::Wrap);
        m_hint.Margin(Thickness{ 0, 8, 4, 0 });
        AutomationProperties::SetAutomationId(m_hint, L"TypingPanelHint");
        Grid::SetRow(m_hint, 2);
        root.Children().Append(m_hint);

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

    void TypingPanel::Place()
    {
        // Beside the window that is typed into, where there is room on its screen: to
        // its right, or to its left, and else in the corner of the screen.
        auto monitor = MonitorFromWindow(m_target && IsWindow(m_target) ? m_target : GetForegroundWindow(), MONITOR_DEFAULTTOPRIMARY);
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
        auto height = MulDiv(HeaderHeight + rows * RowHeight + Margins, static_cast<int>(down), 96);
        auto gap = MulDiv(10, static_cast<int>(across), 96);
        auto const& area = described.rcWork;
        height = (std::min)(height, static_cast<int>(area.bottom - area.top));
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
            listed.push_back(label + L"\n" + value);
            rows.emplace_back(std::move(label), std::move(value));
        }
        if (listed == m_listed && m_buttons.size() == count)
        {
            return;
        }
        m_listed = std::move(listed);
        m_rows.Children().Clear();
        m_buttons.clear();
        for (size_t at = 0; at < count; ++at)
        {
            auto const& [label, value] = rows[at];
            auto number = std::to_wstring(at);
            Grid row;
            row.MinHeight(RowHeight - 2);
            row.ColumnSpacing(10);
            row.ColumnDefinitions().Append(ColumnDefinition{});
            ColumnDefinition narrow;
            narrow.Width(GridLengthHelper::Auto());
            row.ColumnDefinitions().Append(narrow);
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
            Grid::SetColumn(type, 1);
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
        if (isAnother || rowsBefore != m_listed.size())
        {
            Place();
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
        m_hint.Text(m_isTargetInFront ? Word(L"TypingPanelHow") : Word(L"TypingPanelHint", m_targetTitle));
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
