#include "pch.h"
#include "CodePanel.h"

#include <microsoft.ui.xaml.window.h>
#include <shellscalingapi.h>
#include <winrt/Microsoft.UI.Input.h>
#include <winrt/Microsoft.UI.Windowing.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Documents.h>
#include <winrt/Windows.Graphics.h>

#include "AutoType.h"
#include "Clipboard.h"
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
        constexpr int Width = 300;
        constexpr int Height = 168;
        constexpr int HeaderHeight = 40;
        // How far from the pointer it is put, and how far from the fields.
        constexpr int Away = 16;
        constexpr int Beside = 12;

        // Whether a window is one of this program's own.
        bool IsOwn(HWND window)
        {
            DWORD process = 0;
            GetWindowThreadProcessId(window, &process);
            return process == GetCurrentProcessId();
        }
    }

    CodePanel::CodePanel(std::shared_ptr<Core> core) : m_core(std::move(core))
    {
    }

    CodePanel::~CodePanel()
    {
        // The window goes with the app: one that was left would keep the app running.
        m_isGoing = true;
        if (m_isShown)
        {
            ListenForFieldShortcuts({}, nullptr);
        }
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

    HWND CodePanel::Handle() const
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

    void CodePanel::Build()
    {
        m_window = Window{};
        m_window.Title(Word(L"CodeTitle"));
        // No title bar and no button on the taskbar, a border of the system's, the
        // system's own see-through material behind it, and over the other windows.
        auto presenter = Microsoft::UI::Windowing::OverlappedPresenter::CreateForDialog();
        presenter.IsAlwaysOnTop(true);
        presenter.SetBorderAndTitleBar(true, false);
        m_window.AppWindow().SetPresenter(presenter);
        m_window.AppWindow().IsShownInSwitchers(false);
        m_window.SystemBackdrop(Media::DesktopAcrylicBackdrop{});
        // And never the window in front: what is clicked in it is clicked without the
        // keyboard leaving the window the person is logging in at.
        KeepOutOfFront(Handle(), [this]
        {
            // Made the window in front all the same: the window that was in front is put
            // back there, with its cursor where it was, a moment later, once Windows has
            // done with making this one the window in front.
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
                    m_core->DismissCode();
                }
            }
        });

        Grid root;
        root.Padding(Thickness{ 14, 4, 10, 12 });
        for (int rows = 0; rows < 3; ++rows)
        {
            RowDefinition row;
            row.Height(GridLengthHelper::Auto());
            root.RowDefinitions().Append(row);
        }
        AutomationProperties::SetAutomationId(root, L"CodePanel");

        // Whose code it is, which is also what the window is moved by, and the button
        // that says it is done with.
        m_header = Grid{};
        m_header.Height(HeaderHeight);
        m_header.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        m_header.ColumnDefinitions().Append(narrow);
        m_login = TextBlock{};
        m_login.Style(Styled(L"FieldLabel"));
        m_login.TextTrimming(TextTrimming::CharacterEllipsis);
        m_login.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_login, L"CodePanelLogin");
        m_header.Children().Append(m_login);
        m_close = Button{};
        FontIcon cross;
        cross.Glyph(L"\xE8BB");
        cross.FontSize(10);
        m_close.Content(cross);
        m_close.Padding(Thickness{ 9, 9, 9, 9 });
        m_close.IsTabStop(false);
        m_close.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_close, L"CodePanelClose");
        AutomationProperties::SetName(m_close, Word(L"TypingPanelClose"));
        ToolTipService::SetToolTip(m_close, box_value(Word(L"TypingPanelClose")));
        m_close.Click([this](auto&&, auto&&)
        {
            if (m_core)
            {
                m_core->DismissCode();
            }
        });
        Grid::SetColumn(m_close, 1);
        m_header.Children().Append(m_close);
        m_header.SizeChanged([this](auto&&, auto&&) { SetDragRegion(); });
        root.Children().Append(m_header);

        // The code, in digits that are all one width, so that it does not shift as it
        // changes, and beside it how long it has left.
        Grid shown;
        shown.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition forTheRing;
        forTheRing.Width(GridLengthHelper::Auto());
        shown.ColumnDefinitions().Append(forTheRing);
        shown.Margin(Thickness{ 0, 0, 6, 10 });
        m_code = TextBlock{};
        m_code.Style(Styled(L"TitleLargeTextBlockStyle"));
        Documents::Typography::SetNumeralAlignment(m_code, FontNumeralAlignment::Tabular);
        m_code.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_code, L"CodePanelCode");
        shown.Children().Append(m_code);
        m_left = ProgressRing{};
        m_left.IsIndeterminate(false);
        m_left.Width(20);
        m_left.Height(20);
        m_left.Minimum(0);
        m_left.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(m_left, L"CodePanelLeft");
        Grid::SetColumn(m_left, 1);
        shown.Children().Append(m_left);
        Grid::SetRow(shown, 1);
        root.Children().Append(shown);

        // What is done with it: copied, at one end, and typed, at the other, each with
        // the keys that do the same written out beside it, as a menu writes the keys of
        // a command.
        Grid buttons;
        buttons.ColumnSpacing(8);
        for (int column = 0; column < 5; ++column)
        {
            ColumnDefinition part;
            part.Width(column == 2 ? GridLengthHelper::FromValueAndType(1, GridUnitType::Star) : GridLengthHelper::Auto());
            buttons.ColumnDefinitions().Append(part);
        }
        auto button = [this](wchar_t const* word, wchar_t const* id, NwCodeUse use)
        {
            Button made;
            made.Content(box_value(Word(word)));
            made.VerticalAlignment(VerticalAlignment::Center);
            // Never the one the keyboard is at: this window does not have the keyboard.
            made.IsTabStop(false);
            AutomationProperties::SetAutomationId(made, id);
            made.Click([this, use](auto&&, auto&&) { Use(use); });
            return made;
        };
        auto keys = [](wchar_t const* id)
        {
            TextBlock written;
            written.Style(Styled(L"FieldLabel"));
            written.VerticalAlignment(VerticalAlignment::Center);
            written.Visibility(Visibility::Collapsed);
            AutomationProperties::SetAutomationId(written, id);
            return written;
        };
        m_copy = button(L"CodeCopy", L"CodePanelCopy", NW_CODE_USE_COPY);
        m_copyKeys = keys(L"CodePanelCopyKey");
        m_typeKeys = keys(L"CodePanelTypeKey");
        m_type = button(L"TypingType", L"CodePanelType", NW_CODE_USE_TYPE);
        Grid::SetColumn(m_copyKeys, 1);
        Grid::SetColumn(m_typeKeys, 3);
        Grid::SetColumn(m_type, 4);
        for (auto const& part : { m_copy.as<UIElement>(), m_copyKeys.as<UIElement>(), m_typeKeys.as<UIElement>(), m_type.as<UIElement>() })
        {
            buttons.Children().Append(part);
        }
        Grid::SetRow(buttons, 2);
        root.Children().Append(buttons);

        m_window.Content(root);

        m_watch = m_window.DispatcherQueue().CreateTimer();
        m_watch.Interval(std::chrono::milliseconds{ 250 });
        m_watch.Tick([this](auto&&, auto&&) { Look(); });
    }

    void CodePanel::SetDragRegion()
    {
        // The part of the window it is moved by: across the top, short of the button.
        auto root = m_window.Content().try_as<FrameworkElement>();
        if (!root || !root.XamlRoot())
        {
            return;
        }
        auto scale = root.XamlRoot().RasterizationScale();
        auto width = (m_header.ActualWidth() + 14 - m_close.ActualWidth()) * scale;
        Windows::Graphics::RectInt32 top{ 0, 0, static_cast<int32_t>(width > 0 ? width : 0), static_cast<int32_t>((HeaderHeight + 4) * scale) };
        auto source = Microsoft::UI::Input::InputNonClientPointerSource::GetForWindowId(m_window.AppWindow().Id());
        std::vector<Windows::Graphics::RectInt32> regions{ top };
        source.SetRegionRects(Microsoft::UI::Input::NonClientRegionKind::Caption, regions);
    }

    void CodePanel::Place(std::optional<RECT> const& fields)
    {
        // Beside the fields the login went into, level with the top of them: to their
        // right where there is room, which is where a form leaves the page empty more
        // often than not, and else to their left. Where there is room on neither side,
        // below them, and else above. The fields are never covered: what its user does
        // next is in them or under them.
        //
        // A browser measures in units that are the screen's own dots divided by how
        // much that screen enlarges. The window in front is the browser's, and its
        // screen says by how much. Where that does not put the fields on that screen,
        // as with screens that enlarge differently, they are taken not to be known.
        if (fields)
        {
            auto front = GetForegroundWindow();
            auto on = MonitorFromWindow(front ? front : Handle(), MONITOR_DEFAULTTONEAREST);
            MONITORINFO there{};
            there.cbSize = sizeof(there);
            UINT wide = 96;
            UINT tall = 96;
            if (GetMonitorInfoW(on, &there) && SUCCEEDED(GetDpiForMonitor(on, MDT_EFFECTIVE_DPI, &wide, &tall)))
            {
                RECT at{
                    MulDiv(fields->left, static_cast<int>(wide), 96), MulDiv(fields->top, static_cast<int>(tall), 96),
                    MulDiv(fields->right, static_cast<int>(wide), 96), MulDiv(fields->bottom, static_cast<int>(tall), 96)
                };
                POINT middle{ (at.left + at.right) / 2, (at.top + at.bottom) / 2 };
                auto width = MulDiv(Width, static_cast<int>(wide), 96);
                auto height = MulDiv(Height, static_cast<int>(tall), 96);
                auto gap = MulDiv(Beside, static_cast<int>(wide), 96);
                auto const& room = there.rcWork;
                if (PtInRect(&there.rcMonitor, middle))
                {
                    auto level = (std::max)(static_cast<int>(room.top), (std::min)(static_cast<int>(at.top), static_cast<int>(room.bottom) - height));
                    auto along = (std::max)(static_cast<int>(room.left), (std::min)(static_cast<int>(at.left), static_cast<int>(room.right) - width));
                    std::optional<POINT> corner;
                    if (at.right + gap + width <= room.right)
                    {
                        corner = POINT{ at.right + gap, level };
                    }
                    else if (at.left - gap - width >= room.left)
                    {
                        corner = POINT{ at.left - gap - width, level };
                    }
                    else if (at.bottom + gap + height <= room.bottom)
                    {
                        corner = POINT{ along, at.bottom + gap };
                    }
                    else if (at.top - gap - height >= room.top)
                    {
                        corner = POINT{ along, at.top - gap - height };
                    }
                    if (corner)
                    {
                        m_window.AppWindow().MoveAndResize(Windows::Graphics::RectInt32{ corner->x, corner->y, width, height });
                        return;
                    }
                }
            }
        }
        // Where the fields are not known: just below the pointer and to its right, on
        // the screen the pointer is on, which is where its user was looking when they
        // had the login filled in. Where there is no room to the right it goes to the
        // pointer's left, and where there is none below, above it. It is its user's to
        // move from wherever it is put.
        POINT pointer{};
        if (!GetCursorPos(&pointer))
        {
            return;
        }
        auto monitor = MonitorFromPoint(pointer, MONITOR_DEFAULTTONEAREST);
        MONITORINFO described{};
        described.cbSize = sizeof(described);
        if (!GetMonitorInfoW(monitor, &described))
        {
            return;
        }
        UINT across = 96;
        UINT down = 96;
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &across, &down);
        auto width = MulDiv(Width, static_cast<int>(across), 96);
        auto height = MulDiv(Height, static_cast<int>(down), 96);
        auto away = MulDiv(Away, static_cast<int>(across), 96);
        auto const& area = described.rcWork;
        auto left = static_cast<int>(pointer.x) + away;
        if (left + width > area.right)
        {
            left = static_cast<int>(pointer.x) - away - width;
        }
        auto top = static_cast<int>(pointer.y) + away;
        if (top + height > area.bottom)
        {
            top = static_cast<int>(pointer.y) - away - height;
        }
        left = (std::max)(static_cast<int>(area.left), (std::min)(left, static_cast<int>(area.right) - width));
        top = (std::max)(static_cast<int>(area.top), (std::min)(top, static_cast<int>(area.bottom) - height));
        m_window.AppWindow().MoveAndResize(Windows::Graphics::RectInt32{ left, top, width, height });
    }

    void CodePanel::ShowCode()
    {
        auto code = m_core ? m_core->OfferedCode(m_offer) : std::nullopt;
        if (!code)
        {
            m_code.Text(L"");
            m_runsOut = 0;
            return;
        }
        // In two halves, as the core says a code is shown.
        m_code.Text(Core::Grouped(code->text));
        m_period = (std::max)(code->period, 1u);
        m_runsOut = GetTickCount64() + static_cast<uint64_t>(code->secondsLeft) * 1000;
        m_left.Maximum(m_period);
        m_left.Value(code->secondsLeft);
    }

    void CodePanel::Listen()
    {
        // Listened for while the code is shown, and done as the buttons do. Windows may
        // not give every one of them: one it would not give has no keys shown.
        std::vector<uint32_t> wanted{
            m_types ? m_core->CodeShortcut(NW_CODE_USE_TYPE) : 0,
            m_core->CodeShortcut(NW_CODE_USE_COPY),
        };
        if (wanted == m_listened)
        {
            return;
        }
        m_listened = wanted;
        auto given = ListenForFieldShortcuts(wanted, [this](size_t at)
        {
            Use(at == 0 ? NW_CODE_USE_TYPE : NW_CODE_USE_COPY);
        });
        auto write = [&](TextBlock const& keys, size_t at, bool isOffered)
        {
            auto has = isOffered && at < given.size() && given[at] && wanted[at] != 0;
            keys.Text(has ? ShortcutWords(wanted[at]) : std::wstring{});
            keys.Visibility(has ? Visibility::Visible : Visibility::Collapsed);
        };
        write(m_typeKeys, 0, m_types);
        write(m_copyKeys, 1, true);
    }

    void CodePanel::Show(Snapshot const& snapshot)
    {
        if (!m_window)
        {
            Build();
        }
        auto offer = snapshot.CodeOffer();
        auto isAnother = offer != m_offer || !m_isShown;
        m_offer = offer;
        m_types = snapshot.CodeTypes();
        m_login.Text(snapshot.CodeLogin());
        // It is typed only where logins are typed at all, which the core says.
        m_type.Visibility(m_types ? Visibility::Visible : Visibility::Collapsed);
        Listen();
        if (isAnother)
        {
            ShowCode();
            Place(snapshot.CodeNear());
        }
        if (!m_isShown)
        {
            m_isShown = true;
            // Shown without being made the window in front.
            m_window.AppWindow().Show(false);
            m_watch.Start();
        }
        Look();
    }

    void CodePanel::Hide()
    {
        if (!m_isShown)
        {
            return;
        }
        m_isShown = false;
        m_offer = 0;
        m_target = nullptr;
        m_runsOut = 0;
        m_watch.Stop();
        // Its shortcuts are listened for only while it is there.
        ListenForFieldShortcuts({}, nullptr);
        m_listened.clear();
        // Nothing of the code stays in a window that is not shown.
        m_code.Text(L"");
        m_window.AppWindow().Hide();
    }

    void CodePanel::Look()
    {
        if (!m_isShown || !m_core)
        {
            return;
        }
        // The window of another program that is in front is where the code is typed.
        // This window being in front for a moment, as it may be while it is clicked in,
        // is not another having come in front, and neither is none being in front.
        auto front = GetForegroundWindow();
        if (front && front != Handle() && !IsOwn(front))
        {
            m_target = front;
        }
        if (m_target && !IsWindow(m_target))
        {
            m_target = nullptr;
        }
        auto isThere = m_target && (front == m_target || front == Handle() || front == nullptr);
        m_type.IsEnabled(isThere);

        // How long the code has left, and the next one when it has run out.
        auto now = GetTickCount64();
        if (m_runsOut == 0 || now >= m_runsOut)
        {
            ShowCode();
        }
        else
        {
            m_left.Value(static_cast<double>(m_runsOut - now) / 1000.0);
        }
    }

    void CodePanel::Use(NwCodeUse use)
    {
        if (!m_isShown || !m_core)
        {
            return;
        }
        if (use == NW_CODE_USE_COPY)
        {
            // On the clipboard as the app puts its own secrets there. Taking it from the
            // core is the end of the offer.
            if (auto code = m_core->TakeCodeToCopy(m_offer))
            {
                Copy(*code, true, m_core->ClearClipboardSeconds());
                SecureZeroMemory(code->data(), code->size() * sizeof(wchar_t));
            }
            return;
        }
        // Typed into the window of another program that is in front, and only while it
        // is: what is typed goes wherever the keyboard is.
        Look();
        if (!m_types || !m_target || !m_type.IsEnabled())
        {
            return;
        }
        // The window is made sure of first, once whoever pressed the shortcut has let go
        // of its keys, and the code is taken only then, and typed at once.
        PutBackInFront(m_target, [core = m_core, offer = m_offer, target = m_target](bool isInFront)
        {
            if (!isInFront)
            {
                return;
            }
            if (auto text = core->TakeCodeToType(offer))
            {
                TypeInto(target, std::move(*text), [](bool) {});
            }
        });
    }
}
