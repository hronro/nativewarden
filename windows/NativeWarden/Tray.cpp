#include "pch.h"
#include "Tray.h"

#include "Startup.h"

#include <shellapi.h>
#include <windowsx.h>

#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

namespace nw
{
    namespace
    {
        constexpr wchar_t WindowClass[] = L"NativeWarden.Requests";
        // What the icon tells its window, and what another copy of the app tells it.
        constexpr UINT FromIcon = WM_APP + 1;
        constexpr UINT ComeForwardPlease = WM_APP + 2;
        constexpr UINT EndPlease = WM_APP + 3;
        constexpr UINT IconId = 1;
        enum : UINT { MenuOpen = 1, MenuLock, MenuQuit };

        HWND s_listener{ nullptr };
        HANDLE s_only{ nullptr };
        Requests s_requests;
        TrayWords s_words;
        bool s_isIconShown{ false };
        HICON s_icon{ nullptr };
        UINT s_taskbarCreated{ 0 };

        // The name this profile's copy of the app goes by: one app for each place its
        // files are kept, so that a copy on a profile of its own, as a test has, is no
        // copy of the user's.
        std::wstring Key()
        {
            wchar_t where[512]{};
            auto length = GetEnvironmentVariableW(L"NW_DATA_DIR", where, ARRAYSIZE(where));
            std::wstring profile{ where, length < ARRAYSIZE(where) ? length : 0 };
            // Not the path itself, which has characters a name cannot have.
            uint64_t hash = 1469598103934665603ull;
            for (auto letter : profile)
            {
                hash = (hash ^ static_cast<uint64_t>(towlower(letter))) * 1099511628211ull;
            }
            return L"NativeWarden." + std::to_wstring(hash);
        }

        // Whether the taskbar is light, where a dark picture shows, or dark.
        bool IsTaskbarLight()
        {
            DWORD light = 0;
            DWORD size = sizeof(light);
            RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                         L"SystemUsesLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &size);
            return light != 0;
        }

        // The app's picture for the notification area: the lock of the system's icon font,
        // in the colour that shows on the taskbar. Drawn here, as the app has no icon of
        // its own yet.
        HICON MakeIcon()
        {
            auto side = GetSystemMetrics(SM_CXSMICON);
            BITMAPV5HEADER header{};
            header.bV5Size = sizeof(header);
            header.bV5Width = side;
            header.bV5Height = -side;
            header.bV5Planes = 1;
            header.bV5BitCount = 32;
            header.bV5Compression = BI_BITFIELDS;
            header.bV5RedMask = 0x00FF0000;
            header.bV5GreenMask = 0x0000FF00;
            header.bV5BlueMask = 0x000000FF;
            header.bV5AlphaMask = 0xFF000000;

            auto screen = GetDC(nullptr);
            void* bits = nullptr;
            auto picture = CreateDIBSection(screen, reinterpret_cast<BITMAPINFO*>(&header), DIB_RGB_COLORS, &bits, nullptr, 0);
            auto canvas = CreateCompatibleDC(screen);
            ReleaseDC(nullptr, screen);
            if (!picture || !canvas || !bits)
            {
                return nullptr;
            }
            auto before = SelectObject(canvas, picture);
            auto font = CreateFontW(-side, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                    CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH, L"Segoe MDL2 Assets");
            auto fontBefore = SelectObject(canvas, font);
            SetBkMode(canvas, TRANSPARENT);
            SetTextColor(canvas, RGB(255, 255, 255));
            RECT all{ 0, 0, side, side };
            wchar_t lock = L'';
            DrawTextW(canvas, &lock, 1, &all, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOCLIP);
            GdiFlush();
            // What was drawn is white on nothing, without a say in how much shows through:
            // how bright each dot came out is how much of it there is.
            auto shade = IsTaskbarLight() ? 0u : 255u;
            auto dots = static_cast<uint32_t*>(bits);
            for (int at = 0; at < side * side; ++at)
            {
                auto much = (dots[at] >> 16) & 0xFF;
                auto part = shade * much / 255;
                dots[at] = (much << 24) | (part << 16) | (part << 8) | part;
            }
            SelectObject(canvas, fontBefore);
            SelectObject(canvas, before);
            DeleteObject(font);
            DeleteDC(canvas);

            auto mask = CreateBitmap(side, side, 1, 1, nullptr);
            ICONINFO parts{ TRUE, 0, 0, mask, picture };
            auto icon = CreateIconIndirect(&parts);
            DeleteObject(mask);
            DeleteObject(picture);
            return icon;
        }

        NOTIFYICONDATAW Described()
        {
            NOTIFYICONDATAW data{};
            data.cbSize = sizeof(data);
            data.hWnd = s_listener;
            data.uID = IconId;
            data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
            data.uCallbackMessage = FromIcon;
            data.hIcon = s_icon;
            data.uVersion = NOTIFYICON_VERSION_4;
            wcsncpy_s(data.szTip, s_words.tip.c_str(), _TRUNCATE);
            return data;
        }

        bool AddIcon()
        {
            if (!s_listener)
            {
                return false;
            }
            if (!s_icon)
            {
                s_icon = MakeIcon();
            }
            auto data = Described();
            if (!Shell_NotifyIconW(NIM_ADD, &data))
            {
                return false;
            }
            Shell_NotifyIconW(NIM_SETVERSION, &data);
            return true;
        }

        void RemoveIcon()
        {
            if (s_listener)
            {
                auto data = Described();
                Shell_NotifyIconW(NIM_DELETE, &data);
            }
            if (s_icon)
            {
                DestroyIcon(s_icon);
                s_icon = nullptr;
            }
        }

        // The menu of the icon: what the app can be asked for while it has no window.
        void ShowMenu(HWND window, int x, int y)
        {
            auto menu = CreatePopupMenu();
            if (!menu)
            {
                return;
            }
            AppendMenuW(menu, MF_STRING, MenuOpen, s_words.open.c_str());
            auto canLock = s_requests.canLock && s_requests.canLock();
            AppendMenuW(menu, MF_STRING | (canLock ? MF_ENABLED : MF_GRAYED), MenuLock, s_words.lock.c_str());
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(menu, MF_STRING, MenuQuit, s_words.quit.c_str());
            SetMenuDefaultItem(menu, MenuOpen, FALSE);
            // A menu of a window that is not in front does not go away when something
            // else is clicked, unless its window is first brought there.
            SetForegroundWindow(window);
            auto chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, x, y, 0, window, nullptr);
            DestroyMenu(menu);
            if (chosen == MenuOpen && s_requests.open)
            {
                s_requests.open();
            }
            else if (chosen == MenuLock && s_requests.lock)
            {
                s_requests.lock();
            }
            else if (chosen == MenuQuit && s_requests.quit)
            {
                s_requests.quit();
            }
        }

        LRESULT CALLBACK Hear(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
        {
            if (message == FromIcon)
            {
                switch (LOWORD(lparam))
                {
                case NIN_SELECT:
                case NIN_KEYSELECT:
                case WM_LBUTTONDBLCLK:
                    if (s_requests.open)
                    {
                        s_requests.open();
                    }
                    break;
                case WM_CONTEXTMENU:
                    ShowMenu(window, GET_X_LPARAM(wparam), GET_Y_LPARAM(wparam));
                    break;
                }
                return 0;
            }
            if (message == ComeForwardPlease)
            {
                if (s_requests.open)
                {
                    s_requests.open();
                }
                return 0;
            }
            if (message == EndPlease)
            {
                if (s_requests.quit)
                {
                    s_requests.quit();
                }
                return 0;
            }
            if (message == s_taskbarCreated && s_taskbarCreated != 0)
            {
                // The taskbar has started anew, and knows nothing of the icon it had.
                if (s_isIconShown)
                {
                    AddIcon();
                }
                return 0;
            }
            return DefWindowProcW(window, message, wparam, lparam);
        }
    }

    bool WasStartedToQuit()
    {
        return std::wstring_view{ GetCommandLineW() }.find(L"--quit") != std::wstring_view::npos;
    }

    bool BecomeTheOnlyOne()
    {
        auto key = Key();
        s_only = CreateMutexW(nullptr, TRUE, key.c_str());
        if (s_only && GetLastError() != ERROR_ALREADY_EXISTS)
        {
            return true;
        }
        // Another copy is running for this profile: it is told what this one was started
        // for, through the window it listens with, which goes by the same name.
        if (auto running = FindWindowExW(HWND_MESSAGE, nullptr, WindowClass, key.c_str()))
        {
            DWORD process = 0;
            GetWindowThreadProcessId(running, &process);
            if (WasStartedToQuit())
            {
                PostMessageW(running, EndPlease, 0, 0);
            }
            else if (!WasStartedAtSignIn())
            {
                // It may bring its own window to the front for this. Not for Windows,
                // which starts the app as its user signs in and wants nothing shown.
                AllowSetForegroundWindow(process);
                PostMessageW(running, ComeForwardPlease, 0, 0);
            }
        }
        if (s_only)
        {
            CloseHandle(s_only);
            s_only = nullptr;
        }
        return false;
    }

    void ListenForRequests(Requests requests)
    {
        s_requests = std::move(requests);
        if (s_listener)
        {
            return;
        }
        WNDCLASSEXW described{};
        described.cbSize = sizeof(described);
        described.lpfnWndProc = Hear;
        described.hInstance = GetModuleHandleW(nullptr);
        described.lpszClassName = WindowClass;
        RegisterClassExW(&described);
        s_taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
        s_listener = CreateWindowExW(0, WindowClass, Key().c_str(), 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, described.hInstance, nullptr);
    }

    void StopListening()
    {
        RemoveIcon();
        s_isIconShown = false;
        if (s_listener)
        {
            DestroyWindow(s_listener);
            s_listener = nullptr;
        }
        s_requests = {};
        if (s_only)
        {
            ReleaseMutex(s_only);
            CloseHandle(s_only);
            s_only = nullptr;
        }
    }

    bool ShowTrayIcon(bool isShown, TrayWords const& words)
    {
        s_words = words;
        if (isShown == s_isIconShown)
        {
            return s_isIconShown;
        }
        if (isShown)
        {
            s_isIconShown = AddIcon();
        }
        else
        {
            RemoveIcon();
            s_isIconShown = false;
        }
        return s_isIconShown;
    }
}
