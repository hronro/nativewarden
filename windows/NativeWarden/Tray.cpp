#include "pch.h"
#include "Tray.h"

#include "Desktop.h"
#include "Startup.h"

#include <shellapi.h>
#include <windowsx.h>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")

namespace nw
{
    namespace
    {
        constexpr wchar_t WindowClass[] = L"NativeWarden.Requests";
        // Custom messages from the tray icon and secondary app launches.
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

        // Derives a mutex/window name per NW_DATA_DIR profile so isolated test runs do
        // not collide with a regular user instance.
        std::wstring Key()
        {
            wchar_t where[512]{};
            auto length = GetEnvironmentVariableW(L"NW_DATA_DIR", where, ARRAYSIZE(where));
            std::wstring profile{ where, length < ARRAYSIZE(where) ? length : 0 };
            // Hash the path since mutex names cannot contain backslashes.
            uint64_t hash = 1469598103934665603ull;
            for (auto letter : profile)
            {
                hash = (hash ^ static_cast<uint64_t>(towlower(letter))) * 1099511628211ull;
            }
            return L"NativeWarden." + std::to_wstring(hash);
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
                // Load the app icon sized for the notification area.
                s_icon = SmallAppIcon();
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

        // Context menu for the tray icon.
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
            // SetForegroundWindow is required so clicking outside dismisses the popup menu.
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
                // Explorer restarted; re-add the tray icon if it should be visible.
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
        // Another instance is already running for this profile; forward the launch intent
        // to its message-only window.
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
                // Allow the existing instance to activate (skip for silent sign-in launches).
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
