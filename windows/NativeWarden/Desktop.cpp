#include "pch.h"
#include "Desktop.h"

#include <commctrl.h>
#include <microsoft.ui.xaml.window.h>
#include <shcore.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <winrt/Microsoft.UI.Xaml.Media.Imaging.h>
#include <winrt/Windows.Storage.Streams.h>
#include <wtsapi32.h>

#include "Core.h"
#include "Resource.h"

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shcore.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace nw
{
    namespace
    {
        HWND s_window{ nullptr };
        std::weak_ptr<Core> s_told;
        // Who is told when the window is come back to.
        std::map<uint32_t, std::function<void()>> s_comeBackTo;
        uint32_t s_lastComeBackTo{ 0 };

        void WasComeBackTo()
        {
            // Told from a copy: what is told may stop wanting to be while it is.
            auto told = s_comeBackTo;
            for (auto const& [_, then] : told)
            {
                then();
            }
        }

        // Who is told when the app is left for another program.
        std::map<uint32_t, std::function<void()>> s_left;

        void WasLeft()
        {
            auto told = s_left;
            for (auto const& [_, then] : told)
            {
                then();
            }
        }

        // Sees what the system tells the window about the session, the machine's power,
        // and the app's being come to from another program.
        LRESULT CALLBACK Watch(HWND window, UINT message, WPARAM wparam, LPARAM lparam, UINT_PTR, DWORD_PTR)
        {
            if (message == WM_ACTIVATEAPP && wparam)
            {
                if (auto core = s_told.lock())
                {
                    core->NotePresent();
                }
                WasComeBackTo();
            }
            if (message == WM_ACTIVATEAPP && !wparam)
            {
                WasLeft();
            }
            auto isLeft = false;
            if (message == WM_WTSSESSION_CHANGE)
            {
                isLeft = wparam == WTS_SESSION_LOCK || wparam == WTS_CONSOLE_DISCONNECT || wparam == WTS_REMOTE_DISCONNECT;
            }
            else if (message == WM_POWERBROADCAST)
            {
                isLeft = wparam == PBT_APMSUSPEND;
            }
            if (isLeft)
            {
                if (auto core = s_told.lock())
                {
                    core->NoteAway();
                }
            }
            return DefSubclassProc(window, message, wparam, lparam);
        }

        // Shows a dialog over the app's window and gives the path that was chosen in it.
        std::optional<std::wstring> Chosen(IFileDialog* dialog)
        {
            if (FAILED(dialog->Show(s_window)))
            {
                // Closed without a choice.
                return std::nullopt;
            }
            winrt::com_ptr<IShellItem> item;
            PWSTR path = nullptr;
            if (FAILED(dialog->GetResult(item.put())) || FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) || !path)
            {
                return std::nullopt;
            }
            std::wstring chosen{ path };
            CoTaskMemFree(path);
            return chosen;
        }
    }

    void MainWindowIs(winrt::Microsoft::UI::Xaml::Window const& window)
    {
        if (auto native = window.try_as<::IWindowNative>())
        {
            native->get_WindowHandle(&s_window);
        }
        GiveAppIcon(s_window);
    }

    HWND MainWindowHandle()
    {
        return s_window;
    }

    namespace
    {
        // The program's icon at a size, from what the program carries. Shared icons are
        // the system's to keep and to let go of; one that is not is its asker's.
        HICON AppIcon(int across, int down, bool isShared)
        {
            return static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(NW_APP_ICON), IMAGE_ICON,
                                                 across, down, LR_DEFAULTCOLOR | (isShared ? LR_SHARED : 0)));
        }
    }

    void GiveAppIcon(HWND window)
    {
        if (!window)
        {
            return;
        }
        // The two sizes a window is asked for: the one of the taskbar and of the list of
        // windows, and the small one.
        if (auto larger = AppIcon(GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), true))
        {
            SendMessageW(window, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(larger));
        }
        if (auto smaller = AppIcon(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), true))
        {
            SendMessageW(window, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(smaller));
        }
    }

    HICON SmallAppIcon()
    {
        return AppIcon(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), false);
    }

    winrt::Microsoft::UI::Xaml::Media::ImageSource AppIconPicture(int side)
    {
        // An icon is several pictures, and the program carries each by itself, with a
        // list of them. The largest is a PNG, which is a picture the decoder reads.
        auto module = GetModuleHandleW(nullptr);
        auto listed = FindResourceW(module, MAKEINTRESOURCEW(NW_APP_ICON), RT_GROUP_ICON);
        auto list = listed ? LoadResource(module, listed) : nullptr;
        auto pictures = list ? static_cast<PBYTE>(LockResource(list)) : nullptr;
        if (!pictures)
        {
            return nullptr;
        }
        auto largest = LookupIconIdFromDirectoryEx(pictures, TRUE, 256, 256, LR_DEFAULTCOLOR);
        auto found = largest ? FindResourceW(module, MAKEINTRESOURCEW(largest), RT_ICON) : nullptr;
        auto loaded = found ? LoadResource(module, found) : nullptr;
        auto bytes = loaded ? static_cast<uint8_t const*>(LockResource(loaded)) : nullptr;
        auto size = found ? SizeofResource(module, found) : 0;
        if (!bytes || size == 0)
        {
            return nullptr;
        }
        winrt::com_ptr<IStream> memory;
        memory.attach(SHCreateMemStream(bytes, size));
        winrt::Windows::Storage::Streams::IRandomAccessStream stream{ nullptr };
        if (!memory || FAILED(CreateRandomAccessStreamOverStream(memory.get(), BSOS_DEFAULT, winrt::guid_of<winrt::Windows::Storage::Streams::IRandomAccessStream>(), winrt::put_abi(stream))))
        {
            return nullptr;
        }
        try
        {
            winrt::Microsoft::UI::Xaml::Media::Imaging::BitmapImage picture;
            picture.DecodePixelType(winrt::Microsoft::UI::Xaml::Media::Imaging::DecodePixelType::Logical);
            picture.DecodePixelWidth(side);
            picture.DecodePixelHeight(side);
            picture.SetSource(stream);
            return picture;
        }
        catch (winrt::hresult_error const&)
        {
            return nullptr;
        }
    }

    uint32_t WhenComeBackTo(std::function<void()> then)
    {
        s_comeBackTo.emplace(++s_lastComeBackTo, std::move(then));
        return s_lastComeBackTo;
    }

    void NoLongerWhenComeBackTo(uint32_t told)
    {
        s_comeBackTo.erase(told);
    }

    uint32_t WhenLeft(std::function<void()> then)
    {
        s_left.emplace(++s_lastComeBackTo, std::move(then));
        return s_lastComeBackTo;
    }

    void NoLongerWhenLeft(uint32_t told)
    {
        s_left.erase(told);
    }

    bool PutInFront(HWND window)
    {
        if (!window)
        {
            return false;
        }
        if (GetForegroundWindow() == window)
        {
            return true;
        }
        // Asked for plainly first, which is all it takes where this app is in front.
        SetForegroundWindow(window);
        if (GetForegroundWindow() == window)
        {
            return true;
        }
        // An input that is nothing, and then asked for again: see the header.
        INPUT nothing{};
        nothing.type = INPUT_MOUSE;
        SendInput(1, &nothing, sizeof(nothing));
        SetForegroundWindow(window);
        return GetForegroundWindow() == window;
    }

    void ComeForward()
    {
        if (!s_window)
        {
            return;
        }
        // A window that was put away, with only its icon in the notification area left
        // of the app, is put back first: there is nothing to bring forward otherwise.
        if (!IsWindowVisible(s_window))
        {
            ShowWindow(s_window, SW_SHOW);
        }
        if (IsIconic(s_window))
        {
            ShowWindow(s_window, SW_RESTORE);
        }
        if (!PutInFront(s_window))
        {
            FLASHWINFO flash{ sizeof(flash), s_window, FLASHW_ALL | FLASHW_TIMERNOFG, 3, 0 };
            FlashWindowEx(&flash);
        }
    }

    std::optional<std::wstring> ChooseFileToOpen()
    {
        winrt::com_ptr<IFileOpenDialog> dialog;
        if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(dialog.put()))))
        {
            return std::nullopt;
        }
        FILEOPENDIALOGOPTIONS options{};
        dialog->GetOptions(&options);
        dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST);
        return Chosen(dialog.get());
    }

    std::optional<std::wstring> ChooseWhereToSave(std::wstring_view suggestedName, std::wstring const& startingFolder)
    {
        winrt::com_ptr<IFileSaveDialog> dialog;
        if (FAILED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(dialog.put()))))
        {
            return std::nullopt;
        }
        FILEOPENDIALOGOPTIONS options{};
        dialog->GetOptions(&options);
        // The dialog asks before a file that is there is written over.
        dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT);
        dialog->SetFileName(std::wstring{ suggestedName }.c_str());
        if (!startingFolder.empty())
        {
            // A folder that is not there is not one to begin in: the dialog then begins
            // where it would have.
            winrt::com_ptr<IShellItem> folder;
            if (SUCCEEDED(SHCreateItemFromParsingName(startingFolder.c_str(), nullptr, IID_PPV_ARGS(folder.put()))))
            {
                dialog->SetFolder(folder.get());
            }
        }
        return Chosen(dialog.get());
    }

    std::optional<std::wstring> WriteText(std::wstring const& path, std::wstring_view text)
    {
        auto why = [] { return std::wstring{ winrt::hresult_error{ HRESULT_FROM_WIN32(GetLastError()) }.message() }; };
        auto bytes = winrt::to_string(text);
        auto file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE)
        {
            return why();
        }
        DWORD written = 0;
        std::optional<std::wstring> problem;
        if (!WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) || written != bytes.size())
        {
            problem = why();
        }
        CloseHandle(file);
        return problem;
    }

    winrt::Microsoft::UI::Xaml::Media::ImageSource Picture(std::vector<uint8_t> const& bytes)
    {
        if (bytes.empty())
        {
            return nullptr;
        }
        // The bytes as a stream the system's decoder reads, made without waiting for
        // anything: this is called while a list is being drawn.
        winrt::com_ptr<IStream> memory;
        memory.attach(SHCreateMemStream(bytes.data(), static_cast<UINT>(bytes.size())));
        winrt::Windows::Storage::Streams::IRandomAccessStream stream{ nullptr };
        if (!memory || FAILED(CreateRandomAccessStreamOverStream(memory.get(), BSOS_DEFAULT, winrt::guid_of<winrt::Windows::Storage::Streams::IRandomAccessStream>(), winrt::put_abi(stream))))
        {
            return nullptr;
        }
        try
        {
            winrt::Microsoft::UI::Xaml::Media::Imaging::BitmapImage picture;
            picture.SetSource(stream);
            return picture;
        }
        catch (winrt::hresult_error const&)
        {
            // Not an image the system reads: the item goes by the picture of its kind.
            return nullptr;
        }
    }

    void TellOfLeavingAndComing(std::shared_ptr<Core> const& core)
    {
        s_told = core;
        if (s_window && SetWindowSubclass(s_window, Watch, 1, 0))
        {
            // The system tells only a window that asks of the session's being locked.
            WTSRegisterSessionNotification(s_window, NOTIFY_FOR_THIS_SESSION);
        }
    }
}
