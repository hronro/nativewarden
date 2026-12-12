#include "pch.h"
#include "Startup.h"

#include <appmodel.h>
#include <future>
#include <winrt/Windows.ApplicationModel.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.System.h>

#pragma comment(lib, "advapi32.lib")

namespace nw
{
    namespace
    {
        // Command-line flag appended to the startup command so we can detect auto-start.
        constexpr wchar_t AtSignIn[] = L"--at-sign-in";
        // Registry value name under the Run key.
        constexpr wchar_t Entry[] = L"NativeWarden";

        // Registry paths for startup entries and Windows Settings approval flags.
        struct Places
        {
            std::wstring run;
            std::wstring approved;
        };

        Places Where()
        {
#ifdef NW_STAND_INS
            // Test builds redirect startup registry keys under NW_TEST_STARTUP so tests
            // can exercise startup flows without modifying the real user Run key.
            wchar_t named[512]{};
            auto length = GetEnvironmentVariableW(L"NW_TEST_STARTUP", named, ARRAYSIZE(named));
            if (length > 0 && length < ARRAYSIZE(named))
            {
                std::wstring under{ named, length };
                return { under + L"\\Run", under + L"\\StartupApproved\\Run" };
            }
#endif
            return { L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                     L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run" };
        }

        // Full path of the running executable.
        std::wstring ThisProgram()
        {
            std::wstring path(MAX_PATH, L'\0');
            for (;;)
            {
                auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
                if (length < path.size())
                {
                    path.resize(length);
                    return path;
                }
                path.resize(path.size() * 2);
            }
        }

        // Startup command line with quoted executable path and sign-in flag.
        std::wstring Command()
        {
            return L"\"" + ThisProgram() + L"\" " + AtSignIn;
        }

        // Reads the currently registered startup command, if any.
        std::optional<std::wstring> Entered(Places const& places)
        {
            DWORD size = 0;
            if (RegGetValueW(HKEY_CURRENT_USER, places.run.c_str(), Entry, RRF_RT_REG_SZ, nullptr, nullptr, &size) != ERROR_SUCCESS
                || size < sizeof(wchar_t))
            {
                return std::nullopt;
            }
            std::wstring command(size / sizeof(wchar_t), L'\0');
            if (RegGetValueW(HKEY_CURRENT_USER, places.run.c_str(), Entry, RRF_RT_REG_SZ, nullptr, command.data(), &size) != ERROR_SUCCESS)
            {
                return std::nullopt;
            }
            command.resize(wcsnlen(command.c_str(), command.size()));
            return command;
        }

        // Returns true if the user disabled this startup entry in Windows Settings.
        //
        // Windows stores a binary blob in StartupApproved\Run once toggled: an odd first
        // byte means disabled, an even first byte means enabled (followed by a timestamp).
        // Absent values are treated as enabled. This format is undocumented but standard
        // on Windows 10/11; if unreadable, we safely fall back to false without writing.
        bool IsTurnedOffInWindows(Places const& places)
        {
            uint8_t said[64]{};
            DWORD size = sizeof(said);
            if (RegGetValueW(HKEY_CURRENT_USER, places.approved.c_str(), Entry, RRF_RT_REG_BINARY, nullptr, said, &size) != ERROR_SUCCESS
                || size < 1)
            {
                return false;
            }
            return (said[0] & 1) != 0;
        }

        std::wstring Why(LSTATUS status)
        {
            return std::wstring{ winrt::hresult_error{ HRESULT_FROM_WIN32(static_cast<DWORD>(status)) }.message() };
        }

        // Packaged (MSIX) startup via StartupTask. Packaged apps cannot register via the
        // regular HKCU\...\Run key (writes are virtualized); instead they declare a
        // StartupTask in Package.appxmanifest.
        //
        // Because StartupTask doesn't distinguish "never enabled" from "enabled then
        // disabled in Windows Settings", we store a local flag when the user turns it on
        // here so we only show the "disabled in Windows Settings" note when applicable.
        namespace package
        {
            using namespace winrt::Windows::ApplicationModel;

            // Manifest task ID and local setting key tracking whether the user enabled it.
            constexpr wchar_t Task[] = L"NativeWardenAtSignIn";
            constexpr wchar_t Asked[] = L"AskedToStartAtSignIn";

            // Run WinRT async calls on a background MTA thread so we never block the UI STA.
            template <typename Answer>
            Answer Waited(std::function<Answer()> ask)
            {
                return std::async(std::launch::async, [&ask]
                {
                    winrt::init_apartment();
                    return ask();
                }).get();
            }

            bool WasAsked()
            {
                auto kept = winrt::Windows::Storage::ApplicationData::Current().LocalSettings().Values().TryLookup(Asked);
                return kept && winrt::unbox_value_or<bool>(kept, false);
            }

            StartingWithWindows Stands()
            {
                try
                {
                    return Waited<StartingWithWindows>([]
                    {
                        switch (StartupTask::GetAsync(Task).get().State())
                        {
                        case StartupTaskState::Enabled:
                        case StartupTaskState::EnabledByPolicy:
                            return StartingWithWindows::On;
                        case StartupTaskState::Disabled:
                            return StartingWithWindows::Off;
                        default:
                            // Disabled by user in Windows Settings or by group policy.
                            return WasAsked() ? StartingWithWindows::OffInWindows : StartingWithWindows::Off;
                        }
                    });
                }
                catch (winrt::hresult_error const&)
                {
                    return StartingWithWindows::Off;
                }
            }

            std::optional<std::wstring> Start(bool start)
            {
                try
                {
                    return Waited<std::optional<std::wstring>>([start]() -> std::optional<std::wstring>
                    {
                        auto task = StartupTask::GetAsync(Task).get();
                        winrt::Windows::Storage::ApplicationData::Current().LocalSettings().Values().Insert(Asked, winrt::box_value(start));
                        if (start)
                        {
                            // If disabled by the user in Windows Settings, this is a no-op
                            // and the UI updates to show OffInWindows.
                            task.RequestEnableAsync().get();
                        }
                        else
                        {
                            task.Disable();
                        }
                        return std::nullopt;
                    });
                }
                catch (winrt::hresult_error const& error)
                {
                    return std::wstring{ error.message() };
                }
            }
        }
    }

    bool IsPackage()
    {
        // Query package identity by requesting the required buffer length.
        UINT32 length = 0;
        return GetCurrentPackageFullName(&length, nullptr) != APPMODEL_ERROR_NO_PACKAGE;
    }

    bool WasStartedAtSignIn()
    {
        return std::wstring_view{ GetCommandLineW() }.find(AtSignIn) != std::wstring_view::npos;
    }

    StartingWithWindows HowStartingWithWindowsStands()
    {
        if (IsPackage())
        {
            return package::Stands();
        }
        auto places = Where();
        auto entered = Entered(places);
        // Treat an entry pointing to a different path (e.g. after moving the app) as Off.
        if (!entered || _wcsicmp(entered->c_str(), Command().c_str()) != 0)
        {
            return StartingWithWindows::Off;
        }
        return IsTurnedOffInWindows(places) ? StartingWithWindows::OffInWindows : StartingWithWindows::On;
    }

    std::optional<std::wstring> StartWithWindows(bool start)
    {
        if (IsPackage())
        {
            return package::Start(start);
        }
        auto places = Where();
        if (start)
        {
            auto command = Command();
            auto size = static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t));
            auto status = RegSetKeyValueW(HKEY_CURRENT_USER, places.run.c_str(), Entry, REG_SZ, command.c_str(), size);
            return status == ERROR_SUCCESS ? std::nullopt : std::optional{ Why(status) };
        }
        // Leave StartupApproved intact so any user preference in Windows Settings persists.
        auto status = RegDeleteKeyValueW(HKEY_CURRENT_USER, places.run.c_str(), Entry);
        if (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND)
        {
            return std::nullopt;
        }
        return Why(status);
    }

    void ShowWindowsStartupSettings()
    {
        winrt::Windows::System::Launcher::LaunchUriAsync(winrt::Windows::Foundation::Uri{ L"ms-settings:startupapps" });
    }
}
