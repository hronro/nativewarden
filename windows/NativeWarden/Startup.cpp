#include "pch.h"
#include "Startup.h"

#include <winrt/Windows.System.h>

#pragma comment(lib, "advapi32.lib")

namespace nw
{
    namespace
    {
        // What the command that starts the app at sign-in ends with, by which the app
        // knows that it was Windows that started it.
        constexpr wchar_t AtSignIn[] = L"--at-sign-in";
        // The name the app's entry goes by among those of the other programs.
        constexpr wchar_t Entry[] = L"NativeWarden";

        // Where Windows keeps the programs it runs for the user at sign-in, and what the
        // user said of each in its settings.
        struct Places
        {
            std::wstring run;
            std::wstring approved;
        };

        Places Where()
        {
#ifdef NW_STAND_INS
            // In a build made for the tests, and only where NW_TEST_STARTUP names a key of
            // the user's part of the registry, the two lists are kept under that key and
            // not where Windows looks: a test turns this on and off, and plays Windows'
            // settings, without anything being started when its machine is next signed in
            // to. Everything else here is as it is in the app that is handed out.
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

        // The file this copy of the app is run from.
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

        // The command Windows is given: the program between quotation marks, as a path
        // with a space in it has to be, and the word that says who started it.
        std::wstring Command()
        {
            return L"\"" + ThisProgram() + L"\" " + AtSignIn;
        }

        // The command that is entered for the app, if one is.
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

        // Whether the user turned the app's entry off in Windows' settings.
        //
        // Windows writes a few bytes there for an entry whose switch has been used: the
        // first is odd for one that is turned off and even for one that is on, and the
        // time it was turned off follows. An entry whose switch was never used has
        // nothing there, and is run. Microsoft does not document this. It is how Windows
        // 11 was seen to write it, and what its own list of startup apps goes by. Were
        // it ever kept another way, nothing would be read here, and the app would say
        // that it starts where Windows has it turned off: it would not write anything.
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
    }

    bool WasStartedAtSignIn()
    {
        return std::wstring_view{ GetCommandLineW() }.find(AtSignIn) != std::wstring_view::npos;
    }

    StartingWithWindows HowStartingWithWindowsStands()
    {
        auto places = Where();
        auto entered = Entered(places);
        // An entry for a copy of the app somewhere else, as one is after the app has been
        // moved, starts nothing that is this: it is as good as none.
        if (!entered || _wcsicmp(entered->c_str(), Command().c_str()) != 0)
        {
            return StartingWithWindows::Off;
        }
        return IsTurnedOffInWindows(places) ? StartingWithWindows::OffInWindows : StartingWithWindows::On;
    }

    std::optional<std::wstring> StartWithWindows(bool start)
    {
        auto places = Where();
        if (start)
        {
            auto command = Command();
            auto size = static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t));
            auto status = RegSetKeyValueW(HKEY_CURRENT_USER, places.run.c_str(), Entry, REG_SZ, command.c_str(), size);
            return status == ERROR_SUCCESS ? std::nullopt : std::optional{ Why(status) };
        }
        // What the user said of the entry in Windows' settings is left where it is: it
        // is theirs, and holds for the entry if it is made again.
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
