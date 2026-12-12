#pragma once

// Start-at-sign-in integration with Windows (Apps > Startup and Task Manager). Because
// the user can toggle startup directly in Windows Settings at any time, we query Windows
// live instead of caching state locally.
//
// Unpackaged builds register a HKCU\...\Run value and check StartupApproved\Run so we
// detect and respect when the user disabled the entry in Windows Settings.
//
// Packaged (MSIX / Microsoft Store) builds use the manifest StartupTask API, which maps
// to the same Windows Settings UI and disabled-by-user semantics.
namespace nw
{
    // Returns true if this process is running with MSIX package identity.
    bool IsPackage();

    // Returns true if this instance was launched at sign-in via the startup argument.
    bool WasStartedAtSignIn();

    enum class StartingWithWindows
    {
        // Startup registration is not enabled.
        Off,
        // Configured to start at sign-in.
        On,
        // Registered by the app, but disabled by the user in Windows Settings.
        OffInWindows,
    };
    StartingWithWindows HowStartingWithWindowsStands();

    // Enables or disables starting at sign-in. Returns nullopt on success, or a Windows
    // error message on failure.
    std::optional<std::wstring> StartWithWindows(bool start);

    // Opens the Windows Startup Apps settings page.
    void ShowWindowsStartupSettings();
}
