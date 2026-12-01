#pragma once

// Starting with Windows. Whether the app is started when its user signs in is Windows' to
// keep, and to show and to change in its own settings, under Apps and Startup and in Task
// Manager. So it is asked of Windows each time it is shown, and not remembered here.
//
// An app that is not installed as a package asks to be started by naming itself among the
// programs Windows runs for the user at sign-in. Windows keeps beside that list what the
// user said of each entry in its own settings, and an entry they turned off there is not
// run. That is theirs to turn on again, there: the app shows it and does not undo it.
namespace nw
{
    // Whether this copy of the app was started by Windows as its user signed in. Windows
    // does not say so to a program. The command the app gave it to be started by does.
    bool WasStartedAtSignIn();

    enum class StartingWithWindows
    {
        // Windows does not start this copy of the app.
        Off,
        // Windows starts it when its user signs in.
        On,
        // The app asked to be started, and its user turned that off in Windows' settings.
        OffInWindows,
    };
    StartingWithWindows HowStartingWithWindowsStands();

    // Asks Windows to start this copy of the app at sign-in, or to do so no longer.
    // Nothing if that is done, and otherwise the system's words for why it could not be.
    std::optional<std::wstring> StartWithWindows(bool start);

    // Opens Windows' own settings at the list of what starts with it.
    void ShowWindowsStartupSettings();
}
