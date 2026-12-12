#pragma once

// System tray icon and single-instance coordination via a hidden message-only window.
namespace nw
{
    // Returns true if this process was launched with `--quit` to exit a running instance.
    bool WasStartedToQuit();

    // Acquires the per-profile single-instance mutex. If another instance is already
    // running, signals it to come forward (or quit, if `--quit` was passed) and returns false.
    bool BecomeTheOnlyOne();

    // Callbacks invoked from tray icon interactions or secondary instance launches.
    struct Requests
    {
        std::function<void()> open;
        std::function<void()> lock;
        std::function<bool()> canLock;
        std::function<void()> quit;
    };
    // Creates the message-only listener window on the calling thread until StopListening().
    void ListenForRequests(Requests requests);
    void StopListening();

    // Adds or removes the system tray icon using localized strings. Returns whether the
    // icon is visible afterward.
    struct TrayWords
    {
        std::wstring tip;
        std::wstring open;
        std::wstring lock;
        std::wstring quit;
    };
    bool ShowTrayIcon(bool isShown, TrayWords const& words);
}
