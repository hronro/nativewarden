#pragma once

// The app's place in the notification area, and its being one app however often it is
// started: both are heard through a window of the app's own that shows nothing.
namespace nw
{
    // Whether this copy of the app was started only to have the one that is running end.
    bool WasStartedToQuit();

    // Makes this the one copy of the app that runs for its profile, and returns whether it
    // is. Where another is running already, that one is told to come forward, or to end if
    // that is what this copy was started for, and this one has nothing more to do.
    bool BecomeTheOnlyOne();

    // What the icon in the notification area, and another start of the app, ask for.
    struct Requests
    {
        std::function<void()> open;
        std::function<void()> lock;
        std::function<bool()> canLock;
        std::function<void()> quit;
    };
    // Listens for what is asked, on the thread this is called on, until `StopListening`.
    void ListenForRequests(Requests requests);
    void StopListening();

    // Puts the app's icon in the notification area, or takes it away, and says whether it
    // is there afterwards. What the icon and its menu say is given in the app's words.
    struct TrayWords
    {
        std::wstring tip;
        std::wstring open;
        std::wstring lock;
        std::wstring quit;
    };
    bool ShowTrayIcon(bool isShown, TrayWords const& words);
}
