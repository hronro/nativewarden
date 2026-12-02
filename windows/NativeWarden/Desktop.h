#pragma once

// What the app takes from the desktop it runs on, beside the window it draws in: that
// window's handle, the system's dialogs for choosing a file, and word of the machine
// being left.
namespace nw
{
    class Core;

    // Says which window is the app's, for whatever has to be told which window it belongs to.
    void MainWindowIs(winrt::Microsoft::UI::Xaml::Window const& window);
    HWND MainWindowHandle();

    // The app's own icon, which the program carries: made from the drawing in icons/.
    //
    // Windows shows the program's icon for the program by itself. For a window it shows
    // what the window says is its icon, and a window of this toolkit says nothing unless
    // it is told to: this tells it, for the taskbar and wherever windows are listed.
    void GiveAppIcon(HWND window);
    // The icon at the size of the small ones, as the notification area has them. It is
    // the caller's to destroy. Null if the program could not be asked.
    HICON SmallAppIcon();
    // The icon as a picture to draw, `side` across in the units a layout is measured
    // in: its largest picture, brought down to that by the system's decoder for the
    // scale the screen is at. Nothing if it could not be read.
    winrt::Microsoft::UI::Xaml::Media::ImageSource AppIconPicture(int side);
    // Brings the app's window to the front, as far as the system lets a program do that
    // for itself: where it does not, the window's button on the taskbar asks for attention.
    void ComeForward();
    // Puts a window in front of whatever is in front, the app's own or another program's
    // that the app asked for, such as a prompt of the system's. Says whether it is in
    // front afterwards.
    //
    // Windows lets a program do that only while it is the one in front itself, or was the
    // last to be given input. A program that has to ask something of someone who is in
    // another program, as when `ssh` in a terminal wants a key, is neither, and all it is
    // let do is have a button on the taskbar flash. The way round it that programs take is
    // to hand the system an input that is nothing, a movement of the mouse by no distance:
    // the program is then the last to have had input. Nothing is moved, pressed or typed.
    bool PutInFront(HWND window);

    // Asks which file to take, or where to put one, in the system's dialog. Nothing if the
    // user would not say. Where to put one is asked beginning in `startingFolder`, if one
    // is given and it is there.
    std::optional<std::wstring> ChooseFileToOpen();
    std::optional<std::wstring> ChooseWhereToSave(std::wstring_view suggestedName, std::wstring const& startingFolder = {});

    // Writes text to the file at a path, in place of what is there. Nothing if it did,
    // and otherwise the system's words for why it could not.
    std::optional<std::wstring> WriteText(std::wstring const& path, std::wstring_view text);

    // A picture to draw, from the bytes of an image file of a kind the system reads.
    // Nothing for no bytes.
    winrt::Microsoft::UI::Xaml::Media::ImageSource Picture(std::vector<uint8_t> const& bytes);

    // Tells the core what the system says of whoever uses the machine: that it has been
    // left, which is that it goes to sleep, its screen is locked, or the session is
    // switched away from; and that the app has been come to from another program. What
    // follows from either is the core's to say.
    //
    // Coming to the app is coming from another program. The app's own menus and lists are
    // windows too, and take the window's place in front and give it back, which is not
    // that: whoever locks the vault from the account's menu has not come back to it.
    void TellOfLeavingAndComing(std::shared_ptr<Core> const& core);

    // Has `then` called whenever the app is come to from another program, until what is
    // returned is handed to `NoLongerWhenComeBackTo`: for what shows something of the
    // system's that may have been changed while its user was away, in Windows Settings
    // for one.
    uint32_t WhenComeBackTo(std::function<void()> then);
    void NoLongerWhenComeBackTo(uint32_t told);
    // The same for the app being left for another program: for what is on the screen
    // only while its user is at it.
    uint32_t WhenLeft(std::function<void()> then);
    void NoLongerWhenLeft(uint32_t told);
}
