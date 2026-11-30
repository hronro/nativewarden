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

    // Asks which file to take, or where to put one, in the system's dialog. Nothing if the
    // user would not say.
    std::optional<std::wstring> ChooseFileToOpen();
    std::optional<std::wstring> ChooseWhereToSave(std::wstring_view suggestedName);

    // A picture to draw, from the bytes of an image file of a kind the system reads.
    // Nothing for no bytes.
    winrt::Microsoft::UI::Xaml::Media::ImageSource Picture(std::vector<uint8_t> const& bytes);

    // Tells the core whenever the machine is left: it goes to sleep, its screen is locked,
    // or the session is switched away from. What follows from that is the core's to say.
    void TellWhenLeft(std::shared_ptr<Core> const& core);
}
