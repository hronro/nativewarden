#pragma once

// Asks whether to log out, which removes the vault from this PC, and logs out on a yes.
// `root` says which window to ask in.
namespace nw
{
    winrt::fire_and_forget AskToLogOut(winrt::Microsoft::UI::Xaml::XamlRoot root);
}
