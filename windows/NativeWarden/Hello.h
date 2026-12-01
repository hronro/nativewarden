#pragma once

#include "nativewarden.h"

// Windows Hello, as far as the app uses it: the PC vouching that its owner is there, by a
// face, a fingerprint or a PIN.
//
// Hello does this in two ways, and the app uses each for what it is good for.
//
// It keeps a key that can be used only once Hello has seen its owner, and that signs the
// same bytes to the same signature every time. That signature is the secret the core keeps
// the vault's key under, so that Hello can open the vault: it is made again each time, and
// is kept nowhere. The key is named in what the core is given to keep, with the bytes it
// signs, and that is all it takes to have the secret made again.
//
// And Hello can be asked whether its owner is there and agrees to something it says in
// words. That gives no secret, and needs none: it is how the owner says yes to a program
// that wants to use an SSH key while the vault is open.
//
// What is here is mechanism. When Hello is asked, and what an answer comes to, the core says.
namespace nw
{
    // How it went when Hello was asked, in the core's words for it.
    struct HelloAnswer
    {
        NwDeviceAnswer answer{ NW_DEVICE_ANSWER_FAILED };
        // What a key gave, with a proof. It is written over once whoever asked has had it.
        std::vector<uint8_t> secret;
        // Where a key was made: what the core is to keep, to have the same secret made again.
        std::vector<uint8_t> handle;
        // Why it failed, where it did and there is something to say.
        std::wstring problem;
    };

    using HelloAnswered = std::function<void(HelloAnswer const&)>;

    // Each of these returns at once, and says how it went later, on the thread it was
    // called on: the thread of the user interface.

    // Whether Hello is set up for whoever is signed in to Windows.
    void HelloIsSetUp(std::function<void(bool)> then);
    // Makes a key and has it give its secret. Hello asks for its owner twice over this:
    // once to make the key, and once to use it.
    void HelloMakeKey(HelloAnswered then);
    // Has the key that `handle` names give its secret again, which asks for the owner.
    void HelloUseKey(std::vector<uint8_t> handle, HelloAnswered then);
    // Asks whether the owner is there and agrees to what `message` says. No secret comes
    // with the answer.
    void HelloAgree(std::wstring message, HelloAnswered then);
    // Removes the key that `handle` names, which nothing is kept under any more.
    void HelloForgetKey(std::vector<uint8_t> handle);
}
