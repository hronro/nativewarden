#pragma once

#include "nativewarden.h"

// Windows Hello integration for device-backed vault unlock and SSH approval prompts.
//
// Two mechanisms are used:
// 1. KeyCredentialManager (vault unlock): creates a hardware-backed RSA key that requires
//    Windows Hello verification to sign a fixed challenge. Because RSA PKCS#1 v1.5
//    signatures are deterministic, the signature serves as a repeatable wrapping secret
//    without storing the secret on disk. Only the key name and challenge (`handle`) are
//    stored in the core.
// 2. UserConsentVerifier (SSH approval): prompts for user presence with a custom message
//    when an external process requests an SSH key while the vault is unlocked.
//
// Policy (when to prompt and how to handle results) lives in the Rust core.
namespace nw
{
    // Result of a Windows Hello operation mapped to core answer codes.
    struct HelloAnswer
    {
        NwDeviceAnswer answer{ NW_DEVICE_ANSWER_FAILED };
        // Derived secret bytes (on success); zeroed after the callback returns.
        std::vector<uint8_t> secret;
        // Opaque key handle (name + challenge) persisted by the core for future unlocks.
        std::vector<uint8_t> handle;
        // Error message when `answer` is NW_DEVICE_ANSWER_FAILED.
        std::wstring problem;
    };

    using HelloAnswered = std::function<void(HelloAnswer const&)>;

    // All functions below are asynchronous and invoke their callbacks on the calling
    // UI thread.

    // Checks whether Windows Hello is configured for the current Windows user.
    void HelloIsSetUp(std::function<void(bool)> then);
    // Creates a new Hello key and signs a fresh challenge (prompts twice: once to create
    // the key, once to sign).
    void HelloMakeKey(HelloAnswered then);
    // Re-signs the challenge stored in `handle` to reproduce the wrapping secret.
    void HelloUseKey(std::vector<uint8_t> handle, HelloAnswered then);
    // Prompts Windows Hello to confirm user consent for `message` (no secret returned).
    void HelloAgree(std::wstring message, HelloAnswered then);
    // Deletes the Windows Hello key referenced by `handle`.
    void HelloForgetKey(std::vector<uint8_t> handle);
}
