#pragma once

#include "nativewarden.h"

// The Rust core, as the rest of the app holds it.
//
// The core owns the logic, the state an app shows included. What is here only reaches it:
// it opens the core, has changes announced on the thread of the user interface, hands out
// pictures of the state to draw, and passes on what the user does. No rule lives on this
// side.
namespace nw
{
    // Text from the core, which is UTF-8, as Windows has it. Nothing for a null.
    std::wstring Wide(char const* text);

    // A picture of everything there is to draw, which does not change once it is taken. It
    // is given back to the core when it is let go of.
    class Snapshot
    {
    public:
        explicit Snapshot(NwSnapshot* snapshot) noexcept : m_snapshot(snapshot) {}
        Snapshot(Snapshot&& other) noexcept : m_snapshot(std::exchange(other.m_snapshot, nullptr)) {}
        Snapshot(Snapshot const&) = delete;
        Snapshot& operator=(Snapshot const&) = delete;
        Snapshot& operator=(Snapshot&&) = delete;
        ~Snapshot() { nw_snapshot_free(m_snapshot); }

        // For the accessors of the core's header, each of which takes a snapshot.
        NwSnapshot const* get() const noexcept { return m_snapshot; }

        NwScreen Screen() const noexcept { return nw_snapshot_screen(m_snapshot); }
        NwActivity Activity() const noexcept { return nw_snapshot_activity(m_snapshot); }
        // Why the last command failed, and what the core has to add to the kind of problem.
        NwProblem Problem() const noexcept { return nw_snapshot_problem(m_snapshot); }
        std::wstring ProblemDetail() const { return Wide(nw_snapshot_problem_detail(m_snapshot)); }
        // What a login is waiting for, and the two-step methods to offer for it.
        NwChallenge Challenge() const noexcept { return nw_snapshot_challenge(m_snapshot); }
        std::vector<NwTwoFactorProvider> TwoFactorProviders() const;
        // Whose vault it is, and where it is kept.
        std::wstring Email() const { return Wide(nw_snapshot_email(m_snapshot)); }
        std::wstring Server() const { return Wide(nw_snapshot_server(m_snapshot)); }
        // Whether a command can be done just now, which is the core's to say.
        bool Can(NwCommand command) const noexcept { return nw_snapshot_can(m_snapshot, command); }

    private:
        NwSnapshot* m_snapshot;
    };

    class Core
    {
    public:
        // Opens the core, on the thread of the user interface: changes are announced there.
        // Where it cannot be opened nothing is returned, and `problem` says why.
        static std::shared_ptr<Core> Open(std::wstring& problem);

        Core(Core const&) = delete;
        Core& operator=(Core const&) = delete;
        ~Core();

        // The version of the core this was built with.
        static std::wstring Version();
        // Where a login goes unless another server is named.
        static std::wstring DefaultServer();
        // Whether logging in to a server would send the login across a network unencrypted.
        static bool IsUnencrypted(std::wstring_view server);
        // Whether a login can be finished with a two-step method.
        static bool CanComplete(NwTwoFactorProvider provider);

        // The state as it is now.
        Snapshot Take() const;

        // Has `changed` called, on the thread of the user interface, after every change to
        // the state, until what is returned is handed to `Unfollow`. What is called takes a
        // new snapshot and draws it: that is the one way anything here follows the core.
        uint32_t Follow(std::function<void()> changed);
        void Unfollow(uint32_t following);

        // What the user does. Each returns at once; what comes of it arrives as a change.
        void Login(std::wstring_view server, std::wstring_view email, std::wstring_view password, bool allowUnencrypted);
        void AnswerTwoFactor(NwTwoFactorProvider provider, std::wstring_view code);
        void RequestEmailCode();
        void AnswerDeviceVerification(std::wstring_view code);
        void CancelLogin();
        void Unlock(std::wstring_view password);
        void Lock();
        void Logout();

    private:
        Core() = default;

        static void OnChange(void* context);
        static void Dispatch(void* context, void (*function)(void*), void* argument);

        NwApp* m_app{ nullptr };
        winrt::Microsoft::UI::Dispatching::DispatcherQueue m_queue{ nullptr };
        // Gone once the core is closed: what was queued for it before then is dropped.
        std::shared_ptr<int> m_open{ std::make_shared<int>(0) };
        std::map<uint32_t, std::function<void()>> m_followers;
        uint32_t m_lastFollowing{ 0 };
    };

    // The one core of the app, for whatever draws a part of it. There is none where the
    // core could not be opened, and then nothing that draws it is made.
    std::shared_ptr<Core> const& Shared();
    void Share(std::shared_ptr<Core> core);
}
