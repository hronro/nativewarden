#pragma once

#include "nativewarden.h"

// The Rust core, as the rest of the app holds it.
//
// The core owns the logic, the state an app shows included. What is here only reaches it:
// it opens the core, has changes announced on the thread of the user interface, and hands
// out pictures of the state to draw. No rule lives on this side.
namespace nw
{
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

        // The state as it is now.
        Snapshot Take() const;

        // Has `changed` called, on the thread of the user interface, after every change to
        // the state, until what is returned is handed to `Unfollow`. What is called takes a
        // new snapshot and draws it: that is the one way anything here follows the core.
        uint32_t Follow(std::function<void()> changed);
        void Unfollow(uint32_t following);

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
}
