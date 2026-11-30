#include "pch.h"
#include "Core.h"

using winrt::Microsoft::UI::Dispatching::DispatcherQueue;

namespace nw
{
    std::shared_ptr<Core> Core::Open(std::wstring& problem)
    {
        std::shared_ptr<Core> core{ new Core() };
        core->m_queue = DispatcherQueue::GetForCurrentThread();

        NwAppOptions options{};
        // The app answers the `nw` command line as well, so that the two share one unlocked
        // vault.
        options.host_agent = true;
        options.on_change = &Core::OnChange;
        options.dispatch = &Core::Dispatch;
        options.context = core.get();

        char* error = nullptr;
        core->m_app = nw_app_new(&options, &error);
        if (!core->m_app)
        {
            problem = error ? std::wstring{ winrt::to_hstring(error) } : std::wstring{};
            nw_string_free(error);
            return nullptr;
        }
        return core;
    }

    Core::~Core()
    {
        // Once this has returned the core calls nothing here again. What the queue still
        // holds from before finds the core closed, and is dropped: see `Dispatch`.
        nw_app_free(m_app);
        m_open.reset();
    }

    std::wstring Core::Version()
    {
        return std::wstring{ winrt::to_hstring(nw_version()) };
    }

    Snapshot Core::Take() const
    {
        return Snapshot{ nw_app_snapshot(m_app) };
    }

    uint32_t Core::Follow(std::function<void()> changed)
    {
        m_followers.emplace(++m_lastFollowing, std::move(changed));
        return m_lastFollowing;
    }

    void Core::Unfollow(uint32_t following)
    {
        m_followers.erase(following);
    }

    // Called by the core on one of its own threads, to have `function(argument)` run on ours.
    void Core::Dispatch(void* context, void (*function)(void*), void* argument)
    {
        auto core = static_cast<Core*>(context);
        std::weak_ptr<int> open{ core->m_open };
        core->m_queue.TryEnqueue([open, function, argument]
        {
            if (!open.expired())
            {
                function(argument);
            }
        });
    }

    // Called on the thread of the user interface, by way of `Dispatch`.
    void Core::OnChange(void* context)
    {
        auto core = static_cast<Core*>(context);
        // A follower may stop following, or have another start, from what it is called for.
        auto followers = core->m_followers;
        for (auto const& [following, changed] : followers)
        {
            if (core->m_followers.contains(following))
            {
                changed();
            }
        }
    }
}
