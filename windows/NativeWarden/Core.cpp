#include "pch.h"
#include "Core.h"

using winrt::Microsoft::UI::Dispatching::DispatcherQueue;

namespace nw
{
    namespace
    {
        std::shared_ptr<Core> s_shared;

        // Text for the core, which takes UTF-8. It may be a secret, so it is written over
        // when it is let go of.
        class Narrow
        {
        public:
            explicit Narrow(std::wstring_view text) : m_text(winrt::to_string(text)) {}
            Narrow(Narrow const&) = delete;
            Narrow& operator=(Narrow const&) = delete;
            ~Narrow() { SecureZeroMemory(m_text.data(), m_text.size()); }
            char const* get() const noexcept { return m_text.c_str(); }

        private:
            std::string m_text;
        };
    }

    std::wstring Wide(char const* text)
    {
        return text ? std::wstring{ winrt::to_hstring(text) } : std::wstring{};
    }

    std::shared_ptr<Core> const& Shared()
    {
        return s_shared;
    }

    void Share(std::shared_ptr<Core> core)
    {
        s_shared = std::move(core);
    }

    std::vector<NwTwoFactorProvider> Snapshot::TwoFactorProviders() const
    {
        std::vector<NwTwoFactorProvider> providers;
        auto count = nw_snapshot_two_factor_count(m_snapshot);
        for (size_t index = 0; index < count; ++index)
        {
            providers.push_back(nw_snapshot_two_factor_provider(m_snapshot, index));
        }
        return providers;
    }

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
            problem = Wide(error);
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
        return Wide(nw_version());
    }

    std::wstring Core::DefaultServer()
    {
        return Wide(nw_default_server());
    }

    bool Core::IsUnencrypted(std::wstring_view server)
    {
        return nw_server_is_unencrypted(Narrow{ server }.get());
    }

    bool Core::CanComplete(NwTwoFactorProvider provider)
    {
        return nw_two_factor_can_complete(provider);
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

    void Core::Login(std::wstring_view server, std::wstring_view email, std::wstring_view password, bool allowUnencrypted)
    {
        nw_app_login(m_app, Narrow{ server }.get(), Narrow{ email }.get(), Narrow{ password }.get(), allowUnencrypted);
    }

    void Core::AnswerTwoFactor(NwTwoFactorProvider provider, std::wstring_view code)
    {
        nw_app_answer_two_factor(m_app, provider, Narrow{ code }.get());
    }

    void Core::RequestEmailCode()
    {
        nw_app_request_email_code(m_app);
    }

    void Core::AnswerDeviceVerification(std::wstring_view code)
    {
        nw_app_answer_device_verification(m_app, Narrow{ code }.get());
    }

    void Core::CancelLogin()
    {
        nw_app_cancel_login(m_app);
    }

    void Core::Unlock(std::wstring_view password)
    {
        nw_app_unlock(m_app, Narrow{ password }.get());
    }

    void Core::Lock()
    {
        nw_app_lock(m_app);
    }

    void Core::Logout()
    {
        nw_app_logout(m_app);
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
