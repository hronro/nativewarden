#include "pch.h"
#include "ProxyOptions.xaml.h"
#if __has_include("ProxyOptions.g.cpp")
#include "ProxyOptions.g.cpp"
#endif

#include <winrt/Windows.System.h>

#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;

namespace winrt::NativeWarden::implementation
{
    namespace
    {
        // The kinds in the order the drop-down lists them.
        constexpr NwProxyKind Kinds[] = { NW_PROXY_KIND_HTTP, NW_PROXY_KIND_SOCKS4, NW_PROXY_KIND_SOCKS5 };
    }

    ProxyOptions::~ProxyOptions()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    std::vector<std::pair<NwProxyMode, RadioButton>> ProxyOptions::Modes()
    {
        return {
            { NW_PROXY_MODE_SYSTEM, ProxySystem() },
            { NW_PROXY_MODE_MANUAL, ProxyManual() },
            { NW_PROXY_MODE_OFF, ProxyOff() },
        };
    }

    void ProxyOptions::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // A dialog can load its content twice.
        if (m_core)
        {
            return;
        }
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        auto snapshot = m_core->Take();
        m_earlier = snapshot.Problem();
        m_earlierDetail = snapshot.ProblemDetail();
        m_revision.reset();
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void ProxyOptions::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // A dialog moves its content into place as it opens. That unloads and loads it again, and
        // the word of the unloading can come last, when the form is there to be used.
        if (IsLoaded())
        {
            return;
        }
        // Nothing typed here outlives the form.
        ProxyPassword().Password({});
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
    }

    void ProxyOptions::Update()
    {
        if (!m_core)
        {
            return;
        }
        auto snapshot = m_core->Take();
        auto form = m_core->Proxy();
        auto canChange = snapshot.Can(NW_COMMAND_CHANGE_PROXY);
        m_isShowing = true;
        for (auto const& [mode, button] : Modes())
        {
            auto is = mode == form.mode;
            if ((button.IsChecked() && button.IsChecked().Value()) != is)
            {
                button.IsChecked(is);
            }
            button.IsEnabled(canChange);
        }
        if (m_revision != form.revision)
        {
            m_revision = form.revision;
            for (int32_t at = 0; at < static_cast<int32_t>(std::size(Kinds)); ++at)
            {
                if (Kinds[at] == form.kind)
                {
                    ProxyKind().SelectedIndex(at);
                }
            }
            ProxyHost().Text(form.host);
            ProxyPort().Text(form.port);
            ProxyUsername().Text(form.username);
            ProxyUsername().PlaceholderText(nw::Word(L"ProxyOptional"));
            ProxyPassword().Password({});
            ProxyPassword().PlaceholderText(nw::Word(form.hasPassword ? L"ProxyPasswordSaved" : L"ProxyOptional"));
            ShowKind();
        }
        m_isShowing = false;
        Manual().Visibility(form.mode == NW_PROXY_MODE_MANUAL ? Visibility::Visible : Visibility::Collapsed);
        ProxyWaiting().Visibility(form.inUse ? Visibility::Collapsed : Visibility::Visible);
        ProxySave().IsEnabled(canChange);

        auto problem = snapshot.Problem();
        auto detail = snapshot.ProblemDetail();
        auto isNews = snapshot.Offers(NW_COMMAND_CHANGE_PROXY) || problem != m_earlier || detail != m_earlierDetail;
        auto shows = problem != NW_PROBLEM_NONE && isNews;
        if (shows)
        {
            ProxyProblem().Title(nw::Summary(problem));
            ProxyProblem().Message(nw::Explanation(problem, detail));
        }
        ProxyProblem().Visibility(shows ? Visibility::Visible : Visibility::Collapsed);
        ProxyProblem().IsOpen(shows);
    }

    NwProxyKind ProxyOptions::ChosenKind()
    {
        auto at = ProxyKind().SelectedIndex();
        return at >= 0 && at < static_cast<int32_t>(std::size(Kinds)) ? Kinds[at] : NW_PROXY_KIND_HTTP;
    }

    void ProxyOptions::ShowKind()
    {
        auto kind = ChosenKind();
        ProxyPort().PlaceholderText(to_hstring(nw_proxy_kind_usual_port(kind)));
        auto login = nw_proxy_kind_takes_login(kind) ? Visibility::Visible : Visibility::Collapsed;
        ProxyUsername().Visibility(login);
        ProxyPassword().Visibility(login);
    }

    void ProxyOptions::OnModeChosen(Windows::Foundation::IInspectable const& sender, RoutedEventArgs const&)
    {
        if (m_isShowing || !m_core)
        {
            return;
        }
        for (auto const& [mode, button] : Modes())
        {
            if (button == sender)
            {
                m_earlier = NW_PROBLEM_NONE;
                m_core->ChooseProxy(mode);
                // Also when the core refused, which leaves the choice as it was.
                Update();
                return;
            }
        }
    }

    void ProxyOptions::OnKindChosen(Windows::Foundation::IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (!m_isShowing && m_core)
        {
            ShowKind();
        }
    }

    void ProxyOptions::OnFieldKey(Windows::Foundation::IInspectable const&, Input::KeyRoutedEventArgs const& args)
    {
        // Enter in any field saves the form.
        if (args.Key() == Windows::System::VirtualKey::Enter)
        {
            args.Handled(true);
            Save();
        }
    }

    void ProxyOptions::OnSave(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        Save();
    }

    void ProxyOptions::Save()
    {
        if (!m_core)
        {
            return;
        }
        m_earlier = NW_PROBLEM_NONE;
        m_core->SaveProxy(ChosenKind(), ProxyHost().Text(), ProxyPort().Text(), ProxyUsername().Text(), ProxyPassword().Password());
        Update();
    }
}
