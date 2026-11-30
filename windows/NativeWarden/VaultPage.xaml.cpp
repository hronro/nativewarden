#include "pch.h"
#include "VaultPage.xaml.h"
#if __has_include("VaultPage.g.cpp")
#include "VaultPage.g.cpp"
#endif

#include "LogOut.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace winrt::NativeWarden::implementation
{
    VaultPage::~VaultPage()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void VaultPage::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void VaultPage::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
    }

    void VaultPage::OnLock(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Lock();
        }
    }

    void VaultPage::OnLogOut(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        nw::AskToLogOut(XamlRoot());
    }

    void VaultPage::Update()
    {
        auto snapshot = m_core->Take();
        if (snapshot.Screen() != NW_SCREEN_UNLOCKED)
        {
            return;
        }
        Account().Text(snapshot.Email());
        // Whether each can be done just now is the core's to say.
        LockVault().IsEnabled(snapshot.Can(NW_COMMAND_LOCK));
        LogOut().IsEnabled(snapshot.Can(NW_COMMAND_LOG_OUT));
    }
}
