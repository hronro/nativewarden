#include "pch.h"
#include "UnlockPage.xaml.h"
#if __has_include("UnlockPage.g.cpp")
#include "UnlockPage.g.cpp"
#endif

#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Input;

namespace winrt::NativeWarden::implementation
{
    UnlockPage::~UnlockPage()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void UnlockPage::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_following = m_core->Follow([this] { Update(); });
        Update();
        Password().Focus(FocusState::Programmatic);
    }

    void UnlockPage::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
    }

    void UnlockPage::OnSubmit(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        SubmitForm();
    }

    void UnlockPage::OnEnter(KeyboardAccelerator const&, KeyboardAcceleratorInvokedEventArgs const& args)
    {
        args.Handled(true);
        if (Submit().IsEnabled())
        {
            SubmitForm();
        }
    }

    void UnlockPage::SubmitForm()
    {
        if (m_core)
        {
            m_core->Unlock(Password().Password());
        }
    }

    void UnlockPage::OnLogOut(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // The core asks whether it is meant, and the window puts the question.
        if (m_core)
        {
            m_core->Logout();
        }
    }

    void UnlockPage::Update()
    {
        auto snapshot = m_core->Take();
        if (snapshot.Screen() != NW_SCREEN_LOCKED)
        {
            // The vault is open now, or gone, and the window is about to show another screen.
            return;
        }
        Account().Text(snapshot.Email());
        AccountServer().Text(snapshot.Server());

        auto isBusy = snapshot.Activity() == NW_ACTIVITY_UNLOCKING;
        Busy().IsActive(isBusy);
        Password().IsEnabled(!isBusy);
        Submit().IsEnabled(!isBusy);
        LogOut().IsEnabled(!isBusy && snapshot.Can(NW_COMMAND_LOG_OUT));

        // A request to use an SSH key waits for the vault to be unlocked, and that is said
        // here: what unlocking then comes to is the core's to say.
        if (nw_snapshot_ssh_request(snapshot.get()) != 0)
        {
            WaitingBar().Message(nw::SshWaiting(snapshot.get()));
            WaitingBar().IsOpen(true);
        }
        else
        {
            WaitingBar().IsOpen(false);
        }

        auto problem = snapshot.Problem();
        if (problem == NW_PROBLEM_NONE)
        {
            ProblemBar().IsOpen(false);
        }
        else
        {
            ProblemBar().Title(nw::Summary(problem));
            ProblemBar().Message(snapshot.ProblemDetail());
            ProblemBar().IsOpen(true);
        }
        if (m_wasBusy && !isBusy && problem != NW_PROBLEM_NONE)
        {
            // It did not open: what was typed is there to be typed over.
            Password().Focus(FocusState::Programmatic);
            Password().SelectAll();
        }
        m_wasBusy = isBusy;
    }
}
