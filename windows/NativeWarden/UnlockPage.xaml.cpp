#include "pch.h"
#include "UnlockPage.xaml.h"
#if __has_include("UnlockPage.g.cpp")
#include "UnlockPage.g.cpp"
#endif

#include "Hello.h"
#include "Words.h"
#include "Desktop.h"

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
        nw::NoLongerWhenInFront(m_waitingForFront);
    }

    void UnlockPage::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // Render the app icon at 72px.
        Emblem().Source(nw::AppIconPicture(72));
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_following = m_core->Follow([this] { Update(); });
        Update();
        TakeFocus();
    }

    void UnlockPage::TakeFocus()
    {
        if (nw::IsMainWindowInFront())
        {
            Password().Focus(FocusState::Programmatic);
            return;
        }
        // Focusing a control activates its window, even one hidden in the tray, minimized,
        // or behind another app's window, as when the vault locks on its own or the app
        // starts at sign-in. So wait until the person brings the window forward.
        if (m_waitingForFront != 0)
        {
            return;
        }
        m_waitingForFront = nw::WhenInFront([weak = get_weak()]
        {
            auto self = weak.get();
            if (!self)
            {
                return;
            }
            nw::NoLongerWhenInFront(std::exchange(self->m_waitingForFront, 0));
            // The window gives the focus to its first control as it activates, so take it
            // once that is done.
            self->DispatcherQueue().TryEnqueue([weak]
            {
                if (auto self = weak.get())
                {
                    self->Password().Focus(FocusState::Programmatic);
                }
            });
        });
    }

    void UnlockPage::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
        nw::NoLongerWhenInFront(std::exchange(m_waitingForFront, 0));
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
        // The core triggers a logout confirmation dialog handled by MainWindow.
        if (m_core)
        {
            m_core->Logout();
        }
    }

    void UnlockPage::OnUseDevice(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        AskDevice(true);
    }

    void UnlockPage::AskDevice(bool wasPressed)
    {
        if (!m_core || m_isAskingDevice)
        {
            return;
        }
        // Retrieve the stored key handle used to derive the unlock secret via Windows Hello.
        auto handle = m_core->DeviceUnlockHandle();
        if (!handle)
        {
            return;
        }
        m_isAskingDevice = true;
        DeviceProblem().IsOpen(false);
        DeviceProblem().Visibility(Visibility::Collapsed);
        UseDevice().IsEnabled(false);
        // Pass any pending SSH request ID so the core can decide how to handle the result.
        auto request = nw_snapshot_ssh_request(m_core->Take().get());
        nw::HelloUseKey(std::move(*handle), [weak = get_weak(), core = m_core, request, wasPressed](nw::HelloAnswer const& answer)
        {
            // Always report the result to the core, even if this page was unloaded
            // (for example, if the vault was unlocked another way in the meantime).
            core->DeviceAnswered(request, answer.answer, answer.secret);
            auto self = weak.get();
            if (!self || !self->m_core)
            {
                return;
            }
            self->m_isAskingDevice = false;
            auto snapshot = self->m_core->Take();
            if (snapshot.Screen() != NW_SCREEN_LOCKED)
            {
                return;
            }
            // Cancellation stays silent; display other failures when the user clicked the button.
            auto failed = answer.answer == NW_DEVICE_ANSWER_FAILED || answer.answer == NW_DEVICE_ANSWER_UNAVAILABLE;
            if (wasPressed && failed)
            {
                self->DeviceProblem().Title(nw::Word(L"HelloNotUsed"));
                self->DeviceProblem().Message(
                    answer.answer == NW_DEVICE_ANSWER_UNAVAILABLE ? nw::Word(L"HelloNotSetUp") : hstring{ answer.problem });
                self->DeviceProblem().Visibility(Visibility::Visible);
                self->DeviceProblem().IsOpen(true);
            }
            // Only update the button here; any automatic retry is driven by a new core snapshot.
            self->ShowDeviceButton(snapshot.DeviceUnlock(), snapshot.Activity() == NW_ACTIVITY_UNLOCKING);
        });
    }

    void UnlockPage::ShowDeviceButton(bool isOffered, bool isBusy)
    {
        UseDevice().Visibility(isOffered ? Visibility::Visible : Visibility::Collapsed);
        UseDevice().IsEnabled(!isBusy && !m_isAskingDevice);
    }

    void UnlockPage::Update()
    {
        auto snapshot = m_core->Take();
        if (snapshot.Screen() != NW_SCREEN_LOCKED)
        {
            // Vault unlocked or logged out; MainWindow is about to switch pages.
            return;
        }
        Account().Text(snapshot.Email());
        AccountServer().Text(snapshot.Server());

        auto isBusy = snapshot.Activity() == NW_ACTIVITY_UNLOCKING;
        Busy().IsActive(isBusy);
        Password().IsEnabled(!isBusy);
        Submit().IsEnabled(!isBusy);
        LogOut().IsEnabled(!isBusy && snapshot.Can(NW_COMMAND_LOG_OUT));

        // Show a banner if an SSH signing request is waiting for the vault to unlock.
        if (nw_snapshot_ssh_request(snapshot.get()) != 0)
        {
            WaitingBar().Message(nw::SshWaiting(snapshot.get()));
            WaitingBar().IsOpen(true);
        }
        else if (snapshot.TypingStage() == NW_TYPING_STAGE_UNLOCK)
        {
            // Or if an auto-type request is waiting for unlock.
            WaitingBar().Message(nw::Word(L"TypingWaiting", snapshot.TypingWindow()));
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
            // Unlock failed; focus and select the password so the user can retype it.
            TakeFocus();
            Password().SelectAll();
        }
        m_wasBusy = isBusy;

        // Windows Hello button and automatic prompting (for pending SSH requests or when
        // returning to the locked app). Prompt timing and retry rules are owned by the core.
        ShowDeviceButton(snapshot.DeviceUnlock(), isBusy);
        auto forRequest = nw_snapshot_ssh_request(snapshot.get()) != 0
            && nw_snapshot_ssh_question(snapshot.get()) == NW_SSH_QUESTION_DEVICE;
        if ((forRequest || snapshot.AsksDevice()) && !m_isAskingDevice && !isBusy)
        {
            AskDevice(false);
        }
    }
}
