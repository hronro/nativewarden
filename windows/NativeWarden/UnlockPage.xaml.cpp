#include "pch.h"
#include "UnlockPage.xaml.h"
#if __has_include("UnlockPage.g.cpp")
#include "UnlockPage.g.cpp"
#endif

#include "Hello.h"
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
        // What it takes to have the secret made again, which the core kept.
        auto handle = m_core->DeviceUnlockHandle();
        if (!handle)
        {
            return;
        }
        m_isAskingDevice = true;
        DeviceProblem().IsOpen(false);
        DeviceProblem().Visibility(Visibility::Collapsed);
        UseDevice().IsEnabled(false);
        // What is waiting for the vault to be unlocked, if anything is: the core is told
        // what the asking was about, and says what a proof then comes to.
        auto request = nw_snapshot_ssh_request(m_core->Take().get());
        nw::HelloUseKey(std::move(*handle), [weak = get_weak(), core = m_core, request, wasPressed](nw::HelloAnswer const& answer)
        {
            // The core is told how it went, whether or not this screen is still there to
            // hear of it: the vault may have been opened some other way meanwhile.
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
            // Calling it off says nothing. What else went wrong is said to whoever
            // pressed the button.
            auto failed = answer.answer == NW_DEVICE_ANSWER_FAILED || answer.answer == NW_DEVICE_ANSWER_UNAVAILABLE;
            if (wasPressed && failed)
            {
                self->DeviceProblem().Title(nw::Word(L"HelloNotUsed"));
                self->DeviceProblem().Message(
                    answer.answer == NW_DEVICE_ANSWER_UNAVAILABLE ? nw::Word(L"HelloNotSetUp") : hstring{ answer.problem });
                self->DeviceProblem().Visibility(Visibility::Visible);
                self->DeviceProblem().IsOpen(true);
            }
            // Only the button is drawn again here. Whether to ask again is for the core
            // to say with a change, and not for this to work out from the same state.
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
        else if (snapshot.TypingStage() == NW_TYPING_STAGE_UNLOCK)
        {
            // So does a login that is to be typed into another program's window.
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
            // It did not open: what was typed is there to be typed over.
            Password().Focus(FocusState::Programmatic);
            Password().SelectAll();
        }
        m_wasBusy = isBusy;

        // Windows Hello, where the vault has been set up to be opened with it. The button
        // is the user asking for it. When it is asked without that, the core says: for a
        // program that waits to use an SSH key, and for whoever has come to the app and
        // found it locked. How often, and what comes of an answer, are the core's too.
        ShowDeviceButton(snapshot.DeviceUnlock(), isBusy);
        auto forRequest = nw_snapshot_ssh_request(snapshot.get()) != 0
            && nw_snapshot_ssh_question(snapshot.get()) == NW_SSH_QUESTION_DEVICE;
        if ((forRequest || snapshot.AsksDevice()) && !m_isAskingDevice && !isBusy)
        {
            AskDevice(false);
        }
    }
}
