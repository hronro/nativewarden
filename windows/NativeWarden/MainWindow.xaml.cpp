#include "pch.h"
#include "MainWindow.xaml.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>

#include "LoginPage.xaml.h"
#include "UnlockPage.xaml.h"
#include "VaultPage.xaml.h"
#include "Desktop.h"
#include "Hello.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Input;

namespace winrt::NativeWarden::implementation
{
    MainWindow::~MainWindow()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void MainWindow::InitializeComponent()
    {
        MainWindowT::InitializeComponent();
        // The window's own title bar, in the window's material, in place of the system's.
        ExtendsContentIntoTitleBar(true);
        SetTitleBar(AppTitleBar());
        // With the app's icon before its name, as a title bar of Windows has it.
        if (auto picture = nw::AppIconPicture(16))
        {
            ImageIconSource icon;
            icon.ImageSource(picture);
            AppTitleBar().IconSource(icon);
        }
    }

    void MainWindow::Follow(std::shared_ptr<nw::Core> core)
    {
        m_core = std::move(core);
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void MainWindow::ShowCoreProblem(std::wstring const& problem)
    {
        InfoBar bar;
        bar.Severity(InfoBarSeverity::Error);
        bar.IsClosable(false);
        bar.Title(nw::Word(L"CoreProblem"));
        bar.Message(problem);
        bar.IsOpen(true);
        bar.HorizontalAlignment(HorizontalAlignment::Center);
        bar.VerticalAlignment(VerticalAlignment::Center);
        Screen().Content(bar);
    }

    // What the user does in the title bar

    void MainWindow::OnSearchChanged(AutoSuggestBox const& sender, AutoSuggestBoxTextChangedEventArgs const& args)
    {
        // Only what was typed is told to the core: what the core says was typed is put here
        // by `Update`, and is not news to it.
        if (m_core && args.Reason() == AutoSuggestionBoxTextChangeReason::UserInput)
        {
            m_core->SetSearch(sender.Text());
        }
    }

    void MainWindow::OnFind(KeyboardAccelerator const&, KeyboardAcceleratorInvokedEventArgs const& args)
    {
        if (Search().Visibility() == Visibility::Visible)
        {
            args.Handled(true);
            Search().Focus(FocusState::Keyboard);
        }
    }

    void MainWindow::OnSync(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Sync();
        }
    }

    void MainWindow::OnLock(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Lock();
        }
    }

    void MainWindow::OnLogOut(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // The core asks whether it is meant: see `FollowConfirm`.
        if (m_core)
        {
            m_core->Logout();
        }
    }

    // Which screen is showing is the core's to say. A screen is made when the core comes to
    // it and let go of when the core leaves it; what is on it follows the core by itself.
    void MainWindow::FollowConfirm(nw::Snapshot const& snapshot)
    {
        auto what = nw_snapshot_confirm(snapshot.get());
        auto subject = nw::Wide(nw_snapshot_confirm_subject(snapshot.get()));
        if (m_question && (what != m_asked || subject != m_askedOf))
        {
            // Answered some other way, or what it was about has gone, or another question
            // took its place. Taken off the screen, it is answered by nobody.
            std::exchange(m_question, nullptr).Hide();
        }
        if (what != NW_CONFIRM_NONE && !m_question)
        {
            Ask(what, std::move(subject));
        }
    }

    winrt::fire_and_forget MainWindow::Ask(NwConfirm what, std::wstring subject)
    {
        auto alive = get_strong();
        auto words = nw::Asked(what, subject);

        ContentDialog question;
        question.XamlRoot(Content().XamlRoot());
        question.Title(box_value(words.title));
        TextBlock says;
        says.Text(words.body);
        says.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(says, L"ConfirmBody");
        question.Content(says);
        question.PrimaryButtonText(words.yes);
        question.CloseButtonText(words.no);
        // Return says no: what a yes loses is not put back by a keystroke.
        question.DefaultButton(ContentDialogButton::Close);
        // The answer is passed on as it is given, and not once the dialog has finished
        // going away: by then the core may be asking something else, and the answer would
        // be taken for an answer to that. A dialog that `FollowConfirm` took off the screen
        // is no longer the question, and what it closes with is no answer.
        question.Closing([this, what](ContentDialog const& sender, ContentDialogClosingEventArgs const& args)
        {
            if (m_question == sender && m_core)
            {
                m_question = nullptr;
                auto isYes = args.Result() == ContentDialogResult::Primary;
                // Logging out removes what the core kept for Windows Hello along with the
                // rest of the account. The key Hello keeps for it is then of no use to
                // anyone, and goes too, once the core has let go of what named it.
                auto key = isYes && what == NW_CONFIRM_LOG_OUT ? m_core->DeviceUnlockHandle() : std::nullopt;
                m_core->AnswerConfirm(isYes);
                if (key && !m_core->DeviceUnlockHandle())
                {
                    nw::HelloForgetKey(std::move(*key));
                }
            }
        });

        m_question = question;
        m_asked = what;
        m_askedOf = subject;
        try
        {
            co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // The screen is not free for a dialog at this moment: another is still on it,
            // or on its way off. The question is put again shortly.
            if (m_question == question)
            {
                m_question = nullptr;
            }
            LookAgainShortly();
            co_return;
        }
        // The dialog has gone, and the screen is free for whatever the core asks now.
        if (m_core)
        {
            auto snapshot = m_core->Take();
            FollowConfirm(snapshot);
            FollowNotice(snapshot);
        }
    }

    void MainWindow::LookAgainShortly()
    {
        if (!m_askAgain)
        {
            m_askAgain = DispatcherQueue().CreateTimer();
            m_askAgain.Interval(std::chrono::milliseconds{ 200 });
            m_askAgain.IsRepeating(false);
            m_askAgain.Tick([weak = get_weak()](auto&&, auto&&)
            {
                if (auto self = weak.get(); self && self->m_core)
                {
                    auto snapshot = self->m_core->Take();
                    self->FollowConfirm(snapshot);
                    self->FollowSshRequest(snapshot);
                    self->FollowNotice(snapshot);
                }
            });
        }
        m_askAgain.Start();
    }

    void MainWindow::FollowNotice(nw::Snapshot const& snapshot)
    {
        auto notice = snapshot.Notice();
        if (m_notice && notice == NW_NOTICE_NONE)
        {
            // Told somewhere else meanwhile, at the command line for one: taken off the
            // screen, it tells the core nothing.
            std::exchange(m_notice, nullptr).Hide();
        }
        if (notice != NW_NOTICE_NONE && !m_notice)
        {
            Tell(notice);
        }
    }

    winrt::fire_and_forget MainWindow::Tell(NwNotice notice)
    {
        auto alive = get_strong();

        ContentDialog told;
        told.XamlRoot(Content().XamlRoot());
        TextBlock says;
        switch (notice)
        {
        case NW_NOTICE_SETTINGS_RESET:
        default:
            told.Title(box_value(nw::Word(L"NoticeSettingsResetTitle")));
            says.Text(nw::Word(L"NoticeSettingsResetBody"));
            break;
        }
        says.TextWrapping(TextWrapping::Wrap);
        Automation::AutomationProperties::SetAutomationId(says, L"NoticeBody");
        told.Content(says);
        told.CloseButtonText(nw::Word(L"NoticeRead"));
        told.DefaultButton(ContentDialogButton::Close);
        // The core is told as the dialog is closed by its user, and not when it was only
        // taken off the screen: see `Ask`.
        told.Closing([this](ContentDialog const& sender, auto&&)
        {
            if (m_notice == sender && m_core)
            {
                m_notice = nullptr;
                m_core->DismissNotice();
            }
        });

        m_notice = told;
        try
        {
            co_await told.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // The screen is not free for a dialog at this moment. It is told shortly.
            if (m_notice == told)
            {
                m_notice = nullptr;
            }
            LookAgainShortly();
            co_return;
        }
        if (m_core)
        {
            auto snapshot = m_core->Take();
            FollowConfirm(snapshot);
            FollowSshRequest(snapshot);
        }
    }

    void MainWindow::FollowSshRequest(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto request = nw_snapshot_ssh_request(raw);
        auto question = nw_snapshot_ssh_question(raw);
        if (m_keyQuestion && (request != m_askedRequest || question != NW_SSH_QUESTION_WORDS))
        {
            // The request is gone, or answered some other way, and the question with it.
            std::exchange(m_keyQuestion, nullptr).Hide();
        }
        if (request == 0)
        {
            m_noticedRequest = 0;
            return;
        }
        // Whoever asked is in a terminal somewhere, or behind another window, and waits.
        // The window comes forward for a request it has something to show for: the lock
        // screen's word of what waits, or the question in words. Where Windows Hello is
        // asked with the vault open, its own prompt says what is asked and comes up over
        // whatever is in front. The window then stays where it is, and whoever answered
        // is back where they were, with the program that asked.
        auto showsSomething = snapshot.Screen() != NW_SCREEN_UNLOCKED || question == NW_SSH_QUESTION_WORDS;
        if (showsSomething && request != m_noticedRequest)
        {
            m_noticedRequest = request;
            nw::ComeForward();
        }
        // While the vault is locked the request waits for that to change, which the lock
        // screen says. Open, the question is put the way the core says.
        if (snapshot.Screen() != NW_SCREEN_UNLOCKED)
        {
            return;
        }
        switch (question)
        {
        case NW_SSH_QUESTION_NONE:
            break;
        case NW_SSH_QUESTION_DEVICE:
            // Windows Hello asks, with what is being asked said in its own prompt, and
            // the core is told how it went: a proof is the yes, calling it off the no,
            // and where nothing came of it the core has the question put in words.
            if (m_helloRequest != request)
            {
                m_helloRequest = request;
                auto says = std::wstring{ nw::Word(L"SshAskTitle", nw::Wide(nw_snapshot_ssh_request_key_name(raw))) }
                    + L"\n" + std::wstring{ nw::SshPurpose(raw) };
                nw::HelloAgree(says, [core = m_core, request](nw::HelloAnswer const& answer)
                {
                    core->DeviceAnswered(request, answer.answer);
                });
            }
            break;
        case NW_SSH_QUESTION_WORDS:
            if (!m_keyQuestion)
            {
                std::wstring body{ nw::SshPurpose(raw) };
                if (nw_snapshot_ssh_request_forwarded(raw))
                {
                    body += L"\n\n" + std::wstring{ nw::Word(L"SshForwarded") };
                }
                body += L"\n\n" + nw::Wide(nw_snapshot_ssh_request_fingerprint(raw));
                AskAboutKey(request, nw::Word(L"SshAskTitle", nw::Wide(nw_snapshot_ssh_request_key_name(raw))), hstring{ body });
            }
            break;
        }
    }

    winrt::fire_and_forget MainWindow::AskAboutKey(uint64_t request, hstring title, hstring body)
    {
        auto alive = get_strong();

        ContentDialog question;
        question.XamlRoot(Content().XamlRoot());
        question.Title(box_value(title));
        TextBlock says;
        says.Text(body);
        says.TextWrapping(TextWrapping::Wrap);
        says.IsTextSelectionEnabled(true);
        Automation::AutomationProperties::SetAutomationId(says, L"SshAskBody");
        question.Content(says);
        question.PrimaryButtonText(nw::Word(L"SshAllow"));
        question.CloseButtonText(nw::Word(L"SshDeny"));
        // The question comes up over whatever was being done, and Return may have been on
        // its way to something else. So Return says no.
        question.DefaultButton(ContentDialogButton::Close);
        // Answered as the answer is given: see `Ask`.
        question.Closing([this, request](ContentDialog const& sender, ContentDialogClosingEventArgs const& args)
        {
            if (m_keyQuestion == sender && m_core)
            {
                m_keyQuestion = nullptr;
                m_core->AnswerSshRequest(request, args.Result() == ContentDialogResult::Primary);
            }
        });

        m_keyQuestion = question;
        m_askedRequest = request;
        try
        {
            co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // The screen is not free for a dialog at this moment. It is put again shortly.
            if (m_keyQuestion == question)
            {
                m_keyQuestion = nullptr;
            }
            LookAgainShortly();
            co_return;
        }
        if (m_core)
        {
            auto snapshot = m_core->Take();
            FollowConfirm(snapshot);
            FollowSshRequest(snapshot);
            FollowNotice(snapshot);
        }
    }

    void MainWindow::Update()
    {
        auto snapshot = m_core->Take();
        auto screen = snapshot.Screen();
        FollowConfirm(snapshot);
        FollowSshRequest(snapshot);
        FollowNotice(snapshot);

        // The search and the account are an open vault's. Whether each thing in the
        // account's menu can be done just now is the core's to say.
        auto isOpen = screen == NW_SCREEN_UNLOCKED;
        Search().Visibility(isOpen ? Visibility::Visible : Visibility::Collapsed);
        AccountButton().Visibility(isOpen ? Visibility::Visible : Visibility::Collapsed);
        if (isOpen)
        {
            if (Search().Text() != snapshot.Search())
            {
                Search().Text(snapshot.Search());
            }
            AccountName().Text(snapshot.Email());
            Search().IsEnabled(snapshot.Can(NW_COMMAND_FIND));
            AccountSync().IsEnabled(snapshot.Can(NW_COMMAND_SYNC));
            AccountLock().IsEnabled(snapshot.Can(NW_COMMAND_LOCK));
            AccountLogOut().IsEnabled(snapshot.Can(NW_COMMAND_LOG_OUT));
        }

        if (m_isShowing && screen == m_shown)
        {
            return;
        }
        m_isShowing = true;
        m_shown = screen;
        if (!isOpen)
        {
            // What was searched for was searched for in a vault that is no longer open.
            Search().Text(L"");
        }
        switch (screen)
        {
        case NW_SCREEN_LOGGED_OUT:
            Screen().Content(make<LoginPage>());
            break;
        case NW_SCREEN_LOCKED:
            Screen().Content(make<UnlockPage>());
            break;
        case NW_SCREEN_UNLOCKED:
            Screen().Content(make<VaultPage>());
            break;
        }
    }
}
