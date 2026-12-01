#include "pch.h"
#include "AutoType.h"

#include <UIAutomation.h>

#include <thread>

#include "Desktop.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

using winrt::Microsoft::UI::Dispatching::DispatcherQueue;

namespace nw
{
    namespace
    {
        constexpr wchar_t ListenerClass[] = L"NativeWarden.TypingShortcut";
        constexpr int ShortcutId = 1;
        // The shortcut is Bitwarden's own for this, so that it is the same to the hand
        // whichever of the two is running.
        constexpr UINT ShortcutModifiers = MOD_CONTROL | MOD_ALT;
        constexpr UINT ShortcutKey = 'B';

        HWND s_listener{ nullptr };
        bool s_listens{ false };
        std::function<void()> s_pressed;

        LRESULT CALLBACK Hear(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
        {
            if (message == WM_HOTKEY && wparam == ShortcutId)
            {
                if (s_pressed)
                {
                    // Called from a copy: what is called may stop the listening.
                    auto pressed = s_pressed;
                    pressed();
                }
                return 0;
            }
            return DefWindowProcW(window, message, wparam, lparam);
        }

        // How much a program may do to another, as Windows grades it: nothing typed by
        // one reaches a window of a program that is graded higher. Nothing where Windows
        // does not say, and `isKeptFrom` is then whether it would not say to this program.
        std::optional<DWORD> RightsOf(HANDLE process, bool& isKeptFrom)
        {
            isKeptFrom = false;
            HANDLE token = nullptr;
            if (!OpenProcessToken(process, TOKEN_QUERY, &token))
            {
                isKeptFrom = GetLastError() == ERROR_ACCESS_DENIED;
                return std::nullopt;
            }
            std::optional<DWORD> rights;
            DWORD size = 0;
            GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &size);
            std::vector<uint8_t> held(size);
            if (size > 0 && GetTokenInformation(token, TokenIntegrityLevel, held.data(), size, &size))
            {
                auto label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(held.data());
                auto count = *GetSidSubAuthorityCount(label->Label.Sid);
                if (count > 0)
                {
                    rights = *GetSidSubAuthority(label->Label.Sid, count - 1);
                }
            }
            CloseHandle(token);
            return rights;
        }

        // What Windows says of the program a window belongs to: its file, and whether
        // keys typed by this program reach it.
        void LookAtProgram(DWORD id, TypingTarget& target)
        {
            auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, id);
            if (!process)
            {
                // A program that is not even to be asked about is one above this one.
                target.reachable = GetLastError() != ERROR_ACCESS_DENIED;
                return;
            }
            wchar_t path[1024]{};
            DWORD length = ARRAYSIZE(path);
            if (QueryFullProcessImageNameW(process, 0, path, &length))
            {
                target.program.assign(path, length);
            }
            auto isKeptFrom = false;
            auto ours = RightsOf(GetCurrentProcess(), isKeptFrom);
            auto theirs = RightsOf(process, isKeptFrom);
            if (ours && theirs)
            {
                target.reachable = *theirs <= *ours;
            }
            else if (!theirs)
            {
                // What will not be asked about by this program is above it.
                target.reachable = !isKeptFrom;
            }
            CloseHandle(process);
        }

        // What has the keyboard, as the program that has it says through UI Automation,
        // the way it says it to a screen reader. Only what is sure is taken: a field for
        // a password, or a field for text. Anything else, a program that does not say,
        // and one that takes too long to, is not known.
        //
        // Asked on a thread of its own, as UI Automation wants of a program that has
        // windows itself, and with a limit to how long the other program is waited for.
        NwTypingFocus FocusOf(DWORD program)
        {
            auto focus = NW_TYPING_FOCUS_UNKNOWN;
            if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)))
            {
                return focus;
            }
            {
                winrt::com_ptr<IUIAutomation2> automation;
                winrt::com_ptr<IUIAutomationElement> element;
                if (SUCCEEDED(CoCreateInstance(CLSID_CUIAutomation8, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(automation.put()))))
                {
                    automation->put_ConnectionTimeout(700);
                    automation->put_TransactionTimeout(700);
                    int owner = 0;
                    if (SUCCEEDED(automation->GetFocusedElement(element.put())) && element
                        && SUCCEEDED(element->get_CurrentProcessId(&owner)) && static_cast<DWORD>(owner) == program)
                    {
                        BOOL isPassword = FALSE;
                        BOOL isEnabled = FALSE;
                        CONTROLTYPEID kind = 0;
                        element->get_CurrentIsPassword(&isPassword);
                        element->get_CurrentIsEnabled(&isEnabled);
                        element->get_CurrentControlType(&kind);
                        if (isEnabled && isPassword)
                        {
                            focus = NW_TYPING_FOCUS_PASSWORD;
                        }
                        else if (isEnabled && kind == UIA_EditControlTypeId)
                        {
                            focus = NW_TYPING_FOCUS_TEXT;
                        }
                    }
                }
            }
            CoUninitialize();
            return focus;
        }

        bool IsDown(int key)
        {
            return (GetAsyncKeyState(key) & 0x8000) != 0;
        }

        constexpr int Modifiers[] = { VK_CONTROL, VK_MENU, VK_SHIFT, VK_LWIN, VK_RWIN };

        // Waits for the keys of the shortcut to be let go of, so that what is typed is
        // not typed with them held, which would make commands of it. Whoever holds them
        // for longer than anyone would has them let go of here.
        void WaitForModifiersUp()
        {
            for (int waited = 0; waited < 2000; waited += 20)
            {
                auto anyDown = false;
                for (auto key : Modifiers)
                {
                    anyDown = anyDown || IsDown(key);
                }
                if (!anyDown)
                {
                    return;
                }
                Sleep(20);
            }
            std::vector<INPUT> released;
            for (auto key : Modifiers)
            {
                if (IsDown(key))
                {
                    INPUT up{};
                    up.type = INPUT_KEYBOARD;
                    up.ki.wVk = static_cast<WORD>(key);
                    up.ki.dwFlags = KEYEVENTF_KEYUP;
                    released.push_back(up);
                }
            }
            if (!released.empty())
            {
                SendInput(static_cast<UINT>(released.size()), released.data(), sizeof(INPUT));
            }
        }

        // One thing typed: a key pressed and let go of, or each character as itself, which
        // arrives as that character whatever the keyboard's layout is.
        bool Send(TypedKey const& key)
        {
            std::vector<INPUT> inputs;
            auto add = [&inputs](WORD virtualKey, WORD character, DWORD flags)
            {
                INPUT input{};
                input.type = INPUT_KEYBOARD;
                input.ki.wVk = virtualKey;
                input.ki.wScan = character;
                input.ki.dwFlags = flags;
                inputs.push_back(input);
            };
            if (key.isTab)
            {
                add(VK_TAB, 0, 0);
                add(VK_TAB, 0, KEYEVENTF_KEYUP);
            }
            else
            {
                for (auto character : key.text)
                {
                    add(0, static_cast<WORD>(character), KEYEVENTF_UNICODE);
                    add(0, static_cast<WORD>(character), KEYEVENTF_UNICODE | KEYEVENTF_KEYUP);
                }
            }
            if (inputs.empty())
            {
                return true;
            }
            auto sent = SendInput(static_cast<UINT>(inputs.size()), inputs.data(), sizeof(INPUT));
            auto all = sent == inputs.size();
            SecureZeroMemory(inputs.data(), inputs.size() * sizeof(INPUT));
            return all;
        }
    }

    std::wstring TypingShortcut()
    {
        return L"Ctrl+Alt+B";
    }

    TypedKey TypedText(char const* text)
    {
        TypedKey key;
        auto bytes = text ? static_cast<int>(strlen(text)) : 0;
        if (bytes > 0)
        {
            auto units = MultiByteToWideChar(CP_UTF8, 0, text, bytes, nullptr, 0);
            key.text.resize(static_cast<size_t>(units > 0 ? units : 0));
            if (units > 0)
            {
                MultiByteToWideChar(CP_UTF8, 0, text, bytes, key.text.data(), units);
            }
        }
        return key;
    }

    void WhenTypingShortcutPressed(std::function<void()> pressed)
    {
        s_pressed = std::move(pressed);
    }

    bool ListenForTypingShortcut(bool listens)
    {
        if (listens == s_listens)
        {
            return s_listens;
        }
        if (!listens)
        {
            UnregisterHotKey(s_listener, ShortcutId);
            s_listens = false;
            return false;
        }
        if (!s_listener)
        {
            WNDCLASSEXW described{};
            described.cbSize = sizeof(described);
            described.lpfnWndProc = Hear;
            described.hInstance = GetModuleHandleW(nullptr);
            described.lpszClassName = ListenerClass;
            RegisterClassExW(&described);
            s_listener = CreateWindowExW(0, ListenerClass, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, described.hInstance, nullptr);
        }
        // Held down, the shortcut is pressed once.
        s_listens = s_listener && RegisterHotKey(s_listener, ShortcutId, ShortcutModifiers | MOD_NOREPEAT, ShortcutKey);
        return s_listens;
    }

    void FindTypingTarget(std::function<void(std::optional<TypingTarget>)> then)
    {
        auto queue = DispatcherQueue::GetForCurrentThread();
        auto front = GetForegroundWindow();
        DWORD program = 0;
        if (front)
        {
            GetWindowThreadProcessId(front, &program);
        }
        if (!front || program == 0 || program == GetCurrentProcessId())
        {
            queue.TryEnqueue([then = std::move(then)] { then(std::nullopt); });
            return;
        }
        TypingTarget target;
        target.window = front;
        std::wstring title(static_cast<size_t>(GetWindowTextLengthW(front)) + 1, L'\0');
        title.resize(static_cast<size_t>(GetWindowTextW(front, title.data(), static_cast<int>(title.size()))));
        target.title = std::move(title);
        LookAtProgram(program, target);

        // Whichever comes first is what is gone by: the program's word of where the
        // keyboard is, or the end of waiting for it. Both arrive on this thread.
        struct Asked
        {
            bool isAnswered{ false };
            TypingTarget target;
            std::function<void(std::optional<TypingTarget>)> then;
            winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer giveUp{ nullptr };
        };
        auto asked = std::make_shared<Asked>();
        asked->target = std::move(target);
        asked->then = std::move(then);
        auto answer = [asked](NwTypingFocus focus)
        {
            if (asked->isAnswered)
            {
                return;
            }
            asked->isAnswered = true;
            if (auto giveUp = std::exchange(asked->giveUp, nullptr))
            {
                giveUp.Stop();
            }
            asked->target.focus = focus;
            auto then = std::exchange(asked->then, nullptr);
            then(std::move(asked->target));
        };
        if (!asked->target.reachable)
        {
            // Nothing is asked of a program this one cannot type into anyway.
            queue.TryEnqueue([answer] { answer(NW_TYPING_FOCUS_UNKNOWN); });
            return;
        }
        std::thread([queue, answer, program]
        {
            auto focus = FocusOf(program);
            queue.TryEnqueue([answer, focus] { answer(focus); });
        }).detach();
        asked->giveUp = queue.CreateTimer();
        asked->giveUp.Interval(std::chrono::milliseconds{ 1500 });
        asked->giveUp.IsRepeating(false);
        asked->giveUp.Tick([answer](auto&&, auto&&) { answer(NW_TYPING_FOCUS_UNKNOWN); });
        asked->giveUp.Start();
    }

    void PutBackInFront(HWND window, std::function<void(bool)> then)
    {
        auto queue = DispatcherQueue::GetForCurrentThread();
        std::thread([queue, window, then = std::move(then)]() mutable
        {
            auto isInFront = false;
            for (int waited = 0; waited < 1500 && IsWindow(window); waited += 50)
            {
                if (PutInFront(window))
                {
                    isInFront = true;
                    break;
                }
                Sleep(50);
            }
            if (isInFront)
            {
                WaitForModifiersUp();
                // The window has the keyboard where it had it, a moment after it is in
                // front again.
                Sleep(120);
                isInFront = GetForegroundWindow() == window;
            }
            queue.TryEnqueue([then = std::move(then), isInFront] { then(isInFront); });
        }).detach();
    }

    void TypeInto(HWND window, std::vector<TypedKey> keys, std::function<void(bool)> then)
    {
        auto queue = DispatcherQueue::GetForCurrentThread();
        std::thread([queue, window, keys = std::move(keys), then = std::move(then)]() mutable
        {
            auto typedAll = true;
            for (auto const& key : keys)
            {
                // Looked at before each thing that is typed: a window that comes in
                // front meanwhile is not typed into.
                if (GetForegroundWindow() != window || !Send(key))
                {
                    typedAll = false;
                    break;
                }
                // What was typed is taken in before the next thing arrives, a move to
                // the next field above all.
                Sleep(key.isTab ? 120 : 40);
            }
            keys.clear();
            queue.TryEnqueue([then = std::move(then), typedAll] { then(typedAll); });
        }).detach();
    }
}
