#include "pch.h"
#include "AutoType.h"

#include <UIAutomation.h>
#include <commctrl.h>

#include <atomic>
#include <thread>

#include "Desktop.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ole32.lib")

using winrt::Microsoft::UI::Dispatching::DispatcherQueue;

namespace nw
{
    namespace
    {
        constexpr wchar_t ListenerClass[] = L"NativeWarden.TypingShortcut";
        constexpr int ShortcutId = 1;

        HWND s_listener{ nullptr };
        bool s_listens{ false };
        // The shortcut that is listened for, as the core has it.
        uint32_t s_shortcut{ 0 };
        std::function<void()> s_pressed;
        // The shortcuts of the places of the list, which are numbered from here, how
        // many of them are listened for, and what is told of one being pressed.
        constexpr int FirstFieldId = 100;
        std::vector<bool> s_fieldListens;
        std::function<void(size_t)> s_fieldPressed;

        LRESULT CALLBACK Hear(HWND window, UINT message, WPARAM wparam, LPARAM lparam);

        // The window that hears of the shortcuts, which shows nothing.
        void MakeListener()
        {
            if (s_listener)
            {
                return;
            }
            WNDCLASSEXW described{};
            described.cbSize = sizeof(described);
            described.lpfnWndProc = Hear;
            described.hInstance = GetModuleHandleW(nullptr);
            described.lpszClassName = ListenerClass;
            RegisterClassExW(&described);
            s_listener = CreateWindowExW(0, ListenerClass, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, described.hInstance, nullptr);
        }

        UINT ModifiersOf(uint32_t shortcut)
        {
            UINT modifiers = 0;
            modifiers |= (shortcut & NW_SHORTCUT_CONTROL) ? MOD_CONTROL : 0;
            modifiers |= (shortcut & NW_SHORTCUT_ALT) ? MOD_ALT : 0;
            modifiers |= (shortcut & NW_SHORTCUT_SHIFT) ? MOD_SHIFT : 0;
            modifiers |= (shortcut & NW_SHORTCUT_META) ? MOD_WIN : 0;
            return modifiers;
        }

        bool IsHeld(int key)
        {
            return (GetAsyncKeyState(key) & 0x8000) != 0;
        }

        INPUT KeyEvent(WORD key, bool isLetGo, bool isOnTheRight = false)
        {
            INPUT input{};
            input.type = INPUT_KEYBOARD;
            input.ki.wVk = key;
            input.ki.dwFlags = (isLetGo ? KEYEVENTF_KEYUP : 0) | (isOnTheRight ? KEYEVENTF_EXTENDEDKEY : 0);
            return input;
        }

        // A key that is no key: nothing is printed on any keyboard for it, and no
        // program does anything at it. What it is for is being a key that was pressed.
        constexpr WORD NoKey = 0xE8;

        // Keeps the other program's menu from taking the keyboard when the keys of a
        // shortcut are let go of.
        //
        // Windows hands a shortcut's last key to this app and not to the program in
        // front, which is left having seen Alt go down and, when the hand lets go, come
        // up, with nothing between: and Alt by itself is what puts the keyboard in a
        // window's menu bar. What is typed next would then go to the menu, where each
        // letter is a command. The Notepad of Windows 11 takes the keyboard to its menu
        // this way even while Ctrl is held, if Alt is let go of first.
        //
        // So the program is shown a key between the two, while the shortcut's keys are
        // still held: the key that is no key. A program that goes by Alt alone does not
        // count a key that is pressed with Ctrl held as well, so Ctrl is lifted for
        // that moment and put back, which the hand that holds it does not notice. The
        // same key keeps the Start menu from opening for a shortcut with the Windows
        // key. All of it goes in as one piece, with nothing of anyone's between.
        void KeepMenuFromTheKeyboard()
        {
            auto altIsHeld = IsHeld(VK_MENU);
            if (!altIsHeld && !IsHeld(VK_LWIN) && !IsHeld(VK_RWIN))
            {
                return;
            }
            std::vector<INPUT> keys;
            auto leftCtrl = altIsHeld && IsHeld(VK_LCONTROL);
            auto rightCtrl = altIsHeld && IsHeld(VK_RCONTROL);
            if (leftCtrl)
            {
                keys.push_back(KeyEvent(VK_LCONTROL, true));
            }
            if (rightCtrl)
            {
                keys.push_back(KeyEvent(VK_RCONTROL, true, true));
            }
            keys.push_back(KeyEvent(NoKey, false));
            keys.push_back(KeyEvent(NoKey, true));
            if (leftCtrl)
            {
                keys.push_back(KeyEvent(VK_LCONTROL, false));
            }
            if (rightCtrl)
            {
                keys.push_back(KeyEvent(VK_RCONTROL, false, true));
            }
            SendInput(static_cast<UINT>(keys.size()), keys.data(), sizeof(INPUT));
        }

        LRESULT CALLBACK Hear(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
        {
            if (message == WM_HOTKEY)
            {
                // Before anything else, while the keys are still held.
                KeepMenuFromTheKeyboard();
            }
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
            if (message == WM_HOTKEY && wparam >= FirstFieldId && s_fieldPressed)
            {
                auto pressed = s_fieldPressed;
                pressed(static_cast<size_t>(wparam) - FirstFieldId);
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
                    anyDown = anyDown || IsHeld(key);
                }
                if (!anyDown)
                {
                    return;
                }
                Sleep(20);
            }
            // Alt last, and not by itself: Alt let go of with nothing pressed since it
            // went down hands the keyboard to the window's menu. See
            // KeepMenuFromTheKeyboard.
            std::vector<INPUT> released;
            for (auto key : Modifiers)
            {
                if (key != VK_MENU && IsHeld(key))
                {
                    released.push_back(KeyEvent(static_cast<WORD>(key), true));
                }
            }
            if (IsHeld(VK_MENU))
            {
                released.push_back(KeyEvent(NoKey, false));
                released.push_back(KeyEvent(NoKey, true));
                released.push_back(KeyEvent(VK_MENU, true));
            }
            if (!released.empty())
            {
                SendInput(static_cast<UINT>(released.size()), released.data(), sizeof(INPUT));
            }
        }

        // A character is typed as itself and not as a key, so that it arrives as that
        // character whatever the keyboard's layout is, and whatever method of typing a
        // language the other program has turned on. Windows hands such a character over
        // beside the key message, and a program that has not taken one in when the next
        // arrives takes the later character for both. Notepad, as it is in Windows 11,
        // made "test@example.cmm" of an address typed all at once, and worse of longer
        // text, and it did so at any pace that was tried by the clock: now and then it
        // takes long over a character, the first time it is typed into for one.
        //
        // So the next character waits for the one before to have been taken in, where
        // the field that is typed into says when that is: through UI Automation, which
        // is how it says it to a screen reader, it tells that its text has changed.
        // Notepad typed into this way got every character right, forty times out of
        // forty, and faster than by the clock. What is listened for is that the text
        // changed, never what it changed to, and it is counted: a character has been
        // taken in when the field has told as often as characters were typed. Counting
        // is what keeps a telling that comes late from being taken for the next one's.
        //
        // A field that does not tell, as a field for a password often does not, is typed
        // into by the clock. How long is waited for a field to tell, how many times in a
        // row it may say nothing before it is given up on, and how far apart characters
        // are then typed: at 20 ms apart Notepad got a third of what was typed wrong,
        // and at 36 ms none, on the day it was not being slow.
        constexpr DWORD ToldWithin = 250;
        constexpr int SilencesBeforeTheClock = 2;
        constexpr DWORD BetweenCharacters = 45;

        // What the field that is typed into is told to call when it has changed.
        struct Told : winrt::implements<Told, IUIAutomationEventHandler>
        {
            HANDLE heard{ CreateEventW(nullptr, FALSE, FALSE, nullptr) };
            std::atomic<long> times{ 0 };

            ~Told()
            {
                if (heard)
                {
                    CloseHandle(heard);
                }
            }

            HRESULT STDMETHODCALLTYPE HandleAutomationEvent(IUIAutomationElement*, EVENTID) noexcept override
            {
                ++times;
                SetEvent(heard);
                return S_OK;
            }
        };

        // Listens to the field that has the keyboard, in the program a window belongs
        // to, for as long as this lives. On the thread it is made on, which is one that
        // has no windows of its own, as UI Automation wants of whoever listens.
        class Listening
        {
        public:
            explicit Listening(HWND window)
            {
                m_isSetUp = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
                DWORD program = 0;
                GetWindowThreadProcessId(window, &program);
                winrt::com_ptr<IUIAutomation2> automation;
                if (!m_isSetUp || FAILED(CoCreateInstance(__uuidof(CUIAutomation8), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(automation.put()))))
                {
                    return;
                }
                // A program that does not answer is not waited for.
                automation->put_ConnectionTimeout(700);
                automation->put_TransactionTimeout(700);
                winrt::com_ptr<IUIAutomationElement> field;
                int owner = 0;
                if (FAILED(automation->GetFocusedElement(field.put())) || !field
                    || FAILED(field->get_CurrentProcessId(&owner)) || static_cast<DWORD>(owner) != program)
                {
                    return;
                }
                CONTROLTYPEID kind = 0;
                if (SUCCEEDED(field->get_CurrentControlType(&kind)))
                {
                    m_isInMenu = kind == UIA_MenuBarControlTypeId || kind == UIA_MenuControlTypeId || kind == UIA_MenuItemControlTypeId;
                }
                if (m_isInMenu)
                {
                    return;
                }
                auto told = winrt::make_self<Told>();
                if (!told->heard)
                {
                    return;
                }
                if (SUCCEEDED(automation->AddAutomationEventHandler(UIA_Text_TextChangedEventId, field.get(), TreeScope_Element, nullptr, told.get())))
                {
                    m_automation = automation;
                    m_field = field;
                    m_told = told;
                }
            }

            ~Listening()
            {
                if (m_automation && m_field && m_told)
                {
                    m_automation->RemoveAutomationEventHandler(UIA_Text_TextChangedEventId, m_field.get(), m_told.get());
                }
                m_told = nullptr;
                m_field = nullptr;
                m_automation = nullptr;
                if (m_isSetUp)
                {
                    CoUninitialize();
                }
            }

            Listening(Listening const&) = delete;
            Listening& operator=(Listening const&) = delete;

            bool IsListening() const noexcept { return m_told != nullptr; }
            // Whether the keyboard is in a menu of the window's, and not in a field: a
            // menu takes each letter for a command, so nothing is typed into one.
            bool IsInMenu() const noexcept { return m_isInMenu; }
            // Waits for the field to have told this many times since it was listened
            // to, and says whether it has.
            bool WasTold(long times, DWORD within) noexcept
            {
                auto until = GetTickCount64() + within;
                while (m_told->times.load() < times)
                {
                    auto now = GetTickCount64();
                    if (now >= until || WaitForSingleObject(m_told->heard, static_cast<DWORD>(until - now)) != WAIT_OBJECT_0)
                    {
                        return m_told->times.load() >= times;
                    }
                }
                return true;
            }

        private:
            bool m_isSetUp{ false };
            bool m_isInMenu{ false };
            winrt::com_ptr<IUIAutomation2> m_automation;
            winrt::com_ptr<IUIAutomationElement> m_field;
            winrt::com_ptr<Told> m_told;
        };

        // One character, pressed and let go of.
        bool SendOne(wchar_t character)
        {
            INPUT inputs[2]{};
            for (auto& input : inputs)
            {
                input.type = INPUT_KEYBOARD;
                input.ki.wScan = static_cast<WORD>(character);
                input.ki.dwFlags = KEYEVENTF_UNICODE;
            }
            inputs[1].ki.dwFlags |= KEYEVENTF_KEYUP;
            auto sent = SendInput(2, inputs, sizeof(INPUT));
            SecureZeroMemory(inputs, sizeof(inputs));
            return sent == 2;
        }
    }

    std::wstring ShortcutWords(uint32_t shortcut)
    {
        std::wstring words;
        for (auto const& [bit, word] : { std::pair{ NW_SHORTCUT_CONTROL, L"Ctrl+" }, std::pair{ NW_SHORTCUT_ALT, L"Alt+" },
                                         std::pair{ NW_SHORTCUT_SHIFT, L"Shift+" }, std::pair{ NW_SHORTCUT_META, L"Win+" } })
        {
            if (shortcut & static_cast<uint32_t>(bit))
            {
                words += word;
            }
        }
        words += static_cast<wchar_t>(shortcut & 0xFF);
        return words;
    }

    TypedText Typed(char const* text)
    {
        TypedText typed;
        auto bytes = text ? static_cast<int>(strlen(text)) : 0;
        if (bytes > 0)
        {
            auto units = MultiByteToWideChar(CP_UTF8, 0, text, bytes, nullptr, 0);
            typed.text.resize(static_cast<size_t>(units > 0 ? units : 0));
            if (units > 0)
            {
                MultiByteToWideChar(CP_UTF8, 0, text, bytes, typed.text.data(), units);
            }
        }
        return typed;
    }

    void WhenTypingShortcutPressed(std::function<void()> pressed)
    {
        s_pressed = std::move(pressed);
    }

    bool ListenForTypingShortcut(bool listens, uint32_t shortcut)
    {
        if (listens == s_listens && (!listens || shortcut == s_shortcut))
        {
            return s_listens;
        }
        if (s_listens)
        {
            UnregisterHotKey(s_listener, ShortcutId);
            s_listens = false;
        }
        if (!listens)
        {
            return false;
        }
        MakeListener();
        s_shortcut = shortcut;
        // Held down, the shortcut is pressed once. The key is a letter or a digit, which
        // Windows knows by the same number as the core does.
        s_listens = s_listener && RegisterHotKey(s_listener, ShortcutId, ModifiersOf(shortcut) | MOD_NOREPEAT, shortcut & 0xFF);
        return s_listens;
    }

    std::vector<bool> ListenForFieldShortcuts(std::vector<uint32_t> const& shortcuts, std::function<void(size_t)> pressed)
    {
        for (size_t at = 0; at < s_fieldListens.size(); ++at)
        {
            if (s_fieldListens[at])
            {
                UnregisterHotKey(s_listener, FirstFieldId + static_cast<int>(at));
            }
        }
        s_fieldListens.assign(shortcuts.size(), false);
        s_fieldPressed = std::move(pressed);
        if (shortcuts.empty())
        {
            return {};
        }
        MakeListener();
        for (size_t at = 0; at < shortcuts.size(); ++at)
        {
            auto shortcut = shortcuts[at];
            s_fieldListens[at] = shortcut != 0 && s_listener
                && RegisterHotKey(s_listener, FirstFieldId + static_cast<int>(at), ModifiersOf(shortcut) | MOD_NOREPEAT, shortcut & 0xFF);
        }
        return s_fieldListens;
    }

    std::optional<TypingTarget> FindTypingTarget()
    {
        auto front = GetForegroundWindow();
        DWORD program = 0;
        if (front)
        {
            GetWindowThreadProcessId(front, &program);
        }
        if (!front || program == 0 || program == GetCurrentProcessId())
        {
            return std::nullopt;
        }
        TypingTarget target;
        target.window = front;
        std::wstring title(static_cast<size_t>(GetWindowTextLengthW(front)) + 1, L'\0');
        title.resize(static_cast<size_t>(GetWindowTextW(front, title.data(), static_cast<int>(title.size()))));
        target.title = std::move(title);
        LookAtProgram(program, target);
        return target;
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

    void TypeInto(HWND window, TypedText text, std::function<void(bool)> then)
    {
        auto queue = DispatcherQueue::GetForCurrentThread();
        std::thread([queue, window, text = std::move(text), then = std::move(then)]() mutable
        {
            // Whoever clicked to have this typed may still hold a key that would make a
            // command of it.
            WaitForModifiersUp();
            auto typedAll = true;
            {
                Listening field{ window };
                auto tells = field.IsListening();
                auto silences = 0;
                long typed = 0;
                if (field.IsInMenu())
                {
                    // Where the keyboard is, letters are commands. Nothing is typed.
                    typedAll = false;
                }
                for (auto character : text.text)
                {
                    if (!typedAll)
                    {
                        break;
                    }
                    // Looked at before each character: once another window has come in
                    // front, nothing more is typed.
                    if (GetForegroundWindow() != window)
                    {
                        typedAll = false;
                        break;
                    }
                    if (!SendOne(character))
                    {
                        typedAll = false;
                        break;
                    }
                    ++typed;
                    if (!tells)
                    {
                        Sleep(BetweenCharacters);
                    }
                    else if (field.WasTold(typed, ToldWithin))
                    {
                        silences = 0;
                    }
                    else if (++silences >= SilencesBeforeTheClock)
                    {
                        // It does not tell, or no longer: by the clock from here on.
                        tells = false;
                    }
                }
            }
            queue.TryEnqueue([then = std::move(then), typedAll] { then(typedAll); });
        }).detach();
    }

    namespace
    {
        std::function<void()> s_inFrontAnyway;

        LRESULT CALLBACK StayOut(HWND window, UINT message, WPARAM wparam, LPARAM lparam, UINT_PTR, DWORD_PTR)
        {
            if (message == WM_MOUSEACTIVATE)
            {
                // A click is taken, and does not make this the window in front.
                return MA_NOACTIVATE;
            }
            if (message == WM_ACTIVATE && LOWORD(wparam) != WA_INACTIVE && s_inFrontAnyway)
            {
                auto putRight = s_inFrontAnyway;
                putRight();
            }
            if (message == WM_NCDESTROY)
            {
                s_inFrontAnyway = nullptr;
            }
            return DefSubclassProc(window, message, wparam, lparam);
        }
    }

    void KeepOutOfFront(HWND window, std::function<void()> inFrontAnyway)
    {
        if (!window)
        {
            return;
        }
        s_inFrontAnyway = std::move(inFrontAnyway);
        SetWindowSubclass(window, StayOut, 1, 0);
        auto style = GetWindowLongPtrW(window, GWL_EXSTYLE);
        SetWindowLongPtrW(window, GWL_EXSTYLE, style | WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_TOOLWINDOW);
        SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }

}
