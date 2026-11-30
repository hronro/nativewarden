#include "pch.h"
#include "Clipboard.h"

using winrt::Microsoft::UI::Dispatching::DispatcherQueue;
using winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer;

// The clipboard is used through the system's older calls, which do what they are asked
// before they return: once something has been put there, the count the system keeps of the
// clipboard's changes is the count of that change, and whether a secret is still what is
// on the clipboard can be told from it for certain.
namespace nw
{
    namespace
    {
        // The clipboard is one program's at a time, and opening it while another has it
        // fails. Putting something on it is tried a few times in quick succession, since
        // whoever copies is waiting; taking a secret off it is tried for longer.
        constexpr int TriesToCopy{ 12 };
        constexpr DWORD BetweenTriesToCopy{ 20 };
        constexpr int TriesToClear{ 40 };
        constexpr std::chrono::milliseconds BetweenTriesToClear{ 250 };

        // The window the clipboard is opened for. It shows nothing and is sent nothing.
        HWND Owner()
        {
            static HWND owner = CreateWindowExW(0, L"STATIC", nullptr, 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
            return owner;
        }

        // The clipboard, open for as long as this lives, if it could be opened.
        class Opened
        {
        public:
            explicit Opened(int tries)
            {
                for (int tried = 0; tried < tries && !m_isOpen; ++tried)
                {
                    if (tried > 0)
                    {
                        Sleep(BetweenTriesToCopy);
                    }
                    m_isOpen = OpenClipboard(Owner()) != FALSE;
                }
            }
            ~Opened()
            {
                if (m_isOpen)
                {
                    CloseClipboard();
                }
            }
            Opened(Opened const&) = delete;
            Opened& operator=(Opened const&) = delete;
            explicit operator bool() const noexcept { return m_isOpen; }

        private:
            bool m_isOpen{ false };
        };

        // Puts bytes on the open clipboard in a format. The system keeps the memory.
        bool Put(UINT format, void const* bytes, size_t size)
        {
            if (format == 0)
            {
                return false;
            }
            auto memory = GlobalAlloc(GMEM_MOVEABLE, size);
            if (!memory)
            {
                return false;
            }
            auto to = GlobalLock(memory);
            if (!to)
            {
                GlobalFree(memory);
                return false;
            }
            memcpy(to, bytes, size);
            GlobalUnlock(memory);
            if (!SetClipboardData(format, memory))
            {
                GlobalFree(memory);
                return false;
            }
            return true;
        }

        // The one secret that is waiting to be taken off again, if one is: what the
        // clipboard counted once it was there, and the timer that waits for its time.
        std::optional<DWORD> s_secret;
        DispatcherQueueTimer s_clearing{ nullptr };
        winrt::event_token s_tick{};
        int s_triesLeft{ 0 };

        void Forget()
        {
            s_secret.reset();
            if (s_clearing)
            {
                s_clearing.Stop();
                s_clearing.Tick(s_tick);
                s_clearing = nullptr;
            }
        }

        // Takes the secret off, if it is still what is on the clipboard: what somebody has
        // copied since is theirs, and is left alone. Returns whether that is settled, which
        // it is not while another program has the clipboard.
        bool TakeOff()
        {
            if (!s_secret || GetClipboardSequenceNumber() != *s_secret)
            {
                return true;
            }
            Opened clipboard{ 1 };
            if (!clipboard)
            {
                return false;
            }
            if (GetClipboardSequenceNumber() == *s_secret)
            {
                EmptyClipboard();
            }
            return true;
        }
    }

    bool Copy(std::wstring_view text, bool isSecret, uint32_t clearAfterSeconds)
    {
        // Whatever was waiting to be cleared is about to be replaced.
        Forget();
        {
            Opened clipboard{ TriesToCopy };
            if (!clipboard || !EmptyClipboard())
            {
                return false;
            }
            std::wstring ended{ text };
            auto isThere = Put(CF_UNICODETEXT, ended.c_str(), (ended.size() + 1) * sizeof(wchar_t));
            if (isSecret)
            {
                SecureZeroMemory(ended.data(), ended.size() * sizeof(wchar_t));
            }
            if (!isThere)
            {
                return false;
            }
            if (isSecret)
            {
                // How the system is told to keep something out of the clipboard's history
                // and off the user's other devices, and how programs that watch the
                // clipboard are told to let it be.
                DWORD no{ 0 };
                Put(RegisterClipboardFormatW(L"CanIncludeInClipboardHistory"), &no, sizeof(no));
                Put(RegisterClipboardFormatW(L"CanUploadToCloudClipboard"), &no, sizeof(no));
                Put(RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing"), &no, sizeof(no));
            }
        }
        if (!isSecret || clearAfterSeconds == 0)
        {
            return true;
        }

        s_secret = GetClipboardSequenceNumber();
        s_triesLeft = TriesToClear;
        s_clearing = DispatcherQueue::GetForCurrentThread().CreateTimer();
        s_clearing.Interval(std::chrono::seconds{ clearAfterSeconds });
        s_tick = s_clearing.Tick([](DispatcherQueueTimer const& timer, auto&&)
        {
            if (TakeOff() || --s_triesLeft <= 0)
            {
                timer.Stop();
                s_secret.reset();
            }
            else
            {
                // Another program has the clipboard at this moment. A secret is not left
                // there for that: it is tried again shortly, for a while.
                timer.Interval(BetweenTriesToClear);
            }
        });
        s_clearing.Start();
        return true;
    }

    void TakeSecretOff()
    {
        for (int tried = 0; tried < TriesToCopy && !TakeOff(); ++tried)
        {
            Sleep(BetweenTriesToCopy);
        }
        Forget();
    }
}
