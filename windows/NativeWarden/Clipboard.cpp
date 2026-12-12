#include "pch.h"
#include "Clipboard.h"

using winrt::Microsoft::UI::Dispatching::DispatcherQueue;
using winrt::Microsoft::UI::Dispatching::DispatcherQueueTimer;

// Uses the Win32 clipboard API synchronously so GetClipboardSequenceNumber() reflects
// our exact write, letting us verify later that the secret is still what's on the
// clipboard before clearing it.
namespace nw
{
    namespace
    {
        // Only one process can open the clipboard at a time. Retry briefly on copy so
        // the UI stays responsive, and longer when clearing a secret.
        constexpr int TriesToCopy{ 12 };
        constexpr DWORD BetweenTriesToCopy{ 20 };
        constexpr int TriesToClear{ 40 };
        constexpr std::chrono::milliseconds BetweenTriesToClear{ 250 };

        // Hidden message-only window used as the clipboard owner.
        HWND Owner()
        {
            static HWND owner = CreateWindowExW(0, L"STATIC", nullptr, 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
            return owner;
        }

        // RAII guard for OpenClipboard/CloseClipboard with bounded retries.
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

        // Places raw bytes onto the open clipboard under `format`. Ownership transfers
        // to Windows on success.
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

        // Pending secret-clear state: the clipboard sequence number recorded at copy
        // time and the timer scheduled to clear it.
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

        // Clears the clipboard if our secret is still the current contents; leaves
        // anything copied since untouched. Returns false only if the clipboard is
        // currently locked by another app.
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
        // Cancel any previous pending clear since we're replacing the clipboard.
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
                // Opt out of Windows clipboard history, cloud sync, and clipboard
                // monitor tools.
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
                // Clipboard is momentarily locked by another app; retry shortly until
                // the clear succeeds or retries run out.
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
