#include "pch.h"
#include "Hello.h"

#include <UserConsentVerifierInterop.h>
#include <winrt/Windows.Foundation.Metadata.h>
#include <winrt/Windows.Security.Credentials.UI.h>
#include <winrt/Windows.Security.Credentials.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.UI.h>

#ifdef NW_STAND_INS
#include <filesystem>
#include <fstream>
#endif

#include "Desktop.h"
#include "Words.h"

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Security::Credentials;
using namespace Windows::Security::Credentials::UI;
using namespace Windows::Security::Cryptography;
using namespace Windows::Storage::Streams;

namespace nw
{
    namespace
    {
        // Persisted handle format: 4-byte magic ("NWH1") + 32-byte challenge + UTF-8 key name.
        constexpr uint8_t Mark[]{ 'N', 'W', 'H', '1' };
        constexpr uint32_t ChallengeLength = 32;

        struct Kept
        {
            hstring name;
            IBuffer challenge{ nullptr };
        };

        std::optional<Kept> Read(std::vector<uint8_t> const& handle)
        {
            auto fixed = sizeof(Mark) + ChallengeLength;
            if (handle.size() <= fixed || !std::equal(std::begin(Mark), std::end(Mark), handle.begin()))
            {
                return std::nullopt;
            }
            Kept kept;
            kept.challenge = CryptographicBuffer::CreateFromByteArray({ handle.data() + sizeof(Mark), ChallengeLength });
            kept.name = to_hstring(std::string{ handle.begin() + fixed, handle.end() });
            return kept;
        }

        std::vector<uint8_t> Written(hstring const& name, IBuffer const& challenge)
        {
            std::vector<uint8_t> handle{ std::begin(Mark), std::end(Mark) };
            handle.insert(handle.end(), challenge.data(), challenge.data() + challenge.Length());
            auto narrow = to_string(name);
            handle.insert(handle.end(), narrow.begin(), narrow.end());
            return handle;
        }

        // Resolves the main window's Windows.UI.WindowId via dynamic lookup so the app
        // still starts on Windows versions older than GetWindowIdFromWindow.
        std::optional<Windows::UI::WindowId> Window()
        {
            using Asks = HRESULT(STDAPICALLTYPE*)(HWND, Windows::UI::WindowId*);
            static const Asks asks = []() -> Asks
            {
                auto library = LoadLibraryExW(L"Windows.UI.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
                return library ? reinterpret_cast<Asks>(GetProcAddress(library, "GetWindowIdFromWindow")) : nullptr;
            }();
            Windows::UI::WindowId window{};
            if (asks && MainWindowHandle() && SUCCEEDED(asks(MainWindowHandle(), &window)))
            {
                return window;
            }
            return std::nullopt;
        }

        // Checks whether the window-parented KeyCredential APIs (Windows 11 24H2+) are present.
        bool TakesWindow()
        {
            static const bool takes = Metadata::ApiInformation::IsMethodPresent(
                L"Windows.Security.Credentials.KeyCredentialManager", L"RequestCreateForWindowAsync")
                && Metadata::ApiInformation::IsMethodPresent(
                    L"Windows.Security.Credentials.KeyCredential", L"RequestSignForWindowAsync");
            return takes;
        }

        // Ensures the out-of-process Windows Hello dialog comes to the foreground instead
        // of opening behind other windows and flashing on the taskbar.
        //
        // For prompts initiated inside the app, only raise the dialog if NativeWarden is
        // still the foreground window (don't steal focus if the user switched away). For
        // externally triggered prompts (e.g., an SSH signing request from a terminal),
        // bring the dialog over whichever window is currently active.
        enum class Fetched
        {
            FromBehindTheApp,
            OverEverything,
        };

        Microsoft::UI::Dispatching::DispatcherQueueTimer s_fronting{ nullptr };

        void BringPromptForward(Fetched how)
        {
            AllowSetForegroundWindow(ASFW_ANY);
            auto queue = Microsoft::UI::Dispatching::DispatcherQueue::GetForCurrentThread();
            if (!queue)
            {
                return;
            }
            if (s_fronting)
            {
                s_fronting.Stop();
            }
            s_fronting = queue.CreateTimer();
            s_fronting.Interval(std::chrono::milliseconds{ 150 });
            // Poll for up to 6 seconds, plus a few extra ticks after the dialog appears.
            auto looks = std::make_shared<int>(40);
            s_fronting.Tick([looks, how](Microsoft::UI::Dispatching::DispatcherQueueTimer const& timer, auto&&)
            {
                auto prompt = FindWindowW(L"Credential Dialog Xaml Host", nullptr);
                if (prompt && IsWindowVisible(prompt))
                {
                    if (how == Fetched::OverEverything || GetForegroundWindow() == MainWindowHandle())
                    {
                        PutInFront(prompt);
                    }
                    *looks = (std::min)(*looks, 4);
                }
                if (--*looks <= 0)
                {
                    timer.Stop();
                }
            });
            s_fronting.Start();
        }

        IAsyncOperation<KeyCredentialRetrievalResult> Make(hstring const& name)
        {
            BringPromptForward(Fetched::FromBehindTheApp);
            if (auto window = TakesWindow() ? Window() : std::nullopt)
            {
                return KeyCredentialManager::RequestCreateForWindowAsync(*window, name, KeyCredentialCreationOption::ReplaceExisting);
            }
            return KeyCredentialManager::RequestCreateAsync(name, KeyCredentialCreationOption::ReplaceExisting);
        }

        IAsyncOperation<KeyCredentialOperationResult> Sign(KeyCredential const& key, IBuffer const& challenge)
        {
            BringPromptForward(Fetched::FromBehindTheApp);
            if (auto window = TakesWindow() ? Window() : std::nullopt)
            {
                return key.RequestSignForWindowAsync(*window, challenge);
            }
            return key.RequestSignAsync(challenge);
        }

        // Maps a KeyCredentialStatus result to HelloAnswer.
        void Take(KeyCredentialStatus status, HelloAnswer& answer)
        {
            switch (status)
            {
            case KeyCredentialStatus::Success:
                answer.answer = NW_DEVICE_ANSWER_PROVED;
                break;
            case KeyCredentialStatus::UserCanceled:
            case KeyCredentialStatus::UserPrefersPassword:
                answer.answer = NW_DEVICE_ANSWER_DECLINED;
                break;
            case KeyCredentialStatus::NotFound:
                answer.answer = NW_DEVICE_ANSWER_FAILED;
                answer.problem = Word(L"HelloKeyGone");
                break;
            case KeyCredentialStatus::SecurityDeviceLocked:
                answer.answer = NW_DEVICE_ANSWER_FAILED;
                answer.problem = Word(L"HelloLockedOut");
                break;
            default:
                answer.answer = NW_DEVICE_ANSWER_FAILED;
                answer.problem = Word(L"HelloFailed");
                break;
            }
        }

        // Verifies the created credential is an RSA key so signatures are deterministic
        // and can reliably reproduce the wrapping secret on future unlocks.
        bool SignsTheSame(KeyCredential const& key)
        {
            // DER-encoded rsaEncryption OID (1.2.840.113549.1.1.1).
            constexpr uint8_t rsa[]{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
            auto blob = key.RetrievePublicKey();
            auto begin = blob.data();
            auto end = begin + blob.Length();
            return std::search(begin, end, std::begin(rsa), std::end(rsa)) != end;
        }

        void Wipe(std::vector<uint8_t>& bytes)
        {
            SecureZeroMemory(bytes.data(), bytes.size());
            bytes.clear();
        }

#ifdef NW_STAND_INS
        // Test-only mock for Windows Hello (compiled only when NwStandIns is enabled).
        //
        // Automated UI tests cannot interact with the system Windows Hello PIN dialog.
        // When NW_TEST_HELLO points to a directory, Hello requests are driven by files in
        // that directory instead: `answer.txt` sets the response (default `proved`),
        // `setup.txt` containing `no` reports Hello as unavailable, and every call is
        // logged to `asked.log`. Derived secrets are computed deterministically from the
        // handle. Setting `agree.txt` to `real` lets HelloAgree() invoke the real system
        // prompt for manual testing while keeping key operations mocked.
        constexpr uint8_t StandInMark[]{ 'N', 'W', 'T', '1' };

        std::optional<std::filesystem::path> StandIn()
        {
            wchar_t folder[MAX_PATH]{};
            auto length = GetEnvironmentVariableW(L"NW_TEST_HELLO", folder, MAX_PATH);
            if (length == 0 || length >= MAX_PATH)
            {
                return std::nullopt;
            }
            return std::filesystem::path{ folder };
        }

        std::string Said(std::filesystem::path const& file)
        {
            std::ifstream in{ file };
            std::string word;
            in >> word;
            return word;
        }

        void Note(std::filesystem::path const& folder, std::string line)
        {
            std::replace(line.begin(), line.end(), '\n', ' ');
            std::ofstream out{ folder / L"asked.log", std::ios::app };
            out << line << '\n';
        }

        std::vector<uint8_t> StandInSecret(std::vector<uint8_t> const& handle)
        {
            std::vector<uint8_t> secret(32);
            for (size_t at = 0; at < secret.size(); ++at)
            {
                secret[at] = static_cast<uint8_t>(handle[at % handle.size()] ^ (0x5A + at));
            }
            return secret;
        }

        HelloAnswer StandInAnswer(std::filesystem::path const& folder)
        {
            HelloAnswer answer;
            auto word = Said(folder / L"answer.txt");
            if (Said(folder / L"setup.txt") == "no" || word == "unavailable")
            {
                answer.answer = NW_DEVICE_ANSWER_UNAVAILABLE;
            }
            else if (word == "declined")
            {
                answer.answer = NW_DEVICE_ANSWER_DECLINED;
            }
            else if (word == "failed")
            {
                answer.answer = NW_DEVICE_ANSWER_FAILED;
                answer.problem = Word(L"HelloFailed");
            }
            else
            {
                answer.answer = NW_DEVICE_ANSWER_PROVED;
            }
            return answer;
        }

        // Invokes the mock callback asynchronously on the UI thread to match real Hello.
        void Later(std::function<void()> does)
        {
            Microsoft::UI::Dispatching::DispatcherQueue::GetForCurrentThread().TryEnqueue([does = std::move(does)] { does(); });
        }
#endif

        fire_and_forget IsSetUp(std::function<void(bool)> then)
        {
            auto queue = Microsoft::UI::Dispatching::DispatcherQueue::GetForCurrentThread();
            auto isSetUp = false;
            try
            {
                isSetUp = co_await KeyCredentialManager::IsSupportedAsync();
            }
            catch (hresult_error const&)
            {
            }
            co_await wil::resume_foreground(queue);
            then(isSetUp);
        }

        fire_and_forget MakeKey(HelloAnswered then)
        {
            auto queue = Microsoft::UI::Dispatching::DispatcherQueue::GetForCurrentThread();
            HelloAnswer answer;
            try
            {
                if (!co_await KeyCredentialManager::IsSupportedAsync())
                {
                    answer.answer = NW_DEVICE_ANSWER_UNAVAILABLE;
                }
                else
                {
                    // Generate a unique key name per setup; the caller deletes any previous key.
                    auto name = L"NativeWarden " + to_hstring(GuidHelper::CreateNewGuid());
                    auto made = co_await Make(name);
                    Take(made.Status(), answer);
                    if (answer.answer == NW_DEVICE_ANSWER_PROVED)
                    {
                        auto key = made.Credential();
                        if (!SignsTheSame(key))
                        {
                            answer.answer = NW_DEVICE_ANSWER_FAILED;
                            answer.problem = Word(L"HelloKeyUnfit");
                        }
                        else
                        {
                            auto challenge = CryptographicBuffer::GenerateRandom(ChallengeLength);
                            auto signedBytes = co_await Sign(key, challenge);
                            Take(signedBytes.Status(), answer);
                            if (answer.answer == NW_DEVICE_ANSWER_PROVED)
                            {
                                auto signature = signedBytes.Result();
                                answer.secret.assign(signature.data(), signature.data() + signature.Length());
                                answer.handle = Written(name, challenge);
                            }
                        }
                        if (answer.answer != NW_DEVICE_ANSWER_PROVED)
                        {
                            // Clean up the newly created key if signing failed or was canceled.
                            co_await KeyCredentialManager::DeleteAsync(name);
                        }
                    }
                }
            }
            catch (hresult_error const& error)
            {
                Wipe(answer.secret);
                answer.answer = NW_DEVICE_ANSWER_FAILED;
                answer.problem = error.message();
            }
            co_await wil::resume_foreground(queue);
            then(answer);
            Wipe(answer.secret);
        }

        fire_and_forget UseKey(std::vector<uint8_t> handle, HelloAnswered then)
        {
            auto queue = Microsoft::UI::Dispatching::DispatcherQueue::GetForCurrentThread();
            HelloAnswer answer;
            try
            {
                auto kept = Read(handle);
                if (!kept)
                {
                    // Unrecognized or legacy handle format.
                    answer.answer = NW_DEVICE_ANSWER_FAILED;
                    answer.problem = Word(L"HelloKeyGone");
                }
                else if (!co_await KeyCredentialManager::IsSupportedAsync())
                {
                    answer.answer = NW_DEVICE_ANSWER_UNAVAILABLE;
                }
                else
                {
                    auto found = co_await KeyCredentialManager::OpenAsync(kept->name);
                    Take(found.Status(), answer);
                    if (answer.answer == NW_DEVICE_ANSWER_PROVED)
                    {
                        auto signedBytes = co_await Sign(found.Credential(), kept->challenge);
                        Take(signedBytes.Status(), answer);
                        if (answer.answer == NW_DEVICE_ANSWER_PROVED)
                        {
                            auto signature = signedBytes.Result();
                            answer.secret.assign(signature.data(), signature.data() + signature.Length());
                        }
                    }
                }
            }
            catch (hresult_error const& error)
            {
                Wipe(answer.secret);
                answer.answer = NW_DEVICE_ANSWER_FAILED;
                answer.problem = error.message();
            }
            co_await wil::resume_foreground(queue);
            then(answer);
            Wipe(answer.secret);
        }

        fire_and_forget Agree(std::wstring message, HelloAnswered then)
        {
            auto queue = Microsoft::UI::Dispatching::DispatcherQueue::GetForCurrentThread();
            HelloAnswer answer;
            try
            {
                // Use the desktop HWND interop interface for UserConsentVerifier.
                auto asker = get_activation_factory<UserConsentVerifier, ::IUserConsentVerifierInterop>();
                hstring says{ message };
                IAsyncOperation<UserConsentVerificationResult> asking{ nullptr };
                // Consent prompts are triggered by external clients (e.g., ssh), so raise
                // the dialog above the current foreground window.
                BringPromptForward(Fetched::OverEverything);
                check_hresult(asker->RequestVerificationForWindowAsync(
                    MainWindowHandle(), static_cast<HSTRING>(get_abi(says)),
                    guid_of<IAsyncOperation<UserConsentVerificationResult>>(), put_abi(asking)));
                switch (co_await asking)
                {
                case UserConsentVerificationResult::Verified:
                    answer.answer = NW_DEVICE_ANSWER_PROVED;
                    break;
                case UserConsentVerificationResult::Canceled:
                    answer.answer = NW_DEVICE_ANSWER_DECLINED;
                    break;
                case UserConsentVerificationResult::DeviceNotPresent:
                case UserConsentVerificationResult::NotConfiguredForUser:
                case UserConsentVerificationResult::DisabledByPolicy:
                    answer.answer = NW_DEVICE_ANSWER_UNAVAILABLE;
                    break;
                default:
                    answer.answer = NW_DEVICE_ANSWER_FAILED;
                    break;
                }
            }
            catch (hresult_error const& error)
            {
                answer.answer = NW_DEVICE_ANSWER_FAILED;
                answer.problem = error.message();
            }
            co_await wil::resume_foreground(queue);
            then(answer);
        }

        fire_and_forget ForgetKey(std::vector<uint8_t> handle)
        {
            try
            {
                if (auto kept = Read(handle))
                {
                    co_await KeyCredentialManager::DeleteAsync(kept->name);
                }
            }
            catch (hresult_error const&)
            {
                // Ignore errors if the key was already deleted.
            }
        }
    }

    void HelloIsSetUp(std::function<void(bool)> then)
    {
#ifdef NW_STAND_INS
        if (auto folder = StandIn())
        {
            auto isSetUp = Said(*folder / L"setup.txt") != "no";
            Later([then = std::move(then), isSetUp] { then(isSetUp); });
            return;
        }
#endif
        IsSetUp(std::move(then));
    }

    void HelloMakeKey(HelloAnswered then)
    {
#ifdef NW_STAND_INS
        if (auto folder = StandIn())
        {
            Note(*folder, "make");
            auto answer = StandInAnswer(*folder);
            if (answer.answer == NW_DEVICE_ANSWER_PROVED)
            {
                answer.handle.assign(std::begin(StandInMark), std::end(StandInMark));
                auto made = GuidHelper::CreateNewGuid();
                auto bytes = reinterpret_cast<uint8_t const*>(&made);
                answer.handle.insert(answer.handle.end(), bytes, bytes + sizeof(made));
                answer.secret = StandInSecret(answer.handle);
            }
            Later([then = std::move(then), answer] { then(answer); });
            return;
        }
#endif
        MakeKey(std::move(then));
    }

    void HelloUseKey(std::vector<uint8_t> handle, HelloAnswered then)
    {
#ifdef NW_STAND_INS
        if (auto folder = StandIn())
        {
            Note(*folder, "use");
            auto answer = StandInAnswer(*folder);
            if (answer.answer == NW_DEVICE_ANSWER_PROVED)
            {
                answer.secret = StandInSecret(handle);
            }
            Later([then = std::move(then), answer] { then(answer); });
            return;
        }
#endif
        UseKey(std::move(handle), std::move(then));
    }

    void HelloAgree(std::wstring message, HelloAnswered then)
    {
#ifdef NW_STAND_INS
        if (auto folder = StandIn(); folder && Said(*folder / L"agree.txt") != "real")
        {
            Note(*folder, "agree " + to_string(message));
            auto answer = StandInAnswer(*folder);
            Later([then = std::move(then), answer] { then(answer); });
            return;
        }
#endif
        Agree(std::move(message), std::move(then));
    }

    void HelloForgetKey(std::vector<uint8_t> handle)
    {
#ifdef NW_STAND_INS
        if (auto folder = StandIn())
        {
            Note(*folder, "forget");
            return;
        }
#endif
        ForgetKey(std::move(handle));
    }
}
