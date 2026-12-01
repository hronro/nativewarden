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
        // What the core is given to keep begins with this, and goes on with the bytes the
        // key signs and then the key's name.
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

        // The app's window, as the calls that put Hello's prompt over a window take it:
        // by the system's own number for it, which the system is asked for. The call that
        // gives it is looked up as the app runs, since a Windows that is older than the
        // call must still be able to start the app. Nothing where there is no such call.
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

        // Whether this Windows has the calls that put the prompt over a given window, as
        // it does from Windows 11 24H2. On an older one the prompt comes up by itself.
        bool TakesWindow()
        {
            static const bool takes = Metadata::ApiInformation::IsMethodPresent(
                L"Windows.Security.Credentials.KeyCredentialManager", L"RequestCreateForWindowAsync")
                && Metadata::ApiInformation::IsMethodPresent(
                    L"Windows.Security.Credentials.KeyCredential", L"RequestSignForWindowAsync");
            return takes;
        }

        // Sees to it that the system's prompt is in front, where whoever it is for sees it.
        //
        // The prompt is another program's window, and Windows does not let another
        // program's window come to the front by itself just because this one asked for
        // it: it is put behind, where nobody sees it, and its button on the taskbar
        // flashes. That is so even where the prompt is given a window to belong to. So
        // the prompt is let come forward before it is asked for, and for a few seconds
        // after that it is looked for, and brought forward if it has not come.
        //
        // How far it is fetched depends on where whoever it is for is. A prompt that was
        // asked for at the app, with a button or a switch, is fetched from behind the
        // app's window and from nowhere else: if its user has gone to another program
        // meanwhile, the prompt is not sent after them. A prompt that answers a program
        // somewhere else, as `ssh` in a terminal, is put in front of whatever is in front:
        // whoever it is for is there, and not here.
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
            // Looked for six seconds, and once it is there a few times more: it is made
            // before it is shown.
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

        // What an answer of Hello's about a key comes to, and what there is to say where
        // it is a failure.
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

        // Whether a key is of the kind whose signature of the same bytes is the same
        // every time, which is what makes the signature a secret that can be made again.
        // Hello's keys are; this is here so that if one ever is not, it is noticed when it
        // is made and not when the vault will not open.
        bool SignsTheSame(KeyCredential const& key)
        {
            // The name of the RSA algorithm, as a public key carries it.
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
        // A stand-in for Windows Hello, in a build made for the tests and in no other.
        //
        // The tests drive the app from outside and cannot type the PIN of whoever is
        // signed in. In a build made with NwStandIns, and only where NW_TEST_HELLO names
        // a folder, what is asked of Hello is answered from that folder instead: the
        // answer is the word in `answer.txt` (`proved` if there is none), Hello counts as
        // not set up while `setup.txt` says `no`, and each asking is written to
        // `asked.log`. The secret is made from what the core is given to keep, so that it
        // is the same again each time, as the real one is. Agreeing needs no key, so it
        // can be left to Windows' own Hello while the keys are stood in for: `agree.txt`
        // then says `real`, for trying its prompt by hand.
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

        // Answers later, as Hello does, and on the same thread.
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
                    // A key of its own each time this is set up, under a name nothing
                    // else has: the one before it is forgotten by whoever set this up.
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
                            // Nothing is left of a key that nothing will be kept under.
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
                    // What was kept is not something this made: a key of another time.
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
                // Asked over the app's window, which is the form of this call a program
                // with windows of its own uses.
                auto asker = get_activation_factory<UserConsentVerifier, ::IUserConsentVerifierInterop>();
                hstring says{ message };
                IAsyncOperation<UserConsentVerificationResult> asking{ nullptr };
                // What is agreed to here is asked by a program somewhere else, and the
                // prompt says what it is: it goes where whoever is asked is.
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
                // A key that is not there to remove is as gone as one that was removed.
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
