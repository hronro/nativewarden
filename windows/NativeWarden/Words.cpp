#include "pch.h"
#include "Words.h"

#include <winrt/Microsoft.Windows.ApplicationModel.Resources.h>

namespace nw
{
    winrt::hstring Word(std::wstring_view name)
    {
        static winrt::Microsoft::Windows::ApplicationModel::Resources::ResourceLoader words;
        return words.GetString(name);
    }

    winrt::hstring Word(std::wstring_view name, std::wstring_view inserted)
    {
        std::wstring text{ Word(name) };
        if (auto at = text.find(L"{0}"); at != std::wstring::npos)
        {
            text.replace(at, 3, inserted);
        }
        return winrt::hstring{ text };
    }

    winrt::hstring Summary(NwProblem problem)
    {
        switch (problem)
        {
        case NW_PROBLEM_NONE: return {};
        case NW_PROBLEM_NOT_LOGGED_IN: return Word(L"ProblemNotLoggedIn");
        case NW_PROBLEM_LOCKED: return Word(L"ProblemLocked");
        case NW_PROBLEM_INVALID_CREDENTIALS: return Word(L"ProblemInvalidCredentials");
        case NW_PROBLEM_WRONG_PASSWORD: return Word(L"ProblemWrongPassword");
        case NW_PROBLEM_TWO_FACTOR_REQUIRED: return Word(L"ProblemTwoFactorRequired");
        case NW_PROBLEM_DEVICE_VERIFICATION_REQUIRED: return Word(L"ProblemDeviceVerificationRequired");
        case NW_PROBLEM_SESSION_EXPIRED: return Word(L"ProblemSessionExpired");
        case NW_PROBLEM_NOT_FOUND: return Word(L"ProblemNotFound");
        case NW_PROBLEM_AMBIGUOUS: return Word(L"ProblemAmbiguous");
        case NW_PROBLEM_NO_SUCH_FIELD: return Word(L"ProblemNoSuchField");
        case NW_PROBLEM_NETWORK: return Word(L"ProblemNetwork");
        case NW_PROBLEM_SERVER: return Word(L"ProblemServer");
        case NW_PROBLEM_UNSUPPORTED: return Word(L"ProblemUnsupported");
        case NW_PROBLEM_INVALID_INPUT: return Word(L"ProblemInvalidInput");
        case NW_PROBLEM_INVALID_CODE: return Word(L"ProblemInvalidCode");
        case NW_PROBLEM_PASSWORD_REQUIRED: return Word(L"ProblemPasswordRequired");
        case NW_PROBLEM_INTERNAL: break;
        }
        return Word(L"ProblemInternal");
    }

    winrt::hstring Name(NwTwoFactorProvider provider)
    {
        switch (provider)
        {
        case NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR: return Word(L"MethodAuthenticator");
        case NW_TWO_FACTOR_PROVIDER_EMAIL: return Word(L"MethodEmail");
        case NW_TWO_FACTOR_PROVIDER_DUO:
        case NW_TWO_FACTOR_PROVIDER_ORGANIZATION_DUO: return Word(L"MethodDuo");
        case NW_TWO_FACTOR_PROVIDER_YUBIKEY: return Word(L"MethodYubiKey");
        case NW_TWO_FACTOR_PROVIDER_WEB_AUTHN: return Word(L"MethodWebAuthn");
        case NW_TWO_FACTOR_PROVIDER_OTHER: break;
        }
        return Word(L"MethodOther");
    }

    winrt::hstring Instructions(NwTwoFactorProvider provider)
    {
        switch (provider)
        {
        case NW_TWO_FACTOR_PROVIDER_AUTHENTICATOR: return Word(L"InstructionsAuthenticator");
        case NW_TWO_FACTOR_PROVIDER_EMAIL: return Word(L"InstructionsEmail");
        case NW_TWO_FACTOR_PROVIDER_YUBIKEY: return Word(L"InstructionsYubiKey");
        default: break;
        }
        return Word(L"InstructionsUnsupported");
    }
}
