#include "pch.h"
#include "Words.h"

#include <shlwapi.h>
#pragma comment(lib, "shlwapi.lib")

#include <winrt/Microsoft.Windows.ApplicationModel.Resources.h>
#include <winrt/Windows.Globalization.DateTimeFormatting.h>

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

    winrt::hstring Name(NwItemKind kind)
    {
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return Word(L"KindLogin");
        case NW_ITEM_KIND_SECURE_NOTE: return Word(L"KindSecureNote");
        case NW_ITEM_KIND_CARD: return Word(L"KindCard");
        case NW_ITEM_KIND_IDENTITY: return Word(L"KindIdentity");
        case NW_ITEM_KIND_SSH_KEY: return Word(L"KindSshKey");
        case NW_ITEM_KIND_TEXT_SEND: return Word(L"KindTextSend");
        case NW_ITEM_KIND_FILE_SEND: return Word(L"KindFileSend");
        case NW_ITEM_KIND_OTHER_SEND: return Word(L"KindSend");
        case NW_ITEM_KIND_OTHER: break;
        }
        return Word(L"KindOther");
    }

    winrt::hstring Plural(NwItemKind kind)
    {
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return Word(L"KindLogins");
        case NW_ITEM_KIND_SECURE_NOTE: return Word(L"KindSecureNotes");
        case NW_ITEM_KIND_CARD: return Word(L"KindCards");
        case NW_ITEM_KIND_IDENTITY: return Word(L"KindIdentities");
        case NW_ITEM_KIND_SSH_KEY: return Word(L"KindSshKeys");
        case NW_ITEM_KIND_TEXT_SEND:
        case NW_ITEM_KIND_FILE_SEND:
        case NW_ITEM_KIND_OTHER_SEND: return Word(L"PlaceSends");
        case NW_ITEM_KIND_OTHER: break;
        }
        return Word(L"KindOthers");
    }

    // The glyphs are those of Segoe Fluent Icons, which is the font the system draws its
    // own icons with.
    winrt::hstring Glyph(NwItemKind kind)
    {
        switch (kind)
        {
        case NW_ITEM_KIND_LOGIN: return L"\uE8D7";
        case NW_ITEM_KIND_SECURE_NOTE: return L"\uE70B";
        case NW_ITEM_KIND_CARD: return L"\uE8C7";
        case NW_ITEM_KIND_IDENTITY: return L"\uE77B";
        case NW_ITEM_KIND_SSH_KEY: return L"\uE756";
        case NW_ITEM_KIND_TEXT_SEND:
        case NW_ITEM_KIND_FILE_SEND:
        case NW_ITEM_KIND_OTHER_SEND: return L"\uE724";
        case NW_ITEM_KIND_OTHER: break;
        }
        return L"\uE7C3";
    }

    winrt::hstring Name(NwScope scope, NwItemKind kind)
    {
        switch (scope)
        {
        case NW_SCOPE_ALL: return Word(L"PlaceAll");
        case NW_SCOPE_FAVORITES: return Word(L"PlaceFavorites");
        case NW_SCOPE_TRASH: return Word(L"PlaceTrash");
        case NW_SCOPE_KIND: return Plural(kind);
        case NW_SCOPE_NO_FOLDER: return Word(L"PlaceNoFolder");
        case NW_SCOPE_SENDS: return Word(L"PlaceSends");
        case NW_SCOPE_FOLDER:
        case NW_SCOPE_COLLECTION: break;
        }
        return {};
    }

    winrt::hstring Glyph(NwScope scope, NwItemKind kind)
    {
        switch (scope)
        {
        case NW_SCOPE_ALL: return L"\uE8A9";
        case NW_SCOPE_FAVORITES: return L"\uE734";
        case NW_SCOPE_TRASH: return L"\uE74D";
        case NW_SCOPE_KIND: return Glyph(kind);
        case NW_SCOPE_FOLDER:
        case NW_SCOPE_NO_FOLDER: return L"\uE8B7";
        case NW_SCOPE_COLLECTION: return L"\uE8F1";
        case NW_SCOPE_SENDS: return L"\uE724";
        }
        return L"\uE8B7";
    }

    winrt::hstring EmptyWord(NwScope scope, NwItemKind kind)
    {
        switch (scope)
        {
        case NW_SCOPE_ALL: return Word(L"EmptyAll");
        case NW_SCOPE_FAVORITES: return Word(L"EmptyFavorites");
        case NW_SCOPE_TRASH: return Word(L"EmptyTrash");
        case NW_SCOPE_KIND: return Word(L"EmptyKind", Plural(kind));
        case NW_SCOPE_SENDS: return Word(L"EmptySends");
        case NW_SCOPE_FOLDER:
        case NW_SCOPE_NO_FOLDER:
        case NW_SCOPE_COLLECTION: break;
        }
        return Word(L"EmptyHere");
    }

    winrt::hstring Heading(NwPlaceSection section)
    {
        switch (section)
        {
        case NW_PLACE_SECTION_KINDS: return Word(L"SectionKinds");
        case NW_PLACE_SECTION_FOLDERS: return Word(L"SectionFolders");
        case NW_PLACE_SECTION_COLLECTIONS: return Word(L"SectionCollections");
        case NW_PLACE_SECTION_EVERYTHING:
        case NW_PLACE_SECTION_APART: break;
        }
        return {};
    }

    winrt::hstring Label(NwFieldRole role)
    {
        switch (role)
        {
        case NW_FIELD_ROLE_USERNAME: return Word(L"FieldUsername");
        case NW_FIELD_ROLE_PASSWORD: return Word(L"FieldPassword");
        case NW_FIELD_ROLE_TOTP: return Word(L"FieldTotp");
        case NW_FIELD_ROLE_URI: return Word(L"FieldUri");
        case NW_FIELD_ROLE_NOTES: return Word(L"FieldNotes");
        case NW_FIELD_ROLE_CARDHOLDER_NAME: return Word(L"FieldCardholderName");
        case NW_FIELD_ROLE_CARD_BRAND: return Word(L"FieldCardBrand");
        case NW_FIELD_ROLE_CARD_NUMBER: return Word(L"FieldCardNumber");
        case NW_FIELD_ROLE_CARD_EXPIRY_MONTH: return Word(L"FieldCardExpiryMonth");
        case NW_FIELD_ROLE_CARD_EXPIRY_YEAR: return Word(L"FieldCardExpiryYear");
        case NW_FIELD_ROLE_CARD_SECURITY_CODE: return Word(L"FieldCardSecurityCode");
        case NW_FIELD_ROLE_IDENTITY_TITLE: return Word(L"FieldIdentityTitle");
        case NW_FIELD_ROLE_IDENTITY_FIRST_NAME: return Word(L"FieldIdentityFirstName");
        case NW_FIELD_ROLE_IDENTITY_MIDDLE_NAME: return Word(L"FieldIdentityMiddleName");
        case NW_FIELD_ROLE_IDENTITY_LAST_NAME: return Word(L"FieldIdentityLastName");
        case NW_FIELD_ROLE_IDENTITY_USERNAME: return Word(L"FieldUsername");
        case NW_FIELD_ROLE_IDENTITY_COMPANY: return Word(L"FieldIdentityCompany");
        case NW_FIELD_ROLE_IDENTITY_SSN: return Word(L"FieldIdentitySsn");
        case NW_FIELD_ROLE_IDENTITY_PASSPORT_NUMBER: return Word(L"FieldIdentityPassportNumber");
        case NW_FIELD_ROLE_IDENTITY_LICENSE_NUMBER: return Word(L"FieldIdentityLicenseNumber");
        case NW_FIELD_ROLE_IDENTITY_EMAIL: return Word(L"FieldIdentityEmail");
        case NW_FIELD_ROLE_IDENTITY_PHONE: return Word(L"FieldIdentityPhone");
        case NW_FIELD_ROLE_IDENTITY_ADDRESS1: return Word(L"FieldIdentityAddress1");
        case NW_FIELD_ROLE_IDENTITY_ADDRESS2: return Word(L"FieldIdentityAddress2");
        case NW_FIELD_ROLE_IDENTITY_ADDRESS3: return Word(L"FieldIdentityAddress3");
        case NW_FIELD_ROLE_IDENTITY_CITY: return Word(L"FieldIdentityCity");
        case NW_FIELD_ROLE_IDENTITY_STATE: return Word(L"FieldIdentityState");
        case NW_FIELD_ROLE_IDENTITY_POSTAL_CODE: return Word(L"FieldIdentityPostalCode");
        case NW_FIELD_ROLE_IDENTITY_COUNTRY: return Word(L"FieldIdentityCountry");
        case NW_FIELD_ROLE_SSH_PUBLIC_KEY: return Word(L"FieldSshPublicKey");
        case NW_FIELD_ROLE_SSH_FINGERPRINT: return Word(L"FieldSshFingerprint");
        case NW_FIELD_ROLE_SSH_PRIVATE_KEY: return Word(L"FieldSshPrivateKey");
        case NW_FIELD_ROLE_SEND_TEXT: return Word(L"FieldSendText");
        case NW_FIELD_ROLE_SEND_FILE: return Word(L"FieldSendFile");
        case NW_FIELD_ROLE_SEND_LINK: return Word(L"FieldSendLink");
        case NW_FIELD_ROLE_SEND_DELETION: return Word(L"FieldSendDeletion");
        case NW_FIELD_ROLE_SEND_EXPIRATION: return Word(L"FieldSendExpiration");
        case NW_FIELD_ROLE_SEND_ACCESS_COUNT: return Word(L"FieldSendAccessCount");
        case NW_FIELD_ROLE_SEND_MAX_ACCESS_COUNT: return Word(L"FieldSendMaxAccessCount");
        case NW_FIELD_ROLE_SEND_PASSWORD: return Word(L"FieldPassword");
        case NW_FIELD_ROLE_SEND_HIDE_EMAIL: return Word(L"FieldSendHideEmail");
        case NW_FIELD_ROLE_SEND_DISABLED: return Word(L"FieldSendDisabled");
        case NW_FIELD_ROLE_CUSTOM:
        case NW_FIELD_ROLE_CUSTOM_BOOLEAN:
        case NW_FIELD_ROLE_CUSTOM_LINKED: break;
        }
        return Word(L"FieldCustom");
    }

    winrt::hstring Title(NwFieldGroup group)
    {
        switch (group)
        {
        case NW_FIELD_GROUP_WEBSITES: return Word(L"GroupWebsites");
        case NW_FIELD_GROUP_IDENTIFICATION: return Word(L"GroupIdentification");
        case NW_FIELD_GROUP_CONTACT: return Word(L"GroupContact");
        case NW_FIELD_GROUP_ADDRESS: return Word(L"GroupAddress");
        case NW_FIELD_GROUP_CUSTOM: return Word(L"GroupCustom");
        case NW_FIELD_GROUP_NOTES: return Word(L"GroupNotes");
        case NW_FIELD_GROUP_SHARING: return Word(L"GroupSharing");
        case NW_FIELD_GROUP_MAIN: break;
        }
        return {};
    }

    winrt::hstring Shown(std::wstring_view value, NwValueKind kind)
    {
        switch (kind)
        {
        case NW_VALUE_KIND_YES_OR_NO:
            return Word(value == L"true" ? L"ValueYes" : L"ValueNo");
        case NW_VALUE_KIND_STANDS_FOR:
        {
            // It stands for one of the item's own fields, and says which.
            uint32_t number = 0;
            for (auto digit : value)
            {
                if (digit < L'0' || digit > L'9')
                {
                    return Word(L"ValueStandsForAnother");
                }
                number = number * 10 + static_cast<uint32_t>(digit - L'0');
            }
            auto role = nw_linked_field_role(number);
            return role == NW_FIELD_ROLE_CUSTOM ? Word(L"ValueStandsForAnother") : Word(L"ValueStandsFor", Label(role));
        }
        case NW_VALUE_KIND_MOMENT:
        {
            // Seconds since 1970, as the system writes a day and a time of day here.
            wchar_t* end = nullptr;
            std::wstring text{ value };
            auto seconds = std::wcstoll(text.c_str(), &end, 10);
            if (end == text.c_str())
            {
                return winrt::hstring{ value };
            }
            return Moment(seconds);
        }
        case NW_VALUE_KIND_TEXT:
        case NW_VALUE_KIND_COUNT:
        case NW_VALUE_KIND_MONTH: break;
        }
        return winrt::hstring{ value };
    }

    winrt::hstring Name(NwActivity activity)
    {
        switch (activity)
        {
        case NW_ACTIVITY_LOGGING_IN: return Word(L"ActivityLoggingIn");
        case NW_ACTIVITY_UNLOCKING: return Word(L"ActivityUnlocking");
        case NW_ACTIVITY_SYNCING: return Word(L"ActivitySyncing");
        case NW_ACTIVITY_SAVING: return Word(L"ActivitySaving");
        case NW_ACTIVITY_DOWNLOADING: return Word(L"ActivityDownloading");
        case NW_ACTIVITY_VERIFYING: return Word(L"ActivityVerifying");
        case NW_ACTIVITY_IDLE: break;
        }
        return {};
    }

    winrt::hstring Moment(int64_t seconds)
    {
        auto moment = winrt::clock::from_time_t(static_cast<time_t>(seconds));
        winrt::Windows::Globalization::DateTimeFormatting::DateTimeFormatter format{ L"shortdate shorttime" };
        return format.Format(moment);
    }

    winrt::hstring Size(int64_t bytes)
    {
        wchar_t written[32]{};
        return StrFormatByteSizeW(bytes, written, ARRAYSIZE(written)) ? winrt::hstring{ written } : winrt::hstring{};
    }

    Question Asked(NwConfirm what, std::wstring_view subject)
    {
        switch (what)
        {
        case NW_CONFIRM_LOG_OUT:
            // An address can be long, and the body is where there is room for one.
            return { Word(L"LogOutTitle"), subject.empty() ? Word(L"LogOutBody") : Word(L"LogOutBodyFor", subject),
                     Word(L"LogOutConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_DELETE_ITEM:
            return { Word(L"DeleteItemTitle"), Word(L"DeleteItemBody", subject), Word(L"DeleteConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_DELETE_SEND:
            return { Word(L"DeleteSendTitle"), Word(L"DeleteSendBody", subject), Word(L"DeleteConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_REMOVE_ATTACHMENT:
            return { Word(L"RemoveFileTitle"), Word(L"RemoveFileBody", subject), Word(L"RemoveFileConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_DELETE_FOLDER:
            return { Word(L"DeleteFolderTitle"), Word(L"DeleteFolderBody", subject), Word(L"DeleteConfirm"), Word(L"Cancel") };
        case NW_CONFIRM_DISCARD_EDITS:
            return { Word(L"DiscardTitle"), Word(L"DiscardBody"), Word(L"DiscardConfirm"), Word(L"DiscardKeep") };
        case NW_CONFIRM_NONE:
            break;
        }
        return {};
    }
}
