#pragma once

#include "nativewarden.h"

// Localized UI strings and display helpers. The core reports state via enums and
// numbers; this module maps them to localized strings from Strings\<language>\Resources.resw.
namespace nw
{
    // Looks up an application or system XAML Style resource by key.
    winrt::Microsoft::UI::Xaml::Style Styled(wchar_t const* name);
    // Loads a localized string resource by key.
    winrt::hstring Word(std::wstring_view name);
    // Loads a localized string resource and replaces `{0}` with `inserted`.
    winrt::hstring Word(std::wstring_view name, std::wstring_view inserted);
    // Loads a localized string resource and replaces `{0}`, `{1}`, etc. in order.
    winrt::hstring Word(std::wstring_view name, std::initializer_list<std::wstring_view> inserted);

    // Returns a user-facing error sentence for a core problem code.
    winrt::hstring Summary(NwProblem problem);
    // Returns what to say beneath the summary: what to do about the problem, where that takes
    // saying, and the detail the core gives.
    winrt::hstring Explanation(NwProblem problem, std::wstring_view detail);
    // Returns the display name and setup/entry instructions for a two-step login method.
    winrt::hstring Name(NwTwoFactorProvider provider);
    winrt::hstring Instructions(NwTwoFactorProvider provider);

    // Returns the singular name, plural name, and Segoe Fluent Icons glyph for an item kind.
    winrt::hstring Name(NwItemKind kind);
    winrt::hstring Plural(NwItemKind kind);
    winrt::hstring Glyph(NwItemKind kind);
    // Returns the background tile brush for an item kind when no website icon is available,
    // distinguishing kinds visually down the list. The foreground glyph is white.
    winrt::Microsoft::UI::Xaml::Media::Brush Tile(NwItemKind kind);
    // Returns the fallback display name, glyph, and empty-state message for a vault scope.
    winrt::hstring Name(NwScope scope, NwItemKind kind);
    winrt::hstring Glyph(NwScope scope, NwItemKind kind);
    winrt::hstring EmptyWord(NwScope scope, NwItemKind kind);
    // Returns the sidebar section heading, or an empty string for sections without one.
    winrt::hstring Heading(NwPlaceSection section);
    // Returns the default display label for a field role, and the heading for a field group
    // (empty for groups that render without a heading).
    winrt::hstring Label(NwFieldRole role);
    winrt::hstring Title(NwFieldGroup group);
    // Formats a field value for display when its value kind requires formatting (booleans,
    // linked fields, timestamps).
    winrt::hstring Shown(std::wstring_view value, NwValueKind kind);
    // Returns the status label for a background activity.
    winrt::hstring Name(NwActivity activity);
    // Formats a Unix timestamp (seconds) using the user's locale short date and time,
    // and formats a byte count using Windows size formatting.
    winrt::hstring Moment(int64_t seconds);
    winrt::hstring Size(int64_t bytes);
    // Localized text for a confirmation dialog (title, body, confirm button, cancel button).
    // `subject` is the display name of the affected item, folder, or account.
    struct Question
    {
        winrt::hstring title;
        winrt::hstring body;
        winrt::hstring yes;
        winrt::hstring no;
    };
    Question Asked(NwConfirm what, std::wstring_view subject);

    // Editor display helpers: dialog/page title, field labels in edit mode, dropdown option
    // labels, empty-selection labels, "Add ..." button labels, and URI match rule names.
    winrt::hstring EditorTitle(NwItemKind kind, bool isNew);
    winrt::hstring EditingLabel(NwFieldRole role);
    winrt::hstring ChoiceLabel(NwFieldRole role, std::wstring_view choice);
    winrt::hstring NoChoiceLabel(NwFieldRole role);
    winrt::hstring AddLabel(NwFieldRole role);
    winrt::hstring Name(NwUriMatch matching);
    // Builds user-facing text describing a pending SSH signing request: the sentence naming
    // the requesting app and purpose, and the banner shown while waiting for vault unlock.
    winrt::hstring SshPurpose(NwSnapshot const* snapshot);
    winrt::hstring SshWaiting(NwSnapshot const* snapshot);
    // Returns the display title for a setting.
    winrt::hstring Title(NwSetting setting);
    // Returns the secondary description line and Segoe Fluent Icons glyph for a setting row,
    // or an empty string for settings that don't use one (such as self-explanatory options
    // and password generator checkboxes).
    winrt::hstring Description(NwSetting setting);
    winrt::hstring Glyph(NwSetting setting);
    winrt::hstring Value(NwSetting setting, uint64_t value);
    // Renders a password or secret into `block` with syntax-highlighted runs for digits and
    // symbols so lookalike characters (0/O, 1/l) are easy to distinguish. Letters keep the
    // default foreground color, and the block's plain text remains the exact secret.
    void ShowSecret(winrt::Microsoft::UI::Xaml::Controls::TextBlock const& block, std::wstring_view secret);

    // Stable internal identifiers used in AutomationIds so UI tests and assistive scripts
    // can locate generated controls regardless of localization.
    std::wstring_view Tag(NwItemKind kind);
    std::wstring_view Tag(NwFieldRole role);
}
