#include "pch.h"
#include "VaultPage.xaml.h"
#if __has_include("VaultPage.g.cpp")
#include "VaultPage.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Windows.System.h>

#include "Clipboard.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace winrt::NativeWarden::implementation
{
    namespace
    {
        // How a value that is kept back is drawn, and a code that is.
        constexpr wchar_t Concealed[] = L"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
        constexpr wchar_t ConcealedCode[] = L"\u2022\u2022\u2022 \u2022\u2022\u2022";
        // The pictures on the button that copies: what it does, and that it has done it.
        constexpr wchar_t CopyGlyph[] = L"\uE8C8";
        constexpr wchar_t CopiedGlyph[] = L"\uE73E";

        // A button that is a picture, with what it does said for whoever cannot see it.
        Button PictureButton(std::wstring_view glyph, hstring const& does, hstring const& id, Style const& style)
        {
            FontIcon icon;
            icon.Glyph(glyph);
            icon.FontSize(16);
            Button button;
            button.Content(icon);
            button.Style(style);
            ToolTipService::SetToolTip(button, box_value(does));
            AutomationProperties::SetName(button, does);
            AutomationProperties::SetAutomationId(button, id);
            return button;
        }
    }

    VaultPage::~VaultPage()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void VaultPage::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_rows = single_threaded_observable_vector<Windows::Foundation::IInspectable>();
        Items().ItemsSource(m_rows);
        // Counts down the time a code is good for, while one is showing.
        m_clock = DispatcherTimer{};
        m_clock.Interval(std::chrono::seconds{ 1 });
        m_tick = m_clock.Tick([this](auto&&, auto&&) { OnSecond(); });
        m_confirming = DispatcherTimer{};
        m_confirming.Interval(std::chrono::milliseconds{ 1500 });
        m_confirmed = m_confirming.Tick([this](auto&&, auto&&) { EndConfirmation(); });
        // Puts the question for the master password again, when the screen was not free.
        m_askAgain = DispatcherQueue().CreateTimer();
        m_askAgain.Interval(std::chrono::milliseconds{ 200 });
        m_askAgain.IsRepeating(false);
        m_askAgain.Tick([weak = get_weak()](auto&&, auto&&)
        {
            if (auto self = weak.get(); self && self->m_core)
            {
                self->FollowPasswordAsk(self->m_core->Take());
            }
        });
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void VaultPage::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_clock)
        {
            m_clock.Stop();
            m_clock.Tick(m_tick);
        }
        if (m_confirming)
        {
            m_confirming.Stop();
            m_confirming.Tick(m_confirmed);
            m_copied = nullptr;
        }
        if (m_askAgain)
        {
            m_askAgain.Stop();
        }
        if (m_question)
        {
            std::exchange(m_question, nullptr).Hide();
        }
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
    }

    // What the user chooses

    void VaultPage::OnPlaceChosen(NavigationView const&, NavigationViewSelectionChangedEventArgs const& args)
    {
        if (m_isApplying || !m_core)
        {
            return;
        }
        if (auto place = args.SelectedItem().try_as<NavigationViewItem>())
        {
            m_core->ChoosePlace(unbox_value<uint32_t>(place.Tag()));
        }
    }

    void VaultPage::OnItemChosen(Windows::Foundation::IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (m_isApplying || !m_core)
        {
            return;
        }
        if (auto row = Items().SelectedItem().try_as<NativeWarden::ItemRow>())
        {
            m_core->Select(row.Id());
        }
    }

    // What the core says

    void VaultPage::Update()
    {
        auto snapshot = m_core->Take();
        if (snapshot.Screen() != NW_SCREEN_UNLOCKED)
        {
            // The vault is locked now, or gone, and the window is about to show another screen.
            return;
        }
        auto raw = snapshot.get();

        m_isApplying = true;
        if (!m_hasShown || m_placesRevision != nw_snapshot_places_revision(raw))
        {
            m_placesRevision = nw_snapshot_places_revision(raw);
            ShowPlaces(snapshot);
        }
        // Which place is the one being shown, the core says.
        auto current = nw_snapshot_place_current(raw);
        if (current < m_places.size())
        {
            if (Places().SelectedItem() != m_places[current])
            {
                Places().SelectedItem(m_places[current]);
            }
        }
        else if (Places().SelectedItem())
        {
            Places().SelectedItem(nullptr);
        }

        auto itemsChanged = !m_hasShown || m_itemsRevision != nw_snapshot_items_revision(raw);
        auto detailChanged = !m_hasShown || m_detailRevision != nw_snapshot_detail_revision(raw);
        m_itemsRevision = nw_snapshot_items_revision(raw);
        m_detailRevision = nw_snapshot_detail_revision(raw);
        if (itemsChanged)
        {
            ShowItems(snapshot);
        }
        if (itemsChanged || detailChanged)
        {
            // The row of the item that is selected, if it is among those listed.
            auto selected = snapshot.HasDetail() ? snapshot.DetailId() : std::wstring{};
            int32_t at = -1;
            for (uint32_t index = 0; !selected.empty() && index < m_rows.Size(); ++index)
            {
                if (m_rows.GetAt(index).as<NativeWarden::ItemRow>().Id() == selected)
                {
                    at = static_cast<int32_t>(index);
                    break;
                }
            }
            if (Items().SelectedIndex() != at)
            {
                Items().SelectedIndex(at);
            }
        }
        if (detailChanged)
        {
            ShowDetail(snapshot);
        }
        m_hasShown = true;
        m_isApplying = false;

        FollowPasswordAsk(snapshot);
    }

    // The places under their headings. Which part of the list a place is in, and the order
    // they come in, are the core's to say: a heading goes where the part changes.
    void VaultPage::ShowPlaces(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto listed = Places().MenuItems();
        listed.Clear();
        m_places.clear();

        auto count = nw_snapshot_place_count(raw);
        auto section = NW_PLACE_SECTION_EVERYTHING;
        for (size_t index = 0; index < count; ++index)
        {
            auto part = nw_snapshot_place_section(raw, index);
            if (index > 0 && part != section)
            {
                auto heading = nw::Heading(part);
                if (heading.empty())
                {
                    listed.Append(NavigationViewItemSeparator{});
                }
                else
                {
                    NavigationViewItemHeader header;
                    header.Content(box_value(heading));
                    listed.Append(header);
                }
            }
            section = part;

            auto scope = nw_snapshot_place_scope(raw, index);
            auto kind = nw_snapshot_place_kind(raw, index);
            // A folder and a collection go by their own names, the rest by this app's.
            auto name = nw::Wide(nw_snapshot_place_name(raw, index));
            if (name.empty())
            {
                name = nw::Wide(nw_snapshot_place_folder(raw, index));
            }
            if (name.empty())
            {
                name = nw::Name(scope, kind);
            }

            NavigationViewItem place;
            place.Content(box_value(hstring{ name }));
            FontIcon icon;
            icon.Glyph(nw::Glyph(scope, kind));
            place.Icon(icon);
            InfoBadge items;
            items.Style(Resources().Lookup(box_value(L"PlaceCount")).as<Microsoft::UI::Xaml::Style>());
            items.Value(static_cast<int32_t>(nw_snapshot_place_items(raw, index)));
            place.InfoBadge(items);
            place.Tag(box_value(static_cast<uint32_t>(index)));
            AutomationProperties::SetAutomationId(place, L"Place" + to_hstring(static_cast<uint32_t>(index)));
            listed.Append(place);
            m_places.push_back(place);
        }
    }

    void VaultPage::ShowItems(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        m_rows.Clear();
        auto count = nw_snapshot_item_count(raw);
        for (size_t index = 0; index < count; ++index)
        {
            auto kind = nw_snapshot_item_kind(raw, index);
            // The second line is the one the core gives, or what kind of thing it is.
            auto second = nw::Wide(nw_snapshot_item_subtitle(raw, index));
            m_rows.Append(make<ItemRow>(
                hstring{ nw::Wide(nw_snapshot_item_id(raw, index)) },
                hstring{ nw::Wide(nw_snapshot_item_name(raw, index)) },
                second.empty() ? nw::Name(kind) : hstring{ second },
                nw::Glyph(kind)));
        }

        // Whether there is nothing to list, and whether that is for want of items or of
        // matches, is the core's to say.
        switch (nw_snapshot_items_empty(raw))
        {
        case NW_EMPTINESS_NOTHING_THERE:
            NothingListed().Text(nw::EmptyWord(nw_snapshot_scope(raw), nw_snapshot_scope_kind(raw)));
            NothingListed().Visibility(Visibility::Visible);
            break;
        case NW_EMPTINESS_NOTHING_FOUND:
            NothingListed().Text(nw::Word(L"NothingFound", snapshot.Search()));
            NothingListed().Visibility(Visibility::Visible);
            break;
        case NW_EMPTINESS_NO:
            NothingListed().Visibility(Visibility::Collapsed);
            break;
        }
    }

    void VaultPage::ShowDetail(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        m_clock.Stop();
        m_confirming.Stop();
        m_copied = nullptr;
        m_fields.clear();
        Detail().Children().Clear();

        auto isAnother = m_itemId != (snapshot.HasDetail() ? snapshot.DetailId() : std::wstring{});
        m_itemId = snapshot.HasDetail() ? snapshot.DetailId() : std::wstring{};
        DetailScroll().Visibility(snapshot.HasDetail() ? Visibility::Visible : Visibility::Collapsed);
        NoSelection().Visibility(snapshot.HasDetail() ? Visibility::Collapsed : Visibility::Visible);
        if (!snapshot.HasDetail())
        {
            return;
        }
        if (isAnother)
        {
            DetailScroll().ChangeView(nullptr, 0.0, nullptr, true);
        }
        auto style = [this](wchar_t const* name) { return Resources().Lookup(box_value(name)).as<Microsoft::UI::Xaml::Style>(); };

        // What it is: its picture, its name, and a line that says its kind and where it is kept.
        auto kind = nw_snapshot_detail_kind(raw);
        Grid header;
        header.ColumnSpacing(16);
        header.Margin(Thickness{ 0, 0, 0, 12 });
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        header.ColumnDefinitions().Append(narrow);
        header.ColumnDefinitions().Append(ColumnDefinition{});
        FontIcon picture;
        picture.Glyph(nw::Glyph(kind));
        picture.FontSize(32);
        picture.VerticalAlignment(VerticalAlignment::Center);
        header.Children().Append(picture);
        StackPanel titles;
        TextBlock name;
        name.Text(nw::Wide(nw_snapshot_detail_name(raw)));
        name.Style(Application::Current().Resources().Lookup(box_value(L"SubtitleTextBlockStyle")).as<Microsoft::UI::Xaml::Style>());
        name.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(name, L"DetailName");
        titles.Children().Append(name);
        std::wstring where{ nw::Name(kind) };
        for (auto part : { nw::Wide(nw_snapshot_detail_folder(raw)), nw::Wide(nw_snapshot_detail_organization(raw)) })
        {
            if (!part.empty())
            {
                where += L" \u00B7 " + part;
            }
        }
        if (nw_snapshot_detail_trashed(raw))
        {
            where += L" \u00B7 " + std::wstring{ nw::Word(L"DetailInTrash") };
        }
        TextBlock place;
        place.Text(where);
        place.Style(style(L"FieldLabel"));
        AutomationProperties::SetAutomationId(place, L"DetailPlace");
        titles.Children().Append(place);
        Grid::SetColumn(titles, 1);
        header.Children().Append(titles);
        Detail().Children().Append(header);

        // Its fields. Those that follow one another in the same group share a card, under
        // the group's heading where it has one. Which group a field is in is the core's.
        StackPanel rows{ nullptr };
        auto group = NW_FIELD_GROUP_MAIN;
        auto count = nw_snapshot_detail_field_count(raw);
        for (size_t index = 0; index < count; ++index)
        {
            auto of = nw_snapshot_detail_field_group(raw, index);
            if (!rows || of != group)
            {
                group = of;
                if (auto title = nw::Title(group); !title.empty())
                {
                    TextBlock heading;
                    heading.Text(title);
                    heading.Style(style(L"GroupHeading"));
                    Detail().Children().Append(heading);
                }
                rows = StackPanel{};
                Border card;
                card.Style(style(L"FieldCard"));
                card.Child(rows);
                Detail().Children().Append(card);
            }
            else
            {
                Border divider;
                divider.Style(style(L"FieldDivider"));
                rows.Children().Append(divider);
            }
            AddField(rows, snapshot, index);
        }
    }

    void VaultPage::AddField(StackPanel const& rows, nw::Snapshot const& snapshot, size_t index)
    {
        auto raw = snapshot.get();
        auto style = [this](wchar_t const* name) { return Resources().Lookup(box_value(name)).as<Microsoft::UI::Xaml::Style>(); };
        auto named = [index](wchar_t const* part) { return hstring{ L"Field" + std::to_wstring(index) + L"." + part }; };

        FieldRow row;
        row.index = index;
        row.role = nw_snapshot_detail_field_role(raw, index);
        row.kind = nw_snapshot_detail_field_kind(raw, index);
        row.isConcealed = nw_snapshot_detail_field_concealed(raw, index);
        row.plain = nw::Wide(nw_snapshot_detail_field_value(raw, index));

        Grid line;
        line.Padding(Thickness{ 16, 10, 8, 10 });
        line.ColumnSpacing(8);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        // What the field is called: the name the user gave it, or this app's word for it.
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock label;
        auto own = nw::Wide(nw_snapshot_detail_field_label(raw, index));
        label.Text(own.empty() ? nw::Label(row.role) : hstring{ own });
        label.Style(style(L"FieldLabel"));
        AutomationProperties::SetAutomationId(label, named(L"Label"));
        texts.Children().Append(label);
        row.value = TextBlock{};
        // Which values are set with every character as wide as the next is the core's to say.
        row.value.Style(style(nw_snapshot_detail_field_fixed_width(raw, index) ? L"FieldValueFixed" : L"FieldValue"));
        AutomationProperties::SetAutomationId(row.value, named(L"Value"));
        texts.Children().Append(row.value);
        line.Children().Append(texts);

        // What can be done with it, which the core says for each field.
        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(2);
        if (row.role == NW_FIELD_ROLE_TOTP)
        {
            row.time = TextBlock{};
            row.time.Style(style(L"FieldLabel"));
            row.time.VerticalAlignment(VerticalAlignment::Center);
            row.time.Margin(Thickness{ 0, 0, 8, 0 });
            AutomationProperties::SetAutomationId(row.time, named(L"Time"));
            buttons.Children().Append(row.time);
        }
        if (row.isConcealed)
        {
            row.revealButton = PictureButton(L"\uE7B3", nw::Word(L"ActionShow"), named(L"Reveal"), style(L"FieldButton"));
            row.revealIcon = row.revealButton.Content().as<FontIcon>();
            row.revealButton.Click([this, index](auto&&, auto&&) { ToggleReveal(index); });
            buttons.Children().Append(row.revealButton);
        }
        if (nw_snapshot_detail_field_copies(raw, index))
        {
            row.copyButton = PictureButton(CopyGlyph, nw::Word(L"ActionCopy"), named(L"Copy"), style(L"FieldButton"));
            row.copyButton.Click([this, index](auto&&, auto&&) { Want(NW_WANTED_COPY_FIELD, index); });
            buttons.Children().Append(row.copyButton);
        }
        if (auto opens = nw::Wide(nw_snapshot_detail_field_opens(raw, index)); !opens.empty())
        {
            auto open = PictureButton(L"\uE8A7", nw::Word(L"ActionOpen"), named(L"Open"), style(L"FieldButton"));
            open.Click([opens](auto&&, auto&&)
            {
                // What a browser is to open for the field is the core's to say.
                Windows::System::Launcher::LaunchUriAsync(Windows::Foundation::Uri{ opens });
            });
            buttons.Children().Append(open);
        }
        Grid::SetColumn(buttons, 1);
        line.Children().Append(buttons);
        rows.Children().Append(line);

        m_fields.push_back(std::move(row));
        ShowValue(m_fields.back());
    }

    // Draws a field's value: what the core gave, put in words where it is not text; or, for
    // one that is kept back, nothing of it until it is asked for.
    void VaultPage::ShowValue(FieldRow& row)
    {
        if (row.role == NW_FIELD_ROLE_TOTP)
        {
            return ShowCode(row);
        }
        if (!row.isConcealed)
        {
            row.value.Text(nw::Shown(row.plain, row.kind));
            return;
        }
        auto revealed = row.isRevealed ? m_core->Reveal(m_itemId, row.index) : std::nullopt;
        row.isRevealed = revealed.has_value();
        row.value.Text(revealed ? nw::Shown(*revealed, row.kind) : hstring{ Concealed });
        auto does = nw::Word(row.isRevealed ? L"ActionHide" : L"ActionShow");
        row.revealIcon.Glyph(row.isRevealed ? L"\uED1A" : L"\uE7B3");
        ToolTipService::SetToolTip(row.revealButton, box_value(does));
        AutomationProperties::SetName(row.revealButton, does);
    }

    // Draws the code of the moment, and how long it is good for. Where the core gives none,
    // for an item that asks for the master password first, the button to show it stays.
    void VaultPage::ShowCode(FieldRow& row)
    {
        auto code = m_core->CodeOf(m_itemId);
        row.secondsLeft = code ? code->secondsLeft : 0;
        row.value.Text(code ? hstring{ nw::Core::Grouped(code->text) } : hstring{ ConcealedCode });
        row.time.Text(code ? nw::Word(L"SecondsLeft", std::to_wstring(code->secondsLeft)) : hstring{});
        if (row.revealButton)
        {
            row.revealButton.Visibility(code ? Visibility::Collapsed : Visibility::Visible);
        }
        if (code)
        {
            m_clock.Start();
        }
    }

    void VaultPage::OnSecond()
    {
        auto isCounting = false;
        for (auto& row : m_fields)
        {
            if (row.role != NW_FIELD_ROLE_TOTP || row.secondsLeft == 0)
            {
                continue;
            }
            if (--row.secondsLeft == 0)
            {
                // Its time is up: the code of the moment is another.
                ShowCode(row);
            }
            else
            {
                row.time.Text(nw::Word(L"SecondsLeft", std::to_wstring(row.secondsLeft)));
            }
            isCounting = isCounting || row.secondsLeft > 0;
        }
        if (!isCounting)
        {
            m_clock.Stop();
        }
    }

    void VaultPage::ToggleReveal(size_t field)
    {
        if (field >= m_fields.size())
        {
            return;
        }
        if (m_fields[field].isRevealed)
        {
            m_fields[field].isRevealed = false;
            return ShowValue(m_fields[field]);
        }
        Want(NW_WANTED_SHOW_FIELD, field);
    }

    // After the master password the item is drawn again, so a field is found by its place
    // among the item's, which is also its place among the rows.
    void VaultPage::ShowField(size_t field)
    {
        if (field < m_fields.size())
        {
            m_fields[field].isRevealed = true;
            ShowValue(m_fields[field]);
        }
    }

    void VaultPage::CopyField(size_t field)
    {
        if (field >= m_fields.size())
        {
            return;
        }
        auto& row = m_fields[field];
        // What the snapshot does not have, the core hands out: a value that is concealed,
        // and the code of the moment, as it is typed and not as it is shown.
        auto value = row.isConcealed ? m_core->Reveal(m_itemId, row.index) : std::optional<std::wstring>{ row.plain };
        // What is concealed is a secret on the clipboard too.
        if (value && nw::Copy(*value, row.isConcealed, m_core->ClearClipboardSeconds()))
        {
            ConfirmCopied(row.copyButton);
        }
    }

    void VaultPage::ConfirmCopied(Button const& button)
    {
        EndConfirmation();
        if (!button)
        {
            return;
        }
        m_copied = button;
        auto does = nw::Word(L"ActionCopied");
        button.Content().as<FontIcon>().Glyph(CopiedGlyph);
        ToolTipService::SetToolTip(button, box_value(does));
        AutomationProperties::SetName(button, does);
        m_confirming.Start();
    }

    void VaultPage::EndConfirmation()
    {
        m_confirming.Stop();
        if (auto button = std::exchange(m_copied, nullptr))
        {
            auto does = nw::Word(L"ActionCopy");
            button.Content().as<FontIcon>().Glyph(CopyGlyph);
            ToolTipService::SetToolTip(button, box_value(does));
            AutomationProperties::SetName(button, does);
        }
    }

    // What is wanted of the item, and an item that asks for the master password again

    void VaultPage::Want(NwWanted wanted, size_t index)
    {
        if (!m_itemId.empty() && m_core->ReadyFor(wanted, index))
        {
            Perform(wanted, index);
        }
    }

    void VaultPage::Perform(NwWanted wanted, size_t index)
    {
        switch (wanted)
        {
        case NW_WANTED_SHOW_FIELD:
            ShowField(index);
            break;
        case NW_WANTED_COPY_FIELD:
            CopyField(index);
            break;
        default:
            // Nothing this app asks for yet.
            break;
        }
    }

    // Asks for the master password when the core says to, and does what the core hands back
    // once it has been given. Whether to ask, whether the last answer was wrong, when the
    // asking is over and what is then to be done are the core's to say.
    void VaultPage::FollowPasswordAsk(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto ask = nw_snapshot_password_ask(raw);
        if (ask == NW_PASSWORD_ASK_NONE)
        {
            // Over: given, declined, or the item was left. A question still on the screen is
            // one nobody is waiting for.
            if (m_question)
            {
                std::exchange(m_question, nullptr).Hide();
            }
            while (auto granted = m_core->TakeGranted())
            {
                Perform(granted->wanted, granted->index);
            }
            return;
        }
        if (ask == NW_PASSWORD_ASK_CHECKING || m_question)
        {
            return;
        }
        AskForPassword(nw::Wide(nw_snapshot_password_ask_item(raw)), ask == NW_PASSWORD_ASK_WRONG);
    }

    winrt::fire_and_forget VaultPage::AskForPassword(std::wstring itemName, bool wasWrong)
    {
        auto alive = get_strong();

        StackPanel content;
        content.Spacing(12);
        TextBlock says;
        says.Text(nw::Word(L"AskPasswordBody", itemName));
        says.TextWrapping(TextWrapping::Wrap);
        content.Children().Append(says);
        PasswordBox password;
        AutomationProperties::SetAutomationId(password, L"AskPassword");
        AutomationProperties::SetName(password, nw::Word(L"AskPasswordTitle"));
        content.Children().Append(password);
        if (wasWrong)
        {
            InfoBar wrong;
            wrong.Severity(InfoBarSeverity::Error);
            wrong.IsClosable(false);
            wrong.Title(nw::Word(L"AskPasswordWrong"));
            wrong.IsOpen(true);
            AutomationProperties::SetAutomationId(wrong, L"AskPasswordWrong");
            content.Children().Append(wrong);
        }

        ContentDialog question;
        question.XamlRoot(XamlRoot());
        question.Title(box_value(nw::Word(L"AskPasswordTitle")));
        question.Content(content);
        question.PrimaryButtonText(nw::Word(L"AskPasswordConfirm"));
        question.CloseButtonText(nw::Word(L"Cancel"));
        question.DefaultButton(ContentDialogButton::Primary);
        // The answer is passed on as it is given, and not once the dialog has finished
        // going away: by then the core may be asking again, and a late answer would be
        // taken for an answer to that. A dialog that was taken off the screen because the
        // asking was over is no longer the question, and what it closes with is no answer.
        question.Closing([this, password](ContentDialog const& sender, ContentDialogClosingEventArgs const& args)
        {
            if (m_question != sender || !m_core)
            {
                return;
            }
            m_question = nullptr;
            if (args.Result() == ContentDialogResult::Primary)
            {
                m_core->ConfirmPassword(password.Password());
            }
            else
            {
                // Whoever was asked would not say.
                m_core->DeclinePassword();
            }
        });

        m_question = question;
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
            if (m_askAgain)
            {
                m_askAgain.Start();
            }
            co_return;
        }
        // The dialog has gone, and the screen is free for whatever the core asks now.
        if (m_core)
        {
            FollowPasswordAsk(m_core->Take());
        }
    }
}
