#include "pch.h"
#include "VaultPage.xaml.h"
#if __has_include("VaultPage.g.cpp")
#include "VaultPage.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Windows.System.h>

#include "Clipboard.h"
#include "Desktop.h"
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
        // What can be made: an item of each kind the core lists, in the order it lists
        // them; a Send, of text or of a file; and a folder.
        NewMenu().Items().Clear();
        m_makes.clear();
        auto offer = [this](hstring const& text, hstring const& glyph, std::wstring_view tag, NwCommand command, std::function<void()> make)
        {
            MenuFlyoutItem item;
            item.Text(text);
            FontIcon icon;
            icon.Glyph(glyph);
            item.Icon(icon);
            AutomationProperties::SetAutomationId(item, hstring{ L"New" + std::wstring{ tag } });
            item.Click([this, make = std::move(make)](auto&&, auto&&)
            {
                if (m_core)
                {
                    make();
                }
            });
            NewMenu().Items().Append(item);
            m_makes.emplace_back(item, command);
        };
        auto kinds = nw_item_kind_count();
        for (size_t at = 0; at < kinds; ++at)
        {
            auto kind = nw_item_kind(at);
            offer(nw::Name(kind), nw::Glyph(kind), nw::Tag(kind), NW_COMMAND_NEW_ITEM, [this, kind] { m_core->NewItem(kind); });
        }
        NewMenu().Items().Append(MenuFlyoutSeparator{});
        for (auto kind : { NW_ITEM_KIND_TEXT_SEND, NW_ITEM_KIND_FILE_SEND })
        {
            offer(nw::Name(kind), nw::Glyph(kind), nw::Tag(kind), NW_COMMAND_NEW_SEND, [this, kind] { m_core->NewSend(kind); });
        }
        NewMenu().Items().Append(MenuFlyoutSeparator{});
        offer(nw::Word(L"NewFolder"), L"\uE8F4", L"Folder", NW_COMMAND_NEW_FOLDER, [this] { AskFolderName({}); });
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
        if (args.IsSettingsSelected())
        {
            m_isShowingSettings = true;
        }
        else if (auto place = args.SelectedItem().try_as<NavigationViewItem>())
        {
            m_isShowingSettings = false;
            m_core->ChoosePlace(unbox_value<uint32_t>(place.Tag()));
        }
        // The place may be the one the core was at already, which is no news from it.
        Update();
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
        // The settings or the vault, whichever was chosen in the pane.
        Settings().Visibility(m_isShowingSettings ? Visibility::Visible : Visibility::Collapsed);
        VaultView().Visibility(m_isShowingSettings ? Visibility::Collapsed : Visibility::Visible);
        // Which place is the one being shown, the core says.
        auto current = nw_snapshot_place_current(raw);
        if (m_isShowingSettings)
        {
            if (Places().SelectedItem() != Places().SettingsItem())
            {
                Places().SelectedItem(Places().SettingsItem());
            }
        }
        else if (current < m_places.size())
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

        // An icon has turned up: the icons are asked for again.
        auto iconsChanged = m_hasShown && m_iconsRevision != nw_snapshot_icons_revision(raw);
        m_iconsRevision = nw_snapshot_icons_revision(raw);
        if (iconsChanged)
        {
            m_icons.clear();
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
        if (iconsChanged)
        {
            // Each picture is put where it belongs, and nothing else is drawn again: not
            // the list, with what is selected in it, nor the item, with what it shows.
            if (!itemsChanged)
            {
                for (auto const& row : m_rows)
                {
                    auto listed = row.as<NativeWarden::ItemRow>();
                    listed.Icon(IconOf(std::wstring{ listed.IconHost() }));
                }
            }
            if (!detailChanged)
            {
                ShowDetailPicture();
            }
        }
        m_hasShown = true;
        m_isApplying = false;

        ShowCommands(snapshot);
        ShowStatus(snapshot);
        FollowPasswordAsk(snapshot);
    }

    // Which commands the selected item has at all, and which of them can be done just
    // now, are the core's to say: a button is there for the first and enabled for the
    // second.
    void VaultPage::ShowCommands(nw::Snapshot const& snapshot)
    {
        auto show = [&snapshot](Microsoft::UI::Xaml::Controls::Control const& button, NwCommand command)
        {
            button.Visibility(snapshot.Offers(command) ? Visibility::Visible : Visibility::Collapsed);
            button.IsEnabled(snapshot.Can(command));
        };
        show(CommandEdit(), NW_COMMAND_EDIT);
        show(CommandFavorite(), NW_COMMAND_TOGGLE_FAVORITE);
        show(CommandAttach(), NW_COMMAND_ATTACH_FILE);
        show(CommandCopyLink(), NW_COMMAND_COPY_SEND_LINK);
        show(CommandRemovePassword(), NW_COMMAND_REMOVE_SEND_PASSWORD);
        show(CommandTrash(), NW_COMMAND_MOVE_TO_TRASH);
        show(CommandRestore(), NW_COMMAND_RESTORE);
        show(CommandDelete(), NW_COMMAND_DELETE);
        CommandFavorite().IsChecked(snapshot.HasDetail() && nw_snapshot_detail_favorite(snapshot.get()));
        // The button for more is there while there is more: one of the commands under it.
        auto hasMore = snapshot.Offers(NW_COMMAND_ATTACH_FILE) || snapshot.Offers(NW_COMMAND_REMOVE_SEND_PASSWORD);
        ItemCommands().OverflowButtonVisibility(hasMore ? CommandBarOverflowButtonVisibility::Visible : CommandBarOverflowButtonVisibility::Collapsed);
        // Something can be made if any of the things in the menu can. What can be done
        // with the folder that is being looked in is offered while one is.
        NewButton().IsEnabled(
            snapshot.Can(NW_COMMAND_NEW_ITEM) || snapshot.Can(NW_COMMAND_NEW_SEND) || snapshot.Can(NW_COMMAND_NEW_FOLDER));
        FolderButton().Visibility(
            nw_snapshot_scope(snapshot.get()) == NW_SCOPE_FOLDER ? Visibility::Visible : Visibility::Collapsed);
        FolderRename().IsEnabled(snapshot.Can(NW_COMMAND_RENAME_FOLDER));
        FolderDelete().IsEnabled(snapshot.Can(NW_COMMAND_DELETE_FOLDER));
        // Whether another place can be gone to just now. The places are told one by one:
        // the pane they are in holds everything else on the page as well.
        auto canChoosePlace = snapshot.Can(NW_COMMAND_CHOOSE_PLACE);
        for (auto const& place : m_places)
        {
            place.IsEnabled(canChoosePlace);
        }

        // While the editor is open it is there in place of the item, and the core holds
        // the selection where it is: the list is not chosen from.
        auto isEditing = nw_snapshot_editing(snapshot.get()) != NW_EDITING_NONE;
        auto shows = [](bool is) { return is ? Visibility::Visible : Visibility::Collapsed; };
        Editor().Visibility(shows(isEditing));
        ItemCommands().Visibility(shows(snapshot.HasDetail() && !isEditing));
        DetailScroll().Visibility(shows(snapshot.HasDetail() && !isEditing));
        NoSelection().Visibility(shows(!snapshot.HasDetail() && !isEditing));
        Items().IsEnabled(!isEditing);
        for (auto const& button : m_saveButtons)
        {
            button.IsEnabled(snapshot.Can(NW_COMMAND_SAVE_ATTACHMENT));
        }
        for (auto const& button : m_removeButtons)
        {
            button.IsEnabled(snapshot.Can(NW_COMMAND_REMOVE_ATTACHMENT));
        }
        for (auto const& button : m_sshButtons)
        {
            button.IsEnabled(snapshot.Can(NW_COMMAND_SET_UP_SSH));
        }
    }

    // What there is to say about the vault as a whole. Which of those things goes in the
    // one line for it is the core's to say; what went wrong is said in a bar of its own.
    void VaultPage::ShowStatus(nw::Snapshot const& snapshot)
    {
        hstring line;
        switch (snapshot.Status())
        {
        case NW_STATUS_LINE_BUSY:
            line = nw::Name(snapshot.Activity());
            break;
        case NW_STATUS_LINE_SYNCED:
            line = nw::Word(L"StatusSynced", nw::Moment(nw_snapshot_last_sync(snapshot.get())));
            break;
        case NW_STATUS_LINE_PROBLEM:
        case NW_STATUS_LINE_NOTHING:
            break;
        }
        Status().Text(line);

        auto problem = snapshot.Problem();
        if (problem == NW_PROBLEM_NONE)
        {
            ProblemBar().IsOpen(false);
        }
        else
        {
            ProblemBar().Title(nw::Summary(problem));
            ProblemBar().Message(snapshot.ProblemDetail());
            ProblemBar().IsOpen(true);
        }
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
            items.Style(nw::Styled(L"PlaceCount"));
            items.Value(static_cast<int32_t>(nw_snapshot_place_items(raw, index)));
            place.InfoBadge(items);
            place.Tag(box_value(static_cast<uint32_t>(index)));
            AutomationProperties::SetAutomationId(place, L"Place" + to_hstring(static_cast<uint32_t>(index)));
            listed.Append(place);
            m_places.push_back(place);
        }
    }

    // The icon of a website, asked of the core once for each time the core says there
    // are icons to ask for. Nothing for no host, and for one the core has no icon of.
    Media::ImageSource VaultPage::IconOf(std::wstring const& host)
    {
        if (host.empty())
        {
            return nullptr;
        }
        auto known = m_icons.find(host);
        if (known == m_icons.end())
        {
            known = m_icons.emplace(host, nw::Picture(m_core->Icon(host))).first;
        }
        return known->second;
    }

    // The icon of the selected item's website, or the picture of its kind.
    void VaultPage::ShowDetailPicture()
    {
        if (!m_detailPicture)
        {
            return;
        }
        m_detailPicture.Children().Clear();
        if (auto icon = IconOf(m_detailIconHost))
        {
            Image picture;
            picture.Source(icon);
            picture.Width(32);
            picture.Height(32);
            AutomationProperties::SetAutomationId(picture, L"DetailIcon");
            m_detailPicture.Children().Append(picture);
        }
        else
        {
            FontIcon picture;
            picture.Glyph(m_detailGlyph);
            picture.FontSize(32);
            m_detailPicture.Children().Append(picture);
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
            // The host whose icon stands for the item, where the core names one.
            auto host = nw::Wide(nw_snapshot_item_icon(raw, index));
            m_rows.Append(make<ItemRow>(
                hstring{ nw::Wide(nw_snapshot_item_id(raw, index)) },
                hstring{ nw::Wide(nw_snapshot_item_name(raw, index)) },
                second.empty() ? nw::Name(kind) : hstring{ second },
                nw::Glyph(kind),
                hstring{ host },
                IconOf(host)));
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
        m_past.clear();
        m_saveButtons.clear();
        m_removeButtons.clear();
        m_sshButtons.clear();
        m_sshCopyIcon = nullptr;
        m_sshProblem = nullptr;
        m_detailPicture = nullptr;
        Detail().Children().Clear();

        auto isAnother = m_itemId != (snapshot.HasDetail() ? snapshot.DetailId() : std::wstring{});
        m_itemId = snapshot.HasDetail() ? snapshot.DetailId() : std::wstring{};
        if (!snapshot.HasDetail())
        {
            return;
        }
        if (isAnother)
        {
            DetailScroll().ChangeView(nullptr, 0.0, nullptr, true);
        }
        auto style = [](wchar_t const* name) { return nw::Styled(name); };

        // What it is: its picture, its name, and a line that says its kind and where it is kept.
        auto kind = nw_snapshot_detail_kind(raw);
        Grid header;
        header.ColumnSpacing(16);
        header.Margin(Thickness{ 0, 0, 0, 12 });
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        header.ColumnDefinitions().Append(narrow);
        header.ColumnDefinitions().Append(ColumnDefinition{});
        m_detailPicture = Grid{};
        m_detailPicture.Width(32);
        m_detailPicture.Height(32);
        m_detailPicture.VerticalAlignment(VerticalAlignment::Center);
        m_detailIconHost = nw::Wide(nw_snapshot_detail_icon(raw));
        m_detailGlyph = nw::Glyph(kind);
        ShowDetailPicture();
        header.Children().Append(m_detailPicture);
        StackPanel titles;
        TextBlock name;
        name.Text(nw::Wide(nw_snapshot_detail_name(raw)));
        name.Style(nw::Styled(L"SubtitleTextBlockStyle"));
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

        // What helps to have ssh use the item's key, where the core says the item has
        // that: it comes with the key, right under it.
        if (snapshot.Offers(NW_COMMAND_SET_UP_SSH))
        {
            AddSshSetup();
        }

        // What else the item has: files, the passwords it had before, the collections it
        // is in, and when it was made and last changed. Each is there if the core lists any.
        if (auto files = nw_snapshot_detail_attachment_count(raw); files > 0)
        {
            auto card = AddCard(nw::Word(L"GroupAttachments"));
            for (size_t index = 0; index < files; ++index)
            {
                if (index > 0)
                {
                    AddDivider(card);
                }
                AddAttachment(card, snapshot, index);
            }
        }
        if (auto past = nw_snapshot_detail_past_password_count(raw); past > 0)
        {
            auto card = AddCard(nw::Word(L"GroupPasswordHistory"));
            for (size_t index = 0; index < past; ++index)
            {
                if (index > 0)
                {
                    AddDivider(card);
                }
                AddPastPassword(card, snapshot, index);
            }
        }
        if (auto collections = nw_snapshot_detail_collection_count(raw); collections > 0)
        {
            auto card = AddCard(nw::Word(L"GroupCollections"));
            for (size_t index = 0; index < collections; ++index)
            {
                if (index > 0)
                {
                    AddDivider(card);
                }
                TextBlock collection;
                collection.Text(nw::Wide(nw_snapshot_detail_collection_name(raw, index)));
                collection.Style(style(L"FieldValue"));
                collection.Margin(Thickness{ 16, 12, 16, 12 });
                AutomationProperties::SetAutomationId(collection, L"Collection" + to_hstring(static_cast<uint32_t>(index)));
                card.Children().Append(collection);
            }
        }
        std::wstring dates;
        if (auto created = nw_snapshot_detail_created(raw); created > 0)
        {
            dates = nw::Word(L"DetailCreated", nw::Moment(created));
        }
        if (auto revised = nw_snapshot_detail_revised(raw); revised > 0)
        {
            dates += dates.empty() ? L"" : L" \u00B7 ";
            dates += nw::Word(L"DetailChanged", nw::Moment(revised));
        }
        if (!dates.empty())
        {
            TextBlock when;
            when.Text(dates);
            when.Style(style(L"FieldLabel"));
            when.Margin(Thickness{ 0, 8, 0, 0 });
            when.TextWrapping(TextWrapping::Wrap);
            AutomationProperties::SetAutomationId(when, L"DetailDates");
            Detail().Children().Append(when);
        }
    }

    StackPanel VaultPage::AddCard(hstring const& title)
    {
        auto style = [](wchar_t const* name) { return nw::Styled(name); };
        TextBlock heading;
        heading.Text(title);
        heading.Style(style(L"GroupHeading"));
        Detail().Children().Append(heading);
        StackPanel rows;
        Border card;
        card.Style(style(L"FieldCard"));
        card.Child(rows);
        Detail().Children().Append(card);
        return rows;
    }

    void VaultPage::AddDivider(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);
    }

    // One of the item's files: its name and size, and buttons to save a copy of it and to
    // take it off the item.
    void VaultPage::AddAttachment(StackPanel const& rows, nw::Snapshot const& snapshot, size_t index)
    {
        auto raw = snapshot.get();
        auto style = [](wchar_t const* name) { return nw::Styled(name); };
        auto named = [index](wchar_t const* part) { return hstring{ L"Attachment" + std::to_wstring(index) + L"." + part }; };

        Grid line;
        line.Padding(Thickness{ 16, 10, 8, 10 });
        line.ColumnSpacing(8);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock name;
        name.Text(nw::Wide(nw_snapshot_detail_attachment_name(raw, index)));
        name.Style(style(L"FieldValue"));
        AutomationProperties::SetAutomationId(name, named(L"Name"));
        texts.Children().Append(name);
        if (auto bytes = nw_snapshot_detail_attachment_size(raw, index); bytes >= 0)
        {
            TextBlock size;
            size.Text(nw::Size(bytes));
            size.Style(style(L"FieldLabel"));
            AutomationProperties::SetAutomationId(size, named(L"Size"));
            texts.Children().Append(size);
        }
        line.Children().Append(texts);

        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(2);
        if (snapshot.Offers(NW_COMMAND_SAVE_ATTACHMENT))
        {
            auto save = PictureButton(L"\uE74E", nw::Word(L"ActionSaveCopy"), named(L"Save"), style(L"FieldButton"));
            save.Click([this, index](auto&&, auto&&) { Want(NW_WANTED_SAVE_ATTACHMENT, index); });
            buttons.Children().Append(save);
            m_saveButtons.push_back(save);
        }
        if (snapshot.Offers(NW_COMMAND_REMOVE_ATTACHMENT))
        {
            auto remove = PictureButton(L"\uE74D", nw::Word(L"ActionRemove"), named(L"Remove"), style(L"FieldButton"));
            remove.Click([this, index](auto&&, auto&&) { Want(NW_WANTED_REMOVE_ATTACHMENT, index); });
            buttons.Children().Append(remove);
            m_removeButtons.push_back(remove);
        }
        Grid::SetColumn(buttons, 1);
        line.Children().Append(buttons);
        rows.Children().Append(line);
    }

    // One of the passwords the item had before: until when it had it, the password, which
    // is kept back until it is asked for, and buttons to show and to copy it.
    void VaultPage::AddPastPassword(StackPanel const& rows, nw::Snapshot const& snapshot, size_t index)
    {
        auto raw = snapshot.get();
        auto style = [](wchar_t const* name) { return nw::Styled(name); };
        auto named = [index](wchar_t const* part) { return hstring{ L"Past" + std::to_wstring(index) + L"." + part }; };

        Grid line;
        line.Padding(Thickness{ 16, 10, 8, 10 });
        line.ColumnSpacing(8);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        PastRow row;
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock label;
        auto replaced = nw_snapshot_detail_past_password_date(raw, index);
        label.Text(replaced >= 0 ? nw::Word(L"PastUntil", nw::Moment(replaced)) : nw::Word(L"PastEarlier"));
        label.Style(style(L"FieldLabel"));
        AutomationProperties::SetAutomationId(label, named(L"Label"));
        texts.Children().Append(label);
        row.value = TextBlock{};
        row.value.Text(Concealed);
        row.value.Style(style(L"FieldValueFixed"));
        AutomationProperties::SetAutomationId(row.value, named(L"Value"));
        texts.Children().Append(row.value);
        line.Children().Append(texts);

        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(2);
        row.revealButton = PictureButton(L"\uE7B3", nw::Word(L"ActionShow"), named(L"Reveal"), style(L"FieldButton"));
        row.revealIcon = row.revealButton.Content().as<FontIcon>();
        row.revealButton.Click([this, index](auto&&, auto&&)
        {
            if (index < m_past.size() && m_past[index].isRevealed)
            {
                // Hidden again, which is asked of nobody.
                m_past[index].isRevealed = false;
                m_past[index].value.Text(Concealed);
                m_past[index].revealIcon.Glyph(L"\uE7B3");
                auto does = nw::Word(L"ActionShow");
                ToolTipService::SetToolTip(m_past[index].revealButton, box_value(does));
                AutomationProperties::SetName(m_past[index].revealButton, does);
                return;
            }
            Want(NW_WANTED_SHOW_PAST_PASSWORD, index);
        });
        buttons.Children().Append(row.revealButton);
        row.copyButton = PictureButton(CopyGlyph, nw::Word(L"ActionCopy"), named(L"Copy"), style(L"FieldButton"));
        row.copyButton.Click([this, index](auto&&, auto&&) { Want(NW_WANTED_COPY_PAST_PASSWORD, index); });
        buttons.Children().Append(row.copyButton);
        Grid::SetColumn(buttons, 1);
        line.Children().Append(buttons);
        rows.Children().Append(line);
        m_past.push_back(std::move(row));
    }

    void VaultPage::ShowPast(size_t index)
    {
        if (index >= m_past.size())
        {
            return;
        }
        if (auto password = m_core->PastPassword(m_itemId, index))
        {
            auto& row = m_past[index];
            row.isRevealed = true;
            row.value.Text(*password);
            row.revealIcon.Glyph(L"\uED1A");
            auto does = nw::Word(L"ActionHide");
            ToolTipService::SetToolTip(row.revealButton, box_value(does));
            AutomationProperties::SetName(row.revealButton, does);
        }
    }

    void VaultPage::CopyPast(size_t index)
    {
        if (index >= m_past.size())
        {
            return;
        }
        auto password = m_core->PastPassword(m_itemId, index);
        if (password && nw::Copy(*password, true, m_core->ClearClipboardSeconds()))
        {
            ConfirmCopied(m_past[index].copyButton);
        }
    }

    // Asks where to put a copy of one of the item's files, and has the core put it there.
    // The name to suggest is the core's to say: what the file was attached as could be a
    // path. Where the core has none, this app has a word for one.
    void VaultPage::SaveAttachment(size_t index)
    {
        auto raw = m_core->Take();
        if (index >= nw_snapshot_detail_attachment_count(raw.get()))
        {
            return;
        }
        auto name = nw::Wide(nw_snapshot_detail_attachment_save_name(raw.get(), index));
        if (name.empty())
        {
            name = nw::Word(L"AttachmentFallbackName");
        }
        // The system's dialog holds up whoever puts it up until it is answered. It is put
        // up once the press of the button is over, so that what pressed the button, a
        // screen reader for one, is not held up with it.
        DispatcherQueue().TryEnqueue([weak = get_weak(), index, name, itemId = m_itemId]
        {
            auto self = weak.get();
            if (!self || !self->m_core || self->m_itemId != itemId)
            {
                return;
            }
            if (auto path = nw::ChooseWhereToSave(name))
            {
                // Saved only if the item is still the one the file was asked of.
                if (self->m_core && self->m_itemId == itemId)
                {
                    self->m_core->SaveAttachment(index, *path);
                }
            }
        });
    }

    // What the user does with the item as a whole

    void VaultPage::OnListKey(Windows::Foundation::IInspectable const&, Input::KeyRoutedEventArgs const& args)
    {
        // Delete on the list is the command that moves an item to the trash, where the
        // core says that can be done.
        if (args.Key() == Windows::System::VirtualKey::Delete && m_core && m_core->Take().Can(NW_COMMAND_MOVE_TO_TRASH))
        {
            args.Handled(true);
            Want(NW_WANTED_TRASH);
        }
    }

    void VaultPage::OnNewMenuOpening(Windows::Foundation::IInspectable const&, Windows::Foundation::IInspectable const&)
    {
        // Which of the things in the menu can be made just now is the core's to say.
        if (m_core)
        {
            auto snapshot = m_core->Take();
            for (auto const& [item, command] : m_makes)
            {
                item.IsEnabled(snapshot.Can(command));
            }
        }
    }

    void VaultPage::OnRenameFolder(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            AskFolderName(nw::Wide(nw_snapshot_scope_folder(m_core->Take().get())));
        }
    }

    void VaultPage::OnDeleteFolder(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // The core asks whether it is meant, and the window puts the question.
        if (m_core)
        {
            m_core->DeleteFolder(nw::Wide(nw_snapshot_scope_folder(m_core->Take().get())));
        }
    }

    winrt::fire_and_forget VaultPage::AskFolderName(std::wstring current)
    {
        auto alive = get_strong();
        auto isNew = current.empty();

        TextBox name;
        name.Header(box_value(nw::Word(L"FolderDialogName")));
        name.Text(current);
        name.SelectAll();
        AutomationProperties::SetAutomationId(name, L"FolderName");

        ContentDialog question;
        question.XamlRoot(XamlRoot());
        question.Title(box_value(nw::Word(isNew ? L"FolderDialogNew" : L"FolderDialogRename")));
        question.Content(name);
        question.PrimaryButtonText(nw::Word(isNew ? L"FolderDialogCreate" : L"FolderDialogRenameConfirm"));
        question.CloseButtonText(nw::Word(L"Cancel"));
        question.DefaultButton(ContentDialogButton::Primary);

        auto answer = ContentDialogResult::None;
        try
        {
            answer = co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // Another dialog is on the screen: this one was not asked, and can be again.
            co_return;
        }
        if (answer != ContentDialogResult::Primary || !m_core)
        {
            co_return;
        }
        // Whether the name will do, the core says, with a problem if it will not.
        if (isNew)
        {
            m_core->CreateFolder(name.Text());
        }
        else
        {
            m_core->RenameFolder(current, name.Text());
        }
    }

    void VaultPage::OnCopyLink(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // Which field the command is about is the core's to say; it is copied like any other.
        if (m_core)
        {
            auto field = nw_snapshot_detail_command_field(m_core->Take().get(), NW_COMMAND_COPY_SEND_LINK);
            if (field < m_fields.size())
            {
                Want(NW_WANTED_COPY_FIELD, field);
            }
        }
    }

    // What helps to have `ssh` use this item's key for one server and offer it no other.
    //
    // `ssh` offers a server every key an agent lists, one after another, and a server
    // gives up after a few. It is told which one to use by a file that holds the public
    // half, which is no secret, and by a few lines in its configuration that are easy to
    // get wrong. Both are the core's, and are handed over here.
    void VaultPage::AddSshSetup()
    {
        auto rows = AddCard(nw::Word(L"GroupSsh"));
        StackPanel body;
        body.Padding(Thickness{ 16, 12, 16, 16 });
        body.Spacing(12);
        TextBlock explains;
        explains.Text(nw::Word(L"SshSetupExplains"));
        explains.Style(nw::Styled(L"FieldLabel"));
        explains.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(explains, L"DetailSshExplains");
        body.Children().Append(explains);

        // A button that says in words what it does, with a picture before them.
        auto worded = [this](wchar_t const* glyph, hstring const& does, wchar_t const* id, FontIcon& icon)
        {
            icon = FontIcon{};
            icon.Glyph(glyph);
            icon.FontSize(16);
            TextBlock words;
            words.Text(does);
            StackPanel content;
            content.Orientation(Orientation::Horizontal);
            content.Spacing(8);
            content.Children().Append(icon);
            content.Children().Append(words);
            Button button;
            button.Content(content);
            AutomationProperties::SetName(button, does);
            AutomationProperties::SetAutomationId(button, id);
            m_sshButtons.push_back(button);
            return button;
        };
        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(8);
        FontIcon saveIcon{ nullptr };
        auto save = worded(L"\uE74E", nw::Word(L"SshSetupSave"), L"DetailSshSave", saveIcon);
        save.Click([this](auto&&, auto&&) { SaveSshPublicKey(); });
        buttons.Children().Append(save);
        auto copy = worded(CopyGlyph, nw::Word(L"SshSetupCopy"), L"DetailSshCopy", m_sshCopyIcon);
        copy.Click([this](auto&&, auto&&) { CopySshConfig(); });
        buttons.Children().Append(copy);
        body.Children().Append(buttons);

        // Where it is said that the file could not be saved, if it could not. Until then
        // it is not there at all: a bar that is merely closed still takes its place in the
        // column, and the space before it.
        m_sshProblem = InfoBar{};
        m_sshProblem.Severity(InfoBarSeverity::Error);
        m_sshProblem.IsOpen(false);
        m_sshProblem.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_sshProblem, L"DetailSshProblem");
        body.Children().Append(m_sshProblem);
        rows.Children().Append(body);
    }

    // Saves the public half of the item's key to a file, for `ssh` to be pointed at.
    void VaultPage::SaveSshPublicKey()
    {
        if (!m_core || m_itemId.empty())
        {
            return;
        }
        // The name for the file, what goes in it, and the folder the lines look for it in
        // are the core's to say: the public half of a key is no secret.
        auto fileName = m_core->SshHostSetup(m_itemId, NW_SSH_HOST_SETUP_FILE_NAME);
        auto publicKey = m_core->SshHostSetup(m_itemId, NW_SSH_HOST_SETUP_PUBLIC_KEY);
        if (!fileName || !publicKey)
        {
            return;
        }
        auto folder = m_core->SshHostSetup(m_itemId, NW_SSH_HOST_SETUP_FOLDER).value_or(std::wstring{});
        if (m_sshProblem)
        {
            m_sshProblem.IsOpen(false);
            m_sshProblem.Visibility(Visibility::Collapsed);
        }
        // The system's dialog, once the press of the button is over: see `SaveAttachment`.
        DispatcherQueue().TryEnqueue([weak = get_weak(), name = *fileName, key = *publicKey, folder, itemId = m_itemId]
        {
            auto path = nw::ChooseWhereToSave(name, folder);
            if (!path)
            {
                return;
            }
            auto problem = nw::WriteText(*path, key);
            auto self = weak.get();
            // Said on the page of the key it is about, if that is still the page.
            if (problem && self && self->m_itemId == itemId && self->m_sshProblem)
            {
                self->m_sshProblem.Title(nw::Word(L"SshSetupNotSaved"));
                self->m_sshProblem.Message(*problem);
                self->m_sshProblem.Visibility(Visibility::Visible);
                self->m_sshProblem.IsOpen(true);
            }
        });
    }

    // Copies the lines that make `ssh` use the item's key for one server.
    void VaultPage::CopySshConfig()
    {
        if (!m_core || m_itemId.empty() || m_sshButtons.empty())
        {
            return;
        }
        auto config = m_core->SshHostSetup(m_itemId, NW_SSH_HOST_SETUP_CONFIG);
        if (config && nw::Copy(*config, false, 0))
        {
            ConfirmCopied(m_sshButtons.back(), m_sshCopyIcon);
        }
    }

    void VaultPage::OnRemoveSendPassword(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->RemoveSendPassword();
        }
    }

    void VaultPage::OnEdit(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // The editor shows every secret the item has, so it is wanted like any of them.
        Want(NW_WANTED_EDITOR);
    }

    void VaultPage::OnFavorite(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            // The other of what it is, which the core says.
            auto snapshot = m_core->Take();
            m_core->SetFavorite(!nw_snapshot_detail_favorite(snapshot.get()));
        }
    }

    void VaultPage::OnAttach(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_core)
        {
            return;
        }
        // Put up once the press of the button is over: see `SaveAttachment`.
        DispatcherQueue().TryEnqueue([weak = get_weak(), itemId = m_itemId]
        {
            auto self = weak.get();
            if (!self || !self->m_core || self->m_itemId != itemId)
            {
                return;
            }
            if (auto path = nw::ChooseFileToOpen())
            {
                // Attached only to the item the file was chosen for.
                if (self->m_core && self->m_itemId == itemId)
                {
                    self->m_core->AttachFile(*path);
                }
            }
        });
    }

    void VaultPage::OnTrash(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        Want(NW_WANTED_TRASH);
    }

    void VaultPage::OnRestore(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->RestoreSelected();
        }
    }

    void VaultPage::OnDelete(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        Want(NW_WANTED_DELETE);
    }

    void VaultPage::AddField(StackPanel const& rows, nw::Snapshot const& snapshot, size_t index)
    {
        auto raw = snapshot.get();
        auto style = [](wchar_t const* name) { return nw::Styled(name); };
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

    void VaultPage::ConfirmCopied(Button const& button, FontIcon const& besideWords)
    {
        EndConfirmation();
        if (!button)
        {
            return;
        }
        m_copied = button;
        m_copiedBesideWords = besideWords;
        if (besideWords)
        {
            besideWords.Glyph(CopiedGlyph);
        }
        else
        {
            auto does = nw::Word(L"ActionCopied");
            button.Content().as<FontIcon>().Glyph(CopiedGlyph);
            ToolTipService::SetToolTip(button, box_value(does));
            AutomationProperties::SetName(button, does);
        }
        m_confirming.Start();
    }

    void VaultPage::EndConfirmation()
    {
        m_confirming.Stop();
        auto besideWords = std::exchange(m_copiedBesideWords, nullptr);
        if (auto button = std::exchange(m_copied, nullptr))
        {
            if (besideWords)
            {
                besideWords.Glyph(CopyGlyph);
                return;
            }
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
        case NW_WANTED_SHOW_PAST_PASSWORD:
            ShowPast(index);
            break;
        case NW_WANTED_COPY_PAST_PASSWORD:
            CopyPast(index);
            break;
        case NW_WANTED_SAVE_ATTACHMENT:
            SaveAttachment(index);
            break;
        case NW_WANTED_REMOVE_ATTACHMENT:
            // The core asks whether it is meant before it takes the file off.
            m_core->RemoveAttachment(index);
            break;
        case NW_WANTED_TRASH:
            m_core->TrashSelected();
            break;
        case NW_WANTED_DELETE:
            // The core asks whether it is meant before it deletes.
            m_core->DeleteSelected();
            break;
        case NW_WANTED_EDITOR:
            m_core->EditSelected();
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
