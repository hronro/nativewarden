#include "pch.h"
#include "ItemEditor.xaml.h"
#if __has_include("ItemEditor.g.cpp")
#include "ItemEditor.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>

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
        // The pictures on the buttons beside a field.
        constexpr wchar_t ShowGlyph[] = L"";
        constexpr wchar_t RemoveGlyph[] = L"";

        // The font for what is typed or compared character by character.
        Media::FontFamily FixedWidth()
        {
            return Media::FontFamily{ L"Cascadia Mono, Consolas" };
        }

        hstring Named(size_t index, wchar_t const* part = nullptr)
        {
            std::wstring name = L"Field" + std::to_wstring(index);
            if (part)
            {
                name += L".";
                name += part;
            }
            return hstring{ name };
        }

        // The heading over a box whose own text is set in the fixed-width font: the heading
        // is not, and says its text for the box to be called by.
        Windows::Foundation::IInspectable HeadingOver(Control const& box, hstring const& text)
        {
            TextBlock heading;
            heading.Text(text);
            heading.FontFamily(Media::FontFamily{ L"XamlAutoFontFamily" });
            AutomationProperties::SetName(box, text);
            return heading;
        }

        // A caption over something that is not a control with a header of its own.
        TextBlock Caption(hstring const& text)
        {
            TextBlock caption;
            caption.Text(text);
            caption.Style(nw::Styled(L"FieldLabel"));
            return caption;
        }

        // A line of text to type into: plain, or of as many lines as it takes.
        TextBox TextField(hstring const& header, std::wstring const& value, bool isFixedWidth, bool hasLines)
        {
            TextBox box;
            if (!header.empty())
            {
                box.Header(isFixedWidth ? HeadingOver(box, header) : box_value(header));
            }
            box.Text(value);
            box.IsSpellCheckEnabled(false);
            if (isFixedWidth)
            {
                box.FontFamily(FixedWidth());
            }
            if (hasLines)
            {
                box.AcceptsReturn(true);
                box.TextWrapping(TextWrapping::Wrap);
                box.MinHeight(96);
                box.MaxHeight(260);
                ScrollViewer::SetVerticalScrollBarVisibility(box, ScrollBarVisibility::Auto);
            }
            return box;
        }

        // A button that switches something on and off, drawn as a picture.
        Primitives::ToggleButton PictureToggle(wchar_t const* glyph, hstring const& does, hstring const& id)
        {
            FontIcon icon;
            icon.Glyph(glyph);
            icon.FontSize(16);
            Primitives::ToggleButton button;
            button.Content(icon);
            button.Padding(Thickness{ 8, 8, 8, 8 });
            button.VerticalAlignment(VerticalAlignment::Bottom);
            ToolTipService::SetToolTip(button, box_value(does));
            AutomationProperties::SetName(button, does);
            AutomationProperties::SetAutomationId(button, id);
            return button;
        }
    }

    ItemEditor::~ItemEditor()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void ItemEditor::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void ItemEditor::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
        // What was drawn holds the item's secrets.
        Form().Children().Clear();
        m_firsts.clear();
        m_name = nullptr;
        m_hasBuilt = false;
    }

    void ItemEditor::OnSave(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Save();
        }
    }

    void ItemEditor::OnCancel(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // The core asks before something is lost: see the window.
        if (m_core)
        {
            m_core->CancelEdit();
        }
    }

    void ItemEditor::Update()
    {
        auto snapshot = m_core->Take();
        auto raw = snapshot.get();
        auto editing = nw_snapshot_editing(raw);
        if (editing == NW_EDITING_NONE)
        {
            if (m_hasBuilt)
            {
                // Closed: what was drawn holds the item's secrets, and goes.
                Form().Children().Clear();
                m_firsts.clear();
                m_name = nullptr;
                m_hasBuilt = false;
            }
            m_editing = editing;
            return;
        }
        // The form is drawn again when the core says the draft is another: when the editor
        // opens, a field comes or goes, or the core itself sets a value. Not for typing.
        auto revision = nw_snapshot_draft_revision(raw);
        if (!m_hasBuilt || revision != m_revision || editing != m_editing)
        {
            auto isAnother = !m_hasBuilt || editing != m_editing;
            m_revision = revision;
            m_editing = editing;
            Rebuild(editing);
            if (isAnother)
            {
                Scroll().ChangeView(nullptr, 0.0, nullptr, true);
            }
        }
        // Whether it can be saved is the core's to say. While it is being saved there is
        // nothing to type or to choose.
        auto isSaving = snapshot.Activity() == NW_ACTIVITY_SAVING;
        Save().IsEnabled(snapshot.Can(NW_COMMAND_SAVE));
        Cancel().IsEnabled(!isSaving);
        Scroll().IsEnabled(!isSaving);
    }

    void ItemEditor::Rebuild(NwEditing editing)
    {
        auto taken = m_core->TakeDraft();
        if (!taken)
        {
            return;
        }
        auto draft = taken->get();

        m_isBuilding = true;
        Form().Children().Clear();
        m_firsts.clear();

        // What it is, and its name.
        TextBlock title;
        title.Text(nw::EditorTitle(nw_draft_kind(draft), editing == NW_EDITING_NEW_ITEM));
        title.Style(nw::Styled(L"SubtitleTextBlockStyle"));
        title.Margin(Thickness{ 0, 0, 0, 8 });
        AutomationProperties::SetAutomationId(title, L"EditorTitle");
        Form().Children().Append(title);

        auto name = TextField(nw::Word(L"EditorName"), nw::Wide(nw_draft_name(draft)), false, false);
        AutomationProperties::SetAutomationId(name, L"EditorName");
        // What is typed is passed on as it changes, and not a moment later: whatever comes
        // next, saving for one, finds the core with all of it.
        name.TextChanging([this](TextBox const& sender, auto&&)
        {
            if (m_core)
            {
                m_core->SetDraftName(sender.Text());
            }
        });
        Form().Children().Append(name);
        m_name = name;

        // Its fields. Which go together, under which heading and in what order, and what
        // can be added to each group, the core says.
        auto groups = nw_draft_group_count(draft);
        for (size_t group = 0; group < groups; ++group)
        {
            auto fields = nw_draft_group_field_count(draft, group);
            auto adds = nw_draft_group_add_count(draft, group);
            if (fields == 0 && adds == 0)
            {
                continue;
            }
            if (auto heading = nw::Title(nw_draft_group(draft, group)); !heading.empty())
            {
                TextBlock over;
                over.Text(heading);
                over.Style(nw::Styled(L"GroupHeading"));
                Form().Children().Append(over);
            }
            StackPanel rows;
            Border card;
            card.Style(nw::Styled(L"FieldCard"));
            card.Child(rows);
            Form().Children().Append(card);
            for (size_t at = 0; at < fields; ++at)
            {
                if (at > 0)
                {
                    Border divider;
                    divider.Style(nw::Styled(L"FieldDivider"));
                    rows.Children().Append(divider);
                }
                AddField(rows, draft, nw_draft_group_field(draft, group, at));
            }
            if (adds > 0)
            {
                StackPanel more;
                more.Orientation(Orientation::Horizontal);
                more.Spacing(4);
                more.Padding(Thickness{ 6, 4, 6, 4 });
                for (size_t at = 0; at < adds; ++at)
                {
                    auto role = nw_draft_group_add(draft, group, at);
                    HyperlinkButton add;
                    add.Content(box_value(nw::AddLabel(role)));
                    AutomationProperties::SetAutomationId(add, hstring{ L"Add" + std::wstring{ nw::Tag(role) } });
                    add.Click([this, role](auto&&, auto&&)
                    {
                        if (m_core)
                        {
                            m_added = role;
                            m_core->AddDraftField(role);
                        }
                    });
                    more.Children().Append(add);
                }
                rows.Children().Append(more);
            }
        }

        AddOptions(draft);

        m_isBuilding = false;
        m_hasBuilt = true;

        // The cursor goes to the field that was just added, or to the name of an item that
        // is new, once what was drawn is on the screen.
        Control first{ nullptr };
        if (auto added = std::exchange(m_added, std::nullopt))
        {
            for (auto found = m_firsts.rbegin(); found != m_firsts.rend(); ++found)
            {
                if (found->first == *added)
                {
                    first = found->second;
                    break;
                }
            }
        }
        else if (editing == NW_EDITING_NEW_ITEM)
        {
            first = m_name;
        }
        if (first)
        {
            DispatcherQueue().TryEnqueue([first] { first.Focus(FocusState::Programmatic); });
        }
    }

    void ItemEditor::AddField(StackPanel const& rows, NwDraft const* draft, size_t index)
    {
        auto role = nw_draft_field_role(draft, index);
        auto label = nw::EditingLabel(role);
        auto value = nw::Wide(nw_draft_field_value(draft, index));
        auto isFixedWidth = nw_draft_field_fixed_width(draft, index);

        Grid line;
        line.Padding(Thickness{ 16, 12, 12, 12 });
        line.ColumnSpacing(8);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        StackPanel inputs;
        inputs.Spacing(8);
        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(4);
        buttons.VerticalAlignment(VerticalAlignment::Bottom);
        Control first{ nullptr };

        // A field the user added has a name of its own, which is edited with its value.
        if (nw_draft_field_named(draft, index))
        {
            auto name = TextField(nw::Word(L"EditorFieldName"), nw::Wide(nw_draft_field_label(draft, index)), false, false);
            AutomationProperties::SetAutomationId(name, Named(index, L"Name"));
            name.TextChanging([this, index](TextBox const& sender, auto&&)
            {
                if (m_core)
                {
                    m_core->SetDraftLabel(index, sender.Text());
                }
            });
            inputs.Children().Append(name);
            first = name;
        }

        // What the field is edited with is the core's to say, and not worked out here from
        // what the field is.
        switch (nw_draft_field_control(draft, index))
        {
        case NW_CONTROL_TEXT:
        case NW_CONTROL_LINES:
        {
            auto box = TextField(label, value, isFixedWidth, nw_draft_field_control(draft, index) == NW_CONTROL_LINES);
            AutomationProperties::SetAutomationId(box, Named(index));
            box.TextChanging([this, index](TextBox const& sender, auto&&)
            {
                if (m_core)
                {
                    m_core->SetDraftValue(index, sender.Text());
                }
            });
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }
            break;
        }
        case NW_CONTROL_SECRET:
        {
            PasswordBox box;
            box.Header(isFixedWidth ? HeadingOver(box, label) : box_value(label));
            box.Password(value);
            box.PasswordRevealMode(PasswordRevealMode::Hidden);
            if (isFixedWidth)
            {
                box.FontFamily(FixedWidth());
            }
            AutomationProperties::SetAutomationId(box, Named(index));
            box.PasswordChanging([this, index](PasswordBox const& sender, auto&&)
            {
                if (m_core)
                {
                    m_core->SetDraftValue(index, sender.Password());
                }
            });
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }

            auto reveal = PictureToggle(ShowGlyph, nw::Word(L"ActionShow"), Named(index, L"Reveal"));
            reveal.Checked([box](auto&&, auto&&) { box.PasswordRevealMode(PasswordRevealMode::Visible); });
            reveal.Unchecked([box](auto&&, auto&&) { box.PasswordRevealMode(PasswordRevealMode::Hidden); });
            buttons.Children().Append(reveal);
            break;
        }
        case NW_CONTROL_SECRET_LINES:
        {
            // Out of sight until it is asked for: the box is there to be typed and pasted
            // into once it is shown.
            inputs.Children().Append(Caption(label));
            auto box = TextField({}, value, true, true);
            box.Visibility(Visibility::Collapsed);
            AutomationProperties::SetAutomationId(box, Named(index));
            AutomationProperties::SetName(box, label);
            box.TextChanging([this, index](TextBox const& sender, auto&&)
            {
                if (m_core)
                {
                    m_core->SetDraftValue(index, sender.Text());
                }
            });
            auto hidden = Caption(nw::Word(L"EditorHidden"));
            hidden.TextWrapping(TextWrapping::Wrap);
            inputs.Children().Append(hidden);
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }

            auto reveal = PictureToggle(ShowGlyph, nw::Word(L"ActionShow"), Named(index, L"Reveal"));
            reveal.VerticalAlignment(VerticalAlignment::Top);
            reveal.Checked([box, hidden](auto&&, auto&&)
            {
                hidden.Visibility(Visibility::Collapsed);
                box.Visibility(Visibility::Visible);
            });
            reveal.Unchecked([box, hidden](auto&&, auto&&)
            {
                box.Visibility(Visibility::Collapsed);
                hidden.Visibility(Visibility::Visible);
            });
            buttons.VerticalAlignment(VerticalAlignment::Top);
            buttons.Children().Append(reveal);
            break;
        }
        case NW_CONTROL_CHOICE:
        {
            // One of the things the core says the field can be, each called what this app
            // calls it, and nothing where the core says nothing can be chosen too.
            ComboBox box;
            box.Header(box_value(label));
            box.HorizontalAlignment(HorizontalAlignment::Stretch);
            auto values = std::make_shared<std::vector<std::wstring>>();
            if (!nw_draft_field_required(draft, index))
            {
                box.Items().Append(box_value(nw::NoChoiceLabel(role)));
                values->push_back({});
            }
            auto choices = nw_draft_field_choice_count(draft, index);
            for (size_t choice = 0; choice < choices; ++choice)
            {
                auto offered = nw::Wide(nw_draft_field_choice(draft, index, choice));
                box.Items().Append(box_value(nw::ChoiceLabel(role, offered)));
                values->push_back(offered);
            }
            for (size_t at = 0; at < values->size(); ++at)
            {
                if ((*values)[at] == value)
                {
                    box.SelectedIndex(static_cast<int32_t>(at));
                    break;
                }
            }
            AutomationProperties::SetAutomationId(box, Named(index));
            box.SelectionChanged([this, index, values](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                auto at = sender.as<ComboBox>().SelectedIndex();
                if (!m_isBuilding && m_core && at >= 0 && static_cast<size_t>(at) < values->size())
                {
                    m_core->SetDraftValue(index, (*values)[at]);
                }
            });
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }
            break;
        }
        case NW_CONTROL_YES_OR_NO:
        {
            CheckBox box;
            box.Content(box_value(label));
            box.IsChecked(value == L"true");
            AutomationProperties::SetAutomationId(box, Named(index));
            auto said = [this, index](bool yes)
            {
                if (!m_isBuilding && m_core)
                {
                    m_core->SetDraftValue(index, yes ? L"true" : L"false");
                }
            };
            box.Checked([said](auto&&, auto&&) { said(true); });
            box.Unchecked([said](auto&&, auto&&) { said(false); });
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }
            break;
        }
        case NW_CONTROL_FILE:
        {
            // A file of this machine, chosen in the system's dialog: the value is its path.
            inputs.Children().Append(Caption(label));
            TextBlock chosen;
            chosen.Text(value.empty() ? nw::Word(L"EditorNoFile") : hstring{ value });
            chosen.TextWrapping(TextWrapping::Wrap);
            AutomationProperties::SetAutomationId(chosen, Named(index));
            inputs.Children().Append(chosen);
            Button choose;
            choose.Content(box_value(nw::Word(L"EditorChooseFile")));
            AutomationProperties::SetAutomationId(choose, Named(index, L"Choose"));
            choose.Click([weak = get_weak(), index, chosen](auto&&, auto&&)
            {
                // Put up once the press of the button is over, so that what pressed it is
                // not held up by the dialog.
                auto self = weak.get();
                if (!self)
                {
                    return;
                }
                self->DispatcherQueue().TryEnqueue([weak, index, chosen]
                {
                    auto self = weak.get();
                    if (!self || !self->m_core)
                    {
                        return;
                    }
                    if (auto path = nw::ChooseFileToOpen())
                    {
                        chosen.Text(*path);
                        self->m_core->SetDraftValue(index, *path);
                    }
                });
            });
            buttons.Children().Append(choose);
            if (!first)
            {
                first = choose;
            }
            break;
        }
        case NW_CONTROL_SHOWN:
        {
            // It follows from something else, and is only shown.
            inputs.Children().Append(Caption(label));
            TextBlock shown;
            shown.Text(value);
            shown.Style(nw::Styled(isFixedWidth ? L"FieldValueFixed" : L"FieldValue"));
            AutomationProperties::SetAutomationId(shown, Named(index));
            inputs.Children().Append(shown);
            break;
        }
        }

        // What else the core says the field has: a say in whether its value is concealed,
        // a way of being matched, something the core can make for it, a way out.
        if (nw_draft_field_conceals(draft, index))
        {
            CheckBox conceal;
            conceal.Content(box_value(nw::Word(L"EditorConceal")));
            conceal.IsChecked(nw_draft_field_concealed(draft, index));
            AutomationProperties::SetAutomationId(conceal, Named(index, L"Conceal"));
            auto said = [this, index](bool conceals)
            {
                if (!m_isBuilding && m_core)
                {
                    m_core->SetDraftConcealed(index, conceals);
                }
            };
            conceal.Checked([said](auto&&, auto&&) { said(true); });
            conceal.Unchecked([said](auto&&, auto&&) { said(false); });
            inputs.Children().Append(conceal);
        }
        if (nw_draft_field_chooses_matching(draft, index))
        {
            ComboBox matching;
            matching.Header(box_value(nw::Word(L"EditorMatching")));
            matching.MinWidth(150);
            // Every way there is, in the order the core numbers them.
            for (auto way : { NW_URI_MATCH_DEFAULT, NW_URI_MATCH_DOMAIN, NW_URI_MATCH_HOST, NW_URI_MATCH_STARTS_WITH,
                              NW_URI_MATCH_EXACT, NW_URI_MATCH_REGULAR_EXPRESSION, NW_URI_MATCH_NEVER })
            {
                matching.Items().Append(box_value(nw::Name(way)));
            }
            matching.SelectedIndex(static_cast<int32_t>(nw_draft_field_matching(draft, index)));
            AutomationProperties::SetAutomationId(matching, Named(index, L"Matching"));
            matching.SelectionChanged([this, index](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                auto at = sender.as<ComboBox>().SelectedIndex();
                if (!m_isBuilding && m_core && at >= 0)
                {
                    m_core->SetDraftMatching(index, static_cast<NwUriMatch>(at));
                }
            });
            buttons.Children().Append(matching);
        }
        switch (nw_draft_field_makes(draft, index))
        {
        case NW_MAKES_PASSWORD:
        {
            Button generate;
            generate.Content(box_value(nw::Word(L"EditorGenerate")));
            generate.VerticalAlignment(VerticalAlignment::Bottom);
            AutomationProperties::SetAutomationId(generate, Named(index, L"Generate"));
            generate.Click([this](auto&&, auto&&)
            {
                if (m_core)
                {
                    m_core->GenerateDraftPassword();
                }
            });
            buttons.Children().Append(generate);
            break;
        }
        case NW_MAKES_SSH_KEY:
        {
            Button generate;
            generate.Content(box_value(nw::Word(L"EditorGenerateKey")));
            AutomationProperties::SetAutomationId(generate, Named(index, L"Generate"));
            generate.Click([this](auto&&, auto&&)
            {
                if (m_core)
                {
                    m_core->GenerateDraftSshKey();
                }
            });
            buttons.Children().Append(generate);
            break;
        }
        case NW_MAKES_NOTHING:
            break;
        }
        if (nw_draft_field_can_remove(draft, index))
        {
            FontIcon icon;
            icon.Glyph(RemoveGlyph);
            icon.FontSize(16);
            Button remove;
            remove.Content(icon);
            remove.Padding(Thickness{ 8, 8, 8, 8 });
            remove.VerticalAlignment(VerticalAlignment::Bottom);
            auto does = nw::Word(L"ActionRemove");
            ToolTipService::SetToolTip(remove, box_value(does));
            AutomationProperties::SetName(remove, does);
            AutomationProperties::SetAutomationId(remove, Named(index, L"Remove"));
            remove.Click([this, index](auto&&, auto&&)
            {
                if (m_core)
                {
                    m_core->RemoveDraftField(index);
                }
            });
            buttons.Children().Append(remove);
        }

        line.Children().Append(inputs);
        Grid::SetColumn(buttons, 1);
        line.Children().Append(buttons);
        rows.Children().Append(line);
        if (first)
        {
            m_firsts.emplace_back(role, first);
        }
    }

    // What an item has besides its fields, each there if the core says the thing that is
    // being edited has it: a Send is not filed, and asks for nothing again.
    void ItemEditor::AddOptions(NwDraft const* draft)
    {
        StackPanel rows;
        rows.Spacing(12);
        rows.Padding(Thickness{ 16, 12, 16, 12 });

        if (nw_draft_has(draft, NW_DRAFT_PART_FOLDER))
        {
            ComboBox folder;
            folder.Header(box_value(nw::Word(L"EditorFolder")));
            folder.HorizontalAlignment(HorizontalAlignment::Stretch);
            auto names = std::make_shared<std::vector<std::optional<std::wstring>>>();
            folder.Items().Append(box_value(nw::Word(L"EditorNoFolder")));
            names->push_back(std::nullopt);
            auto count = nw_draft_folder_count(draft);
            for (size_t at = 0; at < count; ++at)
            {
                auto name = nw::Wide(nw_draft_folder_name(draft, at));
                folder.Items().Append(box_value(hstring{ name }));
                names->push_back(name);
            }
            auto in = nw::Wide(nw_draft_folder(draft));
            int32_t chosen = 0;
            for (size_t at = 1; at < names->size(); ++at)
            {
                if (!in.empty() && *(*names)[at] == in)
                {
                    chosen = static_cast<int32_t>(at);
                }
            }
            folder.SelectedIndex(chosen);
            AutomationProperties::SetAutomationId(folder, L"EditorFolder");
            folder.SelectionChanged([this, names](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                auto at = sender.as<ComboBox>().SelectedIndex();
                if (!m_isBuilding && m_core && at >= 0 && static_cast<size_t>(at) < names->size())
                {
                    m_core->SetDraftFolder((*names)[at]);
                }
            });
            rows.Children().Append(folder);
        }
        auto option = [this, &rows, draft](NwDraftPart part, wchar_t const* word, wchar_t const* id, bool isOn, void (nw::Core::*set)(bool))
        {
            if (!nw_draft_has(draft, part))
            {
                return;
            }
            CheckBox box;
            box.Content(box_value(nw::Word(word)));
            box.IsChecked(isOn);
            AutomationProperties::SetAutomationId(box, id);
            auto said = [this, set](bool yes)
            {
                if (!m_isBuilding && m_core)
                {
                    ((*m_core).*set)(yes);
                }
            };
            box.Checked([said](auto&&, auto&&) { said(true); });
            box.Unchecked([said](auto&&, auto&&) { said(false); });
            rows.Children().Append(box);
        };
        option(NW_DRAFT_PART_FAVORITE, L"EditorFavorite", L"EditorFavorite", nw_draft_favorite(draft), &nw::Core::SetDraftFavorite);
        option(NW_DRAFT_PART_REPROMPT, L"EditorReprompt", L"EditorReprompt", nw_draft_reprompt(draft), &nw::Core::SetDraftReprompt);

        if (rows.Children().Size() > 0)
        {
            Border card;
            card.Style(nw::Styled(L"FieldCard"));
            card.Margin(Thickness{ 0, 8, 0, 0 });
            card.Child(rows);
            Form().Children().Append(card);
        }
    }
}
