#pragma once

#include "ItemEditor.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // The editor: an item as it is being made or changed. What there is to edit, in which
    // groups and with which control each, what can be added to a group and what the core
    // can make for a field, and whether the item can be saved are the core's to say. This
    // draws the form the core describes and passes on what is typed and chosen. It draws
    // the form again only when the core says the draft is another: never under the hands
    // of whoever is typing.
    struct ItemEditor : ItemEditorT<ItemEditor>
    {
        ItemEditor()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~ItemEditor();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnSave(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCancel(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void Update();
        void Rebuild(NwEditing editing);
        // One field of the draft, by its place among them, as a row of a card.
        void AddField(Microsoft::UI::Xaml::Controls::StackPanel const& rows, NwDraft const* draft, size_t index);
        // What the item has besides its fields: a folder, being a favourite, asking again.
        void AddOptions(NwDraft const* draft);

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Set while the form is being drawn, so that what the drawing chooses is not taken
        // for a choice of the user's.
        bool m_isBuilding{ false };
        bool m_hasBuilt{ false };
        NwEditing m_editing{ NW_EDITING_NONE };
        uint64_t m_revision{ 0 };
        // The kind of field that was just asked for, whose newest one gets the cursor once
        // the form has been drawn with it.
        std::optional<NwFieldRole> m_added;
        // For each field, the first control of its row, to put the cursor in.
        std::vector<std::pair<NwFieldRole, Microsoft::UI::Xaml::Controls::Control>> m_firsts;
        Microsoft::UI::Xaml::Controls::Control m_name{ nullptr };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct ItemEditor : ItemEditorT<ItemEditor, implementation::ItemEditor>
    {
    };
}
