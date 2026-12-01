#pragma once

#include "VaultPage.g.h"
#include "Core.h"
#include "ItemEditor.xaml.h"
#include "ItemRow.h"
#include "SettingsView.xaml.h"

namespace winrt::NativeWarden::implementation
{
    // The open vault: the places to look in, the items of the one that is chosen, and the
    // item that is selected. Which places there are and which is shown, which items match
    // and why there are none, what each field of an item is and what can be done with it,
    // and when the master password is asked for again are the core's to say. This draws
    // them, and passes on what is chosen.
    struct VaultPage : VaultPageT<VaultPage>
    {
        VaultPage()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~VaultPage();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnPlaceChosen(Microsoft::UI::Xaml::Controls::NavigationView const&, Microsoft::UI::Xaml::Controls::NavigationViewSelectionChangedEventArgs const&);
        void OnItemChosen(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const&);
        void OnListKey(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const&);
        void OnNewMenuOpening(Windows::Foundation::IInspectable const&, Windows::Foundation::IInspectable const&);
        void OnRenameFolder(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnDeleteFolder(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCopyLink(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnRemoveSendPassword(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnEdit(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnFavorite(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnAttach(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTrash(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnRestore(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnDelete(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        // One field of the selected item, as it is drawn.
        struct FieldRow
        {
            size_t index{ 0 };
            NwFieldRole role{ NW_FIELD_ROLE_CUSTOM };
            NwValueKind kind{ NW_VALUE_KIND_TEXT };
            bool isConcealed{ false };
            bool isRevealed{ false };
            // The value where it is not concealed, as the core gave it.
            std::wstring plain;
            Microsoft::UI::Xaml::Controls::TextBlock value{ nullptr };
            Microsoft::UI::Xaml::Controls::TextBlock time{ nullptr };
            Microsoft::UI::Xaml::Controls::FontIcon revealIcon{ nullptr };
            Microsoft::UI::Xaml::Controls::Button revealButton{ nullptr };
            Microsoft::UI::Xaml::Controls::Button copyButton{ nullptr };
            // How long the code that is showing is still good for.
            uint32_t secondsLeft{ 0 };
        };

        // One of the passwords the item had before, as it is drawn.
        struct PastRow
        {
            bool isRevealed{ false };
            Microsoft::UI::Xaml::Controls::TextBlock value{ nullptr };
            Microsoft::UI::Xaml::Controls::FontIcon revealIcon{ nullptr };
            Microsoft::UI::Xaml::Controls::Button revealButton{ nullptr };
            Microsoft::UI::Xaml::Controls::Button copyButton{ nullptr };
        };

        void Update();
        // The commands beside an item, the one line about the vault, and what went wrong.
        void ShowCommands(nw::Snapshot const& snapshot);
        void ShowStatus(nw::Snapshot const& snapshot);
        // A card for a group of rows in the detail, under a heading, and a line between two rows.
        Microsoft::UI::Xaml::Controls::StackPanel AddCard(hstring const& title);
        void AddDivider(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void AddPastPassword(Microsoft::UI::Xaml::Controls::StackPanel const& rows, nw::Snapshot const& snapshot, size_t index);
        void AddAttachment(Microsoft::UI::Xaml::Controls::StackPanel const& rows, nw::Snapshot const& snapshot, size_t index);
        void ShowPast(size_t index);
        void CopyPast(size_t index);
        void SaveAttachment(size_t index);
        // What makes `ssh` use the selected item's key for one server, on the item's own
        // page: a way to save the file that holds the key's public half, and a way to copy
        // the lines that name it. What goes in both is the core's to say.
        void AddSshSetup();
        void SaveSshPublicKey();
        void CopySshConfig();
        // Asks for the name of a folder: of a new one, or another for the one that has
        // `current`. What the core makes of the name is the core's to say.
        winrt::fire_and_forget AskFolderName(std::wstring current);
        void ShowPlaces(nw::Snapshot const& snapshot);
        void ShowItems(nw::Snapshot const& snapshot);
        void ShowDetail(nw::Snapshot const& snapshot);
        void AddField(Microsoft::UI::Xaml::Controls::StackPanel const& rows, nw::Snapshot const& snapshot, size_t index);
        void FollowPasswordAsk(nw::Snapshot const& snapshot);
        winrt::fire_and_forget AskForPassword(std::wstring itemName, bool wasWrong);

        // Tells the core that something is wanted of the item, and does it if the core
        // says it can be had now. Where it cannot, the core asks for the master password,
        // keeps what was wanted, and hands it back to be done once it has been given.
        void Want(NwWanted wanted, size_t index = 0);
        // Does what was wanted of the item, which the core has said can be had.
        void Perform(NwWanted wanted, size_t index);
        void ToggleReveal(size_t field);
        void ShowField(size_t field);
        void CopyField(size_t field);
        void ShowValue(FieldRow& row);
        void ShowCode(FieldRow& row);
        void OnSecond();
        // Says on the button that copied that it did, for a moment. A button that is a
        // picture alone says it in its name as well; one with words beside its picture,
        // which is then given, keeps its words.
        void ConfirmCopied(Microsoft::UI::Xaml::Controls::Button const& button, Microsoft::UI::Xaml::Controls::FontIcon const& besideWords = nullptr);
        void EndConfirmation();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Set while what the core says is being put on the screen, so that the selections
        // this makes are not taken for the user's.
        bool m_isApplying{ false };

        bool m_hasShown{ false };
        // Whether the settings are showing in place of the vault: which of the two is on
        // the screen is this window's own affair, as a window of settings would be.
        bool m_isShowingSettings{ false };
        uint64_t m_placesRevision{ 0 };
        uint64_t m_itemsRevision{ 0 };
        uint64_t m_detailRevision{ 0 };
        Windows::Foundation::Collections::IObservableVector<Windows::Foundation::IInspectable> m_rows{ nullptr };
        // The places as they are listed, each where the core has it among its places.
        std::vector<Microsoft::UI::Xaml::Controls::NavigationViewItem> m_places;

        // The selected item, and its fields as they are drawn.
        std::wstring m_itemId;
        std::vector<FieldRow> m_fields;
        std::vector<PastRow> m_past;
        // The buttons beside the item's files, which can be pressed when the core says so.
        std::vector<Microsoft::UI::Xaml::Controls::Button> m_saveButtons;
        std::vector<Microsoft::UI::Xaml::Controls::Button> m_removeButtons;
        // The buttons that set `ssh` up for the item's key, the picture on the one that
        // copies, and where it is said that the file could not be saved.
        std::vector<Microsoft::UI::Xaml::Controls::Button> m_sshButtons;
        Microsoft::UI::Xaml::Controls::FontIcon m_sshCopyIcon{ nullptr };
        Microsoft::UI::Xaml::Controls::InfoBar m_sshProblem{ nullptr };
        // The icons of websites that have been asked of the core, by host, until the core
        // says there are others to ask for.
        std::map<std::wstring, Microsoft::UI::Xaml::Media::ImageSource> m_icons;
        uint64_t m_iconsRevision{ 0 };
        Microsoft::UI::Xaml::Media::ImageSource IconOf(std::wstring const& host);
        // The picture beside the selected item: where it is drawn, the host whose icon it
        // is if the core named one, and the picture of the item's kind for where there is
        // no icon. It is drawn again by itself when an icon turns up.
        Microsoft::UI::Xaml::Controls::Grid m_detailPicture{ nullptr };
        std::wstring m_detailIconHost;
        hstring m_detailGlyph;
        void ShowDetailPicture();
        // The things in the menu of what can be made, with the command each one is.
        std::vector<std::pair<Microsoft::UI::Xaml::Controls::MenuFlyoutItem, NwCommand>> m_makes;
        Microsoft::UI::Xaml::DispatcherTimer m_clock{ nullptr };
        winrt::event_token m_tick{};
        // The button that says it copied, while it says so, and what ends that.
        Microsoft::UI::Xaml::Controls::Button m_copied{ nullptr };
        Microsoft::UI::Xaml::Controls::FontIcon m_copiedBesideWords{ nullptr };
        Microsoft::UI::Xaml::DispatcherTimer m_confirming{ nullptr };
        winrt::event_token m_confirmed{};

        // The question that is on the screen, while one is.
        Microsoft::UI::Xaml::Controls::ContentDialog m_question{ nullptr };
        Microsoft::UI::Dispatching::DispatcherQueueTimer m_askAgain{ nullptr };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct VaultPage : VaultPageT<VaultPage, implementation::VaultPage>
    {
    };
}
