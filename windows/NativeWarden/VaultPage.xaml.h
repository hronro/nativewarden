#pragma once

#include "VaultPage.g.h"
#include "Core.h"
#include "ItemRow.h"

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

        void Update();
        void ShowPlaces(nw::Snapshot const& snapshot);
        void ShowItems(nw::Snapshot const& snapshot);
        void ShowDetail(nw::Snapshot const& snapshot);
        void AddField(Microsoft::UI::Xaml::Controls::StackPanel const& rows, nw::Snapshot const& snapshot, size_t index);
        void FollowPasswordAsk(nw::Snapshot const& snapshot);
        winrt::fire_and_forget AskForPassword(std::wstring itemName, bool wasWrong);

        // Does something with what the item has, once the core says it can be had: at once,
        // or after the master password, for an item that keeps the thing for after that.
        void Having(NwWanted wanted, size_t field, std::function<void()> action);
        void ToggleReveal(size_t row);
        void CopyField(size_t row);
        void ShowValue(FieldRow& row);
        void ShowCode(FieldRow& row);
        void OnSecond();
        // Says on the button that copied that it did, for a moment.
        void ConfirmCopied(Microsoft::UI::Xaml::Controls::Button const& button);
        void EndConfirmation();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Set while what the core says is being put on the screen, so that the selections
        // this makes are not taken for the user's.
        bool m_isApplying{ false };

        bool m_hasShown{ false };
        uint64_t m_placesRevision{ 0 };
        uint64_t m_itemsRevision{ 0 };
        uint64_t m_detailRevision{ 0 };
        Windows::Foundation::Collections::IObservableVector<Windows::Foundation::IInspectable> m_rows{ nullptr };
        // The places as they are listed, each where the core has it among its places.
        std::vector<Microsoft::UI::Xaml::Controls::NavigationViewItem> m_places;

        // The selected item, and its fields as they are drawn.
        std::wstring m_itemId;
        std::vector<FieldRow> m_fields;
        Microsoft::UI::Xaml::DispatcherTimer m_clock{ nullptr };
        winrt::event_token m_tick{};
        // The button that says it copied, while it says so, and what ends that.
        Microsoft::UI::Xaml::Controls::Button m_copied{ nullptr };
        Microsoft::UI::Xaml::DispatcherTimer m_confirming{ nullptr };
        winrt::event_token m_confirmed{};

        // What was wanted of an item that asks for the master password first, to be done
        // once the core has been given it, and the item it was wanted of.
        struct Wanted
        {
            std::wstring itemId;
            std::function<void()> action;
        };
        std::optional<Wanted> m_afterPassword;
        // The question that is on the screen, while one is.
        Microsoft::UI::Xaml::Controls::ContentDialog m_question{ nullptr };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct VaultPage : VaultPageT<VaultPage, implementation::VaultPage>
    {
    };
}
