#pragma once

#include "ItemRow.g.h"

namespace winrt::NativeWarden::implementation
{
    // One line of the list of items: what the core says of the item, and the picture this
    // app has for its kind, or the icon of its website once the core has one.
    struct ItemRow : ItemRowT<ItemRow>
    {
        ItemRow(hstring const& id, hstring const& name, hstring const& secondLine, hstring const& glyph,
                hstring const& iconHost, Microsoft::UI::Xaml::Media::ImageSource const& icon)
            : m_id(id), m_name(name), m_secondLine(secondLine), m_glyph(glyph), m_iconHost(iconHost), m_icon(icon)
        {
        }

        hstring Id() const { return m_id; }
        hstring Name() const { return m_name; }
        hstring SecondLine() const { return m_secondLine; }
        hstring Glyph() const { return m_glyph; }
        hstring IconHost() const { return m_iconHost; }
        Microsoft::UI::Xaml::Media::ImageSource Icon() const { return m_icon; }
        void Icon(Microsoft::UI::Xaml::Media::ImageSource const& icon);
        bool HasIcon() const { return m_icon != nullptr; }
        bool HasNoIcon() const { return m_icon == nullptr; }
        hstring ToString() const { return m_name; }

        winrt::event_token PropertyChanged(Microsoft::UI::Xaml::Data::PropertyChangedEventHandler const& handler)
        {
            return m_changed.add(handler);
        }
        void PropertyChanged(winrt::event_token const& token) noexcept { m_changed.remove(token); }

    private:
        hstring m_id;
        hstring m_name;
        hstring m_secondLine;
        hstring m_glyph;
        hstring m_iconHost;
        Microsoft::UI::Xaml::Media::ImageSource m_icon{ nullptr };
        winrt::event<Microsoft::UI::Xaml::Data::PropertyChangedEventHandler> m_changed;
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct ItemRow : ItemRowT<ItemRow, implementation::ItemRow>
    {
    };
}
