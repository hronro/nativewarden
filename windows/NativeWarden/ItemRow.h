#pragma once

#include "ItemRow.g.h"

namespace winrt::NativeWarden::implementation
{
    // One line of the list of items: what the core says of the item, and the picture this
    // app has for its kind.
    struct ItemRow : ItemRowT<ItemRow>
    {
        ItemRow(hstring const& id, hstring const& name, hstring const& secondLine, hstring const& glyph,
                Microsoft::UI::Xaml::Media::ImageSource const& icon)
            : m_id(id), m_name(name), m_secondLine(secondLine), m_glyph(glyph), m_icon(icon)
        {
        }

        hstring Id() const { return m_id; }
        hstring Name() const { return m_name; }
        hstring SecondLine() const { return m_secondLine; }
        hstring Glyph() const { return m_glyph; }
        Microsoft::UI::Xaml::Media::ImageSource Icon() const { return m_icon; }
        bool HasIcon() const { return m_icon != nullptr; }
        bool HasNoIcon() const { return m_icon == nullptr; }
        hstring ToString() const { return m_name; }

    private:
        hstring m_id;
        hstring m_name;
        hstring m_secondLine;
        hstring m_glyph;
        Microsoft::UI::Xaml::Media::ImageSource m_icon{ nullptr };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct ItemRow : ItemRowT<ItemRow, implementation::ItemRow>
    {
    };
}
