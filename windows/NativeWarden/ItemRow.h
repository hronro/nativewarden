#pragma once

#include "ItemRow.g.h"

namespace winrt::NativeWarden::implementation
{
    // One line of the list of items: what the core says of the item, and the picture this
    // app has for its kind.
    struct ItemRow : ItemRowT<ItemRow>
    {
        ItemRow(hstring const& id, hstring const& name, hstring const& secondLine, hstring const& glyph)
            : m_id(id), m_name(name), m_secondLine(secondLine), m_glyph(glyph)
        {
        }

        hstring Id() const { return m_id; }
        hstring Name() const { return m_name; }
        hstring SecondLine() const { return m_secondLine; }
        hstring Glyph() const { return m_glyph; }
        hstring ToString() const { return m_name; }

    private:
        hstring m_id;
        hstring m_name;
        hstring m_secondLine;
        hstring m_glyph;
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct ItemRow : ItemRowT<ItemRow, implementation::ItemRow>
    {
    };
}
