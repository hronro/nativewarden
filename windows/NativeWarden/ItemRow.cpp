#include "pch.h"
#include "ItemRow.h"
#if __has_include("ItemRow.g.cpp")
#include "ItemRow.g.cpp"
#endif

namespace winrt::NativeWarden::implementation
{
    void ItemRow::Icon(Microsoft::UI::Xaml::Media::ImageSource const& icon)
    {
        if (m_icon == icon)
        {
            return;
        }
        m_icon = icon;
        // Whoever draws the row draws its picture again: the icon, or the picture of the
        // item's kind where there is none.
        for (auto name : { L"Icon", L"HasIcon", L"HasNoIcon" })
        {
            m_changed(*this, Microsoft::UI::Xaml::Data::PropertyChangedEventArgs{ name });
        }
    }
}
