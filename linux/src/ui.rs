//! Small pieces the app's screens are put together from.

use std::{cell::Cell, rc::Rc};

use adw::prelude::*;
use gtk::{glib, pango};
use nw_core::{CharacterKind, character_kind};
use zeroize::Zeroizing;

/// Makes a closure for a signal out of a method call on something held in an `Rc`, holding it
/// weakly: a widget's signal must not keep alive the screen that owns the widget.
///
/// `weakly!(&this => move |me, button| me.clicked(button))` is a closure taking `button` that
/// does nothing once `this` is gone. With `else value`, it then returns `value`.
macro_rules! weakly {
    ($this:expr => move |$me:ident $(, $argument:pat_param)*| $body:expr) => {{
        let weak = std::rc::Rc::downgrade($this);
        move |$($argument),*| {
            if let Some($me) = weak.upgrade() {
                $body
            }
        }
    }};
    ($this:expr, else $otherwise:expr => move |$me:ident $(, $argument:pat_param)*| $body:expr) => {{
        let weak = std::rc::Rc::downgrade($this);
        move |$($argument),*| match weak.upgrade() {
            Some($me) => $body,
            None => $otherwise,
        }
    }};
}
pub(crate) use weakly;

/// The app's own additions to the Adwaita stylesheet.
const STYLE: &str = "
/* A value where every character counts, such as a password or a key. Of a row, that is the
   value alone, not what it is called. */
row.exact .subtitle,
label.exact,
textview.exact {
  font-family: monospace;
}
/* The square an item's icon is in, in the list and above an item. A website's own icon fills
   it, cut to its rounded corners; the symbol for a kind of item sits smaller in its middle. */
.item-icon {
  background-color: alpha(currentColor, 0.08);
  border-radius: 8px;
}
.item-icon.large {
  border-radius: 12px;
}
";

/// Sets up what everything shown on the default display shares: the app's stylesheet, and
/// the icons that are built into the program.
pub fn load_style() {
    let Some(display) = gtk::gdk::Display::default() else {
        return;
    };
    crate::icons::register();
    // Where nothing says how fine the display is, GTK reports that as "unknown", and
    // libadwaita 1.5 then scales the widths at which the window folds its panes by it, so
    // they never fold. Unknown is taken for the usual 96 dots per inch, as GTK itself does.
    if let Some(settings) = gtk::Settings::default()
        && settings.gtk_xft_dpi() <= 0
    {
        settings.set_gtk_xft_dpi(96 * 1024);
    }
    let provider = gtk::CssProvider::new();
    provider.load_from_string(STYLE);
    gtk::style_context_add_provider_for_display(
        &display,
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
}

/// A button that shows only an icon, with `tooltip` saying what it does, to sighted people and
/// to assistive technology alike.
pub fn icon_button(icon: &str, tooltip: &str) -> gtk::Button {
    let button = gtk::Button::builder()
        .icon_name(icon)
        .tooltip_text(tooltip)
        .valign(gtk::Align::Center)
        .build();
    button.add_css_class("flat");
    button.update_property(&[gtk::accessible::Property::Label(tooltip)]);
    button
}

/// A wide rounded button, as at the bottom of a form.
pub fn pill_button(label: &str) -> gtk::Button {
    let button = gtk::Button::builder()
        .label(label)
        .halign(gtk::Align::Center)
        .build();
    button.add_css_class("pill");
    button
}

/// A line of text that wraps, set to the start of its box.
pub fn paragraph(text: &str) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .wrap(true)
        .wrap_mode(pango::WrapMode::WordChar)
        .xalign(0.0)
        .build()
}

/// A wrapping line in the color of an error, hidden while it has nothing to say.
pub fn problem_label() -> gtk::Label {
    let label = paragraph("");
    label.add_css_class("error");
    label.set_justify(gtk::Justification::Center);
    label.set_xalign(0.5);
    label.set_selectable(true);
    label.set_visible(false);
    label
}

/// Shows `text` in a label made by [`problem_label`], or hides it when there is none.
pub fn show_problem(label: &gtk::Label, text: Option<&str>) {
    label.set_label(text.unwrap_or_default());
    label.set_visible(text.is_some());
}

/// Puts `content` in a scrolling column of readable width, as forms and details are shown.
pub fn column(content: &impl IsA<gtk::Widget>, width: i32) -> gtk::ScrolledWindow {
    let clamp = adw::Clamp::builder()
        .maximum_size(width)
        .child(content)
        .margin_top(24)
        .margin_bottom(24)
        .margin_start(12)
        .margin_end(12)
        .build();
    gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&clamp)
        .vexpand(true)
        .build()
}

/// A row that shows `value` under what it is called, where both are text as it is and never
/// markup: what is in a vault may hold any character.
///
/// Rows read their text as markup unless told otherwise, and they must be told before they
/// are given any, so this is the one place such rows are made.
pub fn plain_row(title: &str, value: &str) -> adw::ActionRow {
    let row = adw::ActionRow::new();
    row.set_use_markup(false);
    row.set_title(title);
    row.set_subtitle(value);
    row
}

/// A secret as markup that tells its digits and its punctuation from its letters by color, so
/// that a zero is not taken for an O. Which is which is the core's to say, so that every app
/// colors a secret the same way. Everything in it is escaped: a secret is never markup.
pub fn secret_markup(secret: &str) -> Zeroizing<String> {
    // Adwaita's blue and orange, in the shades meant for text on a light or a dark style.
    let (digit, other) = if adw::StyleManager::default().is_dark() {
        ("#78aeed", "#ffbe6f")
    } else {
        ("#1c71d8", "#c64600")
    };
    let mut markup = Zeroizing::new(String::with_capacity(secret.len() * 8));
    for character in secret.chars() {
        let color = match character_kind(character) {
            CharacterKind::Letter => None,
            CharacterKind::Digit => Some(digit),
            CharacterKind::Other => Some(other),
        };
        if let Some(color) = color {
            markup.push_str("<span foreground=\"");
            markup.push_str(color);
            markup.push_str("\">");
        }
        match character {
            '&' => markup.push_str("&amp;"),
            '<' => markup.push_str("&lt;"),
            '>' => markup.push_str("&gt;"),
            '\'' => markup.push_str("&apos;"),
            '"' => markup.push_str("&quot;"),
            // Markup has no way to write most control characters, so they are shown as the
            // sign for something that cannot be shown.
            control if control.is_control() && !matches!(control, '\t' | '\n') => {
                markup.push('\u{fffd}');
            }
            plain => markup.push(plain),
        }
        if color.is_some() {
            markup.push_str("</span>");
        }
    }
    markup
}

/// A small ring that empties as time runs out, as beside a verification code.
pub struct Ring {
    /// The ring's widget.
    pub area: gtk::DrawingArea,
    /// How much of the time is left, from one down to zero.
    left: Rc<Cell<f64>>,
}

impl Ring {
    /// A full ring.
    pub fn new() -> Self {
        let left = Rc::new(Cell::new(1.0));
        let area = gtk::DrawingArea::builder()
            .content_width(18)
            .content_height(18)
            .valign(gtk::Align::Center)
            .build();
        area.set_draw_func({
            let left = left.clone();
            move |area, drawing, width, height| {
                // Drawn in the color of the text beside it, whatever the style is.
                let color = area.color();
                let (red, green, blue) = (
                    f64::from(color.red()),
                    f64::from(color.green()),
                    f64::from(color.blue()),
                );
                let (width, height) = (f64::from(width), f64::from(height));
                let radius = width.min(height) / 2.0 - 2.0;
                let top = -std::f64::consts::FRAC_PI_2;
                drawing.set_line_width(2.5);
                drawing.set_source_rgba(red, green, blue, 0.2);
                drawing.arc(
                    width / 2.0,
                    height / 2.0,
                    radius,
                    0.0,
                    std::f64::consts::TAU,
                );
                let _ = drawing.stroke();
                drawing.set_source_rgba(red, green, blue, f64::from(color.alpha()));
                drawing.arc(
                    width / 2.0,
                    height / 2.0,
                    radius,
                    top,
                    top + std::f64::consts::TAU * left.get(),
                );
                let _ = drawing.stroke();
            }
        });
        Self { area, left }
    }

    /// Shows how much of the time is left, from one down to zero.
    pub fn set(&self, left: f64) {
        self.left.set(left.clamp(0.0, 1.0));
        self.area.queue_draw();
    }
}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

/// Closes `dialog`, however lately it was presented.
///
/// libadwaita 1.5 opens a dialog two frames after it is presented, and until then closing it
/// does nothing: the dialog would open after all, with nothing left to ask. A dialog says so
/// when a close takes hold, so one that did not say so is closed once more, as it opens.
/// It is never closed a second time otherwise: newer versions do not stand for that.
pub fn close_for_good(dialog: &impl IsA<adw::Dialog>) {
    let dialog = dialog.as_ref();
    let closed = Rc::new(Cell::new(false));
    dialog.connect_closed({
        let closed = closed.clone();
        move |_| closed.set(true)
    });
    dialog.force_close();
    if closed.get() {
        return;
    }
    dialog.add_tick_callback(move |dialog, _| {
        if closed.get() || dialog.parent().is_none() {
            return glib::ControlFlow::Break;
        }
        if dialog.child().is_some_and(|content| content.is_mapped()) {
            dialog.force_close();
            return glib::ControlFlow::Break;
        }
        glib::ControlFlow::Continue
    });
}

/// The widget named `name` under `root`, as a `W`. Widgets a person acts on are named, so
/// that the tests find them the way a person would, by what they are.
pub fn find<W: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, name: &str) -> Option<W> {
    let root = root.upcast_ref::<gtk::Widget>();
    if root.widget_name() == name
        && let Some(found) = root.downcast_ref::<W>()
    {
        return Some(found.clone());
    }
    let mut child = root.first_child();
    while let Some(widget) = child {
        if let Some(found) = find::<W>(&widget, name) {
            return Some(found);
        }
        child = widget.next_sibling();
    }
    None
}

/// Runs `later` once the main loop is next idle, on the main thread.
pub fn soon(later: impl FnOnce() + 'static) {
    glib::idle_add_local_once(later);
}
