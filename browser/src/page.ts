// Page-side helpers injected via `chrome.scripting.executeScript` to inspect input fields
// and fill values.
//
// Each exported function runs in the active tab's isolated extension world and must be
// completely self-contained, since `executeScript` serializes only the function body.
//
// Neither function makes policy decisions: `look` reports the input metadata of the frame it
// runs in so the NativeWarden app can decide which frame and fields receive the username,
// password, or TOTP code, and `fill` writes the values the app returns. The popup runs `look`
// in every frame of the tab the browser lets the extension into.
//
// Field metadata includes approximate screen coordinates so the desktop app can anchor
// follow-up UI (such as a TOTP code panel) beside the filled fields.

import type { Fill, PageField } from "./messages.js";

/** Maximum number of input fields inspected on a page, across all its frames. */
export const MOST_FIELDS = 2000;

/** What `look` reports of the frame it runs in. */
export interface Seen {
  /** The frame's own address. */
  page: string;
  /** The frame's origin, as its document has it (`null` in a sandboxed frame). */
  origin: string;
  fields: PageField[];
  /**
   * Frames inside this one, by the web addresses they are named by, and whether each is
   * visible and big enough to show a field.
   */
  frames: { page: string; shown: boolean }[];
}

/**
 * Collects metadata for the frame's input elements, including those inside shadow roots.
 * References to the DOM elements are cached in the extension's isolated world so `fill` can
 * address them by index.
 *
 * Inputs that can never take a username, password, or code (hidden fields, checkboxes,
 * buttons, and the like) are left out. Open shadow roots are searched, and closed ones on
 * custom elements, where the extension can open them. `zoom` is the tab's zoom factor from
 * `tabs.getZoom`, which page scripts cannot read directly and which is needed to convert
 * viewport coordinates to screen coordinates.
 */
export function look(most: number, zoom: number): Seen {
  const own = window as Window & { mozInnerScreenX?: number; mozInnerScreenY?: number };
  const page = location.href;
  const origin = String(window.origin ?? location.origin);
  try {
    const text = (value: string | null): string => String(value ?? "").slice(0, 200);
    // Text shown to people, with its white space collapsed.
    const words = (value: string | null | undefined): string =>
      String(value ?? "")
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 100);
    const never = ["hidden", "checkbox", "radio", "submit", "button", "image", "reset", "file", "range", "color"];
    const inputs: HTMLInputElement[] = [];
    const forms: Element[] = Array.from(document.forms);
    const frames: Element[] = [];
    const dom = (globalThis as { chrome?: { dom?: { openOrClosedShadowRoot?: (one: HTMLElement) => ShadowRoot | null } } })
      .chrome?.dom;
    const closedRootOf = (one: Element): ShadowRoot | null => {
      try {
        const firefox = one as Element & { openOrClosedShadowRoot?: () => ShadowRoot | null };
        if (typeof firefox.openOrClosedShadowRoot === "function") return firefox.openOrClosedShadowRoot();
        return dom?.openOrClosedShadowRoot?.(one as HTMLElement) ?? null;
      } catch {
        return null;
      }
    };
    const walk = (root: Document | ShadowRoot): void => {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
      for (let node = walker.nextNode(); node && inputs.length < most; node = walker.nextNode()) {
        const one = node as Element;
        const name = one.localName;
        if (name === "input") {
          if (!never.includes((one as HTMLInputElement).type)) inputs.push(one as HTMLInputElement);
        } else if (name === "iframe" || name === "frame") {
          frames.push(one);
        } else if (name === "form" && root !== document) {
          forms.push(one);
        }
        const inside = one.shadowRoot ?? (name.includes("-") ? closedRootOf(one) : null);
        if (inside) walk(inside);
      }
    };
    walk(document);

    // Returns whether the element is rendered and not hidden by CSS.
    const isShown = (one: Element): boolean =>
      typeof one.checkVisibility === "function"
        ? one.checkVisibility({ checkVisibilityCSS: true, visibilityProperty: true })
        : getComputedStyle(one).visibility === "visible";
    // Return the element's viewport bounding box if it is visible, or null otherwise. A field
    // wholly before the start of the page, where some websites hide fields, cannot be scrolled
    // to and counts as hidden.
    const boxOf = (input: HTMLInputElement): DOMRect | null => {
      const box = input.getBoundingClientRect();
      if (box.width === 0 || box.height === 0) return null;
      if (box.right + scrollX <= 0 || box.bottom + scrollY <= 0) return null;
      return isShown(input) ? box : null;
    };
    // Text naming the field: its labels, ARIA label, the elements naming it, and its title.
    const labelOf = (input: HTMLInputElement): string => {
      const said = Array.from(input.labels ?? [], (label) => label.textContent ?? "");
      said.push(input.getAttribute("aria-label") ?? "");
      const root = input.getRootNode() as Document | ShadowRoot;
      for (const id of (input.getAttribute("aria-labelledby") ?? "").split(/\s+/)) {
        if (id) said.push(root.getElementById?.(id)?.textContent ?? "");
      }
      said.push(input.title);
      return words(said.join(" "));
    };

    // Find where this frame's viewport starts within the tab's, while every frame above is of
    // the same origin, and the tab's top window. Firefox reports a frame's position on screen
    // directly (`mozInnerScreenX`/`mozInnerScreenY`); in Chromium, estimate it from the outer
    // window frame assuming the viewport sits at the bottom beneath the browser chrome, which
    // needs the top window. A frame below one of another origin reports no screen positions.
    let across = 0;
    let down = 0;
    let topWindow: Window | null = window;
    for (let at: Window = window; at !== at.parent; at = at.parent) {
      let holder: Element | null = null;
      try {
        holder = at.frameElement;
      } catch {
        holder = null;
      }
      if (!holder) {
        topWindow = null;
        break;
      }
      const box = holder.getBoundingClientRect();
      across += box.left + holder.clientLeft;
      down += box.top + holder.clientTop;
      topWindow = at.parent;
    }
    const enlarged = zoom > 0 ? zoom : 1;
    let left: number | null = null;
    let top: number | null = null;
    if (typeof own.mozInnerScreenX === "number" && typeof own.mozInnerScreenY === "number") {
      left = own.mozInnerScreenX * enlarged;
      top = own.mozInnerScreenY * enlarged;
    } else if (topWindow) {
      const border = Math.max(0, (topWindow.outerWidth - topWindow.innerWidth * enlarged) / 2);
      left = topWindow.screenX + border + across * enlarged;
      top =
        topWindow.screenY +
        Math.max(0, topWindow.outerHeight - topWindow.innerHeight * enlarged - border) +
        down * enlarged;
    }
    const onScreen = (box: DOMRect) =>
      left === null || top === null
        ? null
        : {
            x: Math.round(left + box.left * enlarged),
            y: Math.round(top + box.top * enlarged),
            width: Math.round(box.width * enlarged),
            height: Math.round(box.height * enlarged),
          };

    // The focused element, inside open shadow roots too.
    let focused = document.activeElement;
    while (focused?.shadowRoot?.activeElement) focused = focused.shadowRoot.activeElement;
    (globalThis as { nativewardenSaw?: { page: string; inputs: HTMLInputElement[] } }).nativewardenSaw = {
      page,
      inputs,
    };
    return {
      page,
      origin,
      fields: inputs.map((input, field) => {
        const form = input.form ? forms.indexOf(input.form) : -1;
        const box = boxOf(input);
        return {
          field,
          kind: text(input.type).toLowerCase(),
          autocomplete: text(input.getAttribute("autocomplete")).toLowerCase(),
          name: text(input.getAttribute("name")),
          id: text(input.id),
          placeholder: words(input.getAttribute("placeholder")),
          label: labelOf(input),
          form: form >= 0 ? form : null,
          shown: box !== null,
          editable: !input.disabled && !input.readOnly,
          focused: input === focused,
          screen: box ? onScreen(box) : null,
        };
      }),
      // A frame too small to show a field (such as a 1×1 frame that only runs a script) cannot
      // hold a login form, so it does not count as shown.
      frames: frames.flatMap((frame) => {
        const named = (frame as HTMLIFrameElement).src;
        if (!/^https?:/i.test(named)) return [];
        const box = frame.getBoundingClientRect();
        return [{ page: named, shown: box.width >= 30 && box.height >= 15 && isShown(frame) }];
      }),
    };
  } catch {
    // Report the frame with nothing in it rather than fail the whole page.
    return { page, origin, fields: [], frames: [] };
  }
}

/**
 * Fills the given values into the elements previously collected by `look` and returns the
 * number of fields filled. Does nothing if the page URL has changed since `look` ran.
 *
 * Uses the native `HTMLInputElement.prototype.value` setter and dispatches `input` and
 * `change` events so frameworks like React or Vue pick up the new values.
 */
export function fill(fills: Fill[], page: string, atOnce: boolean): number {
  const kept = globalThis as {
    nativewardenSaw?: { page: string; inputs: HTMLInputElement[] };
    nativewardenFilledAtOnce?: boolean;
  };
  const saw = kept.nativewardenSaw;
  delete kept.nativewardenSaw;
  if (!saw || saw.page !== page || location.href !== page) return 0;
  const put = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (!put) return 0;
  let filled = 0;
  for (const { field, value } of fills) {
    const input = saw.inputs[field];
    if (!(input instanceof HTMLInputElement) || !input.isConnected) continue;
    input.focus();
    put.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
    filled += 1;
  }
  // Record in the isolated world that this page was auto-filled immediately, so invoking
  // the extension again on the same page shows the picker instead.
  if (atOnce && filled > 0) kept.nativewardenFilledAtOnce = true;
  return filled;
}

/** Returns whether this page was already auto-filled immediately. */
export function wasFilledAtOnce(): boolean {
  return (globalThis as { nativewardenFilledAtOnce?: boolean }).nativewardenFilledAtOnce === true;
}
