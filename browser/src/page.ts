// Page-side helpers injected via `chrome.scripting.executeScript` to inspect input fields
// and fill values.
//
// Each exported function runs in the active tab's isolated extension world and must be
// completely self-contained, since `executeScript` serializes only the function body.
//
// Neither function makes policy decisions: `look` reports the page's input metadata so the
// NativeWarden app can decide which fields receive the username, password, or TOTP code,
// and `fill` writes the values the app returns.
//
// Field metadata includes approximate screen coordinates so the desktop app can anchor
// follow-up UI (such as a TOTP code panel) beside the filled fields.

import type { Fill, PageField } from "./messages.js";

/** Maximum number of input fields inspected on a page. */
export const MOST_FIELDS = 2000;

/** Result returned by `look`. */
export interface Seen {
  page: string;
  fields: PageField[];
}

/**
 * Collects metadata for input elements on the current page. References to the DOM elements
 * are cached in the extension's isolated world so `fill` can address them by index.
 *
 * `zoom` is the tab's zoom factor from `tabs.getZoom`, which page scripts cannot read
 * directly and which is needed to convert viewport coordinates to screen coordinates.
 */
export function look(most: number, zoom: number): Seen {
  const inputs = Array.from(document.querySelectorAll("input")).slice(0, most);
  const forms = Array.from(document.forms);
  const text = (value: string | null): string => String(value ?? "").slice(0, 200);
  // Return the element's viewport bounding box if it is visible, or null otherwise.
  const boxOf = (input: HTMLInputElement): DOMRect | null => {
    if (input.type === "hidden") return null;
    const box = input.getBoundingClientRect();
    if (box.width === 0 || box.height === 0) return null;
    const isShown =
      typeof input.checkVisibility === "function"
        ? input.checkVisibility({ checkVisibilityCSS: true, visibilityProperty: true })
        : getComputedStyle(input).visibility === "visible";
    return isShown ? box : null;
  };
  // Compute the viewport's top-left corner in screen coordinates. Firefox exposes it via
  // `mozInnerScreenX`/`mozInnerScreenY`; in Chromium, estimate it from the outer window
  // frame assuming the viewport sits at the bottom beneath the browser chrome.
  const enlarged = zoom > 0 ? zoom : 1;
  const says = window as Window & { mozInnerScreenX?: number; mozInnerScreenY?: number };
  const border = Math.max(0, (window.outerWidth - window.innerWidth * enlarged) / 2);
  const left =
    typeof says.mozInnerScreenX === "number" ? says.mozInnerScreenX * enlarged : window.screenX + border;
  const top =
    typeof says.mozInnerScreenY === "number"
      ? says.mozInnerScreenY * enlarged
      : window.screenY + Math.max(0, window.outerHeight - window.innerHeight * enlarged - border);
  const onScreen = (box: DOMRect) => ({
    x: Math.round(left + box.left * enlarged),
    y: Math.round(top + box.top * enlarged),
    width: Math.round(box.width * enlarged),
    height: Math.round(box.height * enlarged),
  });
  const focused = document.activeElement;
  (globalThis as { nativewardenSaw?: { page: string; inputs: HTMLInputElement[] } }).nativewardenSaw = {
    page: location.href,
    inputs,
  };
  return {
    page: location.href,
    fields: inputs.map((input, field) => {
      const form = input.form ? forms.indexOf(input.form) : -1;
      const box = boxOf(input);
      return {
        field,
        kind: text(input.type).toLowerCase(),
        autocomplete: text(input.getAttribute("autocomplete")).toLowerCase(),
        name: text(input.getAttribute("name")),
        id: text(input.id),
        form: form >= 0 ? form : null,
        shown: box !== null,
        editable: !input.disabled && !input.readOnly,
        focused: input === focused,
        screen: box ? onScreen(box) : null,
      };
    }),
  };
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
