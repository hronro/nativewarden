// What is done inside a page: looking at what it has to type into, and putting text there.
//
// These two functions are handed to the browser, which runs each of them in the page the
// extension was called at, apart from the page's own scripts. So each has to stand by
// itself: nothing outside its own braces is there when it runs.
//
// Neither decides anything. The first says what is there; which field is for a username
// or a password is decided by the NativeWarden app, which is told what was seen. The
// second puts where it is told what it is given.

import type { Fill, PageField } from "./messages.js";

/** How many of a page's fields are looked at. */
export const MOST_FIELDS = 2000;

/** What `look` saw. */
export interface Seen {
  page: string;
  fields: PageField[];
}

/**
 * Says what the page has to type into: every input, with what the page says of it. The
 * inputs themselves are kept, in this page and for this extension only, so that `fill` can
 * be told of them by number.
 */
export function look(most: number): Seen {
  const inputs = Array.from(document.querySelectorAll("input")).slice(0, most);
  const forms = Array.from(document.forms);
  const text = (value: string | null): string => String(value ?? "").slice(0, 200);
  const shown = (input: HTMLInputElement): boolean => {
    if (input.type === "hidden") return false;
    const box = input.getBoundingClientRect();
    if (box.width === 0 || box.height === 0) return false;
    return typeof input.checkVisibility === "function"
      ? input.checkVisibility({ checkVisibilityCSS: true, visibilityProperty: true })
      : getComputedStyle(input).visibility === "visible";
  };
  const focused = document.activeElement;
  (globalThis as { nativewardenSaw?: { page: string; inputs: HTMLInputElement[] } }).nativewardenSaw = {
    page: location.href,
    inputs,
  };
  return {
    page: location.href,
    fields: inputs.map((input, field) => {
      const form = input.form ? forms.indexOf(input.form) : -1;
      return {
        field,
        kind: text(input.type).toLowerCase(),
        autocomplete: text(input.getAttribute("autocomplete")).toLowerCase(),
        name: text(input.getAttribute("name")),
        id: text(input.id),
        form: form >= 0 ? form : null,
        shown: shown(input),
        editable: !input.disabled && !input.readOnly,
        focused: input === focused,
      };
    }),
  };
}

/**
 * Puts each text into the field it is for, of the fields `look` saw, and says how many it
 * filled. Nothing is put anywhere if the page is no longer the one that was looked at.
 *
 * A page's own scripts often keep what a field holds somewhere of their own, and take
 * note of it only when they are told it changed. So the text is put there the way typing
 * puts it, and the page is told as it is told of typing.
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
  // That the page was filled in without a login having been chosen is kept, in this page
  // and for this extension only: called here again, the extension lists what there is.
  if (atOnce && filled > 0) kept.nativewardenFilledAtOnce = true;
  return filled;
}

/** Whether this page was filled in at once before, without a login having been chosen. */
export function wasFilledAtOnce(): boolean {
  return (globalThis as { nativewardenFilledAtOnce?: boolean }).nativewardenFilledAtOnce === true;
}
