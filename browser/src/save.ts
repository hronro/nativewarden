// Optional content script that detects submitted login forms so the NativeWarden app can
// offer to save new or updated credentials. Only registered when the user enables it on
// the extension's options page.
//
// When a form containing a non-empty password is submitted, this script sends the form's
// field metadata and values once to the extension's background script, which forwards them
// only to the local NativeWarden desktop app. The app decides whether the login is new or
// updated, checks whether the login succeeded, and offers to save it in its own panel.
// Nothing is saved without user confirmation.
//
// Submission is detected via the `submit` event, pressing Enter inside an input, or
// clicking a submit-like button (since many SPAs log in without a `<form>`). Only trusted
// user events are handled.
//
// Lightweight by design: attaches three event listeners that bail out immediately unless a
// password input on the page has a value. Nothing is read before submission, no DOM
// observers are used, and no state is persisted.
//
// Loaded as a standalone classic script (not an ES module) as required for content scripts.

(() => {
  const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

  // Guard against duplicate injection into the same page.
  const kept = globalThis as { nativewardenSave?: boolean };
  if (kept.nativewardenSave) return;
  kept.nativewardenSave = true;

  /** Caps on the number of fields reported and the length of each field value. */
  const MOST_FIELDS = 40;
  const LONGEST = 1000;
  /** Cooldown (ms) to deduplicate multiple submit triggers (click + keydown + submit). */
  const ONCE_IN = 300;

  let said = 0;

  /** Input types that can hold a username or password. */
  const TYPED_INTO = ["text", "email", "tel", "password"];

  /** Fast check for any non-empty password input within the container. */
  function hasAPassword(within: ParentNode): boolean {
    for (const field of within.querySelectorAll<HTMLInputElement>('input[type="password" i]')) {
      if (field.value !== "") return true;
    }
    return false;
  }

  /** Collects metadata and current values from login-relevant inputs in a form or document. */
  function held(within: HTMLFormElement | Document) {
    const forms = Array.from(document.forms);
    const text = (value: string | null): string => String(value ?? "").slice(0, 200);
    const inputs = Array.from(within.querySelectorAll("input"))
      .filter((input) => TYPED_INTO.includes(input.type))
      .slice(0, MOST_FIELDS);
    return inputs.map((input, field) => {
      const box = input.getBoundingClientRect();
      const isThere = box.width > 0 && box.height > 0;
      const isShown =
        isThere &&
        (typeof input.checkVisibility === "function"
          ? input.checkVisibility({ checkVisibilityCSS: true, visibilityProperty: true })
          : getComputedStyle(input).visibility === "visible");
      const form = input.form ? forms.indexOf(input.form) : -1;
      return {
        field,
        kind: text(input.type).toLowerCase(),
        autocomplete: text(input.getAttribute("autocomplete")).toLowerCase(),
        name: text(input.getAttribute("name")),
        id: text(input.id),
        form: form >= 0 ? form : null,
        shown: isShown,
        editable: !input.disabled && !input.readOnly,
        focused: input === document.activeElement,
        // Viewport bounding box; converted to screen coordinates in background.ts once the
        // tab's zoom factor is known.
        box: isShown ? [box.left, box.top, box.width, box.height] : null,
        value: input.value.slice(0, LONGEST),
      };
    });
  }

  /** Reports submitted fields to the background script if a password is present, with deduplication. */
  function say(within: HTMLFormElement | Document): void {
    if (!hasAPassword(within)) return;
    const now = Date.now();
    if (now - said < ONCE_IN) return;
    said = now;
    const own = window as Window & { mozInnerScreenX?: number; mozInnerScreenY?: number };
    void tell({
      ask: "typed",
      fields: held(within),
      // Window geometry available from the page for screen-coordinate conversion.
      view: {
        screenX: window.screenX,
        screenY: window.screenY,
        outerWidth: window.outerWidth,
        outerHeight: window.outerHeight,
        innerWidth: window.innerWidth,
        innerHeight: window.innerHeight,
        pageX: typeof own.mozInnerScreenX === "number" ? own.mozInnerScreenX : null,
        pageY: typeof own.mozInnerScreenY === "number" ? own.mozInnerScreenY : null,
      },
    });
  }

  async function tell(message: unknown): Promise<void> {
    try {
      await api.runtime.sendMessage(message);
    } catch {
      // If the extension was reloaded or uninstalled, clean up this stale content script.
      if (!api.runtime?.id) stop();
    }
  }

  /** Returns the enclosing `<form>`, or `document` if the element is not inside a form. */
  function around(one: Element | null): HTMLFormElement | Document {
    return one?.closest("form") ?? document;
  }

  function sentOff(event: Event): void {
    if (!event.isTrusted) return;
    const form = event.target;
    if (form instanceof HTMLFormElement) say(form);
  }

  function keyed(event: KeyboardEvent): void {
    if (!event.isTrusted || event.key !== "Enter" || event.isComposing) return;
    const into = event.composedPath()[0];
    if (into instanceof HTMLInputElement) say(around(into));
  }

  function pressed(event: MouseEvent): void {
    if (!event.isTrusted || event.button !== 0) return;
    const on = event.composedPath()[0];
    if (!(on instanceof Element)) return;
    // Match real and ARIA buttons, but ignore links (such as "Forgot password") so
    // navigating away from a form does not look like a login submission.
    const button = on.closest('button, input[type="submit" i], input[type="button" i], [role="button"]');
    if (button) say(around(button));
  }

  /** Listens for the stop message sent by options.ts when save prompts are disabled. */
  function told(message: unknown): boolean {
    if ((message as { ask?: unknown } | null)?.ask === "stop-saving") stop();
    return false;
  }

  /** Removes all listeners and cleans up this content script. */
  function stop(): void {
    document.removeEventListener("submit", sentOff, true);
    document.removeEventListener("keydown", keyed, true);
    document.removeEventListener("click", pressed, true);
    try {
      api.runtime.onMessage.removeListener(told);
    } catch {
      // Runtime context is already torn down.
    }
    delete kept.nativewardenSave;
  }

  document.addEventListener("submit", sentOff, true);
  document.addEventListener("keydown", keyed, true);
  document.addEventListener("click", pressed, true);
  api.runtime.onMessage.addListener(told);
})();
