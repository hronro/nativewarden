// The button in a field: the one thing the extension puts into pages, and only for someone
// who asked for it on the extension's page of settings. Until they do, this is in no page.
//
// While the keyboard is in an empty field that a login is typed into, a small button with
// the extension's icon is shown at the end of that field. Pressing it has the browser
// open the extension's popup, as the browser's own button for the extension does: see
// background.ts. That is all it does. It lists nothing, asks the NativeWarden app nothing
// and fills nothing in, and what comes of pressing it is a popup of the browser's, which
// no page can draw over or press. A popup opened this way always has a login chosen:
// nothing is filled in at once for what was started inside a page, since a page can have
// something pressed that the person at it did not mean to press.
//
// It costs a page next to nothing. It listens for where the keyboard goes, and looks at
// the one field it is in: what kind it is, what the page says belongs in it, and whether
// it is empty. Nothing else of the page is read, nothing is looked through or watched for
// change, and nothing of this is told to anybody. Only while the button is shown is the
// field's place looked at again with each picture the browser draws, so that the button
// stays where the field is.
//
// Which field gets which part of a login is the app's to decide, and is decided there
// once a login is chosen. Where the button shows is a rougher thing, decided here because
// asking the app would start it for every field the keyboard goes into: a field for a
// password, unless it is for a new one, and a field for words beside one.
//
// This is a script by itself and not a module, as a browser runs what it puts into pages,
// and keeps to itself what it names.

(() => {
  const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

  // It is in a page once, however often it is put there.
  const kept = globalThis as { nativewardenField?: boolean };
  if (kept.nativewardenField) return;
  kept.nativewardenField = true;

  /** The picture on the button: the extension's icon, which build.ts puts here as it makes the extension. */
  const PICTURE = "__NATIVEWARDEN_ICON__";
  /** How large the button is at most, and how large its picture is drawn. */
  const LARGEST = 24;
  const DRAWN = 16;

  /** The field the keyboard is in, where that is one a login is typed into. */
  let field: HTMLInputElement | undefined;
  /** The button, once there was a field to show it in. */
  let button: HTMLElement | undefined;
  let shown = false;
  /** The next time the field's place is looked at, while the button is shown. */
  let frame = 0;
  /** Where the field was when the button was last put there. */
  let where = "";

  /** What the page says belongs in a field. */
  function says(input: Element): string[] {
    return (input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  }

  /**
   * Whether a login is typed into this: a field for a password that the page does not say
   * is for a new one, a field the page says is for a username or a code, or a field for
   * words that has a field for a password beside it, in its form or, with no form, in the
   * page.
   */
  function takesALogin(one: Element | null | undefined): one is HTMLInputElement {
    if (!one || one.localName !== "input") return false;
    const input = one as HTMLInputElement;
    if (input.disabled || input.readOnly) return false;
    if (input.type === "password") return !says(input).includes("new-password");
    if (!["text", "email", "tel"].includes(input.type)) return false;
    if (says(input).includes("username") || says(input).includes("one-time-code")) return true;
    const around: ParentNode = input.form ?? (input.getRootNode() as ParentNode);
    return around.querySelector('input[type="password" i]:not([autocomplete~="new-password" i])') !== null;
  }

  /** What the keyboard is in, however deep in the page's own parts it is. */
  function focused(): Element | null {
    let at = document.activeElement;
    while (at?.shadowRoot?.activeElement) at = at.shadowRoot.activeElement;
    return at;
  }

  /** Gives something its looks, which nothing the page says of looks changes. */
  function dress(one: HTMLElement, looks: Record<string, string>): void {
    for (const [name, value] of Object.entries(looks)) one.style.setProperty(name, value, "important");
  }

  /** Draws the extension's icon, with nothing fetched for it: it is here already. */
  async function draw(on: HTMLCanvasElement): Promise<void> {
    const pen = on.getContext("2d");
    if (!pen) return;
    try {
      const bytes = Uint8Array.from(atob(PICTURE), (one) => one.charCodeAt(0));
      const picture = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
      pen.drawImage(picture, 0, 0, on.width, on.height);
      picture.close();
    } catch {
      // Something to press is there all the same.
      pen.fillStyle = "#808080";
      pen.beginPath();
      pen.arc(on.width / 2, on.height / 2, on.width / 2, 0, 2 * Math.PI);
      pen.fill();
    }
  }

  /** Asks for the popup. */
  async function call(): Promise<void> {
    try {
      await api.runtime.sendMessage({ ask: "popup" });
    } catch {
      // The extension this came with was taken away or made anew, and what is left of it
      // in the page reaches nothing any more: it goes.
      if (!api.runtime?.id) stop();
    }
  }

  /**
   * Makes the button. It is kept apart from the page: what is inside it is closed to the
   * page's scripts, and its looks are its own. It is not among what the Tab key goes
   * through, which is the page's, and pressing it leaves the keyboard where it is.
   */
  function make(): HTMLElement {
    const host = document.createElement("div");
    host.setAttribute("popover", "manual");
    const press = document.createElement("button");
    press.type = "button";
    press.tabIndex = -1;
    const does = api.i18n.getMessage("action");
    press.title = does;
    press.setAttribute("aria-label", does);
    const picture = document.createElement("canvas");
    picture.width = 2 * DRAWN;
    picture.height = 2 * DRAWN;
    dress(host, {
      all: "initial",
      position: "fixed",
      inset: "auto",
      display: "block",
      margin: "0",
      border: "0",
      padding: "0",
      background: "transparent",
      overflow: "visible",
      // For a browser that has no layer above the page to put it in.
      "z-index": "2147483647",
    });
    dress(press, {
      all: "initial",
      display: "grid",
      "place-items": "center",
      "box-sizing": "border-box",
      width: "100%",
      height: "100%",
      "border-radius": "4px",
      background: "transparent",
      cursor: "pointer",
    });
    dress(picture, { display: "block", width: `${DRAWN}px`, height: `${DRAWN}px` });
    press.addEventListener("mousedown", (event) => event.preventDefault());
    press.addEventListener("pointerenter", () => dress(press, { background: "rgb(128 128 128 / 0.3)" }));
    press.addEventListener("pointerleave", () => dress(press, { background: "transparent" }));
    press.addEventListener("click", (event) => {
      // Only a press of the person's own counts: not one a page's script made up.
      if (event.isTrusted) void call();
    });
    press.append(picture);
    host.attachShadow({ mode: "closed" }).append(press);
    void draw(picture);
    return host;
  }

  /** Puts the button at the end of the field, where the field is now. */
  function put(): void {
    if (!button || !field) return;
    const box = field.getBoundingClientRect();
    const now = `${box.left} ${box.top} ${box.width} ${box.height}`;
    if (now === where) return;
    where = now;
    const side = Math.min(LARGEST, Math.floor(box.height) - 4);
    // A field too small to hold it has none, and neither has one that is not shown.
    if (side < DRAWN || box.width < 4 * side) return dress(button, { visibility: "hidden" });
    const startsAtTheRight = getComputedStyle(field).direction === "rtl";
    const gap = Math.min(6, (box.height - side) / 2);
    const top = box.top + (box.height - side) / 2;
    let left = startsAtTheRight ? box.left + gap : box.right - gap - side;
    // The page may have something of its own at that end of the field, as the button that
    // shows a password often is. Then this goes beside it, further in.
    const root = field.getRootNode() as Document | ShadowRoot;
    const there =
      typeof root.elementsFromPoint === "function"
        ? root.elementsFromPoint(left + side / 2, top + side / 2).find((one) => one !== button)
        : undefined;
    if (there && there !== field && !there.contains(field)) {
      const its = there.getBoundingClientRect();
      const beside = startsAtTheRight ? its.right + gap : its.left - gap - side;
      const fits = beside >= box.left + gap && beside + side <= box.right - gap;
      if (its.width <= box.width / 2 && fits) left = beside;
    }
    dress(button, {
      visibility: "visible",
      left: `${left}px`,
      top: `${top}px`,
      width: `${side}px`,
      height: `${side}px`,
    });
  }

  /** Looks where the field is, with each picture the browser draws, while the button is shown. */
  function follow(): void {
    frame = 0;
    if (!shown || !field) return;
    // A field that was taken out of the page, or that the keyboard left without the page
    // being told, has no button.
    if (!field.isConnected || focused() !== field) return attend(null);
    put();
    frame = requestAnimationFrame(follow);
  }

  function show(): void {
    if (!field) return;
    button ??= make();
    if (!shown) {
      shown = true;
      where = "";
      // A dialog of the page's that is all there is to use keeps everything outside it
      // from being pressed, so there the button goes inside it.
      let within: Element = document.documentElement;
      try {
        within = field.closest("dialog:modal") ?? within;
      } catch {
        // A browser that knows of no such dialogs has none.
      }
      within.append(button);
      try {
        // Above the page, where nothing of the page's is drawn over it or cuts it off.
        button.showPopover();
      } catch {
        // Without such a layer it is still as far in front as a page can put anything.
      }
    }
    put();
    if (!frame) frame = requestAnimationFrame(follow);
  }

  function hide(): void {
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    if (!shown) return;
    shown = false;
    button?.remove();
  }

  /** Shows the button if the field the keyboard is in is one for a login and is empty. */
  function look(): void {
    if (field?.isConnected && field.value === "" && takesALogin(field)) show();
    else hide();
  }

  /** Turns to what the keyboard is in now. */
  function attend(to: Element | null): void {
    field?.removeEventListener("input", look);
    field = takesALogin(to) ? to : undefined;
    // Someone who types the login themselves is not kept from seeing what they type.
    field?.addEventListener("input", look, { passive: true });
    look();
  }

  function cameIn(event: FocusEvent): void {
    const into = event.composedPath()[0];
    attend(into instanceof Element ? into : null);
  }

  function wentOut(): void {
    attend(null);
  }

  /** What the extension's page of settings says when the button is turned off. */
  function told(message: unknown): boolean {
    if ((message as { ask?: unknown } | null)?.ask === "stop") stop();
    return false;
  }

  /** Leaves the page as it was found. */
  function stop(): void {
    document.removeEventListener("focusin", cameIn, true);
    document.removeEventListener("focusout", wentOut, true);
    try {
      api.runtime.onMessage.removeListener(told);
    } catch {
      // There is nothing left to stop listening to.
    }
    attend(null);
    delete kept.nativewardenField;
  }

  document.addEventListener("focusin", cameIn, true);
  document.addEventListener("focusout", wentOut, true);
  api.runtime.onMessage.addListener(told);
  // The keyboard may be in a field already, as where a page starts out with it there.
  if (document.hasFocus()) attend(focused());
})();
