// Extension popup shown when NativeWarden is invoked on a page.
//
// Requests matching logins for the active tab from the NativeWarden desktop app, lists
// them, and fills whichever login the user chooses. Users can also search the entire vault
// and confirm before filling a login saved for a different site.
//
// The popup stores no state and makes no policy decisions: login matching, vault search,
// auto-fill-immediately eligibility, and field assignment all happen in the desktop app.
// The app only allows auto-filling a single match immediately when invoked from the
// browser toolbar button or keyboard shortcut (bare `popup.html`). When opened from the
// in-page button (`popup.html?from=field`), the user always picks a login from the list.
//
// The popup is also where a page's passkey request is answered (`popup.html?from=passkey`,
// opened by background.ts when passkeys are turned on in the options). It asks the tab's
// content script (passkey.ts) for the request that waits there, lists the passkeys the app
// has for a sign-in or the logins a new passkey could be saved in, and hands what the user
// chooses back to the content script. Closing the popup without choosing leaves the request
// to the browser's own passkeys and security keys.
//
// Filling reads every frame of the tab the browser lets the extension into, and names the
// frames it could not read. When the app finds the login form in one of those, the popup
// offers to ask the browser for access to that frame's website; the browser's own prompt
// decides, and access once given stays for that website.
//
// Communication with the desktop app goes through browser native messaging, which launches
// the `nw` CLI host process for each request.

import {
  HOST,
  SPOKEN,
  type Answer,
  type Asked,
  type Assertion,
  type CalledBy,
  type ClosedFrame,
  type Fill,
  type Login,
  type PageFrame,
  type Passkey,
  type PasskeyCreate,
  type PasskeyGet,
  type Problem,
  type Registration,
} from "./messages.js";
import { MOST_FIELDS, fill, look, wasFilledAtOnce } from "./page.js";

// Firefox exposes both `browser` and `chrome`; prefer `browser` when available.
const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

const word = (name: string, ...put: string[]): string => api.i18n.getMessage(name, put) || name;

function part<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`Missing popup element: ${id}`);
  return found as T;
}

const heading = part<HTMLHeadingElement>("heading");
const looking = part<HTMLElement>("looking");
const lookForm = part<HTMLFormElement>("look");
const search = part<HTMLInputElement>("search");
const list = part<HTMLDivElement>("logins");
const said = part<HTMLParagraphElement>("said");
const open = part<HTMLButtonElement>("open");
const leaveToBrowser = part<HTMLButtonElement>("leave");
const reach = part<HTMLButtonElement>("reach");
const elsewhere = part<HTMLDialogElement>("elsewhere");

/** Sends a request to the native messaging host, returning `{ state: "no_host" }` if unreachable. */
async function ask(message: Asked): Promise<Answer> {
  try {
    const answer: unknown = await api.runtime.sendNativeMessage(HOST, { protocol: SPOKEN, ...message });
    return answer !== null && typeof answer === "object" && "state" in answer
      ? (answer as Answer)
      : { state: "no_host" };
  } catch {
    return { state: "no_host" };
  }
}

/**
 * Returns the target tab ID when running under automated tests. Because tests cannot click
 * the browser action directly, they open `popup.html?tab=<id>` in a tab. Only recognized
 * in test builds (which declare pre-granted `host_permissions`).
 */
function testsTab(): number | undefined {
  const isForTesting = (api.runtime.getManifest().host_permissions ?? []).length > 0;
  const named = Number(new URLSearchParams(location.search).get("tab"));
  return isForTesting && Number.isInteger(named) && named > 0 ? named : undefined;
}

/** Returns the tab the popup should act on. */
async function calledAt(): Promise<chrome.tabs.Tab | undefined> {
  const named = testsTab();
  if (named !== undefined) return api.tabs.get(named);
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab;
}

/**
 * Determines how the popup was opened. The toolbar button and keyboard shortcut open the
 * bare `popup.html` (and test runs may append only `?tab=<id>`). Any other query string
 * indicates the in-page button (`?from=field` set by background.ts), so we default safely
 * to `"page"` and disable auto-fill-immediately.
 */
function calledBy(): CalledBy {
  const onlyNamesATab = testsTab() !== undefined && /^\?tab=\d+$/.test(location.search);
  return location.search === "" || onlyNamesATab ? "browser" : "page";
}

function siteOf(page: string): string {
  try {
    return new URL(page).host;
  } catch {
    return "";
  }
}

/** Replaces the popup contents with a single status message and optional Open button. */
function say(text: string, { canOpen = false } = {}): void {
  heading.hidden = true;
  looking.hidden = true;
  list.hidden = true;
  list.replaceChildren();
  said.textContent = text;
  reach.hidden = true;
  open.hidden = !canOpen;
  if (canOpen) open.focus();
}

/** Displays a non-list status response from the desktop app. */
function sayHowItStands(answer: Answer): void {
  switch (answer.state) {
    case "no_host":
      return say(word("notSetUp"));
    case "not_running":
      return say(word("notRunning"), { canOpen: true });
    case "off":
      return say(word("off"), { canOpen: true });
    case "logged_out":
      return say(word("loggedOut"), { canOpen: true });
    case "locked":
      return say(word("locked"), { canOpen: true });
    case "incompatible":
      return say(
        word(
          answer.update === "app"
            ? "updateApp"
            : answer.update === "extension"
              ? "updateExtension"
              : "updateEither",
        ),
      );
    case "unlocked":
      return say(wordFor(answer.problem));
  }
}

/** Maps an app error code to a localized message, falling back to the app's message. */
function wordFor(problem: Problem | undefined): string {
  switch (problem?.code) {
    case "password_required":
      return word("asksAgainSaid");
    case "not_found":
      return word("gone");
    case "invalid_input":
      return word("notAPage");
    default:
      return problem?.message || word("updateEither");
  }
}

function listed(login: Login, onChosen: (login: Login) => void): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  const name = document.createElement("span");
  name.className = "name";
  name.textContent = login.name;
  const username = document.createElement("span");
  username.className = "username";
  username.textContent = login.reprompt ? word("asksAgain") : login.username || word("noUsername");
  button.append(name, username);
  button.addEventListener("click", () => onChosen(login));
  return button;
}

/**
 * Renders the list of logins under a heading, or shows an empty-state message while
 * keeping the vault search field visible.
 */
function show(logins: Login[], title: string, none: string, onChosen: (login: Login) => void): void {
  open.hidden = true;
  looking.hidden = false;
  heading.textContent = title;
  heading.hidden = false;
  list.replaceChildren(...logins.map((login) => listed(login, onChosen)));
  list.hidden = logins.length === 0;
  said.textContent = logins.length === 0 ? none : "";
  asAMenu();
}

// Treat the login list as a menu (single Tab stop with arrow-key navigation). Uses native
// `focusgroup` when supported by the browser, with ARIA roles and key handling as a
// fallback. Home and End are always handled here.
const browserMakesItAMenu = "focusGroup" in HTMLElement.prototype;

function asAMenu(): void {
  if (browserMakesItAMenu) return;
  list.setAttribute("role", "menu");
  for (const item of list.querySelectorAll("button:not([role])")) item.setAttribute("role", "menuitem");
}

list.addEventListener(
  "keydown",
  (event) => {
    const keys = browserMakesItAMenu ? ["Home", "End"] : ["ArrowDown", "ArrowUp", "Home", "End"];
    if (!keys.includes(event.key)) return;
    const items = Array.from(list.querySelectorAll("button"));
    const at = items.indexOf(document.activeElement as HTMLButtonElement);
    if (at < 0) return;
    const next =
      event.key === "Home"
        ? 0
        : event.key === "End"
          ? items.length - 1
          : (at + (event.key === "ArrowUp" ? -1 : 1) + items.length) % items.length;
    event.preventDefault();
    event.stopImmediatePropagation();
    items[next]?.focus({ preventScroll: false });
  },
  true,
);

// Sync keyboard focus with pointer hover without showing a focus ring.
list.addEventListener("pointermove", (event) => {
  const item = (event.target as Element | null)?.closest("button");
  if (item && item !== document.activeElement) {
    item.focus({ preventScroll: true, focusVisible: false } as FocusOptions);
  }
});

open.textContent = word("open");
open.addEventListener("click", async () => {
  const answer = await ask({ ask: "open" });
  if (answer.opened) window.close();
  else say(answer.state === "no_host" ? word("notSetUp") : word("noApp"));
});

/**
 * Prompts the user to confirm before filling a login on a site it isn't saved for. Focus
 * defaults to the "Go back" button; dismissing the dialog in any other way cancels.
 */
function askAboutElsewhere(login: Login, site: string): Promise<boolean> {
  part("elsewhere-title").textContent = word("elsewhereTitle", site);
  part("elsewhere-said").textContent = word("elsewhereSaid", login.name, site);
  return new Promise((chosen) => {
    elsewhere.addEventListener(
      "close",
      () => {
        const fill = elsewhere.returnValue === "fill";
        // Clear `returnValue` so it doesn't leak into a subsequent cancel/Escape dismissal.
        elsewhere.returnValue = "";
        document.body.classList.remove("asking");
        chosen(fill);
      },
      { once: true },
    );
    document.body.classList.add("asking");
    elsewhere.showModal();
  });
}

/** Name of the connection to the tab's content script, passkey.ts (mirrored there). */
const PORT = "nativewarden-passkey";

/** A page's passkey request, as passkey.ts keeps it while it waits. */
interface Waiting {
  id: string;
  kind: "get" | "create";
  asked: unknown;
}

/** Says why the app did not do what was asked with a passkey. */
function wordForAPasskey(problem: Problem | undefined): string {
  return problem?.code === "password_required"
    ? word("passkeyAsksAgain")
    : problem?.message || word("updateEither");
}

/**
 * Answers the passkey request waiting in the tab: lists the passkeys the app has for a
 * sign-in, or the logins a new passkey could be saved in, and hands what the user chooses
 * to the content script, which gives it to the page.
 *
 * The request comes from the page and is only passed on. The app checks it against `page`,
 * the tab's address as the browser reports it, and writes what the passkey signs. Nothing
 * here is automatic: a passkey signs, and a new one is saved, only when chosen.
 */
async function forAPasskey(tabId: number, page: string, site: string): Promise<void> {
  let port: chrome.runtime.Port;
  try {
    port = api.tabs.connect(tabId, { name: PORT });
  } catch {
    return window.close();
  }
  const waiting = await new Promise<Waiting | null>((told) => {
    port.onMessage.addListener(function first(message: unknown): void {
      port.onMessage.removeListener(first);
      told(message as Waiting | null);
    });
    port.onDisconnect.addListener(() => told(null));
  });
  // Nothing waits: the page gave up on its request, or this is not the tab that asked.
  if (!waiting || typeof waiting.id !== "string") return window.close();
  // The page gave up, or went elsewhere, while the popup was open.
  port.onDisconnect.addListener(() => window.close());
  const give = (chosen: { assertion: Assertion } | { registration: Registration }): void => {
    port.postMessage({ id: waiting.id, ...chosen });
    window.close();
  };
  // Closing the popup leaves the request to the browser; this button says so.
  leaveToBrowser.textContent = word("passkeyLeave");
  leaveToBrowser.hidden = false;
  leaveToBrowser.addEventListener("click", () => window.close());

  if (waiting.kind === "get") {
    const asked = waiting.asked as PasskeyGet;
    const answer = await ask({ ask: "passkeys", page, asked });
    if (answer.state !== "unlocked") return sayHowItStands(answer);
    // With none for this website, the browser's own are all there is.
    if (!Array.isArray(answer.passkeys) || answer.passkeys.length === 0) return window.close();
    const choose = async (chosen: Login): Promise<void> => {
      said.textContent = "";
      // The master password is never typed into a browser.
      if (chosen.reprompt) {
        said.textContent = word("passkeyAsksAgain");
        return;
      }
      const signed = await ask({ ask: "passkey_get", page, asked, credential_id: chosen.id });
      if (signed.state !== "unlocked") return sayHowItStands(signed);
      if (!signed.assertion) {
        said.textContent = wordForAPasskey(signed.problem);
        return;
      }
      give({ assertion: signed.assertion });
    };
    const passkeys = answer.passkeys.map((passkey: Passkey) => ({
      id: passkey.credential_id,
      name: passkey.name,
      username: passkey.user_name,
      reprompt: passkey.reprompt,
      here: true,
    }));
    show(passkeys, word("passkeysFor", site), "", choose);
    // A passkey is for its own website, so there is nothing to look for elsewhere.
    looking.hidden = true;
    list.querySelector("button")?.focus();
    return;
  }

  const asked = waiting.asked as PasskeyCreate;
  const title = word("passkeySaveFor", site);
  // The first choice is a login made for the passkey; it has no ID.
  const newLogin: Login = { id: "", name: word("passkeyNew"), username: word("passkeyNewWhat"), reprompt: false, here: true };
  let saving = false;
  const choose = async (chosen: Login): Promise<void> => {
    if (saving) return;
    said.textContent = "";
    if (chosen.reprompt) {
      said.textContent = word("passkeyAsksAgain");
      return;
    }
    saving = true;
    heading.textContent = word("passkeySaving");
    const made = await ask({ ask: "passkey_create", page, asked, ...(chosen.id ? { home: chosen.id } : {}) });
    saving = false;
    if (made.state !== "unlocked") return sayHowItStands(made);
    if (!made.registration) {
      heading.textContent = title;
      said.textContent = wordForAPasskey(made.problem);
      return;
    }
    give({ registration: made.registration });
  };
  // The logins for the page, or with something typed, those it finds anywhere in the vault.
  let looks = 0;
  let waits: ReturnType<typeof setTimeout> | undefined;
  const lookFor = async (): Promise<void> => {
    clearTimeout(waits);
    const wanted = search.value.trim();
    const mine = ++looks;
    const found = await ask({ ask: "passkey_homes", page, asked, ...(wanted ? { search: wanted } : {}) });
    if (mine !== looks || saving) return;
    if (found.state !== "unlocked") return sayHowItStands(found);
    // The app refuses what it could not do whichever login is chosen, and says why.
    if (!Array.isArray(found.logins)) return say(wordForAPasskey(found.problem));
    show(wanted ? found.logins : [newLogin, ...found.logins], title, wanted ? word("noneFound", wanted) : "", choose);
  };
  search.addEventListener("input", (event) => {
    if ((event as InputEvent).isComposing) return;
    clearTimeout(waits);
    waits = setTimeout(() => void lookFor(), 150);
  });
  lookForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    await lookFor();
    list.querySelector("button")?.focus();
  });
  search.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowDown" || event.isComposing) return;
    const first = list.querySelector("button");
    if (!first || list.hidden) return;
    event.preventDefault();
    first.focus();
  });
  await lookFor();
  list.querySelector("button")?.focus();
}

/** What the extension could read of a tab: its frames, the top frame first, and those it could not. */
interface Read {
  /** The top frame's address. */
  page: string;
  frames: PageFrame[];
  closed: ClosedFrame[];
}

/** Resolves with `promise`'s value, or with `undefined` once `ms` milliseconds have passed. */
function within<T>(promise: Promise<T>, ms: number): Promise<T | undefined> {
  return Promise.race([promise, new Promise<undefined>((done) => setTimeout(() => done(undefined), ms))]);
}

/**
 * Runs `look` in every frame of the tab the browser lets the extension into: the top frame
 * and frames of its origin through `activeTab`, others only with access to their website.
 * Frames named by the frames read, of an origin none of them has, are the frames the
 * extension could not read. Falls back to the top frame alone if a frame holds up the rest.
 * Returns null when the top frame cannot be read.
 */
async function readPage(tabId: number, zoom: number): Promise<Read | null> {
  const lookIn = (target: chrome.scripting.InjectionTarget) =>
    api.scripting.executeScript({ target, func: look, args: [MOST_FIELDS, zoom], injectImmediately: true });
  let results = await within(lookIn({ tabId, allFrames: true }).catch(() => undefined), 3000);
  results ??= await lookIn({ tabId });
  const seen = results
    .flatMap((one) => (one.result ? [{ frame: one.frameId, seen: one.result }] : []))
    .sort((one, other) => (one.frame === 0 ? -1 : other.frame === 0 ? 1 : one.frame - other.frame));
  const top = seen.find((one) => one.frame === 0)?.seen;
  if (!top) return null;
  let room = MOST_FIELDS;
  const frames = seen.map(({ frame, seen: one }) => {
    const fields = one.fields.slice(0, room);
    room -= fields.length;
    return { frame, page: one.page, origin: one.origin, fields };
  });
  // A sandboxed frame has the origin `null`, yet was read: count where it is as reached too.
  const reached = new Set(frames.map((frame) => frame.origin));
  for (const frame of frames) {
    try {
      reached.add(new URL(frame.page).origin);
    } catch {
      // A frame without an address of its own has its origin counted above.
    }
  }
  const closed = new Map<string, ClosedFrame>();
  for (const { seen: one } of seen) {
    for (const inner of one.frames) {
      let origin: string;
      try {
        origin = new URL(inner.page).origin;
      } catch {
        continue;
      }
      if (reached.has(origin)) continue;
      const before = closed.get(inner.page);
      closed.set(inner.page, { page: inner.page, shown: inner.shown || (before?.shown ?? false) });
    }
  }
  return { page: top.page, frames, closed: Array.from(closed.values()).slice(0, 64) };
}

async function start(): Promise<void> {
  // Set `<html lang>` to the resolved locale of the extension's messages.
  document.documentElement.lang = word("language");
  part("elsewhere-back").textContent = word("elsewhereBack");
  part("elsewhere-fill").textContent = word("elsewhereFill");
  const label = lookForm.querySelector("label");
  if (label) label.textContent = word("search");

  const tab = await calledAt();
  // Internal browser pages omit `tab.url` under `activeTab` and cannot be filled.
  const page = tab?.url;
  const tabId = tab?.id;
  if (!page || tabId === undefined) return say(word("notAPage"));
  const site = siteOf(page);
  if (new URLSearchParams(location.search).get("from") === "passkey") return forAPasskey(tabId, page, site);

  // Check whether this page was already auto-filled immediately; if so, show the list
  // instead so the user can pick a different login.
  let filledBefore = false;
  try {
    const were = await api.scripting.executeScript({ target: { tabId, allFrames: true }, func: wasFilledAtOnce });
    filledBefore = were.some((was) => was.result === true);
  } catch {
    // Restricted pages will be reported when requesting logins below.
  }

  const answer = await ask({ ask: "logins", page, called: calledBy(), filled_before: filledBefore });
  if (answer.state !== "unlocked" || !Array.isArray(answer.logins)) return sayHowItStands(answer);
  const here = answer.logins;

  /**
   * Offers to ask the browser for access to the website of a frame holding the login form,
   * and once given, fills `login` again. The browser's prompt may close the popup; the access
   * stays, so invoking the extension again fills the frame.
   */
  const offerAccess = (origin: string, login: Login): void => {
    let pattern: string;
    let where: string;
    try {
      const url = new URL(origin);
      pattern = `${url.protocol}//${url.hostname}/*`;
      where = url.host;
    } catch {
      said.textContent = word("nothingToFill");
      return;
    }
    said.textContent = word("frameClosed", where);
    reach.textContent = word("frameAllow", where);
    reach.hidden = false;
    reach.onclick = async () => {
      // Ask before any other `await` so the browser sees the click that asked.
      let given = false;
      try {
        given = await api.permissions.request({ origins: [pattern] });
      } catch {
        given = false;
      }
      reach.hidden = true;
      if (!given) {
        said.textContent = word("frameRefused", where);
        return;
      }
      said.textContent = "";
      if ((await fillIn(login, false)) === "filled") window.close();
    };
  };

  /**
   * Inspects the page and fills the chosen login. Returns `"filled"` on success, `"not"`
   * when an inline message is shown beneath the list, or `"over"` when the popup switches
   * to a terminal status screen.
   */
  const fillIn = async (login: Login, atOnce: boolean): Promise<"filled" | "not" | "over"> => {
    try {
      // Read the tab's zoom factor so `look` can compute screen coordinates for its fields.
      let zoom = 1;
      try {
        zoom = await api.tabs.getZoom(tabId);
      } catch {
        // Fall back to zoom 1 if the browser doesn't report it.
      }
      const read = await readPage(tabId, zoom);
      if (!read) {
        say(word("gone"));
        return "over";
      }
      // Send the live page URL observed by `look`: the app will only return credentials if
      // the login matches that URL or `elsewhere` was explicitly confirmed, and only for
      // frames whose own addresses the login matches.
      const given = await ask({
        ask: "fill",
        id: login.id,
        page: read.page,
        frames: read.frames,
        closed: read.closed,
        elsewhere: !login.here,
      });
      if (given.state !== "unlocked") {
        sayHowItStands(given);
        return "over";
      }
      if (!Array.isArray(given.fills)) {
        said.textContent = wordFor(given.problem);
        return "not";
      }
      if (given.fills.length === 0 && given.needs_access) {
        offerAccess(given.needs_access, login);
        return "not";
      }
      // The app puts the whole login into one frame; group by frame all the same.
      const byFrame = new Map<number, Fill[]>();
      for (const one of given.fills) byFrame.set(one.frame ?? 0, [...(byFrame.get(one.frame ?? 0) ?? []), one]);
      let filled = 0;
      for (const [frame, fills] of byFrame) {
        const page = read.frames.find((one) => one.frame === frame)?.page;
        if (page === undefined) continue;
        const [put] = await api.scripting.executeScript({
          target: { tabId, frameIds: [frame] },
          func: fill,
          args: [fills, page, atOnce],
        });
        filled += put?.result ?? 0;
      }
      if (filled > 0) return "filled";
      said.textContent = word(given.password_hidden ? "passwordHidden" : "nothingToFill");
      return "not";
    } catch {
      // The tab was closed or navigated to a restricted page.
      say(word("gone"));
      return "over";
    }
  };

  const choose = async (login: Login): Promise<void> => {
    said.textContent = "";
    reach.hidden = true;
    // Require explicit confirmation before filling a login saved for another site.
    if (!login.here && !login.reprompt && !(await askAboutElsewhere(login, site))) return;
    if ((await fillIn(login, false)) === "filled") window.close();
  };

  const showHere = (): void => show(here, word("loginsFor", site), word("noLogins", site), choose);

  // Debounced vault-wide search; stale responses from older queries are discarded.
  let asked = 0;
  let waiting: ReturnType<typeof setTimeout> | undefined;
  const lookFor = async (): Promise<void> => {
    clearTimeout(waiting);
    const wanted = search.value.trim();
    const mine = ++asked;
    if (wanted === "") return showHere();
    const found = await ask({ ask: "logins", page, search: wanted });
    if (mine !== asked) return;
    if (found.state !== "unlocked" || !Array.isArray(found.logins)) return sayHowItStands(found);
    show(found.logins, word("found", wanted), word("noneFound", wanted), choose);
  };
  search.addEventListener("input", (event) => {
    // Wait until IME composition finishes before firing a search.
    if ((event as InputEvent).isComposing) return;
    clearTimeout(waiting);
    waiting = setTimeout(() => void lookFor(), 150);
  });
  lookForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    await lookFor();
    list.querySelector("button")?.focus();
  });
  // ArrowDown moves focus from the search input to the first result.
  search.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowDown" || event.isComposing) return;
    const first = list.querySelector("button");
    if (!first || list.hidden) return;
    event.preventDefault();
    first.focus();
  });

  // If the app instructs us to auto-fill a single matching login immediately, do so
  // without showing the list. Fall back to showing the list with any error message if
  // filling fails.
  const only = here.find((login) => login.id === answer.at_once);
  let why = "";
  if (only) {
    heading.textContent = word("fillingIn", only.name);
    heading.hidden = false;
    const came = await fillIn(only, true);
    if (came === "filled") return window.close();
    if (came === "over") return;
    why = said.textContent ?? "";
  }
  showHere();
  if (why) said.textContent = why;
  // Focus the offer of access if made, else the first matching login if available, otherwise
  // the search input.
  (reach.hidden ? (list.querySelector("button") ?? search) : reach).focus();
}

void start();
