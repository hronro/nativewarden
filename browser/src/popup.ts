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
// Communication with the desktop app goes through browser native messaging, which launches
// the `nw` CLI host process for each request.

import { HOST, SPOKEN, type Answer, type Asked, type CalledBy, type Login, type Problem } from "./messages.js";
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

  // Check whether this page was already auto-filled immediately; if so, show the list
  // instead so the user can pick a different login.
  let filledBefore = false;
  try {
    const [was] = await api.scripting.executeScript({ target: { tabId }, func: wasFilledAtOnce });
    filledBefore = was?.result === true;
  } catch {
    // Restricted pages will be reported when requesting logins below.
  }

  const answer = await ask({ ask: "logins", page, called: calledBy(), filled_before: filledBefore });
  if (answer.state !== "unlocked" || !Array.isArray(answer.logins)) return sayHowItStands(answer);
  const here = answer.logins;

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
      const [looked] = await api.scripting.executeScript({
        target: { tabId },
        func: look,
        args: [MOST_FIELDS, zoom],
      });
      const saw = looked?.result;
      if (!saw) {
        say(word("gone"));
        return "over";
      }
      // Send the live page URL observed by `look`: the app will only return credentials if
      // the login matches that URL or `elsewhere` was explicitly confirmed.
      const given = await ask({
        ask: "fill",
        id: login.id,
        page: saw.page,
        fields: saw.fields,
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
      const [put] = given.fills.length
        ? await api.scripting.executeScript({
            target: { tabId },
            func: fill,
            args: [given.fills, saw.page, atOnce],
          })
        : [];
      if ((put?.result ?? 0) > 0) return "filled";
      said.textContent = word("nothingToFill");
      return "not";
    } catch {
      // The tab was closed or navigated to a restricted page.
      say(word("gone"));
      return "over";
    }
  };

  const choose = async (login: Login): Promise<void> => {
    said.textContent = "";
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
  // Focus the first matching login if available, otherwise focus the search input.
  (list.querySelector("button") ?? search).focus();
}

void start();
