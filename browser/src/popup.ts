// The popup: what is shown when the extension is called at a page.
//
// It asks the NativeWarden app which logins there are for the page, lists them, and puts
// the one that is chosen into the page. Someone whose login is not among them looks for
// it by name, through the whole vault, and is asked before it goes to a site it is not
// saved for. It keeps nothing, and decides nothing: which logins are for a page, which
// are found, whether one is given, and which field gets what are all the app's to say,
// and the app gives a login for another site only where it is told that the person was
// asked. Where the app says that the one login for a page is to be filled in at once,
// that is done without listing it, and called at that page again the extension lists it,
// so that another can be chosen. The app says so only where it is told that the browser's
// own button or keys called the extension. Those open the popup at its bare address.
// Opened by the button in a page, the address has something after it, the app is told
// that, and a login is always chosen. The words are the extension's own.
//
// The app is reached the one way a browser has for it: the browser starts a program it
// has been told of, which is the app's command line, and hands it the question.

import { HOST, SPOKEN, type Answer, type Asked, type CalledBy, type Login, type Problem } from "./messages.js";
import { MOST_FIELDS, fill, look, wasFilledAtOnce } from "./page.js";

// Firefox calls it `browser`, and has `chrome` as well. Both give promises here.
const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

const word = (name: string, ...put: string[]): string => api.i18n.getMessage(name, put) || name;

function part<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`the popup has no ${id}`);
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

/** Asks the app one thing. An app that cannot be reached at all is an answer too. */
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
 * The tab a test says this is to act on. A test cannot open the popup: it opens this page
 * in a tab of its own, with `?tab=` and the tab's number after its address. Only the copy
 * of the extension that is made for testing listens to that: the one that is let into a
 * test's pages without being called there.
 */
function testsTab(): number | undefined {
  const isForTesting = (api.runtime.getManifest().host_permissions ?? []).length > 0;
  const named = Number(new URLSearchParams(location.search).get("tab"));
  return isForTesting && Number.isInteger(named) && named > 0 ? named : undefined;
}

/** The tab the extension was called at. */
async function calledAt(): Promise<chrome.tabs.Tab | undefined> {
  const named = testsTab();
  if (named !== undefined) return api.tabs.get(named);
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab;
}

/**
 * What had the popup opened. The browser's own button and keys open it at its bare
 * address, and so, for a test, does the address that only names a tab. Anything else
 * after the address is the mark of the button in a page, which has the popup opened at
 * another address for as long as that takes: see background.ts. So what is not plainly the
 * browser's doing is taken for the page's, and the app fills nothing in at once for it.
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

/** Shows words, and nothing else. */
function say(text: string, { canOpen = false } = {}): void {
  heading.hidden = true;
  looking.hidden = true;
  list.hidden = true;
  list.replaceChildren();
  said.textContent = text;
  open.hidden = !canOpen;
  if (canOpen) open.focus();
}

/** Shows what an answer says that is not a list of logins. */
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

/** The extension's own words for why the app gave nothing, or the app's where it has none. */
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
 * Lists logins to choose from, under what says which they are. With none, says so, and
 * the field to look for another stays.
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

// The logins are a menu: one stop for the Tab key, and the arrow keys from one to the
// next. A browser that knows the `focusgroup` in the page does that by itself, and says
// what the list and its items are. For one that does not, both are done here, once the
// logins are there. Home and End are done here either way.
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

// The login the pointer is over is the one the keyboard is at, without a ring around it:
// the pointer says where it is by being there.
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
 * Asks whether a login is to go to a site it is not saved for, and says what was chosen.
 * The button that leaves things as they are is where the keyboard starts, and closing
 * the question any other way is not having chosen.
 */
function askAboutElsewhere(login: Login, site: string): Promise<boolean> {
  part("elsewhere-title").textContent = word("elsewhereTitle", site);
  part("elsewhere-said").textContent = word("elsewhereSaid", login.name, site);
  return new Promise((chosen) => {
    elsewhere.addEventListener(
      "close",
      () => {
        const fill = elsewhere.returnValue === "fill";
        // What was chosen is not kept for the next time the question is closed.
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
  // The words are in the language the browser found them in, which may not be its own.
  document.documentElement.lang = word("language");
  part("elsewhere-back").textContent = word("elsewhereBack");
  part("elsewhere-fill").textContent = word("elsewhereFill");
  const label = lookForm.querySelector("label");
  if (label) label.textContent = word("search");

  const tab = await calledAt();
  // A browser says nothing of its own pages, and nothing is filled in there.
  const page = tab?.url;
  const tabId = tab?.id;
  if (!page || tabId === undefined) return say(word("notAPage"));
  const site = siteOf(page);

  // Whether this page was filled in at once before: then the person is to choose, the
  // first one not having been the right one.
  let filledBefore = false;
  try {
    const [was] = await api.scripting.executeScript({ target: { tabId }, func: wasFilledAtOnce });
    filledBefore = was?.result === true;
  } catch {
    // A page nothing can be done in says so when the logins for it are asked for.
  }

  const answer = await ask({ ask: "logins", page, called: calledBy(), filled_before: filledBefore });
  if (answer.state !== "unlocked" || !Array.isArray(answer.logins)) return sayHowItStands(answer);
  const here = answer.logins;

  /**
   * Puts a login into the page, and says what came of it: that it is filled in; that it
   * is not, with why said under the list, which stays, since another may be the one; or
   * that there is no going on here at all, with the popup saying only why.
   */
  const fillIn = async (login: Login, atOnce: boolean): Promise<"filled" | "not" | "over"> => {
    try {
      // How much the browser has the page enlarged, which the page cannot tell by
      // itself: where its fields are on the screen is worked out with it.
      let zoom = 1;
      try {
        zoom = await api.tabs.getZoom(tabId);
      } catch {
        // A browser that does not say has the page at its own size, as far as this goes.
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
      // The page is asked about as it is now, which is where the login would go: the
      // app gives it only if it is for that page, or the person was asked.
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
      // The tab is gone, or is no longer a page that anything can be put into.
      say(word("gone"));
      return "over";
    }
  };

  const choose = async (login: Login): Promise<void> => {
    said.textContent = "";
    // A login for another site goes here only once the person was asked, and said so.
    if (!login.here && !login.reprompt && !(await askAboutElsewhere(login, site))) return;
    if ((await fillIn(login, false)) === "filled") window.close();
  };

  const showHere = (): void => show(here, word("loginsFor", site), word("noLogins", site), choose);

  // Looking through the whole vault. What is typed is looked for a moment after the
  // typing stops, and an answer that comes after a later question is let go.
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
    // Not while a character is still being put together, as some languages are typed.
    if ((event as InputEvent).isComposing) return;
    clearTimeout(waiting);
    waiting = setTimeout(() => void lookFor(), 150);
  });
  lookForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    await lookFor();
    list.querySelector("button")?.focus();
  });
  // The arrow down goes from the field to the first of what was found.
  search.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowDown" || event.isComposing) return;
    const first = list.querySelector("button");
    if (!first || list.hidden) return;
    event.preventDefault();
    first.focus();
  });

  // The one login the app says is to be filled in at once is, without being listed. Where
  // that comes to nothing, it is listed after all, under what was said of it.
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
  // The keyboard starts at the first login for the page, and where there is none, in
  // the field that looks for another.
  (list.querySelector("button") ?? search).focus();
}

void start();
