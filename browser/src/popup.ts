// The popup: what is shown when the extension is called at a page.
//
// It asks the NativeWarden app which logins there are for the page, lists them, and puts
// the one that is chosen into the page. It keeps nothing, and decides nothing: which
// logins are for a page, whether one is given, and which field gets what are all the
// app's to say. The words are the extension's own.
//
// The app is reached the one way a browser has for it: the browser starts a program it
// has been told of, which is the app's command line, and hands it the question.

import { HOST, SPOKEN, type Answer, type Asked, type Login, type Problem } from "./messages.js";
import { MOST_FIELDS, fill, look } from "./page.js";

// Firefox calls it `browser`, and has `chrome` as well. Both give promises here.
const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

const word = (name: string, ...put: string[]): string => api.i18n.getMessage(name, put) || name;

function part<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`the popup has no ${id}`);
  return found as T;
}

const heading = part<HTMLHeadingElement>("heading");
const list = part<HTMLUListElement>("logins");
const said = part<HTMLParagraphElement>("said");
const open = part<HTMLButtonElement>("open");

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

/** The tab the extension was called at. */
async function calledAt(): Promise<chrome.tabs.Tab | undefined> {
  // A test cannot open the popup. It opens this page in a tab of its own and says which
  // tab it is to act on, and only the copy of the extension that is made for testing
  // listens to that: the one that is let into a test's pages without being called there.
  const isForTesting = (api.runtime.getManifest().host_permissions ?? []).length > 0;
  const named = Number(new URLSearchParams(location.search).get("tab"));
  if (isForTesting && Number.isInteger(named) && named > 0) return api.tabs.get(named);
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab;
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

function listed(login: Login, onChosen: (login: Login) => void): HTMLLIElement {
  const item = document.createElement("li");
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
  item.append(button);
  return item;
}

function show(logins: Login[], site: string, onChosen: (login: Login) => void): void {
  if (logins.length === 0) return say(word("noLogins", site));
  said.textContent = "";
  open.hidden = true;
  heading.textContent = word("loginsFor", site);
  heading.hidden = false;
  list.replaceChildren(...logins.map((login) => listed(login, onChosen)));
  list.hidden = false;
  list.querySelector("button")?.focus();
}

// The arrow keys go from one login to the next, as they do in a menu.
list.addEventListener("keydown", (event) => {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  const edge = { Home: 0, End: -1 }[event.key];
  if (step === undefined && edge === undefined) return;
  const buttons = Array.from(list.querySelectorAll("button"));
  const at = buttons.indexOf(document.activeElement as HTMLButtonElement);
  const next = edge === undefined ? buttons.at((at + (step ?? 0)) % buttons.length) : buttons.at(edge);
  next?.focus();
  event.preventDefault();
});

open.textContent = word("open");
open.addEventListener("click", async () => {
  const answer = await ask({ ask: "open" });
  if (answer.opened) window.close();
  else say(answer.state === "no_host" ? word("notSetUp") : word("noApp"));
});

async function start(): Promise<void> {
  document.documentElement.lang = api.i18n.getUILanguage();
  const tab = await calledAt();
  // A browser says nothing of its own pages, and nothing is filled in there.
  const page = tab?.url;
  const tabId = tab?.id;
  if (!page || tabId === undefined) return say(word("notAPage"));

  const answer = await ask({ ask: "logins", page });
  if (answer.state !== "unlocked" || !Array.isArray(answer.logins)) return sayHowItStands(answer);

  show(answer.logins, siteOf(page), async (login) => {
    said.textContent = "";
    try {
      const [looked] = await api.scripting.executeScript({
        target: { tabId },
        func: look,
        args: [MOST_FIELDS],
      });
      const saw = looked?.result;
      if (!saw) return say(word("gone"));
      // The page is asked about as it is now, which is where the login would go: the
      // app gives it only if it is for that page.
      const given = await ask({ ask: "fill", id: login.id, page: saw.page, fields: saw.fields });
      if (given.state !== "unlocked") return sayHowItStands(given);
      // Why this login was not given is said under the list, which stays: another of
      // them may be the one.
      if (!Array.isArray(given.fills)) return void (said.textContent = wordFor(given.problem));
      const [put] = given.fills.length
        ? await api.scripting.executeScript({
            target: { tabId },
            func: fill,
            args: [given.fills, saw.page],
          })
        : [];
      if ((put?.result ?? 0) > 0) window.close();
      else said.textContent = word("nothingToFill");
    } catch {
      // The tab is gone, or is no longer a page that anything can be put into.
      say(word("gone"));
    }
  });
}

void start();
