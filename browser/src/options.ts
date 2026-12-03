// The extension's page of settings.
//
// It says how two things stand, and where each is changed, since neither is the
// extension's to keep. Which keys call the extension: a browser keeps the shortcuts of its
// extensions itself, on a page of its own, and lets no extension of the Chromium family
// change them. And whether the one login for a page is filled in at once: that is a
// setting of the NativeWarden app's, which the app is asked for.
//
// One thing is turned on and off here: the button in a page's fields, which is field.ts.
// It is the browser that keeps that too. For the button to be in pages, the browser has
// to let the extension into them, which it asks the person about, and is told which
// script to put there. Whether the button is on is what the browser says of those two,
// and the extension keeps nothing of its own.

import { HOST, SPOKEN, type Answer } from "./messages.js";

const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

const word = (name: string, ...put: string[]): string => api.i18n.getMessage(name, put) || name;

function part<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`the page has no ${id}`);
  return found as T;
}

const said = part<HTMLParagraphElement>("shortcut-said");
const change = part<HTMLButtonElement>("shortcut-change");
const how = part<HTMLParagraphElement>("shortcut-how");

/** Says which keys call the extension, as the browser has them now. */
async function sayShortcut(): Promise<void> {
  const commands = await api.commands.getAll();
  const keys = commands.find((command) => command.name === "_execute_action")?.shortcut ?? "";
  said.textContent = keys ? word("shortcutSet", keys) : word("shortcutNone");
}

/** Opens the browser's own page of extensions' shortcuts, and says whether it could. */
async function openShortcuts(): Promise<boolean> {
  // Firefox has a way of its own to its page.
  const firefox = api.commands as typeof api.commands & { openShortcutSettings?: () => Promise<void> };
  try {
    if (typeof firefox.openShortcutSettings === "function") {
      await firefox.openShortcutSettings();
      return true;
    }
    // The browsers of the Chromium family all answer to this address, each under its own.
    await api.tabs.create({ url: "chrome://extensions/shortcuts" });
    return true;
  } catch {
    return false;
  }
}

/** Says whether the one login for a page is filled in at once, as the app says it is. */
async function sayAtOnce(): Promise<void> {
  let answer: Answer = { state: "no_host" };
  try {
    const told: unknown = await api.runtime.sendNativeMessage(HOST, { protocol: SPOKEN, ask: "stands" });
    if (told !== null && typeof told === "object" && "state" in told) answer = told as Answer;
  } catch {
    // The app cannot be reached, which is said below as not knowing.
  }
  part("at-once-said").textContent =
    answer.fills_at_once === undefined
      ? word("atOnceUnknown")
      : word(answer.fills_at_once ? "atOnceOn" : "atOnceOff");
}

/** What the browser knows the button's script by. */
const FIELD = "field";

/**
 * The pages the button is for: every website's. A copy of the extension that is made for
 * testing is let into a test's own pages from the start, and keeps to those, since nobody
 * is there to answer the browser's question.
 */
const lets = api.runtime.getManifest().host_permissions ?? [];
const pages = lets.length > 0 ? lets : ["*://*/*"];

const fieldOn = part<HTMLInputElement>("field-on");
const fieldSaid = part<HTMLParagraphElement>("field-said");

/**
 * Whether this browser opens the extension's popup for something pressed inside a page.
 * The browsers of the Chromium family do from version 127. Firefox has had the way to
 * open one for longer, but only for its own button until version 149. Each says which
 * version it is.
 */
async function opensFromAPage(): Promise<boolean> {
  if (typeof api.action.openPopup !== "function") return false;
  if (typeof api.scripting.registerContentScripts !== "function") return false;
  const firefox = api.runtime as typeof api.runtime & { getBrowserInfo?: () => Promise<{ version: string }> };
  try {
    if (typeof firefox.getBrowserInfo === "function") {
      return parseInt((await firefox.getBrowserInfo()).version, 10) >= 149;
    }
  } catch {
    return false;
  }
  const says = (navigator as Navigator & { userAgentData?: { brands?: { brand: string; version: string }[] } })
    .userAgentData;
  const chromium = says?.brands?.find((one) => one.brand === "Chromium")?.version;
  return chromium === undefined || parseInt(chromium, 10) >= 127;
}

/** The tabs with a page in them that is there to be reached. */
async function openTabs(): Promise<number[]> {
  const tabs = await api.tabs.query({});
  return tabs.flatMap((tab) => (tab.id !== undefined && !tab.discarded ? [tab.id] : []));
}

/** Has the browser put the button's script into pages: those opened from now on, and those that are open. */
async function turnOn(): Promise<void> {
  try {
    await api.scripting.unregisterContentScripts({ ids: [FIELD] });
  } catch {
    // It was not there, which is as it should be.
  }
  await api.scripting.registerContentScripts([
    { id: FIELD, js: ["field.js"], matches: pages, runAt: "document_idle", allFrames: false, persistAcrossSessions: true },
  ]);
  await Promise.allSettled(
    (await openTabs()).map((tabId) => api.scripting.executeScript({ target: { tabId }, files: ["field.js"] })),
  );
}

/** Takes the button out of the pages it is in, and gives back the browser's leave to be in pages. */
async function turnOff(): Promise<void> {
  await Promise.allSettled((await openTabs()).map((tabId) => api.tabs.sendMessage(tabId, { ask: "stop" })));
  try {
    await api.scripting.unregisterContentScripts({ ids: [FIELD] });
  } catch {
    // It was not there.
  }
  try {
    await api.permissions.remove({ origins: pages });
  } catch {
    // What the browser does not take back, it keeps: the button is gone all the same.
  }
}

/** What came of the last change, which stays said until the next. */
let came = "";
/** Whether a change is being made, and how things stand is not looked at meanwhile. */
let changing = false;
/** The last time it was looked at how things stand: an answer to an earlier look is let go. */
let looks = 0;

/** Says whether the button is on, as the browser has it, with what there is to say of it. */
async function sayField(): Promise<void> {
  if (changing) return;
  const mine = ++looks;
  const can = await opensFromAPage();
  if (mine !== looks) return;
  if (!can) {
    fieldOn.checked = false;
    fieldOn.disabled = true;
    fieldSaid.textContent = word("fieldCannot");
    return;
  }
  let on = false;
  let everywhere = false;
  try {
    on = (await api.scripting.getRegisteredContentScripts({ ids: [FIELD] })).length > 0;
    everywhere = await api.permissions.contains({ origins: pages });
  } catch {
    on = false;
  }
  if (mine !== looks || changing) return;
  fieldOn.checked = on;
  fieldOn.disabled = false;
  fieldSaid.textContent = came || (on && !everywhere ? word("fieldSomePages") : "");
}

// The press itself is listened for, and not what comes of it: it is the one thing every
// browser takes for the person's own doing.
fieldOn.addEventListener("click", async () => {
  changing = true;
  came = "";
  if (fieldOn.checked) {
    // The browser asks the person whether the extension may be in pages, and asks only
    // while it is their own press that is being answered: so nothing is waited for
    // before it is asked.
    let may = false;
    try {
      may = await api.permissions.request({ origins: pages });
    } catch {
      may = false;
    }
    try {
      if (may) await turnOn();
      else came = word("fieldRefused");
    } catch {
      // The browser would not have the script in pages after all: how things stand is
      // said below, as the browser has them.
    }
  } else {
    await turnOff();
  }
  changing = false;
  await sayField();
});

document.documentElement.lang = word("language");
part("field-title").textContent = word("fieldTitle");
part("field-label").textContent = word("fieldLabel");
part("field-what").textContent = word("fieldWhat");
part("at-once-title").textContent = word("atOnceTitle");
part("at-once-where").textContent = word("atOnceWhere");
part("title").textContent = word("options");
part("shortcut-title").textContent = word("shortcutTitle");
change.textContent = word("shortcutChange");
change.addEventListener("click", async () => {
  how.textContent = (await openShortcuts()) ? "" : word("shortcutHow");
});
// What was changed elsewhere, on the browser's page or in the app, shows when this page
// is come back to.
const sayAll = (): void => {
  void sayShortcut();
  void sayAtOnce();
  void sayField();
};
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") sayAll();
});
window.addEventListener("focus", sayAll);
sayAll();
