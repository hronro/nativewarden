// The extension's page of settings.
//
// It says how two things stand, and where each is changed, since neither is the
// extension's to keep. Which keys call the extension: a browser keeps the shortcuts of its
// extensions itself, on a page of its own, and lets no extension of the Chromium family
// change them. And whether the one login for a page is filled in at once: that is a
// setting of the NativeWarden app's, which the app is asked for.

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

document.documentElement.lang = word("language");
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
};
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") sayAll();
});
window.addEventListener("focus", sayAll);
sayAll();
