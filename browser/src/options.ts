// The extension's page of settings.
//
// There is one thing on it: which keys call the extension. A browser keeps the shortcuts
// of its extensions itself, on a page of its own, and lets no extension of the Chromium
// family change them. So this says how the shortcut stands and leads to where the browser
// has it changed.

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

document.documentElement.lang = word("language");
part("title").textContent = word("options");
part("shortcut-title").textContent = word("shortcutTitle");
change.textContent = word("shortcutChange");
change.addEventListener("click", async () => {
  how.textContent = (await openShortcuts()) ? "" : word("shortcutHow");
});
// What the browser's page was changed to shows when this page is come back to.
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") void sayShortcut();
});
window.addEventListener("focus", () => void sayShortcut());
void sayShortcut();
