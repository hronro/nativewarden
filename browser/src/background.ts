// What the extension has running behind its pages, which is next to nothing: it waits to
// be told that the button in a page's field was pressed, and has the browser open the
// popup then, as the browser's own button for the extension does.
//
// There is such a button only for someone who asked for one, on the extension's page of
// settings: see field.ts. Until then nothing ever tells this anything, and the browser
// does not keep it running.
//
// A popup that a page had opened is not one the person at the browser opened by a button
// no page can press. So it is opened at an address that says so, and the popup then says
// it to the NativeWarden app, which fills nothing in at once for it: a login is always
// chosen there. The address is the popup's for every tab for as long as the opening
// takes, and not for one tab, so that whichever tab is in front by then, the popup that
// comes of this is the one that has a login chosen.
//
// This is a script by itself and not a module, as a browser of either kind takes it, and
// keeps to itself what it names.

(() => {
  const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

  /** The popup, as the manifest names it, and as it is opened for the button in a page. */
  const POPUP = "popup.html";
  const FROM_THE_PAGE = `${POPUP}?from=field`;

  async function usual(): Promise<void> {
    try {
      await api.action.setPopup({ popup: POPUP });
    } catch {
      // A browser that cannot say what the popup is, is left with what the manifest says.
    }
  }

  /** Opens the popup for a window, as one a page had opened, and says whether it opened. */
  async function open(windowId: number): Promise<boolean> {
    try {
      await api.action.setPopup({ popup: FROM_THE_PAGE });
      await api.action.openPopup({ windowId });
      return true;
    } catch {
      // The window is not in front any more, a popup is open already, or this browser
      // does not open one unless the person pressed its own button.
      return false;
    } finally {
      await usual();
    }
  }

  // One opening after the other, and none before the popup is the usual one again:
  // whatever an earlier run of this was cut short at, it starts from there. Nothing is
  // kept here from one run to the next but this, which is only the order of things.
  let turn: Promise<unknown> = usual();
  async function inTurn(before: Promise<unknown>, windowId: number): Promise<boolean> {
    await before;
    return open(windowId);
  }

  api.runtime.onMessage.addListener((message: unknown, sender, respond) => {
    if ((message as { ask?: unknown } | null)?.ask !== "popup") return false;
    const tab = sender.tab;
    // Only this extension's own button asks, from the page itself and not from a frame
    // in it, and only at the tab that is in front.
    if (sender.id !== api.runtime.id || sender.frameId !== 0 || !tab?.active) {
      respond(false);
      return false;
    }
    const opened = inTurn(turn, tab.windowId);
    turn = opened;
    void (async () => respond(await opened))();
    // The answer comes once the popup is open, or is not.
    return true;
  });
})();
