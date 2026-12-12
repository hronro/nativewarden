# The browser extension

NativeWarden includes a browser extension in `browser/` for Chrome, Chromium, Edge, other Chromium-based browsers, and Firefox. Safari does not need an extension because it integrates directly with macOS [AutoFill](macos.md#autofill).

The extension is completely stateless. It holds no vault, no encryption keys, and no credentials of its own. It relies on the NativeWarden desktop app running on the same computer and acts purely as a thin shell over the core: it reports the current page URL and form fields, displays matching logins returned by the app, and fills the login you choose into the page.

**Using it.** On a login page, click the NativeWarden toolbar button or press its keyboard shortcut (`Alt+Shift+L` on Windows/Linux, `Command+Shift+L` on macOS, unless another shortcut conflicts). The popup lists matching logins by name and username, with the first item focused. Selecting a login fills it into the page, closes the popup, and leaves focus in the password field. If the vault is locked or NativeWarden is not running, the popup says so and offers a button to open the app.

When exactly one login matches the current page, the extension auto-fills it immediately without showing the popup. If that wasn't the login you wanted (for example, if the right account is saved under a different URL), invoking the extension again on the same page opens the full list and search box so you can pick another login to replace it. Immediate single-match auto-fill is enabled by default and can be toggled in the desktop app's settings next to the browser extension switch; the extension's own settings page displays its current state.

If the login you need isn't matched to the current page, search for it by name in the search box at the top of the popup. A login saved for a different site is never filled automatically—the extension warns that it does not belong to the current site and asks for confirmation, with the cancel button focused by default. This prompt helps protect against lookalike phishing sites and is shown every time.

The extension's settings page (accessible from the browser's extensions manager) shows the currently assigned keyboard shortcut—or notes if none is bound—and links to the browser's shortcut configuration page. It displays whether immediate single-match auto-fill is enabled in the app, and provides two independent optional toggles, both off by default: showing an inline button inside login fields, and offering to save typed logins.

**Inline button in login fields** (optional, off by default in extension settings). When enabled, a small NativeWarden button appears at the right edge of empty username and password fields while focused. Clicking it opens the standard extension popup—it is simply another way to invoke the extension. Because the login list always lives inside the browser's own popup, web pages cannot overlay or click it. Furthermore, when opened from the inline button, the extension never auto-fills a single match automatically—you always choose explicitly—so a malicious page cannot trick the extension into filling credentials. As soon as you start typing, the button disappears so it never obscures your text.

To render the inline button, the browser must grant the extension permission to access all websites. Turning the toggle on triggers the browser's standard permission prompt; turning it off removes the button from open pages and revokes the permission. This feature requires Chrome/Edge 127+ or Firefox 149+ (earlier versions only allow opening an extension popup from the toolbar button or keyboard shortcut).

**Offering to save typed logins** (optional, off by default in extension settings). When enabled, submitting a login form that the website accepts causes the desktop app to display a small floating save prompt next to the form fields. The prompt belongs to the desktop app, not the web page. It shows the site and username along with a primary action button: **Save** creates a new login named after the site with the username, password, and URL; if the vault already has a matching login with a different password, the button reads **Update**, replacing the password and preserving the previous one in the item's password history. Clicking the close button dismisses the prompt without saving anything. Nothing is ever saved without your confirmation.

If the matching login requires master password reprompt, the update panel includes a master password field and only updates the item after you enter the correct master password.

For a new login not yet in the vault, the panel offers two additional buttons alongside **Save**: **Edit…** opens the pre-filled item in the desktop app's editor and brings the app to the front so you can adjust details before saving (nothing is saved until you click Save in the editor); **Never for this site** permanently suppresses new-login save prompts for that site. Exclusions match the registrable domain (the same rule used for login matching), so excluding `login.example.com` also covers `www.example.com`. Excluded sites are listed under Browser Extension in the desktop app's settings, where you can remove any of them. Updating the password of an existing saved login on an excluded site is still offered.

No prompt appears if the vault already contains the exact username and password (such as when NativeWarden filled it in), if the website rejected the login (the extension checks whether the resulting page still shows a password field), if the vault is locked, or if only the CLI agent is running (which has no GUI to display prompts). Save offers expire automatically after two minutes or when the vault locks.

Like the inline button, save detection requires site access on all pages, so the browser prompts for permission when you enable it. While enabled, the extension inspects submitted password forms on any website—which is why it is a separate opt-in toggle. See the permissions section below for exact details. Turning it off stops monitoring forms and revokes all-sites permission unless the inline button still needs it.

**Enabling the extension in the desktop app.** Browser extension support is disabled by default in NativeWarden's Settings. Turning it on registers the native messaging manifest for installed browsers and enables the app to answer extension requests; turning it off unregisters the manifests and stops answering. From the command line, `nw browser` shows status and registered browsers, and `nw browser on` / `nw browser off` toggle the setting.

**Security rules enforced by the core.** Regardless of what the extension requests, the core enforces these invariants:

- The extension receives matching logins for the active URL using the same URI matching rules as system AutoFill (see [AutoFill](macos.md#autofill)). Search queries return a short list of non-secret metadata indicating whether each item matches the current site. The extension cannot dump the vault.
- Credentials for a login are returned only when the login matches the current tab's URL (as reported by the browser). A login for a different domain is only released if the extension reports that the user explicitly confirmed the cross-site warning; otherwise the core treats it as not found.
- Logins that require master password reprompt are listed in results but cannot be auto-filled by the extension. Your master password is never entered into a browser.
- Nothing is filled unless you invoke the extension on the page. Immediate single-match auto-fill only happens when exactly one login matches the page URL—never for searched or cross-site logins—and the core decides whether to permit it; the extension simply follows the core's instruction.
- Immediate single-match auto-fill is allowed only when the extension reports that the browser's toolbar button or keyboard shortcut triggered it (actions a web page cannot synthesize). Invocations from the inline page button or without a trusted trigger always require manual selection.
- Field assignment also lives in the core. The extension describes the page's input elements, and the core decides which field receives the username, password, and TOTP code. Fields marked as new-password inputs never receive an existing password, and TOTP codes are only filled into fields explicitly marked for one-time codes. If a login has a TOTP code and no matching field exists on the page, the desktop app displays the code in a floating panel afterward; see [verification code prompt after auto-fill](typing.md#verification-code-prompt-after-auto-fill).
- When save detection is enabled, the extension sends submitted form field values and receives back only a boolean indicating whether the app wants to know the post-submit page outcome. This response does not reveal whether the login or password already exists in the vault—matching credentials wait for the outcome just like new ones and then silently produce no offer—preventing any oracle over vault contents. Field classification, vault comparison, and offer creation happen entirely in the core, and the offer UI belongs to the desktop app; neither the page nor the extension sees it.
- Submitted credentials remain in the vault host's memory for at most one minute and are cleared immediately on vault lock. Nothing is persisted unless confirmed in the desktop app. Updating a reprompt-protected login requires entering the master password in the desktop app's offer panel, verified by the core.
- Excluded ("never save") sites are also enforced silently in the core: new logins submitted on excluded sites behave identically from the extension's perspective so the exclusion list is never leaked to the browser. Exclusions match by registrable domain and are stored in the signed settings file, editable only while the vault is unlocked.

**Browser permissions.** By default, the extension requests only `activeTab`, `scripting`, and `nativeMessaging`. It does not request broad host permissions and runs no code in web pages until you invoke it. Its background script is event-driven and stays idle when not in use, adding zero overhead to normal browsing.

Enabling the inline button grants host access on all websites and registers a small top-frame-only content script (not injected into iframes). The script listens for focus events, inspects only the focused field's type, autocomplete attributes, and emptiness, and tracks its position while showing the button. It reads nothing else from the page, observes no DOM mutations, stores no data, and sends nothing unless you click the button (verifying `isTrusted` so page scripts cannot trigger it). Button placement uses a lightweight local heuristic (a non-new password field or an adjacent text field) to avoid spawning `nw` on every focus event, while actual credential field mapping still happens in the core after you pick a login. Note that a web page can detect the injected button element and infer that the extension is installed.

Enabling save detection registers a second small top-frame-only content script. It listens for user-initiated form submissions (submit events, Enter key presses, or button clicks, verifying `isTrusted`) and does nothing unless the page contains a non-empty password field. When triggered, it reads the form's username and password inputs along with their attributes and bounding boxes and sends them once to the extension's background script, which relays them to the local desktop app through `nw` and nowhere else. It reads nothing before submission, observes no DOM mutations, and stores nothing. If the app requests post-submit tracking, the extension checks the tab up to three times over the next seven seconds solely to see whether a password field is still visible. This script injects no DOM elements and is invisible to web pages.

## How it communicates with the app

Browsers provide native messaging to let extensions talk to a local program registered under a host name—here `app.nativewarden`. The browser launches that executable, writes extension messages to its standard input, and reads responses from its standard output.

That executable is `nw`, the CLI bundled with NativeWarden. When launched by a browser in native messaging mode, it acts exclusively as a bridge answering the extension's six requests: listing logins for a page, retrieving fill instructions for a chosen login, bringing the desktop app to the front, reporting extension settings status, forwarding submitted form fields, and reporting the post-submit page outcome. It queries the running vault agent just like any CLI command and never starts a new app instance; if NativeWarden is not running, it reports that back. It only accepts connections from NativeWarden's own extension IDs, which the browser passes on launch.

Browsers only launch native hosts registered via a manifest file specifying the executable path and allowed extension IDs. On macOS and Linux, each browser reads manifests from a user-specific directory; on Windows, browsers read manifest paths from the Windows Registry. While browser integration is enabled, the vault host automatically registers manifests for Chrome, Chromium, Edge, Brave, Vivaldi, and Firefox. If you install or run a supported browser for the first time after enabling the setting, the vault host automatically picks it up—it re-scans whenever vault state changes and once per minute in the background. Until registration completes, the extension informs you that the browser cannot yet locate the app and should connect within a minute. For unlisted browsers, `nw browser manifest` prints a Chromium manifest and `nw browser manifest --firefox` prints a Firefox manifest.

Only the default user profile writes browser manifests; test profiles and custom `NW_DATA_DIR` directories never modify browser registrations.

The extension and `nw` negotiate compatibility using an independent wire-protocol version number (`SPOKEN`), separate from the app version and the agent IPC protocol. Because browser extensions auto-update through web stores independently of desktop app updates, mismatched versions are common; if one side speaks a newer protocol than the other understands, the extension tells you which side to update.

## Building

```sh
cd browser
npm ci                # once: installs the TypeScript compiler and browser/Node type definitions
npm run build         # builds dist/chromium and dist/firefox plus a zip for each
npm run check         # runs static verification checks without needing a browser
```

The extension is written in TypeScript under `browser/src` and requires Node 22.18 or later (which runs the TypeScript build and check scripts directly). Development dependencies consist solely of TypeScript 7 and browser/Node type packages pinned in `package-lock.json`; none are bundled into the extension. Compilation emits readable, unminified, unbundled JS files directly matching the source structure. During the build, the extension icon is inlined as a data URI into the inline-button script so pages can display it without fetching external assets or exposing extension files as web-accessible resources. Source archives for store review are produced automatically during releases; see [publishing to browser stores](#publishing-to-browser-stores).

To test locally, load `browser/dist/chromium` via **Load unpacked** in Chrome or Edge (with Developer mode enabled), or load `browser/dist/firefox` as a temporary add-on in Firefox via `about:debugging`. Both targets share identical source code and differ only in their generated `manifest.json`, which pulls [the version](development.md#the-version) from `core/Cargo.toml` and icons generated by [`icons/generate.py`](development.md#the-icon).

The native messaging protocol contract is mirrored in `browser/src/messages.ts` and `cli/src/browser.rs`. `npm run check` verifies that the host name, protocol version, and status codes match between both files.

The login list behaves as a keyboard-navigable menu supporting Arrow keys, Home, and End. Browsers with native menu-focus support handle this directly; in browsers without it (including Firefox), the popup script handles keyboard navigation itself.

The desktop app restricts access by extension ID: `fiecdogjilgghmpnbkkjfobbdhokkkim` for Chromium-based browsers (the Chrome Web Store ID) and `firefox@nativewarden.app` for Firefox. Local unpack builds in `browser/dist/chromium` include the store's public `key` in `manifest.json` so they receive the same extension ID during development. Store builds (`npm run build -- --store`) omit the `key` field because the Chrome Web Store rejects manifests that include one. Allowed IDs are defined in `nw_core::browser` and verified by `npm run check`.

## Publishing to browser stores

Publishing happens automatically during GitHub releases. After the GitHub release is created, two jobs upload the store-packaged zips to the Chrome Web Store and Firefox Add-ons for store review without waiting for review approval. `browser/publish.ts` talks to both store APIs using only Node built-ins so no third-party code handles store credentials. The Firefox job also uploads a source archive containing `browser/`, `core/Cargo.toml`, `icons/browser/`, and `LICENSE` so Mozilla reviewers can reproduce the build following [`browser/README.md`](../browser/README.md). `npm run check` tests `publish.ts` against local mock servers implementing both store APIs.

One-time setup required for store publishing:

- **Submit the initial listing manually in each store**, including descriptions, screenshots, privacy policy link, and (for Chrome Web Store) permission justifications. Neither API allows creating a brand-new listing programmatically. Both listings point to [PRIVACY.md](../PRIVACY.md), which must stay at that path while the extension is published.
- **Add store credentials as repository secrets.** Tagging a release triggers submission automatically; each store still reviews every version before publishing it to users.
- **Chrome Web Store:** Create a Google Cloud service account in a project with the Chrome Web Store API enabled, authorize it under Account in the Chrome Web Store Developer Dashboard, store its JSON key as `CHROME_WEB_STORE_SERVICE_ACCOUNT`, and store the publisher ID (from Publisher and Settings) as `CHROME_WEB_STORE_PUBLISHER`. The publisher account must have two-step verification enabled.
- **Firefox Add-ons:** Generate API credentials from the [AMO Developer Hub](https://addons.mozilla.org/en-US/developers/addon/api/key/) and store them as `AMO_API_KEY` (JWT issuer) and `AMO_API_SECRET`.

If a store rejects an upload or a secret is missing, that job fails without affecting the GitHub release and can be re-run once fixed.

## App store sandboxing

Neither the Mac App Store nor the Microsoft Store allows native messaging registration without special entitlements, and neither store build has been tested for browser extension support yet:

- **Mac App Store:** Apps run inside the macOS App Sandbox, which restricts file writes to the app's own container. Writing native messaging manifests into browser configuration directories requires temporary exception entitlements subject to Apple review. `nw` would also need to be sandboxed and communicate with the app via a shared App Group container.
- **Microsoft Store:** Packaged MSIX apps write registry keys into a virtualized per-package hive invisible to browsers. Writing to standard user registry keys requires a restricted capability approved by Microsoft. Until supported, packaged Windows builds skip browser registration and explain this in Settings. Browsers can still invoke a packaged `nw` via its App Execution Alias, which the package already declares.

Bitwarden's official desktop apps support both, confirming that store approval is achievable.
