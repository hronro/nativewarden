# NativeWarden browser extension

This is the browser extension for Chromium-based browsers and Firefox. It does not store a vault of its own: it communicates with the local NativeWarden app over native messaging to fetch logins for the current page and fill the one you choose. See [docs/browser-extension.md](../docs/browser-extension.md) for the full design.

## Building from source

Follow these steps to verify that store packages match the source in this repository, as Mozilla's add-on reviewers do. The extension scripts are compiled directly from `src/` by the TypeScript compiler, one file per source, with no bundling, minification, or tree-shaking.

Building requires [Node.js](https://nodejs.org) 22.18 or newer, which runs TypeScript build scripts directly. Official builds use Node.js 24.22.3 on Ubuntu. From this directory, run:

```
npm ci
node build.ts --store
```

`npm ci` installs the exact dev dependencies pinned in `package-lock.json`: the TypeScript compiler (`typescript`) and type definitions for browser and Node.js APIs (`@types/chrome`, `@types/node`). None of them are included in the built extension.

The store packages are written to `dist/`: an unpacked directory for each browser family (`chromium/` and `firefox/`) and a zip archive for each. Every file in those directories matches the file in the store package. Zip compression may vary slightly across Node.js versions, but the archive contents are identical.

Outside this directory, the build reads two project inputs: the version from `../core/Cargo.toml` and the icons from `../icons/browser/`. Both are included in the source archive submitted to browser stores.

Run `npm run check` to verify the built packages without launching a browser.
