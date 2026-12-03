// Makes the browsers' extension as each kind of browser takes it.
//
//     npm ci            (once: the compiler, and what it knows of a browser's own functions)
//     npm run build
//
// What is in src/ is the extension's sources, in TypeScript, and they are the same for
// every browser: a popup, what it does inside a page, a page of settings, the button it
// can put into a page's fields and what opens the popup for that button, and its words.
// The compiler turns them into the scripts a browser runs, one for each source and
// nothing put together or made small, so that what a browser's store is handed can be
// read beside what is here. One thing is put into one of them afterwards: the picture on
// the button in a page's fields, which is the extension's icon, written out as text
// where field.ts leaves room for it. A page is then shown the icon without anything
// being fetched for it, and without the extension's files being open to pages.
// What differs from one kind of browser to the next is what it is told about the
// extension, its manifest, and this writes one for each kind:
//
// - dist/chromium/, for Chrome, Chromium, Edge and the browsers made from them, and
// - dist/firefox/, for Firefox,
//
// each a folder that the browser loads as it is, and each also as a zip beside it, named
// by the version. With --testing the extension is also let into the pages of this
// machine's own web servers without being called there, which is how a test drives it and
// nothing a copy that is handed out has. With --store it is made for a browser's store.
//
// Nothing here is given a version of its own. The version is the core's, read from
// core/Cargo.toml, as everything else reads it. A browser of the Chromium family takes no
// version that is all zeros, which the core's is until there is a first one to bring out:
// there the extension is numbered 0.0.0.1, and says by name what the version is.
//
// The icons are those icons/generate.py made from the one drawing. Node runs this file as
// it is: it needs nothing but Node and the compiler.

import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import * as zlib from "node:zlib";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(here);
const icons = path.join(root, "icons", "browser");

// What goes into the extension: what the compiler made of the sources, and what is taken
// as it is. Each with the name it has there.
const compiled = ["popup.js", "page.js", "messages.js", "options.js", "background.js", "field.js"];
// The script that is put into pages, where field.ts leaves room for its picture, and
// which of the icons the picture is: twice the size it is drawn at, for a sharp screen.
const inPages = "field.js";
const roomForPicture = "__NATIVEWARDEN_ICON__";
const pictureSize = 32;
// What runs behind the extension's pages: background.ts.
const behind = "background.js";
const asItIs: [from: string, to: string][] = [
  ["src/popup.html", "popup.html"],
  ["src/popup.css", "popup.css"],
  ["src/options.html", "options.html"],
  ["src/options.css", "options.css"],
  ["_locales/en/messages.json", "_locales/en/messages.json"],
];
const iconSizes = [16, 32, 48, 96, 128];

// What a browser of the Chromium family works the extension's id out from, for a copy that
// is loaded from a folder: nmpblgficjcbknpbmeepfeicceocbkcj, which is the id the app lets
// ask it (see `nw_core::browser`). Only this half of the key was ever kept. A copy from a
// browser's store has the id the store gives it, and is told nothing here: --store.
const chromiumKey =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuIxtALQuI1SSQOxAe+A4/0H1tlg1+GuTY6xPvWUVZhJn" +
  "69e4wbcFHAG7L1ayuGMxOr5qXboDUpaLgYsZka64gtuhz14ZBhi2tniaHaBzKQqWzwwNO/C8J+VXAdc837r49k2U" +
  "6s4JygmIlYWnQ7OVmV+pLWX4o/r+HwxwwEfJBMHiDcsYIkz58EYM8U/ScfxUinH5UwpKgbjDsDs01pFmJ766qbqv" +
  "sZAftY5YUlOKjs1hGhB+6fIdhHvqlPKB/glZZsAzaRnhEaQ2GFDYJG0fcoXno2cCHFDV+wgvY74gVr4sn+oH6X+F" +
  "6VKSgVrmfL7NIQPnYhoezISMfrKU+h2SAQIDAQAB";
// The oldest browsers that have everything the extension uses.
const chromiumOldest = "111";
const firefoxOldest = "115.0";
// What Firefox knows the extension by, which the app lets ask it.
const firefoxId = "browser@nativewarden.app";

// Where a test's pages are served from.
const testingPages = ["http://127.0.0.1/*", "http://localhost/*"];

export type Kind = "chromium" | "firefox";
export const kinds: Kind[] = ["chromium", "firefox"];

function stop(why: string): never {
  console.error(why);
  process.exit(1);
}

/** The version, which is the core's: three numbers and nothing more. */
export function version(): string {
  let inPackage = false;
  for (const line of fs.readFileSync(path.join(root, "core", "Cargo.toml"), "utf8").split(/\r?\n/)) {
    const section = /^\[(.+)\]\s*$/.exec(line);
    if (section) {
      inPackage = section[1] === "workspace.package";
      continue;
    }
    const said = inPackage ? /^version\s*=\s*"([^"]*)"/.exec(line) : null;
    if (said?.[1] !== undefined) {
      if (!/^\d+\.\d+\.\d+$/.test(said[1])) {
        stop(
          `core/Cargo.toml says the version is '${said[1]}'. A version is three numbers and nothing more, as in 1.2.0.`,
        );
      }
      return said[1];
    }
  }
  return stop("core/Cargo.toml does not say what the version is.");
}

/** The number a browser of the Chromium family is given for a version: none of its kind is all zeros. */
export function numbered(said: string): string {
  return said.split(".").some((part) => part !== "0") ? said : `${said}.1`;
}

/** What a browser of this kind is told about the extension. */
function manifest(kind: Kind, said: string, testing: boolean, store: boolean): string {
  const told = JSON.parse(fs.readFileSync(path.join(here, "manifest.json"), "utf8")) as Record<string, unknown> & {
    action: Record<string, unknown>;
  };
  const pictures = Object.fromEntries(iconSizes.map((size) => [String(size), `icons/icon-${size}.png`]));
  told["icons"] = pictures;
  told.action["default_icon"] = { "16": pictures["16"], "32": pictures["32"] };
  if (kind === "chromium") {
    told["version"] = numbered(said);
    told["version_name"] = said;
    told["minimum_chrome_version"] = chromiumOldest;
    // What runs behind the pages is a worker here, and a script of a page nobody sees in
    // Firefox. Both are started when there is something for them and ended after.
    told["background"] = { service_worker: behind };
    if (!store) told["key"] = chromiumKey;
  } else {
    told["version"] = said;
    told["background"] = { scripts: [behind] };
    told["browser_specific_settings"] = { gecko: { id: firefoxId, strict_min_version: firefoxOldest } };
  }
  if (testing) told["host_permissions"] = testingPages;
  return JSON.stringify(told, null, 2) + "\n";
}

/** Has the compiler turn the sources into the scripts a browser runs, and says where they are. */
function compile(): string {
  const out = path.join(here, "build", "js");
  fs.rmSync(out, { recursive: true, force: true });
  const compiler = path.join(here, "node_modules", "typescript", "bin", "tsc");
  if (!fs.existsSync(compiler)) stop("The TypeScript compiler is not here. `npm ci` in browser/ brings it.");
  const done = spawnSync(process.execPath, [compiler, "--project", path.join(here, "tsconfig.json")], {
    stdio: "inherit",
  });
  if (done.status !== 0) stop("The sources did not compile.");
  return out;
}

// A zip, as a browser and its store take one, written here so that nothing has to be
// brought in for it: each file deflated, with no date of its own, in the order given. The
// same files give the same zip.
function zip(files: [name: string, data: Buffer][]): Buffer {
  const parts: Buffer[] = [];
  const directory: Buffer[] = [];
  let at = 0;
  // The first day a zip can say, at midnight.
  const time = 0;
  const date = (0 << 9) | (1 << 5) | 1;
  for (const [name, data] of files) {
    const called = Buffer.from(name, "utf8");
    const packed = zlib.deflateRawSync(data, { level: 9 });
    const sum = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // what it takes to read it
    local.writeUInt16LE(0x0800, 6); // names are UTF-8
    local.writeUInt16LE(8, 8); // deflated
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(date, 12);
    local.writeUInt32LE(sum, 14);
    local.writeUInt32LE(packed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(called.length, 26);
    local.writeUInt16LE(0, 28);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE((3 << 8) | 20, 4); // made as Unix makes them, so that a file's rights are said
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(0x0800, 8);
    entry.writeUInt16LE(8, 10);
    entry.writeUInt16LE(time, 12);
    entry.writeUInt16LE(date, 14);
    entry.writeUInt32LE(sum, 16);
    entry.writeUInt32LE(packed.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(called.length, 28);
    entry.writeUInt32LE((0o100644 << 16) >>> 0, 38); // a file its owner writes and everyone reads
    entry.writeUInt32LE(at, 42);
    parts.push(local, called, packed);
    directory.push(entry, called);
    at += local.length + called.length + packed.length;
  }
  const listed = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(listed.length, 12);
  end.writeUInt32LE(at, 16);
  return Buffer.concat([...parts, listed, end]);
}

/** Every file under a folder, by its path from there, in order. */
function filesIn(folder: string): string[] {
  const found: string[] = [];
  const walk = (inside: string): void => {
    for (const entry of fs.readdirSync(path.join(folder, inside), { withFileTypes: true })) {
      const at = inside ? `${inside}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(at);
      else found.push(at);
    }
  };
  walk("");
  return found.sort((one, other) => (one < other ? -1 : one > other ? 1 : 0));
}

/** The extension for one kind of browser, as a folder and as a zip of that folder. */
function make(kind: Kind, said: string, scripts: string, out: string, testing: boolean, store: boolean): string {
  const folder = path.join(out, kind);
  fs.rmSync(folder, { recursive: true, force: true });
  const put = (from: string, to: string): void => {
    fs.mkdirSync(path.dirname(path.join(folder, to)), { recursive: true });
    fs.copyFileSync(from, path.join(folder, to));
  };
  for (const script of compiled) put(path.join(scripts, script), script);
  // The picture goes where the script for pages leaves room for it, and nowhere else.
  const picture = path.join(icons, `icon-${pictureSize}.png`);
  if (!fs.existsSync(picture)) stop(`${picture} is not there. icons/generate.py makes it.`);
  const script = fs.readFileSync(path.join(folder, inPages), "utf8");
  if (script.split(roomForPicture).length !== 2) stop(`${inPages} does not leave room for its picture exactly once.`);
  fs.writeFileSync(path.join(folder, inPages), script.replace(roomForPicture, fs.readFileSync(picture).toString("base64")));
  for (const [from, to] of asItIs) put(path.join(here, from), to);
  for (const size of iconSizes) {
    const icon = path.join(icons, `icon-${size}.png`);
    if (!fs.existsSync(icon)) stop(`${icon} is not there. icons/generate.py makes it.`);
    put(icon, `icons/icon-${size}.png`);
  }
  fs.writeFileSync(path.join(folder, "manifest.json"), manifest(kind, said, testing, store));

  const name = `nativewarden-${said}-${kind}${store ? "-store" : ""}.zip`;
  fs.writeFileSync(
    path.join(out, name),
    zip(filesIn(folder).map((file) => [file, fs.readFileSync(path.join(folder, file))])),
  );
  return name;
}

function main(): void {
  const given = process.argv.slice(2);
  let out = path.join(here, "dist");
  let testing = false;
  let store = false;
  for (let at = 0; at < given.length; at++) {
    const one = given[at];
    if (one === "--testing") testing = true;
    else if (one === "--store") store = true;
    else if (one === "--out" && given[at + 1] !== undefined) out = path.resolve(given[++at] as string);
    else stop("usage: node build.ts [--out FOLDER] [--testing | --store]");
  }
  if (testing && store) stop("A copy for a store is not one for testing.");
  fs.mkdirSync(out, { recursive: true });
  for (const stale of fs.readdirSync(out)) {
    if (/^nativewarden-.*\.zip$/.test(stale)) fs.rmSync(path.join(out, stale));
  }
  const said = version();
  const scripts = compile();
  for (const kind of kinds) console.log(`${kind}/ and ${make(kind, said, scripts, out, testing, store)}`);
  console.log(`This is version ${said}${testing ? ", for testing." : "."}`);
}

// Run as a program, and not read by another for what it knows.
if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
