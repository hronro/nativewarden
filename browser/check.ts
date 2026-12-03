// Checks the browsers' extension as build.ts makes it, without a browser.
//
//     npm run check
//
// It has the compiler read every source, makes the extension twice, and holds what was
// made to what has to be so:
//
// - the sources, and these scripts, are TypeScript the compiler has nothing to say about;
// - what is made is the same from one making to the next, down to the zip, and the zip
//   holds what the folder holds;
// - each kind of browser is told what it takes, with the version the core has, and asked
//   for nothing but to act on the tab the extension is called at and to talk to the app;
// - the extension is in no page from the start: it may ask to be let into pages, which is
//   for the button in their fields and is the person's to grant, and nothing of it is
//   put into a page, or open to one, by what the browser is told;
// - what is put into pages for that button, and what runs behind the extension's pages,
//   are scripts by themselves, as a browser takes them, and the first has its picture;
// - every word the extension shows, and the manifest names, is among the extension's words;
// - the ids the extension goes by are the ones the core lets ask, the name it asks for the
//   app by is the one the core tells browsers, and what it takes the app to say of how
//   things stand is what the app says;
// - a copy for a browser's store carries no key, and one for testing is not what is made
//   unless it is asked for.
//
// What the extension does in a page is tried in a browser: see windows/tests/Browser.ps1.

import { spawnSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { kinds, numbered, version } from "./build.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(here);

const wrong: string[] = [];
function check(isSo: boolean, what: string): void {
  if (!isSo) wrong.push(what);
}

function run(what: string, ...given: string[]): void {
  const done = spawnSync(process.execPath, given, { cwd: here, encoding: "utf8" });
  if (done.status !== 0) {
    console.error(`${what} failed:\n${done.stdout}${done.stderr}`);
    process.exit(1);
  }
}

function made(out: string, ...flags: string[]): void {
  run("build.ts", path.join(here, "build.ts"), "--out", out, ...flags);
}

type Told = Record<string, unknown>;
function manifestIn(folder: string): Told {
  return JSON.parse(fs.readFileSync(path.join(folder, "manifest.json"), "utf8")) as Told;
}

function filesIn(folder: string): string[] {
  return (fs.readdirSync(folder, { recursive: true, withFileTypes: true }) as fs.Dirent[])
    .filter((entry) => entry.isFile())
    .map((entry) => path.relative(folder, path.join(entry.parentPath, entry.name)).split(path.sep).join("/"))
    .sort();
}

/** The names of the files a zip holds, as its own list at its end says. */
function namesIn(zip: Buffer): string[] {
  const end = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  const names: string[] = [];
  let at = zip.readUInt32LE(end + 16);
  for (let left = zip.readUInt16LE(end + 10); left > 0; left--) {
    const name = zip.readUInt16LE(at + 28);
    names.push(zip.toString("utf8", at + 46, at + 46 + name));
    at += 46 + name + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  return names.sort();
}

/** What the core's source lists under a name: the ids it lets ask. */
const core = fs.readFileSync(path.join(root, "core", "crates", "nw-core", "src", "browser.rs"), "utf8");
function coreSays(name: string): string[] {
  const listed = new RegExp(`pub const ${name}: &\\[&str\\] = &\\[(.*?)\\];`, "s").exec(core);
  if (!listed?.[1]) {
    console.error(`nw-core's browser.rs has no ${name}`);
    process.exit(1);
  }
  return Array.from(listed[1].matchAll(/"([^"]+)"/g), (found) => found[1] as string);
}

// The compiler reads the sources and these scripts, and has nothing to say.
const compiler = path.join(here, "node_modules", "typescript", "bin", "tsc");
run("the compiler, on the sources,", compiler, "--project", "tsconfig.json", "--noEmit");
run("the compiler, on what makes the extension,", compiler, "--project", "tsconfig.tools.json");

const said = version();
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "nw-extension-"));
try {
  const first = path.join(scratch, "first");
  const second = path.join(scratch, "second");
  made(first);
  made(second);
  const words = JSON.parse(fs.readFileSync(path.join(here, "_locales", "en", "messages.json"), "utf8")) as Told;

  for (const kind of kinds) {
    const name = `nativewarden-${said}-${kind}.zip`;
    check(fs.existsSync(path.join(first, name)), `${name} was made`);
    const zip = fs.readFileSync(path.join(first, name));
    check(zip.equals(fs.readFileSync(path.join(second, name))), `${name} is the same when it is made again`);
    const folder = path.join(first, kind);
    const told = manifestIn(folder);
    check(told["manifest_version"] === 3, `${kind}: the manifest is of the third kind`);
    const asked = [...(told["permissions"] as string[])].sort();
    check(
      asked.join() === "activeTab,nativeMessaging,scripting",
      `${kind}: it asks to act on the tab it is called at and to talk to the app, and for nothing else: ${asked}`,
    );
    for (const more of ["host_permissions", "content_scripts", "web_accessible_resources", "optional_permissions"]) {
      check(!(more in told), `${kind}: it has no ${more}`);
    }
    // What it may ask the person for, and is not given from the start: to be in the pages
    // of websites, and nothing wider.
    const mayAsk = (told["optional_host_permissions"] ?? []) as string[];
    check(mayAsk.join() === "*://*/*", `${kind}: it may ask to be let into websites' pages, and no more: ${mayAsk}`);
    // What runs behind its pages, as this kind of browser takes it, and nothing that the
    // browser keeps running.
    const behind = told["background"] as Record<string, unknown> | undefined;
    const runs = kind === "chromium" ? [behind?.["service_worker"]] : ((behind?.["scripts"] ?? []) as unknown[]);
    check(
      Object.keys(behind ?? {}).join() === (kind === "chromium" ? "service_worker" : "scripts") && runs.join() === "background.js",
      `${kind}: what runs behind its pages is said as this kind of browser takes it: ${JSON.stringify(behind)}`,
    );
    for (const alone of ["background.js", "field.js"]) {
      const script = fs.existsSync(path.join(folder, alone)) ? fs.readFileSync(path.join(folder, alone), "utf8") : undefined;
      check(script !== undefined, `${kind}: ${alone} is there`);
      check(script !== undefined && !/^\s*(import|export)\b/m.test(script), `${kind}: ${alone} is a script by itself, and no module`);
    }
    const inPages = fs.existsSync(path.join(folder, "field.js")) ? fs.readFileSync(path.join(folder, "field.js"), "utf8") : "";
    const picture = fs.readFileSync(path.join(root, "icons", "browser", "icon-32.png")).toString("base64");
    check(inPages.includes(`"${picture}"`) && !inPages.includes("__NATIVEWARDEN_ICON__"), `${kind}: the button for a page's fields has its picture`);
    // Every file the manifest names is there, and every word it names is a word.
    const action = told["action"] as { default_popup: string; default_icon: Record<string, string> };
    const named = [action.default_popup, ...Object.values(told["icons"] as Record<string, string>), ...Object.values(action.default_icon)];
    for (const file of named) check(fs.existsSync(path.join(folder, file)), `${kind}: ${file}, which the manifest names, is there`);
    for (const found of JSON.stringify(told).matchAll(/__MSG_(\w+)__/g)) {
      check((found[1] as string) in words, `${kind}: the manifest's word ${found[1]} is among the words`);
    }
    // Every script and style the extension's pages ask for is there, and so is the page
    // of settings the manifest names.
    const options = (told["options_ui"] as { page: string }).page;
    for (const one of [action.default_popup, options]) {
      check(fs.existsSync(path.join(folder, one)), `${kind}: ${one}, which the manifest names, is there`);
      const page = fs.readFileSync(path.join(folder, one), "utf8");
      for (const found of page.matchAll(/(?:src|href)="([^"]+)"/g)) {
        check(fs.existsSync(path.join(folder, found[1] as string)), `${kind}: ${found[1]}, which ${one} asks for, is there`);
      }
    }
    for (const script of filesIn(folder).filter((file) => file.endsWith(".js"))) {
      for (const found of fs.readFileSync(path.join(folder, script), "utf8").matchAll(/from "\.\/([^"]+)"/g)) {
        check(fs.existsSync(path.join(folder, found[1] as string)), `${kind}: ${found[1]}, which ${script} asks for, is there`);
      }
    }
    // The zip is the folder, and nothing else.
    check(namesIn(zip).join() === filesIn(folder).join(), `${name} holds what ${kind}/ holds`);
  }

  const chromium = manifestIn(path.join(first, "chromium"));
  check(chromium["version"] === numbered(said), `chromium: it is numbered ${numbered(said)}: ${chromium["version"]}`);
  check(chromium["version_name"] === said, `chromium: it says it is ${said}`);
  const digest = crypto.createHash("sha256").update(Buffer.from(chromium["key"] as string, "base64")).digest("hex").slice(0, 32);
  const itsId = Array.from(digest, (digit) => String.fromCharCode(97 + parseInt(digit, 16))).join("");
  check(coreSays("CHROMIUM_EXTENSIONS").includes(itsId), `chromium: the id its key gives it, ${itsId}, is one the core lets ask`);
  const firefox = manifestIn(path.join(first, "firefox"));
  check(firefox["version"] === said, `firefox: its version is ${said}: ${firefox["version"]}`);
  const gecko = (firefox["browser_specific_settings"] as { gecko: { id: string } }).gecko;
  check(coreSays("FIREFOX_EXTENSIONS").includes(gecko.id), "firefox: its id is one the core lets ask");
  check(!("key" in firefox) && !("version_name" in firefox), "firefox: it is told nothing that only Chromium takes");

  // Every word the extension shows is among the words, and none of the words is left
  // over.
  const source = (script: string): string => fs.readFileSync(path.join(here, "src", script), "utf8");
  const scripts = ["popup.ts", "options.ts", "field.ts"].map(source).join("\n");
  for (const found of scripts.matchAll(/(?:word|getMessage)\(\s*"(\w+)"/g)) {
    check((found[1] as string) in words, `the word ${found[1]}, which a page shows, is among the words`);
  }
  const inManifest = new Set(Array.from(fs.readFileSync(path.join(here, "manifest.json"), "utf8").matchAll(/__MSG_(\w+)__/g), (found) => found[1]));
  for (const word of Object.keys(words)) {
    check(scripts.includes(`"${word}"`) || inManifest.has(word), `the word ${word} is used by something`);
  }

  // What the extension and the app's command line say to each other is one thing, said
  // in two places: here it is held to what the command line's source says.
  const messages = fs.readFileSync(path.join(here, "src", "messages.ts"), "utf8");
  const host = /export const HOST = "([^"]+)"/.exec(messages)?.[1];
  check(host !== undefined && core.includes(`pub const BROWSER_HOST: &str = "${host}";`), "the popup asks for the app by the name the core tells browsers");
  const line = fs.readFileSync(path.join(root, "cli", "src", "browser.rs"), "utf8");
  const spoken = /export const SPOKEN = (\d+);/.exec(messages)?.[1];
  check(spoken !== undefined && line.includes(`pub(crate) const SPOKEN: u32 = ${spoken};`), "the two speak messages of the same number");
  const states = /export type State = ([^;]+);/.exec(messages)?.[1]?.match(/"(\w+)"/g)?.map((state) => state.slice(1, -1)).sort();
  const theirs = /enum State \{(.*?)\n\}/s.exec(line)?.[1]?.match(/^\s{4}([A-Z]\w+),/gm)
    ?.map((name) => name.trim().replace(/,$/, "").replace(/(?<!^)([A-Z])/g, "_$1").toLowerCase()).sort();
  check(states !== undefined && states.join() === theirs?.join(), `how things stand is said in the same words by both: ${states} and ${theirs}`);

  // What the button in a page asks for is what is listened for behind the pages, and
  // what the page of settings tells the button is what the button listens for.
  for (const [said, by, heard] of [["popup", "field.ts", "background.ts"], ["stop", "options.ts", "field.ts"]] as const) {
    check(source(by).includes(`{ ask: "${said}" }`), `${by} says "${said}"`);
    check(source(heard).includes(`?.ask ${heard === "field.ts" ? "===" : "!=="} "${said}"`), `${heard} listens for "${said}"`);
  }
  // The popup is the one the manifest names, where what runs behind the pages has it
  // opened for a page.
  check(source("background.ts").includes(`const POPUP = "${(manifestIn(path.join(first, "chromium"))["action"] as { default_popup: string }).default_popup}";`), "what runs behind the pages opens the popup the manifest names");

  // A copy for a store has no key, since the store gives it one, and is named so.
  const store = path.join(scratch, "store");
  made(store, "--store");
  check(!("key" in manifestIn(path.join(store, "chromium"))), "a copy for a store carries no key");
  check(fs.existsSync(path.join(store, `nativewarden-${said}-chromium-store.zip`)), "a copy for a store is named as one");
  // A copy for testing is let into this machine's own pages, and no other copy is.
  const testing = path.join(scratch, "testing");
  made(testing, "--testing");
  const letInto = (manifestIn(path.join(testing, "chromium"))["host_permissions"] ?? []) as string[];
  check(
    letInto.length > 0 && letInto.every((page) => /^http:\/\/(127\.0\.0\.1|localhost)\/\*$/.test(page)),
    `a copy for testing is let into this machine's own pages only: ${letInto}`,
  );
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}

if (wrong.length > 0) {
  for (const what of wrong) console.log(`::error::Not so: ${what}`);
  process.exit(1);
}
console.log(`The extension is made the same every time, for both kinds of browser, as version ${said}, asks for no more than it needs, and is in no page unless it is let.`);
