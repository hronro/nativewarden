#!/usr/bin/env python3
"""Checks the browsers' extension as build.py makes it, without a browser.

    python3 browser/check.py

It makes the extension twice and holds what was made to what has to be so:

- it is the same from one making to the next, down to the zip;
- each kind of browser is told what it takes, with the version the core has, and asked
  for nothing but to act on the tab the extension is called at and to talk to the app;
- every word the popup shows, and the manifest names, is among the extension's words;
- the ids the extension goes by are the ones the core lets ask;
- a copy for a browser's store carries no key, and one for testing is not what is made
  unless it is asked for;
- and the scripts are JavaScript, where Node is there to say.

What the extension does in a page is tried in a browser: see windows/tests/Browser.ps1.
"""

import base64
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent

wrong = []


def check(is_so, what):
    if not is_so:
        wrong.append(what)


def made(out, *flags):
    done = subprocess.run(
        [sys.executable, str(HERE / "build.py"), "--out", str(out), *flags],
        capture_output=True,
        text=True,
    )
    if done.returncode != 0:
        sys.exit(f"build.py failed: {done.stdout}{done.stderr}")


def core_says(name):
    """The ids the core lets ask, as its source lists them under this name."""
    source = (ROOT / "core" / "crates" / "nw-core" / "src" / "browser.rs").read_text(encoding="utf-8")
    listed = re.search(rf"pub const {name}: &\[&str\] = &\[(.*?)\];", source, re.S)
    if not listed:
        sys.exit(f"nw-core's browser.rs has no {name}")
    return re.findall(r'"([^"]+)"', listed.group(1))


def main():
    version_text = subprocess.run(
        [sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import build; print(build.version())", str(HERE)],
        capture_output=True,
        text=True,
    )
    if version_text.returncode != 0:
        sys.exit(version_text.stderr)
    version = version_text.stdout.strip()
    numbered = version if any(part != "0" for part in version.split(".")) else f"{version}.1"

    with tempfile.TemporaryDirectory() as scratch:
        scratch = pathlib.Path(scratch)
        first, second = scratch / "first", scratch / "second"
        made(first)
        made(second)
        words = json.loads((HERE / "_locales" / "en" / "messages.json").read_text(encoding="utf-8"))

        for kind in ("chromium", "firefox"):
            name = f"nativewarden-{version}-{kind}.zip"
            check((first / name).is_file(), f"{name} was made")
            check(
                (first / name).read_bytes() == (second / name).read_bytes(),
                f"{name} is the same when it is made again",
            )
            folder = first / kind
            told = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            check(told["manifest_version"] == 3, f"{kind}: the manifest is of the third kind")
            check(
                sorted(told["permissions"]) == ["activeTab", "nativeMessaging", "scripting"],
                f"{kind}: it asks to act on the tab it is called at and to talk to the app, and for nothing else: {told['permissions']}",
            )
            for more in ("host_permissions", "optional_host_permissions", "content_scripts", "background", "web_accessible_resources"):
                check(more not in told, f"{kind}: it has no {more}")
            # Every file the manifest names is there, and every word it names is a word.
            named = [told["action"]["default_popup"], *told["icons"].values(), *told["action"]["default_icon"].values()]
            for file in named:
                check((folder / file).is_file(), f"{kind}: {file}, which the manifest names, is there")
            for word in re.findall(r"__MSG_(\w+)__", json.dumps(told)):
                check(word in words, f"{kind}: the manifest's word {word} is among the words")
            # The zip is the folder, and nothing else.
            with zipfile.ZipFile(first / name) as archive:
                zipped = sorted(archive.namelist())
            there = sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file())
            check(zipped == there, f"{name} holds what {kind}/ holds")

        chromium = json.loads((first / "chromium" / "manifest.json").read_text(encoding="utf-8"))
        check(chromium["version"] == numbered, f"chromium: it is numbered {numbered}: {chromium['version']}")
        check(chromium["version_name"] == version, f"chromium: it says it is {version}")
        digest = hashlib.sha256(base64.b64decode(chromium["key"])).hexdigest()[:32]
        its_id = "".join(chr(ord("a") + int(digit, 16)) for digit in digest)
        check(
            its_id in core_says("CHROMIUM_EXTENSIONS"),
            f"chromium: the id its key gives it, {its_id}, is one the core lets ask",
        )
        firefox = json.loads((first / "firefox" / "manifest.json").read_text(encoding="utf-8"))
        check(firefox["version"] == version, f"firefox: its version is {version}: {firefox['version']}")
        check(
            firefox["browser_specific_settings"]["gecko"]["id"] in core_says("FIREFOX_EXTENSIONS"),
            "firefox: its id is one the core lets ask",
        )
        check("key" not in firefox and "version_name" not in firefox, "firefox: it is told nothing that only Chromium takes")

        # Every word the popup shows is among the words, and none of the words is left over.
        popup = (HERE / "popup.js").read_text(encoding="utf-8")
        used = {word for word in words if f'"{word}"' in popup}
        for word in sorted(set(re.findall(r'word\(\s*"(\w+)"', popup))):
            check(word in words, f"the popup's word {word} is among the words")
        in_manifest = set(re.findall(r"__MSG_(\w+)__", (HERE / "manifest.json").read_text(encoding="utf-8")))
        for word in sorted(set(words) - used - in_manifest):
            check(False, f"the word {word} is used by nothing")
        # The name browsers know the app by is one, here and in the core.
        host = re.search(r'const HOST = "([^"]+)"', popup)
        core = (ROOT / "core" / "crates" / "nw-core" / "src" / "browser.rs").read_text(encoding="utf-8")
        check(
            bool(host) and f'pub const BROWSER_HOST: &str = "{host.group(1)}";' in core,
            "the popup asks for the app by the name the core tells browsers",
        )

        # A copy for a store has no key, since the store gives it one, and is named so.
        store = scratch / "store"
        made(store, "--store")
        check(
            "key" not in json.loads((store / "chromium" / "manifest.json").read_text(encoding="utf-8")),
            "a copy for a store carries no key",
        )
        check((store / f"nativewarden-{version}-chromium-store.zip").is_file(), "a copy for a store is named as one")
        # A copy for testing is let into this machine's own pages, and no other copy is.
        testing = scratch / "testing"
        made(testing, "--testing")
        let_into = json.loads((testing / "chromium" / "manifest.json").read_text(encoding="utf-8")).get("host_permissions", [])
        check(
            bool(let_into) and all(re.match(r"^http://(127\.0\.0\.1|localhost)/\*$", page) for page in let_into),
            f"a copy for testing is let into this machine's own pages only: {let_into}",
        )

    node = shutil.which("node")
    if node:
        for script in ("popup.js", "page.js"):
            parsed = subprocess.run([node, "--check", str(HERE / script)], capture_output=True, text=True)
            check(parsed.returncode == 0, f"{script} is JavaScript: {parsed.stderr.strip()}")
    else:
        print("Node is not here, so the scripts were not read as JavaScript.")

    if wrong:
        for what in wrong:
            print(f"::error::Not so: {what}")
        sys.exit(1)
    print(f"The extension is made the same every time, for both kinds of browser, as version {version}, and asks for no more than it needs.")


if __name__ == "__main__":
    main()
