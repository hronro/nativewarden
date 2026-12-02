#!/usr/bin/env python3
"""Makes the browsers' extension as each kind of browser takes it.

    python3 browser/build.py

What is in this folder is the extension's sources, which are the same for every browser:
a popup, what it does inside a page, and its words. What differs is what a browser is told
about the extension, its manifest, and this writes one for each kind:

- dist/chromium/, for Chrome, Chromium, Edge and the browsers made from them, and
- dist/firefox/, for Firefox,

each a folder that the browser loads as it is, and each also as a zip beside it, named by
the version. With --testing the extension is also let into the pages of this machine's
own web servers without being called there, which is how a test drives it and nothing a
copy that is handed out has.

Nothing here is given a version of its own. The version is the core's, read from
core/Cargo.toml, as everything else reads it. A browser of the Chromium family takes no
version that is all zeros, which the core's is until there is a first one to bring out:
there the extension is numbered 0.0.0.1, and says by name what the version is.

The icons are those icons/generate.py made from the one drawing. It needs nothing that
Python does not come with.
"""

import argparse
import json
import pathlib
import re
import shutil
import sys
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
ICONS = ROOT / "icons" / "browser"

# What goes into the extension as it is.
SOURCES = ["popup.html", "popup.css", "popup.js", "page.js", "_locales/en/messages.json"]
ICON_SIZES = [16, 32, 48, 96, 128]

# What a browser of the Chromium family works the extension's id out from, for a copy that
# is loaded from a folder: nmpblgficjcbknpbmeepfeicceocbkcj, which is the id the app lets
# ask it (see `nw_core::browser`). Only this half of the key was ever kept. A copy from a
# browser's store has the id the store gives it, and is told nothing here: --store.
CHROMIUM_KEY = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuIxtALQuI1SSQOxAe+A4/0H1tlg1+GuTY6xPvWUVZhJn"
    "69e4wbcFHAG7L1ayuGMxOr5qXboDUpaLgYsZka64gtuhz14ZBhi2tniaHaBzKQqWzwwNO/C8J+VXAdc837r49k2U"
    "6s4JygmIlYWnQ7OVmV+pLWX4o/r+HwxwwEfJBMHiDcsYIkz58EYM8U/ScfxUinH5UwpKgbjDsDs01pFmJ766qbqv"
    "sZAftY5YUlOKjs1hGhB+6fIdhHvqlPKB/glZZsAzaRnhEaQ2GFDYJG0fcoXno2cCHFDV+wgvY74gVr4sn+oH6X+F"
    "6VKSgVrmfL7NIQPnYhoezISMfrKU+h2SAQIDAQAB"
)
# The oldest browsers that have everything the extension uses.
CHROMIUM_OLDEST = "111"
FIREFOX_OLDEST = "115.0"
# What Firefox knows the extension by, which the app lets ask it.
FIREFOX_ID = "browser@nativewarden.app"

# Where a test's pages are served from.
TESTING_PAGES = ["http://127.0.0.1/*", "http://localhost/*"]


def version():
    """The version, which is the core's: three numbers and nothing more."""
    in_package = False
    for line in (ROOT / "core" / "Cargo.toml").read_text(encoding="utf-8").splitlines():
        section = re.match(r"^\[(.+)\]\s*$", line)
        if section:
            in_package = section.group(1) == "workspace.package"
            continue
        said = re.match(r'^version\s*=\s*"([^"]*)"', line) if in_package else None
        if said:
            if not re.fullmatch(r"\d+\.\d+\.\d+", said.group(1)):
                sys.exit(
                    f"core/Cargo.toml says the version is '{said.group(1)}'. A version is "
                    "three numbers and nothing more, as in 1.2.0."
                )
            return said.group(1)
    sys.exit("core/Cargo.toml does not say what the version is.")


def manifest(kind, said, testing, store):
    """What a browser of this kind is told about the extension."""
    told = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    icons = {str(size): f"icons/icon-{size}.png" for size in ICON_SIZES}
    told["icons"] = icons
    told["action"]["default_icon"] = {size: icons[size] for size in ("16", "32")}
    if kind == "chromium":
        # No version of this kind is all zeros.
        told["version"] = said if any(part != "0" for part in said.split(".")) else f"{said}.1"
        told["version_name"] = said
        told["minimum_chrome_version"] = CHROMIUM_OLDEST
        if not store:
            told["key"] = CHROMIUM_KEY
    else:
        told["version"] = said
        told["browser_specific_settings"] = {
            "gecko": {"id": FIREFOX_ID, "strict_min_version": FIREFOX_OLDEST}
        }
    if testing:
        told["host_permissions"] = TESTING_PAGES
    return json.dumps(told, indent=2, ensure_ascii=False) + "\n"


def make(kind, said, out, testing, store):
    """The extension for one kind of browser, as a folder and as a zip of that folder."""
    folder = out / kind
    if folder.exists():
        shutil.rmtree(folder)
    for source in SOURCES:
        to = folder / source
        to.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE / source, to)
    for size in ICON_SIZES:
        icon = ICONS / f"icon-{size}.png"
        if not icon.is_file():
            sys.exit(f"{icon} is not there. icons/generate.py makes it.")
        to = folder / "icons" / icon.name
        to.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(icon, to)
    (folder / "manifest.json").write_text(manifest(kind, said, testing, store), encoding="utf-8")

    # The same zip from the same sources, whenever it is made: the files in order, and
    # none of them dated.
    name = f"nativewarden-{said}-{kind}" + ("-store" if store else "") + ".zip"
    packed = out / name
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for file in sorted(path for path in folder.rglob("*") if path.is_file()):
            entry = zipfile.ZipInfo(file.relative_to(folder).as_posix(), date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o644 << 16
            archive.writestr(entry, file.read_bytes())
    return folder, packed


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=pathlib.Path, default=HERE / "dist", help="where to put what is made")
    parser.add_argument("--testing", action="store_true", help="let the extension into this machine's own pages, for a test")
    parser.add_argument("--store", action="store_true", help="for a browser's store: without the key that fixes the id of a copy loaded from a folder")
    said = parser.parse_args()
    if said.testing and said.store:
        sys.exit("A copy for a store is not one for testing.")
    out = said.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("nativewarden-*.zip"):
        stale.unlink()
    which = version()
    for kind in ("chromium", "firefox"):
        folder, packed = make(kind, which, out, said.testing, said.store)
        print(f"{folder.relative_to(out)}/ and {packed.name}")
    print(f"This is version {which}" + (", for testing." if said.testing else "."))


if __name__ == "__main__":
    main()
