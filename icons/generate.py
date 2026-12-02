#!/usr/bin/env python3
"""Makes every platform's icon from the one drawing, source.svg.

    python3 icons/generate.py

The drawing is the only thing that is edited by hand. Everything else in this directory is
made from it by this script and committed, so that building an app needs nothing but what
is in the repository. After changing the drawing, run this and commit what it changed.

What differs from one platform to the next is how the drawing is framed, not the drawing:

- macOS has an icon's tile take 824 of a canvas of 1024, with room around it, so that it
  sits level with the icons beside it in the Dock. The drawing is fitted to that.
- Windows shows an icon small, as small as 16 dots across, and gives it no room of its own:
  the tile fills the canvas. A package, as the Microsoft Store has an app, wants the same
  as loose pictures, by the names and sizes Windows looks for, and one for a tile of the
  Start menu of Windows 10, where the icon sits in the middle of a larger square.
- Linux gets the drawing as it is, at the sizes its icon themes have, and the drawing itself
  for whatever size is wanted.
- A browser shows its extension's icon small, in its toolbar, with no room of its own, so
  there the tile fills the canvas. The largest is the one a browser's store shows, which
  wants the picture to take three quarters of it.

It needs rsvg-convert, which comes with librsvg (`brew install librsvg`, or the package of
that name on Linux), and nothing else that Python does not come with. What it writes is
the same from one run to the next with the same librsvg. Another version of librsvg may
round a dot here and there otherwise, which is why nothing checks these files against the
drawing by itself.
"""

import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = HERE / "source.svg"

# The drawing is 512 across, and its tile is the 448 in the middle of that.
DRAWN = 512.0
TILE = 448.0

# How much of a canvas the tile takes, on each platform.
MAC_TILE = 824.0 / 1024.0
WINDOWS_TILE = 1.0

# The sizes an icon is asked for in, in dots.
MAC_SIZES = [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)]
WINDOWS_SIZES = [16, 20, 24, 32, 40, 48, 64, 256]
# For a package: how large Windows draws things, in hundredths, and the sizes it asks for
# an icon in by the dot, where it shows one on the taskbar or in a list.
PACKAGE_SCALES = [100, 125, 150, 200, 400]
PACKAGE_TARGET_SIZES = [16, 24, 32, 48, 256]
# How much of a tile of the Start menu the icon's own tile takes.
START_TILE = 0.5
LINUX_SIZES = [16, 22, 24, 32, 48, 64, 128, 256, 512]

# What the Linux desktop knows the app's icon by: the app's own id.
LINUX_NAME = "app.nativewarden"

# The sizes a browser asks for its extension's icon in: in the toolbar, among the
# extensions, and in the store. And how much of the largest the tile takes.
BROWSER_SIZES = [16, 32, 48, 96, 128]
BROWSER_STORE_SIZE = 128
BROWSER_STORE_TILE = 96.0 / 128.0


def framed(tile_share):
    """The drawing, with its frame set so that the tile takes this share of the canvas."""
    side = TILE / tile_share
    corner = (DRAWN - side) / 2
    text = SOURCE.read_text(encoding="utf-8")
    box = f'viewBox="{corner:.4f} {corner:.4f} {side:.4f} {side:.4f}"'
    text, frames = re.subn(r'viewBox="[^"]*"', box, text, count=1)
    if frames != 1:
        sys.exit("source.svg has no viewBox to frame it by")
    return text


def render(svg, size, to):
    """Draws an SVG as a PNG of this many dots across."""
    with tempfile.TemporaryDirectory() as scratch:
        framed_file = pathlib.Path(scratch) / "framed.svg"
        framed_file.write_text(svg, encoding="utf-8")
        to.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["rsvg-convert", "--width", str(size), "--height", str(size), "--output", str(to), str(framed_file)],
            check=True,
        )


def dots_of(png):
    """The dots of a PNG as rows of red, green, blue and how solid, top row first.

    Only the kind of PNG that render() writes is read: eight bits each of red, green,
    blue and alpha, not interlaced.
    """
    data = png.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        sys.exit(f"{png} is not a PNG")
    at = 8
    packed = b""
    width = height = None
    while at < len(data):
        (length,) = struct.unpack(">I", data[at : at + 4])
        kind = data[at + 4 : at + 8]
        body = data[at + 8 : at + 8 + length]
        at += 12 + length
        if kind == b"IHDR":
            width, height, depth, colour, _, _, interlaced = struct.unpack(">IIBBBBB", body)
            if (depth, colour, interlaced) != (8, 6, 0):
                sys.exit(f"{png} is not the kind of PNG this reads")
        elif kind == b"IDAT":
            packed += body
    raw = zlib.decompress(packed)
    stride = width * 4
    rows = []
    before = bytearray(stride)
    at = 0
    for _ in range(height):
        how = raw[at]
        row = bytearray(raw[at + 1 : at + 1 + stride])
        at += 1 + stride
        for i in range(stride):
            left = row[i - 4] if i >= 4 else 0
            up = before[i]
            up_left = before[i - 4] if i >= 4 else 0
            if how == 1:
                row[i] = (row[i] + left) & 0xFF
            elif how == 2:
                row[i] = (row[i] + up) & 0xFF
            elif how == 3:
                row[i] = (row[i] + (left + up) // 2) & 0xFF
            elif how == 4:
                guess = left + up - up_left
                nearest = min((abs(guess - left), 0, left), (abs(guess - up), 1, up), (abs(guess - up_left), 2, up_left))
                row[i] = (row[i] + nearest[2]) & 0xFF
        rows.append(bytes(row))
        before = row
    return width, height, rows


def ico_picture(png):
    """One picture of a Windows icon, as the format has had it longest: a bitmap, bottom
    row first, blue before red, and after it a mask of the dots that are not there."""
    width, height, rows = dots_of(png)
    header = struct.pack("<IiiHHIIiiII", 40, width, height * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    colours = bytearray()
    mask = bytearray()
    for row in reversed(rows):
        bits = bytearray((width + 31) // 32 * 4)
        for x in range(width):
            red, green, blue, solid = row[x * 4 : x * 4 + 4]
            colours += bytes((blue, green, red, solid))
            if solid == 0:
                bits[x // 8] |= 0x80 >> (x % 8)
        mask += bits
    return header + bytes(colours) + bytes(mask)


def write_ico(pictures, to):
    """A Windows icon file of these pictures, given as (size, PNG file)."""
    entries = []
    for size, png in pictures:
        # The largest is kept as the PNG it is, which Windows reads and which is a
        # fraction of the size. The others are bitmaps, which everything reads.
        body = png.read_bytes() if size >= 256 else ico_picture(png)
        entries.append((size, body))
    out = bytearray(struct.pack("<HHH", 0, 1, len(entries)))
    at = 6 + 16 * len(entries)
    for size, body in entries:
        side = 0 if size >= 256 else size
        out += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(body), at)
        at += len(body)
    for _, body in entries:
        out += body
    to.parent.mkdir(parents=True, exist_ok=True)
    to.write_bytes(bytes(out))


def write_json(value, to):
    to.parent.mkdir(parents=True, exist_ok=True)
    to.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def mac():
    """The asset catalog Xcode makes the Mac app's icon from."""
    catalog = HERE / "macos" / "Assets.xcassets"
    if catalog.exists():
        shutil.rmtree(catalog)
    icon = catalog / "AppIcon.appiconset"
    svg = framed(MAC_TILE)
    images = []
    for points, scale in MAC_SIZES:
        name = f"icon_{points}x{points}" + ("@2x" if scale == 2 else "") + ".png"
        render(svg, points * scale, icon / name)
        images.append({"filename": name, "idiom": "mac", "scale": f"{scale}x", "size": f"{points}x{points}"})
    write_json({"info": {"author": "xcode", "version": 1}}, catalog / "Contents.json")
    write_json({"images": images, "info": {"author": "xcode", "version": 1}}, icon / "Contents.json")


def windows():
    """The icon file the Windows program carries, with every size Windows asks for."""
    svg = framed(WINDOWS_TILE)
    with tempfile.TemporaryDirectory() as scratch:
        pictures = []
        for size in WINDOWS_SIZES:
            png = pathlib.Path(scratch) / f"{size}.png"
            render(svg, size, png)
            pictures.append((size, png))
        write_ico(pictures, HERE / "windows" / "NativeWarden.ico")


def package():
    """The pictures a Windows package carries, named as Windows looks for them: by what
    they are for, and by the scale or the size they are drawn for."""
    logos = HERE / "windows" / "package"
    if logos.exists():
        shutil.rmtree(logos)
    filling = framed(WINDOWS_TILE)
    in_a_tile = framed(START_TILE)
    for scale in PACKAGE_SCALES:
        # The app's icon in lists, the logo the Store shows, and the tile.
        render(filling, round(44 * scale / 100), logos / f"Square44x44Logo.scale-{scale}.png")
        render(filling, round(50 * scale / 100), logos / f"StoreLogo.scale-{scale}.png")
        render(in_a_tile, round(150 * scale / 100), logos / f"Square150x150Logo.scale-{scale}.png")
    for size in PACKAGE_TARGET_SIZES:
        # The same picture three times over: Windows asks for the icon by size, and for
        # one that it is to draw without a plate behind it, on a dark taskbar and on a
        # light one. This icon is its own plate, so they are all it.
        for form in ("", "_altform-unplated", "_altform-lightunplated"):
            render(filling, size, logos / f"Square44x44Logo.targetsize-{size}{form}.png")


def linux():
    """The icons a Linux desktop looks for, laid out as an icon theme has them."""
    theme = HERE / "linux" / "hicolor"
    if theme.exists():
        shutil.rmtree(theme)
    svg = SOURCE.read_text(encoding="utf-8")
    for size in LINUX_SIZES:
        render(svg, size, theme / f"{size}x{size}" / "apps" / f"{LINUX_NAME}.png")
    scalable = theme / "scalable" / "apps" / f"{LINUX_NAME}.svg"
    scalable.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SOURCE, scalable)


def browser():
    """The icons the browsers' extension carries, which browser/build.py puts into it."""
    icons = HERE / "browser"
    if icons.exists():
        shutil.rmtree(icons)
    filling = framed(WINDOWS_TILE)
    in_a_store = framed(BROWSER_STORE_TILE)
    for size in BROWSER_SIZES:
        render(in_a_store if size == BROWSER_STORE_SIZE else filling, size, icons / f"icon-{size}.png")


def main():
    if not shutil.which("rsvg-convert"):
        sys.exit("rsvg-convert is needed, which comes with librsvg")
    mac()
    windows()
    package()
    linux()
    browser()
    made = sorted(str(path.relative_to(HERE)) for path in HERE.rglob("*") if path.is_file() and path != SOURCE)
    print(f"made {len(made) - 1} files from source.svg")


if __name__ == "__main__":
    main()
