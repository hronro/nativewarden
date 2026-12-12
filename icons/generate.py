#!/usr/bin/env python3
"""Generates app icons for every platform from source.svg.

    python3 icons/generate.py

Only source.svg is edited by hand. All other icon assets in this directory are generated
by this script and committed so building the apps requires no extra tools. After editing
source.svg, re-run this script and commit the updated files.

Each platform uses the exact same artwork with platform-appropriate framing:

- macOS: scales the tile to 824x824 inside a 1024x1024 canvas for Dock optical margins.
- Windows: full-bleed framing so small icons (down to 16x16) stay crisp, plus loose MSIX
  package PNGs at Windows scale factors and a 50%-framed Start menu tile.
- Linux: standard Freedesktop hicolor PNG sizes plus the original scalable SVG.
- Browser extension: full-bleed toolbar icons plus a 96/128-framed 128x128 store icon.

Requires `rsvg-convert` from librsvg (`brew install librsvg` on macOS, or your distro's
librsvg package on Linux) and Python's standard library. Output is deterministic for a
given librsvg version; different librsvg versions may round subpixels slightly differently,
so generated assets are not verified automatically in CI.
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

# source.svg is 512x512 with a 448x448 centered icon tile.
DRAWN = 512.0
TILE = 448.0

# Fraction of the output canvas occupied by the icon tile on each platform.
MAC_TILE = 824.0 / 1024.0
WINDOWS_TILE = 1.0

# Output icon dimensions in pixels (or (points, scale) pairs for macOS).
MAC_SIZES = [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)]
WINDOWS_SIZES = [16, 20, 24, 32, 40, 48, 64, 256]
# MSIX package scale percentages and fixed target pixel sizes for taskbar/list icons.
PACKAGE_SCALES = [100, 125, 150, 200, 400]
PACKAGE_TARGET_SIZES = [16, 24, 32, 48, 256]
# Tile share inside the Windows Start menu medium tile.
START_TILE = 0.5
LINUX_SIZES = [16, 22, 24, 32, 48, 64, 128, 256, 512]

# Freedesktop icon name matching the Linux application ID.
LINUX_NAME = "app.nativewarden"

# Browser extension icon pixel sizes and store-icon tile share.
BROWSER_SIZES = [16, 32, 48, 96, 128]
BROWSER_STORE_SIZE = 128
BROWSER_STORE_TILE = 96.0 / 128.0


def framed(tile_share):
    """Returns source.svg with viewBox adjusted so the tile occupies tile_share of the canvas."""
    side = TILE / tile_share
    corner = (DRAWN - side) / 2
    text = SOURCE.read_text(encoding="utf-8")
    box = f'viewBox="{corner:.4f} {corner:.4f} {side:.4f} {side:.4f}"'
    text, frames = re.subn(r'viewBox="[^"]*"', box, text, count=1)
    if frames != 1:
        sys.exit("source.svg is missing a viewBox attribute")
    return text


def render(svg, size, to):
    """Renders an SVG string to a square PNG of `size`x`size` pixels."""
    with tempfile.TemporaryDirectory() as scratch:
        framed_file = pathlib.Path(scratch) / "framed.svg"
        framed_file.write_text(svg, encoding="utf-8")
        to.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["rsvg-convert", "--width", str(size), "--height", str(size), "--output", str(to), str(framed_file)],
            check=True,
        )


def dots_of(png):
    """Decodes a non-interlaced 8-bit RGBA PNG into top-down pixel rows."""
    data = png.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        sys.exit(f"{png} is not a valid PNG file")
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
                sys.exit(f"{png} must be a non-interlaced 8-bit RGBA PNG")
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
    """Encodes a PNG as a classic ICO DIB entry: bottom-up BGRA bitmap plus 1-bit AND mask."""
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
    """Writes a Windows .ico file from a list of (size, png_path) pairs."""
    entries = []
    for size, png in pictures:
        # Store 256px+ entries as compressed PNGs; use uncompressed BMP DIBs for smaller sizes.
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
    """Generates the Xcode Assets.xcassets catalog for macOS."""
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
    """Generates NativeWarden.ico with all standard Windows icon sizes."""
    svg = framed(WINDOWS_TILE)
    with tempfile.TemporaryDirectory() as scratch:
        pictures = []
        for size in WINDOWS_SIZES:
            png = pathlib.Path(scratch) / f"{size}.png"
            render(svg, size, png)
            pictures.append((size, png))
        write_ico(pictures, HERE / "windows" / "NativeWarden.ico")


def package():
    """Generates MSIX package logo assets at all required scales and target sizes."""
    logos = HERE / "windows" / "package"
    if logos.exists():
        shutil.rmtree(logos)
    filling = framed(WINDOWS_TILE)
    in_a_tile = framed(START_TILE)
    for scale in PACKAGE_SCALES:
        # App list icon, Microsoft Store logo, and medium Start tile.
        render(filling, round(44 * scale / 100), logos / f"Square44x44Logo.scale-{scale}.png")
        render(filling, round(50 * scale / 100), logos / f"StoreLogo.scale-{scale}.png")
        render(in_a_tile, round(150 * scale / 100), logos / f"Square150x150Logo.scale-{scale}.png")
    for size in PACKAGE_TARGET_SIZES:
        # Emit default, unplated, and light-unplated taskbar variants; because our icon
        # already has its own rounded tile background, all three use the same image.
        for form in ("", "_altform-unplated", "_altform-lightunplated"):
            render(filling, size, logos / f"Square44x44Logo.targetsize-{size}{form}.png")


def linux():
    """Generates Freedesktop hicolor icon theme PNGs and scalable SVG for Linux."""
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
    """Generates browser extension icons consumed by browser/build.ts."""
    icons = HERE / "browser"
    if icons.exists():
        shutil.rmtree(icons)
    filling = framed(WINDOWS_TILE)
    in_a_store = framed(BROWSER_STORE_TILE)
    for size in BROWSER_SIZES:
        render(in_a_store if size == BROWSER_STORE_SIZE else filling, size, icons / f"icon-{size}.png")


def main():
    if not shutil.which("rsvg-convert"):
        sys.exit("error: rsvg-convert is required (install librsvg)")
    mac()
    windows()
    package()
    linux()
    browser()
    made = sorted(str(path.relative_to(HERE)) for path in HERE.rglob("*") if path.is_file() and path != SOURCE)
    print(f"Generated {len(made) - 1} files from source.svg")


if __name__ == "__main__":
    main()
