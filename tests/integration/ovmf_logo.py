#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Boot a UEFI firmware build under QEMU and check that it draws the given boot logo.

  ovmf_logo.py --code OVMF_CODE_4M.fd --vars OVMF_VARS_4M.fd --logo Logo.bmp

The firmware centres its logo on the screen (BootLogoLib), so the check takes screendumps until one holds the
logo's exact pixels at the centre. A boot-menu splash delay keeps it visible while sampling. Stock firmware
draws a different logo there and fails.
"""

import argparse
import json
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def read_bmp(path):
    """Rows of (r, g, b) from an uncompressed 8- or 24-bit BMP, top row first."""
    data = Path(path).read_bytes()
    if data[:2] != b"BM":
        raise ValueError(f"{path} is not a BMP")
    offset, = struct.unpack_from("<I", data, 10)
    width, height, _, bpp, compression = struct.unpack_from("<iiHHI", data, 18)
    if compression != 0 or bpp not in (8, 24):
        raise ValueError(f"{path}: only uncompressed 8- and 24-bit BMPs are supported")
    header, = struct.unpack_from("<I", data, 14)
    palette = [tuple(data[54 + 4 * i: 57 + 4 * i][::-1]) for i in range(256)] if bpp == 8 else []
    if bpp == 8 and header != 40:
        raise ValueError(f"{path}: unexpected BMP header size {header}")
    stride = (width * bpp // 8 + 3) & ~3
    rows = []
    for y in range(abs(height)):
        start = offset + y * stride
        if bpp == 8:
            rows.append([palette[i] for i in data[start:start + width]])
        else:
            rows.append([tuple(data[start + 3 * x: start + 3 * x + 3][::-1]) for x in range(width)])
    return rows[::-1] if height > 0 else rows


def read_ppm(path):
    """Width, height and the raw RGB bytes of a binary PPM (QEMU screendump)."""
    data = Path(path).read_bytes()
    fields, pos = [], 0
    while len(fields) < 4:
        while data[pos:pos + 1].isspace():
            pos += 1
        end = pos
        while not data[end:end + 1].isspace():
            end += 1
        fields.append(data[pos:end])
        pos = end
    if fields[0] != b"P6" or fields[3] != b"255":
        raise ValueError("unexpected screendump format")
    return int(fields[1]), int(fields[2]), data[pos + 1:]


def logo_shown(screen, logo):
    width, height, pixels = screen
    lw, lh = len(logo[0]), len(logo)
    if width < lw or height < lh:
        return False
    left, top = (width - lw) // 2, (height - lh) // 2
    for y, row in enumerate(logo):
        start = ((top + y) * width + left) * 3
        if pixels[start:start + lw * 3] != bytes(c for pixel in row for c in pixel):
            return False
    return True


def qmp(path):
    sock = socket.socket(socket.AF_UNIX)
    for _ in range(100):
        try:
            sock.connect(path)
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("QEMU monitor socket never appeared")
    stream = sock.makefile("rw")
    json.loads(stream.readline())

    def command(name, **arguments):
        stream.write(json.dumps({"execute": name, "arguments": arguments}) + "\n")
        stream.flush()
        while True:
            reply = json.loads(stream.readline())
            if "return" in reply:
                return reply["return"]
            if "error" in reply:
                raise RuntimeError(f"{name}: {reply['error']}")

    command("qmp_capabilities")
    return command


def main():
    assert __doc__ is not None
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--code", required=True)
    parser.add_argument("--vars", required=True)
    parser.add_argument("--logo", required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--timeout", type=float, default=120)
    args = parser.parse_args()
    logo = read_bmp(args.logo)

    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        shutil.copyfile(args.vars, work / "vars.fd")
        monitor = work / "qmp.sock"
        qemu = subprocess.Popen([
            args.qemu, "-nodefaults", "-machine", "q35", "-accel", "tcg", "-m", "256", "-display", "none",
            "-vga", "std", "-net", "none", "-qmp", f"unix:{monitor},server=on,wait=off",
            "-boot", "menu=on,splash-time=5000",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={args.code}",
            "-drive", f"if=pflash,format=raw,unit=1,file={work / 'vars.fd'}",
        ])
        try:
            command = qmp(str(monitor))
            deadline = time.monotonic() + args.timeout
            frames = 0
            while time.monotonic() < deadline:
                if qemu.poll() is not None:
                    sys.exit(f"QEMU exited with status {qemu.returncode} before the logo was seen")
                command("screendump", filename=str(work / "screen.ppm"))
                frames += 1
                if logo_shown(read_ppm(work / "screen.ppm"), logo):
                    print(f"firmware drew the {len(logo[0])}x{len(logo)} logo (frame {frames})")
                    return
                time.sleep(0.25)
            sys.exit(f"the logo did not appear in {frames} screendumps over {args.timeout:.0f}s")
        finally:
            qemu.kill()
            qemu.wait()


if __name__ == "__main__":
    main()
