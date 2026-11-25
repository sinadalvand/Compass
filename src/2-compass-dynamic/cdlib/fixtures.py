"""Device fixtures (compass-dynamic v6): a small, fixed set of user files on shared storage.

An emulator's storage is empty, so every code path that needs a file never runs: a file manager has nothing
to open, a picker has nothing to offer, a viewer / player / archive / APK inspector is never started. The
same files are pushed for every app (no app-specific knowledge): text, JSON, CSV, HTML, Markdown, SVG, PNG,
JPEG, PDF, ZIP, VCF and one small APK, into Download, Documents and Pictures. Existing files are kept.
"""
from __future__ import annotations

import struct
import subprocess as sp
import zipfile
import zlib
from pathlib import Path

from loguru import logger

from . import inputs

MARK = "/sdcard/Download/.cd-fixtures-v1"


def _png(path: Path, w: int = 96, h: int = 96):
    rows = []
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            row += bytes((x * 255 // w, y * 255 // h, 128))
        rows.append(bytes(row))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b"")
    path.write_bytes(data)


def _pdf(path: Path):
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            None, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    stream = b"BT /F1 18 Tf 30 120 Td (Compass fixture document) Tj ET"
    objs[3] = b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"
    out, offs = b"%PDF-1.4\n", []
    for i, o in enumerate(objs):
        offs.append(len(out))
        out += f"{i + 1} 0 obj\n".encode() + o + b"\nendobj\n"
    x = len(out)
    out += f"xref\n0 {len(objs) + 1}\n".encode() + b"0000000000 65535 f \n"
    for o in offs:
        out += f"{o:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{x}\n%%EOF\n".encode()
    path.write_bytes(out)


def build(root: Path) -> list[Path]:
    """The local fixture set (built once, cached under `root`)."""
    root.mkdir(parents=True, exist_ok=True)
    f = lambda n: root / n  # noqa: E731
    if not f("notes.txt").exists():
        f("notes.txt").write_text("Compass fixture note\nline two\nline three\n" * 20)
        f("readme.md").write_text("# Fixture\n\nA *markdown* file with a [link](https://example.com).\n")
        f("data.json").write_text('{"name": "fixture", "items": [1, 2, 3], "nested": {"ok": true}}\n')
        f("table.csv").write_text("id,name,amount\n1,alpha,10\n2,beta,20\n3,gamma,30\n")
        f("page.html").write_text("<html><body><h1>Fixture</h1><p>Hello.</p></body></html>\n")
        f("vector.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64">'
                                   '<rect width="64" height="64" fill="#48a"/><circle cx="32" cy="32" r="20" fill="#fc3"/></svg>\n')
        f("contact.vcf").write_text("BEGIN:VCARD\nVERSION:3.0\nFN:Test Person\nTEL:5551234567\nEMAIL:test@example.com\nEND:VCARD\n")
        _png(f("photo.png"))
        _pdf(f("document.pdf"))
        with zipfile.ZipFile(f("archive.zip"), "w", zipfile.ZIP_DEFLATED) as z:
            z.write(f("notes.txt"), "notes.txt")
            z.write(f("data.json"), "folder/data.json")
        try:
            sp.run(["sips", "-s", "format", "jpeg", str(f("photo.png")), "--out", str(f("photo.jpg"))],
                   capture_output=True, timeout=30)
        except Exception:
            pass
    if not f("sample.apk").exists():
        apks = sorted((inputs.ROOT / "temp" / "apks").glob("*/release-R8full/*.apk"), key=lambda p: p.stat().st_size)
        if apks:
            f("sample.apk").write_bytes(apks[0].read_bytes())
    return sorted(p for p in root.iterdir() if p.is_file())


def push(device, root: Path | None = None) -> dict:
    """Push the fixtures once per device (a marker file tells). Returns what was done."""
    if "fixtures" in device.sh(f"ls {MARK} 2>/dev/null && echo fixtures", timeout=15):
        return {"pushed": 0, "already": True}
    files = build(root or inputs.ROOT / "out" / "2-compass-dynamic" / "_fixtures")
    n = 0
    for p in files:
        dests = ["/sdcard/Download", "/sdcard/Documents"]
        if p.suffix in (".png", ".jpg"):
            dests.append("/sdcard/Pictures")
        for dst in dests:
            device.adb("push", str(p), f"{dst}/{p.name}", timeout=120)
            n += 1
    device.sh("mkdir -p /sdcard/Download/Folder && cp /sdcard/Download/notes.txt /sdcard/Download/Folder/inner.txt", timeout=20)
    # MediaStore: rescan, so pickers and galleries list the files
    device.sh("content call --uri content://media --method scan_volume --arg external_primary >/dev/null 2>&1; "
              "for f in /sdcard/Pictures/photo.png /sdcard/Pictures/photo.jpg /sdcard/Download/document.pdf; do "
              "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://$f >/dev/null 2>&1; done", timeout=60)
    device.sh(f"touch {MARK}", timeout=10)
    logger.info(f"[{device.serial}] fixtures: {n} files pushed to shared storage")
    return {"pushed": n, "already": False}
