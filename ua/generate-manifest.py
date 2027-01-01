#!/usr/bin/env python3
"""Generate manifest.json for the UA Image & ICC Fuzzer Harness.

Scans the repository for image and ICC profile files, producing a JSON
manifest consumed by ua-image-icc-fuzzer.html.

Usage:
    python3 ua/generate-manifest.py                         # default scan
    python3 ua/generate-manifest.py --root /path/to/research # explicit root
    python3 ua/generate-manifest.py --stats                 # print summary only
"""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent

IMAGE_EXTS = {
    ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".gif", ".bmp",
    ".svg", ".webp", ".heic", ".heif", ".exr", ".avif", ".ico", ".cur",
}
ICC_EXTS = {".icc", ".icm"}

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "site-packages",
    "Build", "build", "Build-ASAN", "html", "doxygen",
}

SCAN_DIRS = [
    "test-profiles",
    "extended-test-profiles",
    "fuzz/graphics",
    "mangled-images",
    "iccDEV/Testing",
    "source-of-truth/Testing",
]

# Optional: scan these if --full flag is given
FULL_SCAN_DIRS = [
    "cfl/corpus-icc_dump_fuzzer",
    "cfl/corpus-icc_toxml_fuzzer",
    "cfl/corpus-icc_roundtrip_fuzzer",
    "cfl/corpus-icc_tiffdump_fuzzer",
    "cfl/corpus-icc_link_fuzzer",
    "afl/afl-dump/input",
    "afl/afl-toxml/input",
    "afl/afl-roundtrip/input",
    "afl/afl-tiffdump/input",
    "afl/afl-jpegdump/input",
    "afl/afl-pngdump/input",
]


def classify(ext):
    if ext.lower() in ICC_EXTS:
        return "icc"
    if ext.lower() in IMAGE_EXTS:
        return "image"
    if ext.lower() in {".xml"}:
        return "xml"
    if ext.lower() in {".cube"}:
        return "cube"
    return None


def sniff_format(header):
    """Recognize a format without decoding or requiring a complete valid file."""
    if len(header) >= 40 and header[36:40] == b"acsp":
        return "icc", ".icc"
    signatures = (
        (b"\x89PNG\r\n\x1a\n", ".png"),
        (b"\xff\xd8\xff", ".jpg"),
        (b"II\x2a\x00", ".tif"),
        (b"MM\x00\x2a", ".tif"),
        (b"II\x2b\x00", ".tif"),
        (b"MM\x00\x2b", ".tif"),
        (b"GIF87a", ".gif"),
        (b"GIF89a", ".gif"),
        (b"BM", ".bmp"),
        (b"\x76\x2f\x31\x01", ".exr"),
        (b"\x00\x00\x01\x00", ".ico"),
        (b"\x00\x00\x02\x00", ".cur"),
    )
    for signature, extension in signatures:
        if header.startswith(signature):
            return "image", extension
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image", ".webp"
    if len(header) >= 16 and header[4:8] == b"ftyp":
        box_size = int.from_bytes(header[:4], "big")
        if box_size >= 16:
            brands = {header[8:12]}
            brands.update(header[i:i + 4]
                          for i in range(16, min(box_size, len(header)) - 3, 4))
            if brands & {b"avif", b"avis"}:
                return "image", ".avif"
            if brands & {b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"}:
                return "image", ".heif"
    return None, None


def scan(root, full=False, scan_stats=None):
    """Scan repository for image/ICC files."""
    entries = []
    seen = set()
    root = Path(root).resolve()
    stats = Counter(dict.fromkeys(("examinedFiles", "skippedFiles", "skippedDirectories",
                                   "outsideRoot", "nonRegular", "unrecognized",
                                   "readErrors", "warnings"), 0))

    def inside_root(path):
        return path == root or root in path.parents

    def warn(path, error):
        stats["warnings"] += 1
        if stats["warnings"] <= 20:
            print(f"[WARN] {ascii(str(path))}: {ascii(str(error))}", file=sys.stderr)

    def add_file(fpath):
        rel = "./" + fpath.relative_to(root).as_posix()
        if rel in seen:
            return
        seen.add(rel)
        stats["examinedFiles"] += 1
        try:
            resolved = fpath.resolve(strict=True)
            if not inside_root(resolved):
                stats["outsideRoot"] += 1
                stats["skippedFiles"] += 1
                warn(fpath, "target is outside repository root")
                return
            if not stat.S_ISREG(resolved.stat().st_mode):
                stats["nonRegular"] += 1
                stats["skippedFiles"] += 1
                return

            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(resolved, flags)
            with os.fdopen(fd, "rb") as stream:
                metadata = os.fstat(stream.fileno())
                if not stat.S_ISREG(metadata.st_mode):
                    stats["nonRegular"] += 1
                    stats["skippedFiles"] += 1
                    return
                header = stream.read(512)
                after_read = os.fstat(stream.fileno())
                if (metadata.st_size, metadata.st_mtime_ns) != (after_read.st_size, after_read.st_mtime_ns):
                    raise OSError("file changed while reading format prefix")
        except (OSError, RuntimeError) as error:
            stats["readErrors"] += 1
            stats["skippedFiles"] += 1
            warn(fpath, error)
            return

        ext = fpath.suffix.lower()
        ftype = classify(ext)
        if ftype is None:
            ftype, ext = sniff_format(header)
        if ftype is None:
            stats["unrecognized"] += 1
            stats["skippedFiles"] += 1
            return
        entries.append({"path": rel, "type": ftype, "ext": ext, "size": metadata.st_size})

    def walk_error(error):
        stats["readErrors"] += 1
        stats["skippedDirectories"] += 1
        warn(getattr(error, "filename", None) or root, error)

    dirs_to_scan = list(SCAN_DIRS)
    if full:
        dirs_to_scan.extend(FULL_SCAN_DIRS)

    for scan_dir in dirs_to_scan:
        target = root / scan_dir
        try:
            resolved = target.resolve(strict=True)
            if not inside_root(resolved):
                stats["outsideRoot"] += 1
                stats["skippedDirectories"] += 1
                warn(target, "scan directory is outside repository root")
                continue
            if not resolved.is_dir():
                stats["skippedDirectories"] += 1
                warn(target, "scan path is not a directory")
                continue
        except FileNotFoundError as error:
            stats["skippedDirectories"] += 1
            if target.is_symlink():
                stats["readErrors"] += 1
                warn(target, error)
            continue
        except (OSError, RuntimeError) as error:
            walk_error(error)
            continue
        for dirpath, dirnames, filenames in os.walk(target, onerror=walk_error):
            # Do not follow directory symlinks: this avoids alias loops and escapes.
            retained = []
            for dirname in sorted(dirnames):
                child = Path(dirpath) / dirname
                if dirname in SKIP_DIRS or child.is_symlink():
                    stats["skippedDirectories"] += 1
                else:
                    retained.append(dirname)
            dirnames[:] = retained
            for fname in sorted(filenames):
                add_file(Path(dirpath) / fname)

    # Root artifacts use the same extension/magic classification as corpus files.
    for f in sorted(root.iterdir()):
        name = f.name
        if any(name.startswith(pfx) for pfx in ("crash-", "oom-", "slow-unit-", "hbo-", "sbo-", "ub-")):
            add_file(f)

    entries.sort(key=lambda entry: entry["path"])
    if stats["warnings"] > 20:
        print(f"[WARN] {stats['warnings'] - 20} further scan warnings omitted", file=sys.stderr)
    if scan_stats is not None:
        scan_stats.update(stats)
    return entries


def write_manifest(out, manifest):
    """Publish a complete manifest without truncating the previous inventory."""
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=out.parent,
                                         prefix="." + out.name + ".", suffix=".tmp",
                                         delete=False) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o644)
            json.dump(manifest, stream, ensure_ascii=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            written_bytes = os.fstat(stream.fileno()).st_size
        os.replace(temporary, out)
        temporary = None
        return written_bytes
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Generate UA fuzzer manifest")
    parser.add_argument("--root", default=str(SCRIPT_DIR.parent),
                        help="Repository root (default: parent of this script's directory)")
    parser.add_argument("--output", default=str(SCRIPT_DIR / "manifest.json"),
                        help="Output file (default: manifest.json beside this script)")
    parser.add_argument("--stats", action="store_true", help="Print stats only")
    parser.add_argument("--full", action="store_true", help="Include CFL/AFL corpus files")
    args = parser.parse_args()

    scan_stats = Counter()
    try:
        root = Path(args.root).resolve(strict=True)
        if not root.is_dir():
            parser.error("repository root is not a directory")
        entries = scan(root, full=args.full, scan_stats=scan_stats)
    except (OSError, RuntimeError) as error:
        parser.error(ascii(str(error)))

    # Stats
    types = Counter(e["type"] for e in entries)
    exts = Counter(e["ext"] for e in entries)
    total_size = sum(e["size"] for e in entries)

    print(f"Scanned: {ascii(str(root))}")
    print(f"Total files: {len(entries)}")
    print(f"Types: {dict(types)}")
    print(f"Extensions: {dict(sorted(exts.items(), key=lambda x: -x[1]))}")
    print(f"Total size: {total_size / 1024 / 1024:.1f} MB")
    print(f"Scan: {dict(sorted(scan_stats.items()))}")

    if args.stats:
        return

    manifest = {
        "total": len(entries),
        "generated": datetime.now(timezone.utc).isoformat(),
        "stats": {
            "types": dict(types),
            "extensions": dict(sorted(exts.items(), key=lambda x: -x[1])),
            "totalSizeBytes": total_size,
            "scan": dict(sorted(scan_stats.items())),
        },
        "files": entries,
    }

    out = Path(args.output)
    try:
        written_bytes = write_manifest(out, manifest)
    except OSError as error:
        parser.error(ascii(str(error)))

    print(f"Written: {ascii(str(out))} ({written_bytes / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
