#!/usr/bin/env python3
"""Offset-wise compressed-stream scout for evidence and opaque byte blobs.

This is a positive triage accelerator: it searches for embedded zlib/gzip/xz/bz2
streams at every byte offset, reports decompressed sizes and previews, and can
recurse into decompressed data. It never executes inspected content.

Usage:
    python -I evidence_scan.py suspicious.bin [more files ...]
    python -I evidence_scan.py suspicious.bin --out ctf-work/case/extracted
"""
from __future__ import annotations

import argparse
import bz2
import hashlib
import json
import lzma
import os
import re
import zlib
from pathlib import Path


def preview(data: bytes, n: int = 240) -> str:
    chunk = data[:n]
    text = "".join(chr(c) if 32 <= c < 127 or c in (9, 10, 13) else "." for c in chunk)
    return text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")


def decompress_one(kind: str, raw: bytes, max_out: int) -> tuple[bytes, int] | None:
    """Return (plaintext, consumed_input_bytes), or None if this is not a valid stream."""
    try:
        if kind in ("zlib", "gzip"):
            wbits = 15 if kind == "zlib" else 31
            obj = zlib.decompressobj(wbits)
            out = obj.decompress(raw, max_out + 1)
            if len(out) > max_out:
                return None
            out += obj.flush(max_out + 1 - len(out))
            if len(out) > max_out or not obj.eof:
                return None
            used = len(raw) - len(obj.unused_data) - len(obj.unconsumed_tail)
            return out, used
        if kind == "xz":
            obj = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
            out = obj.decompress(raw, max_length=max_out + 1)
            if len(out) > max_out or not obj.eof:
                return None
            return out, len(raw) - len(obj.unused_data)
        if kind == "bz2":
            obj = bz2.BZ2Decompressor()
            out = obj.decompress(raw, max_length=max_out + 1)
            if len(out) > max_out or not obj.eof:
                return None
            return out, len(raw) - len(obj.unused_data)
        if kind == "zstd":
            try:
                from compression import zstd  # Python 3.14+
            except ImportError:
                return None
            obj = zstd.ZstdDecompressor()
            out = obj.decompress(raw, max_length=max_out + 1)
            if len(out) > max_out or not obj.eof:
                return None
            return out, len(raw) - len(obj.unused_data)
    except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError):
        return None
    return None


def candidate_offsets(data: bytes, kind: str) -> list[int]:
    if kind == "zlib":
        # Common RFC 1950 headers; the final decompression check rejects chance matches.
        pattern = rb"\x78[\x01\x5e\x9c\xda]"
    elif kind == "gzip":
        pattern = rb"\x1f\x8b\x08"
    elif kind == "xz":
        pattern = rb"\xfd7zXZ\x00"
    elif kind == "bz2":
        pattern = rb"BZh[1-9]\x31\x41\x59\x26\x53\x59"
    elif kind == "zstd":
        pattern = rb"\x28\xb5\x2f\xfd"
    else:
        return []
    return [m.start() for m in re.finditer(rb"(?=" + pattern + rb")", data, re.DOTALL)]


def scan_blob(
    data: bytes,
    *,
    source: str,
    max_out: int,
    max_depth: int,
    out_dir: Path | None,
    depth: int = 0,
    seen: set[str] | None = None,
) -> list[dict]:
    seen = set() if seen is None else seen
    findings: list[dict] = []
    for kind in ("zlib", "gzip", "xz", "bz2", "zstd"):
        for offset in candidate_offsets(data, kind):
            result = decompress_one(kind, data[offset:], max_out)
            if result is None:
                continue
            plain, used = result
            digest = hashlib.sha256(plain).hexdigest()
            readable = sum(32 <= c < 127 or c in (9, 10, 13) for c in plain)
            text_excerpt = (
                preview(plain, 4096)
                if len(plain) <= 4096 and plain and readable / len(plain) >= 0.75
                else None
            )
            item = {
                "source": source,
                "depth": depth,
                "kind": kind,
                "offset": offset,
                "compressed_len": used,
                "decompressed_len": len(plain),
                "decompressed_sha256": digest,
                "head_hex": plain[:16].hex(),
                "preview": preview(plain),
                "text_excerpt": text_excerpt,
                "nested": [],
            }
            if out_dir is not None:
                out_dir.mkdir(parents=True, exist_ok=True)
                stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(source).name)[:80]
                target = out_dir / f"d{depth}_{stem}_{kind}_{offset}_{digest[:12]}.bin"
                target.write_bytes(plain)
                item["saved"] = str(target)
            findings.append(item)
            if depth < max_depth and digest not in seen and len(plain) >= 8:
                seen.add(digest)
                item["nested"] = scan_blob(
                    plain,
                    source=f"{source}!{kind}@{offset}",
                    max_out=max_out,
                    max_depth=max_depth,
                    out_dir=out_dir,
                    depth=depth + 1,
                    seen=seen,
                )
    return findings


def scan_file(
    path: Path,
    *,
    max_out: int,
    max_depth: int,
    out_dir: Path | None,
) -> list[dict]:
    data = path.read_bytes()
    return scan_blob(
        data,
        source=str(path),
        max_out=max_out,
        max_depth=max_depth,
        out_dir=out_dir,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--max-output-bytes", type=int, default=32 * 1024 * 1024)
    ap.add_argument("--max-depth", type=int, default=3)
    ap.add_argument("--out", help="optional directory for deterministic extracted streams")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of the compact text report")
    args = ap.parse_args()
    out_dir = Path(args.out).resolve() if args.out else None
    all_findings: list[dict] = []
    for raw_path in args.paths:
        path = Path(raw_path)
        if not path.is_file():
            continue
        all_findings.extend(
            scan_file(
                path,
                max_out=args.max_output_bytes,
                max_depth=args.max_depth,
                out_dir=out_dir,
            )
        )
    if args.json:
        print(json.dumps(all_findings, ensure_ascii=False, indent=2))
    else:
        def emit(rows: list[dict]) -> None:
            for row in rows:
                indent = "  " * row["depth"]
                print(
                    f"{indent}[{row['kind']}] offset={row['offset']} packed={row['compressed_len']} "
                    f"expanded={row['decompressed_len']} sha256={row['decompressed_sha256']}"
                )
                print(f"{indent}  preview: {row['preview']}")
                if row.get("text_excerpt"):
                    print(f"{indent}  text: {row['text_excerpt']}")
                if row.get("saved"):
                    print(f"{indent}  saved: {row['saved']}")
                emit(row["nested"])

        emit(all_findings)
        if not all_findings:
            print("No zlib/gzip/xz/bz2/zstd stream found by signature scan.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
