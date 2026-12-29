#!/usr/bin/env python3
"""misckit - apex 7-module CTF MISC & forensics engine for VANGUARD v2026.14.1.

Standalone (`python -I misckit.py ...`) or registered into ctfkit.py.
Heavy optional libraries are lazy-imported inside subcommand handlers so startup stays fast.

Subcommands:
  png        PNG signature/0x0d0a check, chunks, APNG, trailing/IDAT check, IHDR CRC32 repair.
  zipkit     ZIP header/KPA/gap audit, O(1) algebraic 1-6B CRC32 solver, weak-pw cracker.
  imgdeep    Bit-planes, 2D FFT, dual-image blind watermark, GIF/APNG delays, JPEG DQT, 0/1 QR.
  audio      Spectrogram PNG, DTMF Goertzel, Morse envelope, WAV LSB, stereo diff, reverse.
  pcap       Overview, USB HID keyboard/mouse plot, ICMP/DNS exfil, TLS keylog, WebShell decrypt.
  textsteg   Zero-width, Base64 padding stego, SNOW, Base16..100, esoteric/ciphers, recursive chain.
  forensics  PDF invisible/embedded/%%EOF, Office/OLE VBA, Docker .wh. whiteout recovery, SQLite.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import collections
import concurrent.futures
import datetime
import hashlib
import html
import io
import itertools
import json
import math
import os
import quopri
import re
import shutil
import sqlite3
import string
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.parse
import wave
import zipfile
import zlib
from pathlib import Path

_PERF_GOV_MOD = None
_PERF_GOV_TRIED = False


def _dyn_workers(kind: str, hard_cap: int, min_workers: int = 1) -> int:
    global _PERF_GOV_MOD, _PERF_GOV_TRIED
    if not _PERF_GOV_TRIED:
        _PERF_GOV_TRIED = True
        try:
            import importlib.util as _ilu
            _pg_p = Path(__file__).resolve().parent / "perf_governor.py"
            if _pg_p.is_file():
                _sp = _ilu.spec_from_file_location("vanguard_perf_governor", _pg_p)
                if _sp and _sp.loader:
                    _m = _ilu.module_from_spec(_sp)
                    _sp.loader.exec_module(_m)
                    _PERF_GOV_MOD = _m
        except Exception:
            _PERF_GOV_MOD = None
    if _PERF_GOV_MOD is not None:
        try:
            return int(_PERF_GOV_MOD.effective_workers(kind=kind, hard_cap=hard_cap, min_workers=min_workers))
        except Exception:
            pass
    return max(min_workers, min(hard_cap, os.cpu_count() or 4))

FLAG_RE = re.compile(
    rb"(?:flag|FLAG|ctf|CTF|CISCN|ciscn|DASCTF|QWB|ISCTF|RCTF|HTB|picoCTF|DUCTF|Dice|SEKAI|HITCON|DEFCON|corctf|uoftctf|lactf|kalmar|asis|CCB|GW|GKCTF|BJDCTF|NSSCTF|WMCTF|ByteCTF|SUSCTF|SCTF|N1CTF|0CTF|XCTF|SUCTF|ACTF|MRCTF|VNCTF|XYCTF|SWPUCTF|HZCTF|miniL|L3HCTF|MoeCTF|BaseCTF|Polar|SHCTF|LitCTF)\{[^}\r\n]{1,200}\}"
)
FLAG_STR_RE = re.compile(
    r"(?:flag|FLAG|ctf|CTF|CISCN|ciscn|DASCTF|QWB|ISCTF|RCTF|HTB|picoCTF|DUCTF|Dice|SEKAI|HITCON|DEFCON|corctf|uoftctf|lactf|kalmar|asis|CCB|GW|GKCTF|BJDCTF|NSSCTF|WMCTF|ByteCTF|SUSCTF|SCTF|N1CTF|0CTF|XCTF|SUCTF|ACTF|MRCTF|VNCTF|XYCTF|SWPUCTF|HZCTF|miniL|L3HCTF|MoeCTF|BaseCTF|Polar|SHCTF|LitCTF)\{[^}\r\n]{1,200}\}"
)

_DSH_HOME = Path(os.environ.get("DSH_HOME") or (Path.home() / ".dsh"))
_CORPUS_ROOT = Path(os.environ.get("VANGUARD_CORPUS_ROOT") or (_DSH_HOME / "offline-corpus"))
SNOW_EXE = Path(shutil.which("snow") or str(_CORPUS_ROOT / "bin" / "snow.exe"))
SQLITE_FORENSICS_PY = _CORPUS_ROOT / "tools" / "sqlite_forensics.py"
ARTEX_TOP100 = (Path(os.environ["VANGUARD_ARTEX_ROOT"]) / "app" / "data" / "tools" / "wordlists" / "top_100.txt") if os.environ.get("VANGUARD_ARTEX_ROOT") else Path("__unconfigured__")
YL_DICTS_DIR = Path(os.environ["VANGUARD_WORDLIST_DIR"]) if os.environ.get("VANGUARD_WORDLIST_DIR") else Path("__unconfigured__")

# IEEE 802.3 reflected CRC-32 table + exact top-byte inverse map
_CRC_TAB = [0] * 256
_REV_TOP = [0] * 256
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0xEDB88320 if (_c & 1) else (_c >> 1)
    _CRC_TAB[_i] = _c
    _REV_TOP[_c >> 24] = _i


def _crc32_inv4(target_crc: int, init_crc: int = 0) -> bytes:
    """Exact O(1) 4-byte inverse for IEEE 802.3 CRC-32."""
    c = (~target_crc) & 0xFFFFFFFF
    idxs = [0, 0, 0, 0]
    for k in (3, 2, 1, 0):
        idx = _REV_TOP[c >> 24]
        idxs[k] = idx
        c = ((c ^ _CRC_TAB[idx]) << 8) & 0xFFFFFFFF
    reg = (~init_crc) & 0xFFFFFFFF
    out = bytearray(4)
    for k in range(4):
        out[k] = (reg & 0xFF) ^ idxs[k]
        reg = (reg >> 8) ^ _CRC_TAB[idxs[k]]
    return bytes(out)


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    return ok / len(data)


def _text_score(data: bytes) -> float:
    if not data:
        return -10.0
    score = _printable_ratio(data) * 4.0
    if FLAG_RE.search(data):
        score += 100.0
    lower = data.lower()
    for kw in (b"flag", b"ctf", b"key", b"pass", b"secret", b"http", b"the ", b"and "):
        if kw in lower:
            score += 3.0
    if any(b < 9 or (13 < b < 32) or b == 127 for b in data):
        score -= 3.0
    n = len(data)
    alnum_sp = sum(
        1 for b in data if (65 <= b <= 90) or (97 <= b <= 122) or (48 <= b <= 57) or b in (32, 95, 123, 125)
    ) / n
    etaoin = sum(1 for b in data if b in b"etaoinshrdluETAOINSHRDLU") / n
    punct = sum(
        1
        for b in data
        if (33 <= b <= 47 or 58 <= b <= 64 or 91 <= b <= 96 or 123 <= b <= 126) and b not in (45, 95, 123, 125)
    ) / n
    score += alnum_sp * 2.5 + etaoin * 1.5
    if punct > 0.45:
        score -= 2.0
    return round(score, 3)


def _safe_preview(data: bytes, limit: int = 200) -> str:
    txt = data[:limit].decode("utf-8", errors="replace")
    return txt if _printable_ratio(data[:limit]) > 0.6 else data[:limit].hex()


def _extract_flags(data: bytes) -> list[str]:
    seen: list[str] = []
    for m in FLAG_RE.findall(data):
        s = m.decode("utf-8", errors="replace")
        if s not in seen:
            seen.append(s)
    return seen[:20]


def _sniff_magic(data: bytes) -> list[str]:
    hits: list[str] = []
    sigs = [
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"\xff\xd8\xff", "JPEG"),
        (b"GIF8", "GIF"),
        (b"PK\x03\x04", "ZIP"),
        (b"Rar!\x1a\x07", "RAR"),
        (b"7z\xbc\xaf\x27\x1c", "7Z"),
        (b"\x1f\x8b\x08", "GZIP"),
        (b"%PDF-", "PDF"),
        (b"\x7fELF", "ELF"),
        (b"MZ", "PE"),
        (b"SQLite format 3\x00", "SQLite"),
        (b"RIFF", "RIFF/WAV/WEBP"),
        (b"fLaC", "FLAC"),
    ]
    for sig, label in sigs:
        if data.startswith(sig):
            hits.append(label)
    return hits


def _decode_qr_pil(im) -> list[dict]:
    results: list[dict] = []
    seen: set[str] = set()
    try:
        import zxingcpp

        for b in zxingcpp.read_barcodes(im):
            txt = b.text
            if txt and txt not in seen:
                seen.add(txt)
                results.append({"engine": "zxingcpp", "format": str(b.format), "data": txt})
    except Exception:
        pass
    if not results:
        try:
            from pyzbar.pyzbar import decode as zbar_decode

            for item in zbar_decode(im):
                txt = item.data.decode("utf-8", errors="replace")
                if txt and txt not in seen:
                    seen.add(txt)
                    results.append({"engine": "pyzbar", "format": item.type, "data": txt})
        except Exception:
            pass
    return results


# --------------------------------------------------------------------------- #
# 1. png
# --------------------------------------------------------------------------- #

def cmd_png(args) -> int:
    fp = Path(args.file)
    if not fp.is_file():
        print(json.dumps({"ok": False, "error": f"file not found: {fp}"}, ensure_ascii=False))
        return 1
    raw = bytearray(fp.read_bytes())
    sig_ok = raw[:8] == b"\x89PNG\r\n\x1a\n"
    crlf_corrupt = raw[:10] == b"\x89PNG\r\r\n\x1a\r\n" or raw[:9] == b"\x89PNG\r\r\n\x1a\n" or b"\x89PNG\r\r\n" in raw[:16]
    if crlf_corrupt and not sig_ok:
        repaired = bytes(raw).replace(b"\r\n", b"\n")
        if repaired[:8] == b"\x89PNG\r\n\x1a\n":
            raw = bytearray(repaired)
            sig_ok = True

    chunks: list[dict] = []
    texts: list[dict] = []
    idat_parts: list[bytes] = []
    apng_frames: list[dict] = []
    ihdr_info: dict = {}
    plte_info: dict = {}
    ihdr_offset = -1
    iend_end = -1
    known_types = {
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt", b"tIME",
        b"pHYs", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"bKGD", b"tRNS", b"sBIT",
        b"eXIf", b"acTL", b"fcTL", b"fdAT", b"sPLT", b"hIST",
    }

    pos = 8
    n = len(raw)
    while pos + 12 <= n:
        length = struct.unpack_from(">I", raw, pos)[0]
        ctype = bytes(raw[pos + 4 : pos + 8])
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > n:
            chunks.append({"offset": pos, "type": ctype.decode("latin1", errors="replace"), "length": length, "truncated": True})
            break
        cdata = bytes(raw[data_start:data_end])
        crc_stored = struct.unpack_from(">I", raw, data_end)[0]
        crc_calc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        crc_ok = crc_stored == crc_calc
        rec: dict = {
            "offset": pos,
            "type": ctype.decode("latin1", errors="replace"),
            "length": length,
            "crc_stored": f"{crc_stored:08x}",
            "crc_calc": f"{crc_calc:08x}",
            "crc_ok": crc_ok,
        }
        if ctype not in known_types:
            rec["custom_ancillary"] = True
            rec["preview"] = _safe_preview(cdata, 120)
        chunks.append(rec)

        if ctype == b"IHDR" and length == 13:
            ihdr_offset = pos
            w, h, bd, ct, cm, fm, im = struct.unpack(">IIBBBBB", cdata)
            ihdr_info = {
                "width": w, "height": h, "bit_depth": bd,
                "color_type": ct, "compression": cm, "filter": fm, "interlace": im,
                "crc_ok": crc_ok,
            }
        elif ctype == b"PLTE" and length >= 3 and length % 3 == 0:
            cols = [cdata[k : k + 3] for k in range(0, length, 3)]
            plte_info = {
                "colors": len(cols),
                "unique_colors": len(set(cols)),
                "duplicate_colors": len(cols) - len(set(cols)),
            }
        elif ctype == b"IDAT":
            idat_parts.append(cdata)
        elif ctype == b"tEXt" and b"\x00" in cdata:
            k, v = cdata.split(b"\x00", 1)
            texts.append({"chunk": "tEXt", "key": k.decode("latin1", "replace"), "value": v.decode("utf-8", "replace")})
        elif ctype == b"zTXt" and b"\x00" in cdata:
            k, rest = cdata.split(b"\x00", 1)
            val = ""
            if len(rest) >= 1 and rest[0] == 0:
                try:
                    val = zlib.decompress(rest[1:]).decode("utf-8", "replace")
                except Exception as exc:
                    val = f"<decompress_err:{exc}>"
            texts.append({"chunk": "zTXt", "key": k.decode("latin1", "replace"), "value": val})
        elif ctype == b"iTXt":
            parts = cdata.split(b"\x00", 5)
            key = parts[0].decode("latin1", "replace")
            val = parts[-1].decode("utf-8", "replace") if parts else ""
            texts.append({"chunk": "iTXt", "key": key, "value": val})
        elif ctype == b"fcTL" and length >= 26:
            seq, fw, fh, fx, fy, dnum, dden = struct.unpack_from(">IIIIIHH", cdata, 0)
            apng_frames.append({"seq": seq, "w": fw, "h": fh, "x": fx, "y": fy, "delay_num": dnum, "delay_den": dden})
        elif ctype == b"fdAT" and length >= 4:
            apng_frames.append({"fdAT_seq": struct.unpack_from(">I", cdata, 0)[0], "data": cdata[4:], "len": length - 4})
        elif ctype == b"IEND":
            iend_end = data_end + 4
            break
        pos = data_end + 4

    trailing = bytes(raw[iend_end:]) if (0 <= iend_end < n) else b""
    idat_decomp_pre: bytes | None = None
    idat_unused_pre = b""
    idat_err_pre: str | None = None
    if idat_parts and ihdr_info:
        try:
            dobj_pre = zlib.decompressobj()
            idat_decomp_pre = dobj_pre.decompress(b"".join(idat_parts)) + dobj_pre.flush()
            idat_unused_pre = dobj_pre.unused_data
        except Exception as exc:
            idat_err_pre = str(exc)

    crc_repair: dict = {"attempted": False, "found": False}
    if ihdr_offset >= 0 and (args.fix_crc or not ihdr_info.get("crc_ok", True)):
        crc_repair["attempted"] = True
        ihdr_data = bytes(raw[ihdr_offset + 8 : ihdr_offset + 21])
        orig_w, orig_h = struct.unpack_from(">II", ihdr_data, 0)
        tail5 = ihdr_data[8:13]
        target_crc = struct.unpack_from(">I", raw, ihdr_offset + 21)[0]
        max_dim = max(64, int(args.max_dim))
        found_wh = None
        # Phase 1: sweep height
        cw = zlib.crc32(b"IHDR" + struct.pack(">I", orig_w))
        for h_cand in range(1, max_dim + 1):
            if (zlib.crc32(struct.pack(">I", h_cand) + tail5, cw) & 0xFFFFFFFF) == target_crc:
                found_wh = (orig_w, h_cand, "height_sweep")
                break
        # Phase 2: sweep width
        if found_wh is None:
            for w_cand in range(1, max_dim + 1):
                cww = zlib.crc32(b"IHDR" + struct.pack(">I", w_cand))
                if (zlib.crc32(struct.pack(">I", orig_h) + tail5, cww) & 0xFFFFFFFF) == target_crc:
                    found_wh = (w_cand, orig_h, "width_sweep")
                    break
        # Phase 2.5: IDAT-divisor-guided (w, h) CRC check for dual-tampered IHDR
        if found_wh is None and idat_decomp_pre is not None and ihdr_info.get("interlace", 0) == 0:
            bpp_map_p = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
            ch_p = bpp_map_p.get(ihdr_info.get("color_type", 6), 4)
            bd_p = int(ihdr_info.get("bit_depth", 8))
            bits_per_px = ch_p * bd_p
            raw_len = len(idat_decomp_pre)
            if raw_len > 0 and bits_per_px >= 8 and bits_per_px % 8 == 0:
                bytes_per_px = bits_per_px // 8
                for h_cand in range(1, max_dim + 1):
                    if raw_len % h_cand != 0:
                        continue
                    row_b = raw_len // h_cand - 1
                    if row_b <= 0 or row_b % bytes_per_px != 0:
                        continue
                    w_cand = row_b // bytes_per_px
                    if w_cand <= 0 or w_cand > max_dim * 2:
                        continue
                    cww = zlib.crc32(b"IHDR" + struct.pack(">I", w_cand))
                    if (zlib.crc32(struct.pack(">I", h_cand) + tail5, cww) & 0xFFFFFFFF) == target_crc:
                        found_wh = (w_cand, h_cand, "idat_divisor")
                        break
        # Phase 3: bounded parallel 2D sweep (zlib.crc32 releases GIL)
        if found_wh is None:
            lim2d = min(max_dim, 2500)
            stop_ev = threading.Event()

            def _sweep_w_range(w_start: int, w_end: int):
                for w_cand in range(w_start, w_end):
                    if stop_ev.is_set():
                        return None
                    cww = zlib.crc32(b"IHDR" + struct.pack(">I", w_cand))
                    for h_cand in range(1, lim2d + 1):
                        if (zlib.crc32(struct.pack(">I", h_cand) + tail5, cww) & 0xFFFFFFFF) == target_crc:
                            stop_ev.set()
                            return (w_cand, h_cand, "2d_sweep")
                return None

            n_workers = _dyn_workers("cpu", 12, 2) if lim2d >= 64 else 1
            if n_workers == 1:
                found_wh = _sweep_w_range(1, lim2d + 1)
            else:
                stripe = max(1, (lim2d + n_workers - 1) // n_workers)
                ranges = [(s, min(s + stripe, lim2d + 1)) for s in range(1, lim2d + 1, stripe)]
                with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as pool:
                    futs = [pool.submit(_sweep_w_range, s, e) for s, e in ranges]
                    for fut in concurrent.futures.as_completed(futs):
                        res_wh = fut.result()
                        if res_wh is not None and found_wh is None:
                            found_wh = res_wh
                            stop_ev.set()
        if found_wh:
            fw, fh, method = found_wh
            crc_repair.update({"found": True, "width": fw, "height": fh, "method": method})
            if args.out:
                fixed = bytearray(raw)
                struct.pack_into(">II", fixed, ihdr_offset + 8, fw, fh)
                out_p = Path(args.out)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_bytes(bytes(fixed))
                crc_repair["saved_to"] = str(out_p)
    elif args.out and crlf_corrupt and sig_ok:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(bytes(raw))
        crc_repair["saved_to"] = str(out_p)

    # Check IDAT decompressed size vs expected
    idat_info: dict = {"chunks": len(idat_parts), "compressed_bytes": sum(len(x) for x in idat_parts)}
    if idat_parts and ihdr_info:
        try:
            if idat_err_pre is not None:
                raise zlib.error(idat_err_pre)
            decomp = idat_decomp_pre if idat_decomp_pre is not None else b""
            unused_data = idat_unused_pre
            bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
            ch = bpp_map.get(ihdr_info["color_type"], 4)
            row_stride = 1 + (ihdr_info["width"] * ch * ihdr_info["bit_depth"] + 7) // 8
            exp = ihdr_info["height"] * row_stride
            idat_info["row_stride"] = row_stride
            idat_info["decompressed_bytes"] = len(decomp)
            idat_info["expected_bytes"] = exp
            idat_info["extra_decomp_bytes"] = len(decomp) - exp
            idat_info["unused_zlib_tail_bytes"] = len(unused_data)
            if (
                ihdr_info.get("interlace", 0) == 0
                and len(decomp) > exp
                and row_stride > 1
                and len(decomp) % row_stride == 0
            ):
                inferred_h = len(decomp) // row_stride
                idat_info["inferred_height_from_idat"] = inferred_h
                if args.fix_height_from_idat and ihdr_offset >= 0 and inferred_h > ihdr_info["height"]:
                    fixed = bytearray(raw)
                    struct.pack_into(">I", fixed, ihdr_offset + 12, inferred_h)
                    new_crc = zlib.crc32(bytes(fixed[ihdr_offset + 4 : ihdr_offset + 21])) & 0xFFFFFFFF
                    struct.pack_into(">I", fixed, ihdr_offset + 21, new_crc)
                    idat_info["height_fixed_to"] = inferred_h
                    idat_info["new_ihdr_crc"] = f"{new_crc:08x}"
                    if args.out:
                        out_p = Path(args.out)
                        out_p.parent.mkdir(parents=True, exist_ok=True)
                        out_p.write_bytes(bytes(fixed))
                        idat_info["saved_to"] = str(out_p)
            if unused_data:
                idat_info["unused_tail_preview"] = _safe_preview(unused_data, 120)
            if args.dump_idat:
                dp = Path(args.dump_idat)
                dp.parent.mkdir(parents=True, exist_ok=True)
                dp.write_bytes(decomp)
                idat_info["dumped_to"] = str(dp)
        except Exception as exc:
            idat_info["decompress_error"] = str(exc)

    apng_saved: list[str] = []
    if args.extract_apng and apng_frames and ihdr_info:
        adir = Path(args.extract_apng)
        adir.mkdir(parents=True, exist_ok=True)
        fctl_meta = None
        fidx = 0
        for item in apng_frames:
            if "delay_num" in item:
                fctl_meta = item
            elif "data" in item and fctl_meta:
                def _mk_chunk(t: bytes, d: bytes) -> bytes:
                    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

                new_ihdr = struct.pack(
                    ">IIBBBBB",
                    fctl_meta["w"], fctl_meta["h"], ihdr_info["bit_depth"],
                    ihdr_info["color_type"], 0, 0, 0,
                )
                png_bytes = b"\x89PNG\r\n\x1a\n" + _mk_chunk(b"IHDR", new_ihdr) + _mk_chunk(b"IDAT", item["data"]) + _mk_chunk(b"IEND", b"")
                fp_out = adir / f"apng_frame_{fidx:03d}.png"
                fp_out.write_bytes(png_bytes)
                apng_saved.append(str(fp_out))
                fidx += 1

    # Check trailing bytes for forward & byte-reversed embedded containers/images
    trail_sigs: list[dict] = []
    trail_rev_sigs: list[dict] = []
    trail_carved: list[str] = []
    if trailing:
        _sig_specs = [
            ("jpeg", b"\xff\xd8\xff", b"\xff\xd9", ".jpg"),
            ("png", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", ".png"),
            ("zip", b"PK\x03\x04", None, ".zip"),
            ("7z", b"7z\xbc\xaf\x27\x1c", None, ".7z"),
            ("rar", b"Rar!\x1a\x07", None, ".rar"),
            ("gzip", b"\x1f\x8b\x08", None, ".gz"),
        ]
        _carve_dir = Path(args.out_dir) if getattr(args, "out_dir", None) else None
        for _direction, _buf, _tgt in (("forward", trailing, trail_sigs), ("reversed", trailing[::-1], trail_rev_sigs)):
            for _lbl, _hdr, _end, _ext in _sig_specs:
                _pos_s = _buf.find(_hdr)
                if _pos_s < 0:
                    continue
                _rec_s: dict = {"kind": _lbl, "offset": _pos_s}
                _end_pos = None
                if _end is not None:
                    _ep = _buf.find(_end, _pos_s + len(_hdr))
                    if _ep >= 0:
                        _end_pos = _ep + len(_end)
                        _rec_s["length"] = _end_pos - _pos_s
                _tgt.append(_rec_s)
                if _carve_dir and _lbl in ("jpeg", "png", "zip"):
                    _carve_dir.mkdir(parents=True, exist_ok=True)
                    _slice = _buf[_pos_s:_end_pos] if _end_pos is not None else _buf[_pos_s:]
                    _out_cf = _carve_dir / f"trailing_carved_{_direction}_{_lbl}_{_pos_s}{_ext}"
                    _out_cf.write_bytes(_slice)
                    trail_carved.append(str(_out_cf))

    out_obj: dict = {
        "ok": True,
        "file": str(fp),
        "size": n,
        "signature_ok": sig_ok,
        "crlf_corrupted": crlf_corrupt,
        "ihdr": ihdr_info,
        "crc_repair": crc_repair,
        "chunk_count": len(chunks),
        "chunks": chunks[:60],
        "bad_crc_chunks": [c for c in chunks if c.get("crc_ok") is False],
        "custom_chunks": [c for c in chunks if c.get("custom_ancillary")],
        "texts": texts,
        "idat": idat_info,
        "trailing_after_iend": {
            "bytes": len(trailing),
            "magic": _sniff_magic(trailing),
            "flags": _extract_flags(trailing),
            "preview": _safe_preview(trailing, 160),
            "signatures": trail_sigs,
            "reversed_signatures": trail_rev_sigs,
            "carved_files": trail_carved,
        } if trailing else {"bytes": 0},
        "apng_meta": [x for x in apng_frames if "delay_num" in x],
        "apng_saved": apng_saved,
    }
    if plte_info:
        out_obj["plte"] = plte_info
    print(json.dumps(out_obj, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# 2. zipkit
# --------------------------------------------------------------------------- #

def _parse_zip_structures(data: bytes) -> dict:
    entries: list[dict] = []
    lfh_spans: list[tuple[int, int]] = []
    eocd_pos = data.rfind(b"PK\x05\x06")
    zip_comment = b""
    trailing = b""
    if eocd_pos != -1 and eocd_pos + 22 <= len(data):
        _, _, _, _, cd_size, cd_off, cmt_len = struct.unpack_from("<HHHHIIH", data, eocd_pos + 4)
        cmt_end = eocd_pos + 22 + cmt_len
        zip_comment = data[eocd_pos + 22 : min(cmt_end, len(data))]
        trailing = data[cmt_end:] if cmt_end < len(data) else b""
        pos = cd_off
        while pos + 46 <= min(cd_off + cd_size, len(data)):
            if data[pos : pos + 4] != b"PK\x01\x02":
                break
            (
                _vm, _vn, flags, ctype, _mtime, _mdate,
                crc32_val, csize, usize, fn_len, ex_len, cm_len,
                _ds, _ia, _ea, lfh_off,
            ) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, pos + 4)
            fn_raw = data[pos + 46 : pos + 46 + fn_len]
            extra = data[pos + 46 + fn_len : pos + 46 + fn_len + ex_len]
            cmt = data[pos + 46 + fn_len + ex_len : pos + 46 + fn_len + ex_len + cm_len]
            enc_name = fn_raw.decode("utf-8" if (flags & 0x800) else "gbk", errors="replace")

            lflag = 0
            if lfh_off + 30 <= len(data) and data[lfh_off : lfh_off + 4] == b"PK\x03\x04":
                lflag = struct.unpack_from("<H", data, lfh_off + 6)[0]
                lfn_l, lex_l = struct.unpack_from("<HH", data, lfh_off + 26)
                lfh_spans.append((lfh_off, lfh_off + 30 + lfn_l + lex_l + csize))

            aes = ctype == 99 or b"\x01\x99" in extra
            encrypted = bool(flags & 1) or bool(lflag & 1)
            pseudo = bool((flags & 1) != (lflag & 1))
            kpa_vuln = encrypted and (not aes) and ctype == 0
            ent: dict = {
                "filename": enc_name,
                "compress_type": ctype,
                "cd_flag": f"0x{flags:04x}",
                "lfh_flag": f"0x{lflag:04x}",
                "encrypted": encrypted,
                "pseudo_encrypted": pseudo,
                "aes_encrypted": aes,
                "crc32": f"{crc32_val:08x}",
                "crc32_int": crc32_val,
                "file_size": usize,
                "compress_size": csize,
                "extra_len": ex_len,
                "comment": cmt.decode("utf-8", errors="replace") if cmt else "",
                "kpa_vulnerable": kpa_vuln,
            }
            if kpa_vuln:
                ext = Path(enc_name).suffix.lower()
                hint_map = {
                    ".png": "89504e470d0a1a0a0000000d49484452",
                    ".pdf": "255044462d312e",
                    ".zip": "504b0304",
                    ".elf": "7f454c46",
                    ".jpg": "ffd8ffe0",
                }
                ent["bkcrack_hint"] = f"bkcrack -C <zip> -c \"{enc_name}\" -p plain_header.bin (header hint: {hint_map.get(ext, 'provide >=12B known plaintext')})"
            entries.append(ent)
            pos += 46 + fn_len + ex_len + cm_len

    # Check inter-entry gaps
    gaps: list[dict] = []
    lfh_spans.sort()
    prev_end = 0
    for s, e in lfh_spans:
        if s > prev_end and s - prev_end <= 65536:
            gbytes = data[prev_end:s]
            if any(b != 0 for b in gbytes):
                gaps.append({"offset": prev_end, "length": s - prev_end, "preview": _safe_preview(gbytes, 120)})
        prev_end = max(prev_end, e)

    return {
        "entries": entries,
        "zip_comment": zip_comment.decode("utf-8", errors="replace") if zip_comment else "",
        "trailing_after_eocd": {
            "bytes": len(trailing),
            "magic": _sniff_magic(trailing),
            "flags": _extract_flags(trailing),
            "preview": _safe_preview(trailing, 160),
        } if trailing else {"bytes": 0},
        "gaps": gaps[:10],
    }


def _crc_charset(name: str) -> bytes:
    if name == "digits":
        return string.digits.encode("ascii")
    if name == "hex":
        return (string.digits + "abcdef").encode("ascii")
    if name == "alnum":
        return (string.ascii_letters + string.digits).encode("ascii")
    return bytes(range(32, 127))  # printable ASCII


def _solve_crc32_entry(target_crc: int, size: int, charset: bytes) -> list[str]:
    cs_set = set(charset)
    hits: list[str] = []
    if size == 4:
        cand = _crc32_inv4(target_crc)
        if (zlib.crc32(cand) & 0xFFFFFFFF) == target_crc:
            hits.append(cand.decode("utf-8", errors="replace") if _printable_ratio(cand) == 1.0 else cand.hex())
        return hits
    if size in (1, 2, 3):
        for tup in itertools.product(charset, repeat=size):
            b = bytes(tup)
            if (zlib.crc32(b) & 0xFFFFFFFF) == target_crc:
                hits.append(b.decode("ascii", errors="replace"))
                if len(hits) >= 5:
                    break
        return hits
    if size == 5:
        for b0 in charset:
            c1 = zlib.crc32(bytes([b0]))
            tail = _crc32_inv4(target_crc, c1)
            if all(x in cs_set for x in tail):
                cand = bytes([b0]) + tail
                if (zlib.crc32(cand) & 0xFFFFFFFF) == target_crc:
                    hits.append(cand.decode("ascii", errors="replace"))
                    if len(hits) >= 16:
                        break
        hits.sort(key=lambda s: _text_score(s.encode("ascii", "replace")), reverse=True)
        return hits[:8]
    if size == 6:
        for b0 in charset:
            c1 = zlib.crc32(bytes([b0]))
            for b1 in charset:
                c2 = zlib.crc32(bytes([b1]), c1)
                tail = _crc32_inv4(target_crc, c2)
                if all(x in cs_set for x in tail):
                    cand = bytes([b0, b1]) + tail
                    if (zlib.crc32(cand) & 0xFFFFFFFF) == target_crc:
                        hits.append(cand.decode("ascii", errors="replace"))
                        if len(hits) >= 5:
                            return hits
    return hits


def cmd_zipkit(args) -> int:
    fp = Path(args.file)
    if not fp.is_file():
        print(json.dumps({"ok": False, "error": f"file not found: {fp}"}, ensure_ascii=False))
        return 1
    data = fp.read_bytes()
    rar_info = None
    rar_repair = None
    if data[:8] == b"Rar!\x1a\x07\x01\x00":
        print(json.dumps({
            "ok": True,
            "file": str(fp),
            "rar_info": {
                "format": "RAR5",
                "note": "RAR5 uses VINT headers and AES-256/BLAKE2; use rar2john/hashcat -m 13000 or 7zr.exe",
            },
            "rar_repair": None,
        }, ensure_ascii=False, indent=2))
        return 0
    if data[:7] == b"Rar!\x1a\x07\x00":
        buf = bytearray(data)
        blocks: list[dict] = []
        enc_file_blocks = 0
        hdr_enc = False
        pos = 7
        n_b = len(buf)
        while pos + 7 <= n_b and len(blocks) < 200:
            hcrc, htype, hflags, hsize = struct.unpack_from("<HBHH", buf, pos)
            if hsize < 7 or pos + hsize > n_b:
                break
            calc_crc = zlib.crc32(bytes(buf[pos + 2 : pos + hsize])) & 0xFFFF
            add_sz = 0
            if (htype == 0x74 or (hflags & 0x8000)) and pos + 11 <= n_b:
                add_sz = struct.unpack_from("<I", buf, pos + 7)[0]
            if htype == 0x73 and (hflags & 0x0080):
                hdr_enc = True
            if htype == 0x74 and (hflags & 0x0004):
                enc_file_blocks += 1
            blocks.append({
                "offset": pos, "type": f"0x{htype:02x}", "flags": f"0x{hflags:04x}",
                "header_size": hsize, "add_size": add_sz, "crc_ok": hcrc == calc_crc,
            })
            if args.fix_rar and htype == 0x74 and (hflags & 0x0004):
                new_flags = hflags & ~0x0004
                struct.pack_into("<H", buf, pos + 3, new_flags)
                new_crc = zlib.crc32(bytes(buf[pos + 2 : pos + hsize])) & 0xFFFF
                struct.pack_into("<H", buf, pos, new_crc)
            if htype == 0x7B:  # ENDARC
                break
            pos += hsize + add_sz
        rar_info = {
            "format": "RAR4",
            "block_count": len(blocks),
            "encrypted_file_blocks": enc_file_blocks,
            "header_encrypted": hdr_enc,
            "blocks": blocks[:40],
        }
        if args.fix_rar:
            rar_repair = {"attempted": True, "cleared_blocks": enc_file_blocks}
            if args.out:
                op = Path(args.out)
                op.parent.mkdir(parents=True, exist_ok=True)
                op.write_bytes(bytes(buf))
                rar_repair["saved_to"] = str(op)
        print(json.dumps({"ok": True, "file": str(fp), "rar_info": rar_info, "rar_repair": rar_repair}, ensure_ascii=False, indent=2))
        return 0

    info = _parse_zip_structures(data)
    crc_results: list[dict] = []

    nested_res = None
    if args.nested_out:
        import pyzipper

        base_out = Path(args.nested_out)
        base_out.mkdir(parents=True, exist_ok=True)
        cur_zip = fp
        trace: list[dict] = []
        extra_txts: list[Path] = []

        def _strip_pseudo(src_z: Path, dst_z: Path) -> bool:
            zb = bytearray(src_z.read_bytes())
            changed = False
            eocd = zb.rfind(b"PK\x05\x06")
            if eocd == -1 or eocd + 22 > len(zb):
                return False
            _, _, _, _, cd_sz, cd_off, _ = struct.unpack_from("<HHHHIIH", zb, eocd + 4)
            p_cd = cd_off
            while p_cd + 46 <= min(cd_off + cd_sz, len(zb)):
                if zb[p_cd : p_cd + 4] != b"PK\x01\x02":
                    break
                c_fl = struct.unpack_from("<H", zb, p_cd + 8)[0]
                fn_l, ex_l, cm_l = struct.unpack_from("<HHH", zb, p_cd + 28)
                lfh_o = struct.unpack_from("<I", zb, p_cd + 42)[0]
                if c_fl & 1:
                    struct.pack_into("<H", zb, p_cd + 8, c_fl & ~1)
                    changed = True
                if lfh_o + 30 <= len(zb) and zb[lfh_o : lfh_o + 4] == b"PK\x03\x04":
                    l_fl = struct.unpack_from("<H", zb, lfh_o + 6)[0]
                    if l_fl & 1:
                        struct.pack_into("<H", zb, lfh_o + 6, l_fl & ~1)
                        changed = True
                p_cd += 46 + fn_l + ex_l + cm_l
            if changed:
                dst_z.write_bytes(bytes(zb))
            return changed

        final_files: list[Path] = []
        for layer in range(100):
            layer_dir = base_out / f"layer_{layer:03d}"
            layer_dir.mkdir(parents=True, exist_ok=True)
            z_raw = cur_zip.read_bytes()
            z_meta = _parse_zip_structures(z_raw)
            work_zip = cur_zip
            if any(e.get("pseudo_encrypted") for e in z_meta["entries"]):
                patched = layer_dir / "_patched.zip"
                if _strip_pseudo(cur_zip, patched):
                    work_zip = patched
            pw_cands: list[str | None] = [None]
            pw_kv_re = re.compile(r"(?:密码|pass(?:word)?|pwd|key)\s*[:：=]\s*(\S+)", re.I)
            cmt = z_meta.get("zip_comment") or ""
            if cmt.strip():
                pw_cands.append(cmt.strip())
                pw_cands.extend(pw_kv_re.findall(cmt))
                pw_cands.extend(re.findall(r"[A-Za-z0-9_@!#$%^&*.\-]{1,32}", cmt))
            pw_cands.append(cur_zip.stem)
            for tp in extra_txts[-6:]:
                if tp.is_file() and tp.stat().st_size <= 4096:
                    tt = tp.read_text(encoding="utf-8", errors="ignore").strip()
                    if tt:
                        pw_cands.append(tt)
                        pw_cands.extend(pw_kv_re.findall(tt))
                        pw_cands.extend(re.findall(r"[A-Za-z0-9_@!#$%^&*.\-]{1,32}", tt)[:10])
            dedup_pw: list[str | None] = []
            for p_c in pw_cands:
                if p_c not in dedup_pw:
                    dedup_pw.append(p_c)

            used_pw = None
            ok_ext = False
            with pyzipper.AESZipFile(work_zip) as zf:
                infos = [zi for zi in zf.infolist() if not zi.filename.endswith("/")]
                for p_c in dedup_pw:
                    try:
                        pwd_b = p_c.encode("utf-8") if p_c is not None else None
                        for zi in infos:
                            raw_nm = zi.filename
                            if not (zi.flag_bits & 0x800):
                                try:
                                    raw_nm = raw_nm.encode("cp437").decode("gbk")
                                except Exception:
                                    pass
                            parts_nm = [seg for seg in raw_nm.replace("\\", "/").split("/") if seg and seg not in (".", "..")]
                            if not parts_nm:
                                parts_nm = ["_entry"]
                            dst_f = layer_dir.joinpath(*parts_nm)
                            dst_f.parent.mkdir(parents=True, exist_ok=True)
                            dst_f.write_bytes(zf.read(zi.filename, pwd=pwd_b))
                        used_pw = p_c
                        ok_ext = True
                        break
                    except (RuntimeError, zipfile.BadZipFile, zlib.error):
                        continue
            if not ok_ext:
                trace.append({"layer": layer, "zip": cur_zip.name, "error": "extract_failed"})
                break
            ext_files = sorted(p for p in layer_dir.rglob("*") if p.is_file() and p.name != "_patched.zip")
            inner_zips = sorted(p for p in ext_files if p.suffix.lower() == ".zip")
            extra_txts = sorted(p for p in ext_files if p.suffix.lower() == ".txt")
            trace.append({"layer": layer, "zip": cur_zip.name, "password": used_pw, "extracted": [p.relative_to(layer_dir).as_posix() for p in ext_files]})
            final_files = ext_files
            if not inner_zips:
                break
            cur_zip = inner_zips[0]

        found_flags: set[str] = set()
        for ff in final_files:
            if ff.is_file() and ff.stat().st_size <= 2 * 1024 * 1024:
                found_flags.update(_extract_flags(ff.read_bytes()))
        nested_res = {
            "layers_unpacked": len(trace),
            "trace": trace[-20:],
            "final_files": [str(p) for p in final_files[:20]],
            "flags": sorted(found_flags),
        }

    if args.crc_brute:
        cs = _crc_charset(args.charset)
        max_len = max(1, min(6, int(args.max_len)))
        for ent in info["entries"]:
            sz = ent["file_size"]
            if 1 <= sz <= max_len:
                matches = _solve_crc32_entry(ent["crc32_int"], sz, cs)
                crc_results.append({
                    "filename": ent["filename"],
                    "size": sz,
                    "crc32": ent["crc32"],
                    "matches": matches,
                })
        # Assemble in entry order & natural numeric filename order
        assembled_entry = "".join(r["matches"][0] for r in crc_results if r["matches"])

        def _nat_key(rec: dict):
            m = re.findall(r"\d+", rec["filename"])
            return (int(m[-1]) if m else 10**9, rec["filename"])

        assembled_nat = "".join(r["matches"][0] for r in sorted(crc_results, key=_nat_key) if r["matches"])
    else:
        assembled_entry = ""
        assembled_nat = ""

    crack_result: dict = {"attempted": False}
    if args.crack:
        crack_result["attempted"] = True
        try:
            import pyzipper

            enc_entries = [e for e in info["entries"] if e["encrypted"]]
            if not enc_entries:
                crack_result["note"] = "no encrypted entries"
            else:
                target = min(enc_entries, key=lambda x: x["compress_size"])["filename"]
                pw_iter = []
                if args.numeric:
                    nd = max(1, min(7, int(args.numeric)))
                    pw_iter = (f"{i:0{nd}d}" for i in range(10**nd))
                else:
                    wpaths: list[Path] = []
                    if args.wordlist:
                        wpaths.append(Path(args.wordlist))
                    else:
                        if ARTEX_TOP100.is_file():
                            wpaths.append(ARTEX_TOP100)
                        d6k = YL_DICTS_DIR / "6000常用密码字典.txt"
                        if d6k.is_file():
                            wpaths.append(d6k)
                    seen_pw: list[str] = []
                    for wp in wpaths:
                        if wp.is_file():
                            for ln in wp.read_text(encoding="utf-8", errors="ignore").splitlines():
                                s = ln.strip()
                                if s:
                                    seen_pw.append(s)
                    pw_iter = iter(seen_pw)

                found_pw = None
                tested = 0
                cands_list: list[str] | None = None
                if args.numeric:
                    nd_val = max(1, min(7, int(args.numeric)))
                    if 10**nd_val <= 200_000:
                        cands_list = [f"{i:0{nd_val}d}" for i in range(10**nd_val)]
                else:
                    # pw_iter already comes from seen_pw list
                    if len(seen_pw) <= 200_000:
                        cands_list = seen_pw

                zip_sz = fp.stat().st_size
                if cands_list is not None and len(cands_list) >= 256 and zip_sz <= 32 * 1024 * 1024:
                    zip_bytes = fp.read_bytes()
                    stop_ev = threading.Event()
                    n_workers = _dyn_workers("cpu", 8, 2)
                    chunk_sz = max(32, (len(cands_list) + n_workers - 1) // n_workers)
                    chunks = [cands_list[i:i + chunk_sz] for i in range(0, len(cands_list), chunk_sz)]

                    def _crack_chunk(batch: list[str]) -> tuple[str | None, int]:
                        cnt = 0
                        with pyzipper.AESZipFile(io.BytesIO(zip_bytes)) as zf_loc:
                            for pw in batch:
                                if stop_ev.is_set():
                                    break
                                cnt += 1
                                try:
                                    zf_loc.read(target, pwd=pw.encode("utf-8"))
                                    stop_ev.set()
                                    return pw, cnt
                                except (RuntimeError, zipfile.BadZipFile, zlib.error):
                                    continue
                        return None, cnt

                    with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as pool:
                        for pw_hit, cnt_b in pool.map(_crack_chunk, chunks):
                            tested += cnt_b
                            if pw_hit is not None and found_pw is None:
                                found_pw = pw_hit
                else:
                    it_use = iter(cands_list) if cands_list is not None else pw_iter
                    with pyzipper.AESZipFile(fp) as zf:
                        for pw in it_use:
                            tested += 1
                            try:
                                zf.read(target, pwd=pw.encode("utf-8"))
                                found_pw = pw
                                break
                            except (RuntimeError, zipfile.BadZipFile, zlib.error):
                                continue
                crack_result.update({"target_entry": target, "tested": tested, "found": found_pw is not None, "password": found_pw})
        except Exception as exc:
            crack_result["error"] = str(exc)

    # Hashcat / John guidance for encrypted ZIP (incl. bit-3 data descriptor & prefix stripping)
    enc_all = [e for e in info["entries"] if e.get("encrypted")]
    hashcat_info: dict | None = None
    if enc_all or getattr(args, "hashcat", False):
        has_aes = any(bool(e.get("aes_encrypted")) or e.get("compress_type") == 99 for e in enc_all)
        has_dd = any(
            bool((int(str(e.get("lfh_flag", "0")), 0) | int(str(e.get("cd_flag", "0")), 0)) & 0x0008)
            for e in enc_all
        )
        methods = {e.get("compress_type") for e in enc_all}
        if has_aes:
            hc_mode = 13600
        elif has_dd or len(methods) > 1:
            hc_mode = 17225
        elif len(enc_all) == 1 and methods == {0}:
            hc_mode = 17210
        elif len(enc_all) == 1:
            hc_mode = 17200
        else:
            hc_mode = 17220
        hashcat_info = {
            "encrypted_entries": len(enc_all),
            "has_winzip_aes": has_aes,
            "has_data_descriptor_bit3": has_dd,
            "recommended_hashcat_mode": hc_mode if enc_all else None,
            "strip_prefix_cmd": "sed -E 's/^[^$]*(\\$pkzip2?\\$.*\\$\\/pkzip2?\\$|\\$zip2\\$.*\\$\\/zip2\\$).*/\\1/' raw.hash > clean.hash",
        }
        if getattr(args, "hashcat", False) and enc_all:
            abs_s = str(fp.resolve())
            if re.match(r"^[A-Za-z]:\\", abs_s):
                mnt_p = f"/mnt/{abs_s[0].lower()}/" + abs_s[3:].replace("\\", "/")
            else:
                mnt_p = abs_s.replace("\\", "/")
            try:
                r_z2j = subprocess.run(
                    ["wsl", "-d", "Kali-Linux", "--", "zip2john", mnt_p],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
                )
                raw_lines = [ln.strip() for ln in (r_z2j.stdout or "").splitlines() if ("$pkzip$" in ln or "$pkzip2$" in ln or "$zip2$" in ln)]
                if raw_lines:
                    clean_hashes = []
                    for ln in raw_lines:
                        m_h = re.search(r"(\$pkzip2?\$.*?\$/pkzip2?\$|\$zip2\$.*?\$/zip2\$)", ln)
                        if not m_h:
                            m_h = re.search(r"(\$pkzip2?\$.*|\$zip2\$.*)", ln)
                        clean_hashes.append(m_h.group(1) if m_h else ln)
                    hashcat_info["john_raw_prefix_stripped"] = True
                    hashcat_info["hashcat_hash"] = clean_hashes[0]
                    hashcat_info["hashcat_hashes"] = clean_hashes[:5]
                    hashcat_info["hashcat_cmd"] = f"hashcat -m {hc_mode} clean.hash rockyou.txt"
                else:
                    hashcat_info["zip2john_rc"] = r_z2j.returncode
                    hashcat_info["zip2john_note"] = (r_z2j.stderr or r_z2j.stdout)[:240]
            except Exception as exc:
                hashcat_info["zip2john_error"] = str(exc)

    # Strip helper crc32_int for cleaner JSON
    clean_entries = [{k: v for k, v in e.items() if k != "crc32_int"} for e in info["entries"]]
    print(json.dumps({
        "ok": True,
        "file": str(fp),
        "entry_count": len(clean_entries),
        "zip_comment": info["zip_comment"],
        "trailing_after_eocd": info["trailing_after_eocd"],
        "gaps": info["gaps"],
        "entries": clean_entries[:80],
        "crc_brute": {
            "count": len(crc_results),
            "results": crc_results,
            "assembled_entry_order": assembled_entry,
            "assembled_numeric_order": assembled_nat,
        } if args.crc_brute else None,
        "crack": crack_result if args.crack else None,
        "hashcat": hashcat_info,
        "nested": nested_res,
    }, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# 3. imgdeep
# --------------------------------------------------------------------------- #

def _parse_qr_matrix(text: str) -> list[list[int]]:
    text = text.strip()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) == 1 and re.fullmatch(r"[01]+", lines[0]):
        n = int(math.isqrt(len(lines[0])))
        if n * n == len(lines[0]) and n >= 11:
            return [[int(ch) for ch in lines[0][r * n : (r + 1) * n]] for r in range(n)]
    grid: list[list[int]] = []
    for ln in lines:
        row: list[int] = []
        # Strip space separators if line looks like "0 1 0 1"
        toks = ln.split() if (" " in ln and all(t in ("0", "1", "#", ".") for t in ln.split())) else list(ln)
        for ch in toks:
            if ch in ("1", "#", "█", "■", "X", "x", "●"):
                row.append(1)
            elif ch in ("0", ".", " ", "□", "○", "　", "_"):
                row.append(0)
        if row:
            grid.append(row)
    return grid


def _jpeg_segments(raw: bytes) -> dict:
    segs: list[dict] = []
    comments: list[str] = []
    nonstd_dqt = False
    pos = 2
    n = len(raw)
    eoi_end = -1
    while pos + 2 <= n:
        if raw[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = raw[pos]
        pos += 1
        if marker == 0xD9:
            eoi_end = pos
            segs.append({"marker": "EOI", "offset": pos - 2})
            break
        if marker in (0x00, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if pos + 2 > n:
            break
        slen = struct.unpack_from(">H", raw, pos)[0]
        sdata = raw[pos + 2 : pos + slen]
        mname = f"FF{marker:02X}"
        if marker == 0xFE:
            mname = "COM"
            comments.append(sdata.decode("utf-8", errors="replace"))
        elif 0xE0 <= marker <= 0xEF:
            mname = f"APP{marker - 0xE0}"
        elif marker == 0xDB:
            mname = "DQT"
            if len(sdata) not in (65, 130):
                nonstd_dqt = True
        elif marker == 0xC4:
            mname = "DHT"
        elif marker == 0xC0:
            mname = "SOF0"
        elif marker == 0xC2:
            mname = "SOF2"
        elif marker == 0xDA:
            mname = "SOS"
            segs.append({"marker": mname, "offset": pos - 2, "length": slen})
            eoi_idx = raw.rfind(b"\xff\xd9")
            if eoi_idx != -1:
                eoi_end = eoi_idx + 2
                segs.append({"marker": "EOI", "offset": eoi_idx})
            break
        segs.append({"marker": mname, "offset": pos - 2, "length": slen, "preview": _safe_preview(sdata, 80) if mname.startswith("APP") or mname == "COM" else ""})
        pos += slen
    trailing = raw[eoi_end:] if (0 <= eoi_end < n) else b""
    return {
        "segment_count": len(segs),
        "segments": segs[:40],
        "comments": comments,
        "nonstd_dqt_possible_f5_outguess": nonstd_dqt,
        "trailing_after_eoi": {
            "bytes": len(trailing),
            "magic": _sniff_magic(trailing),
            "flags": _extract_flags(trailing),
            "preview": _safe_preview(trailing, 160),
        } if trailing else {"bytes": 0},
    }


def _bmp_inspect(raw: bytes) -> dict:
    bf_size, _, _, bf_off = struct.unpack_from("<IHHI", raw, 2)
    bi_size, bi_w, bi_h, bi_planes, bi_bpp, bi_comp, bi_img_sz = struct.unpack_from("<IiiHHII", raw, 14)
    header_end = 14 + bi_size
    expected_off = header_end + ((1 << bi_bpp) * 4 if 0 < bi_bpp <= 8 else 0)
    info: dict = {
        "bf_size": bf_size,
        "bf_off_bits": bf_off,
        "bi_size": bi_size,
        "width": bi_w,
        "height": bi_h,
        "planes": bi_planes,
        "bpp": bi_bpp,
        "compression": bi_comp,
        "expected_off_bits": expected_off,
    }
    if bf_off > expected_off and bf_off <= len(raw):
        gap = raw[expected_off:bf_off]
        info["gap_bytes"] = len(gap)
        info["gap_flags"] = _extract_flags(gap)
        info["gap_preview"] = _safe_preview(gap, 160)
    else:
        info["gap_bytes"] = 0
    row_bytes = ((abs(bi_w) * bi_bpp + 31) // 32) * 4 if bi_bpp > 0 else 0
    pixel_end = bf_off + (bi_img_sz or abs(bi_h) * row_bytes)
    if 0 < pixel_end < len(raw):
        trail = raw[pixel_end:]
        info["trailing_bytes"] = len(trail)
        info["trailing_magic"] = _sniff_magic(trail)
        info["trailing_flags"] = _extract_flags(trail)
        info["trailing_preview"] = _safe_preview(trail, 160)
    else:
        info["trailing_bytes"] = 0
    return info


def cmd_imgdeep(args) -> int:
    import numpy as np
    from PIL import Image

    out_dir = Path(args.out_dir) if args.out_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    result: dict = {"ok": True}

    if args.qr_matrix:
        qp = Path(args.qr_matrix)
        qtxt = qp.read_text(encoding="utf-8", errors="replace") if qp.is_file() else args.qr_matrix
        grid = _parse_qr_matrix(qtxt)
        if not grid:
            print(json.dumps({"ok": False, "error": "could not parse QR binary matrix"}, ensure_ascii=False))
            return 1
        h = len(grid)
        w = max(len(r) for r in grid)
        border = 4
        scale = 8
        arr = np.full(((h + 2 * border) * scale, (w + 2 * border) * scale), 255, dtype=np.uint8)
        for ry, row in enumerate(grid):
            for rx, val in enumerate(row):
                if val:
                    arr[(ry + border) * scale : (ry + border + 1) * scale, (rx + border) * scale : (rx + border + 1) * scale] = 0
        qim = Image.fromarray(arr, mode="L")
        qpath = (out_dir or Path(tempfile.gettempdir())) / "qr_rebuilt.png"
        qim.save(qpath)
        decoded = _decode_qr_pil(qim)
        if not decoded:
            # Also try inverted polarity
            qim_inv = Image.fromarray(255 - arr, mode="L")
            decoded = _decode_qr_pil(qim_inv)
        result["qr_matrix"] = {"shape": [h, w], "saved_to": str(qpath), "qr_codes": decoded}
        if not args.file and not args.rgb_pixels and not args.qr_dir:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    if args.rgb_pixels:
        rp_in = Path(args.rgb_pixels)
        if not rp_in.is_file():
            print(json.dumps({"ok": False, "error": f"rgb-pixels file not found: {rp_in}"}, ensure_ascii=False))
            return 1
        ptxt = rp_in.read_text(encoding="utf-8", errors="replace")
        raw_tuples = re.findall(r"\(?\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)?", ptxt)
        px = [(min(255, int(a)), min(255, int(b)), min(255, int(c))) for a, b, c in raw_tuples]
        if not px:
            print(json.dumps({"ok": False, "error": "no RGB tuples found in file"}, ensure_ascii=False))
            return 1
        if args.dims:
            parts = [int(x.strip()) for x in str(args.dims).lower().split(",")]
            if len(parts) != 2 or parts[0] <= 0 or parts[1] <= 0:
                print(json.dumps({"ok": False, "error": "--dims must be W,H"}, ensure_ascii=False))
                return 2
            w_p, h_p = parts[0], parts[1]
        else:
            side = math.isqrt(len(px))
            if side * side == len(px):
                w_p, h_p = side, side
            else:
                w_p, h_p = side, side
                for d in range(side, 0, -1):
                    if len(px) % d == 0:
                        h_p, w_p = d, len(px) // d
                        break
        need = w_p * h_p
        px_use = (px + [(255, 255, 255)] * max(0, need - len(px)))[:need]
        rim = Image.new("RGB", (w_p, h_p))
        rim.putdata(px_use)
        rpath = (out_dir or Path(tempfile.gettempdir())) / "rgb_rebuilt.png"
        rim.save(rpath)
        from PIL import ImageOps

        decoded = _decode_qr_pil(rim)
        if not decoded:
            decoded = _decode_qr_pil(ImageOps.expand(rim, border=24, fill="white"))
        if not decoded:
            decoded = _decode_qr_pil(ImageOps.invert(ImageOps.expand(rim, border=24, fill="black")))
        result["rgb_pixels"] = {"pixel_count": len(px), "size": [w_p, h_p], "saved_to": str(rpath), "qr_codes": decoded}
        if not args.file and not args.qr_dir:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    if args.qr_dir:
        from PIL import ImageOps

        qd = Path(args.qr_dir)
        if not qd.is_dir():
            print(json.dumps({"ok": False, "error": f"qr-dir not found: {qd}"}, ensure_ascii=False))
            return 1
        exts = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp"}

        def _nat_key(p: Path):
            nums = re.findall(r"\d+", p.name)
            return ([int(x) for x in nums], p.name)

        imgs = sorted((p for p in qd.iterdir() if p.is_file() and p.suffix.lower() in exts), key=_nat_key)
        items: list[dict] = []
        n_dec = 0
        for ip in imgs:
            qim_s = Image.open(ip).convert("RGB")
            padded = ImageOps.expand(qim_s, border=50, fill="white")
            codes = _decode_qr_pil(padded)
            if not codes:
                codes = _decode_qr_pil(ImageOps.invert(padded))
            if not codes:
                codes = _decode_qr_pil(qim_s)
            head_hx = ""
            tail_hx = ""
            if codes:
                n_dec += 1
                first_d = codes[0]["data"]
                s_cmp = re.sub(r"\s+", "", first_d)
                if len(s_cmp) >= 8 and re.fullmatch(r"[0-9a-fA-F]+", s_cmp):
                    head_hx, tail_hx = s_cmp[:8].upper(), s_cmp[-8:].upper()
                else:
                    b_d = first_d.encode("utf-8", errors="replace")
                    head_hx, tail_hx = b_d[:4].hex().upper(), b_d[-4:].hex().upper()
            items.append({
                "filename": ip.name,
                "qr_codes": codes,
                "head_hex": head_hx,
                "tail_hex": tail_hx,
            })
        result["qr_dir"] = {"dir": str(qd), "images_scanned": len(imgs), "decoded_count": n_dec, "items": items}
        if not args.file and not args.tupper and not args.xy_coords:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    if args.xy_coords:
        xp = Path(args.xy_coords)
        if not xp.is_file():
            print(json.dumps({"ok": False, "error": f"xy-coords file not found: {xp}"}, ensure_ascii=False))
            return 1
        xtxt = xp.read_text(encoding="utf-8", errors="replace")
        pairs_raw = re.findall(r"(-?\d+(?:\.\d+)?)\s*[,;\s]\s*(-?\d+(?:\.\d+)?)", xtxt)
        coords = [(float(a), float(b)) for a, b in pairs_raw]
        if not coords:
            print(json.dumps({"ok": False, "error": "no (x,y) pairs found"}, ensure_ascii=False))
            return 1
        xs = [c[0] for c in coords]
        ys = [c[1] for c in coords]
        min_x, max_x, min_y, max_y = min(xs), max(xs), min(ys), max(ys)
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        base_d = out_dir or Path(tempfile.gettempdir())
        fig, axes = plt.subplots(1, 2, figsize=(10, 5), dpi=120)
        axes[0].scatter(xs, ys, s=4)
        axes[0].set_title("Normal Y")
        axes[0].set_aspect("equal", adjustable="datalim")
        axes[1].scatter(xs, ys, s=4)
        axes[1].invert_yaxis()
        axes[1].set_title("Inverted Y")
        axes[1].set_aspect("equal", adjustable="datalim")
        xy_plot = base_d / "xy_plot.png"
        fig.tight_layout()
        fig.savefig(xy_plot)
        plt.close(fig)

        bm_saved = ""
        qr_hits: list[dict] = []
        is_int = all(x.is_integer() and y.is_integer() for x, y in coords)
        span_w = int(max_x - min_x) + 1
        span_h = int(max_y - min_y) + 1
        if is_int and 1 <= span_w <= 512 and 1 <= span_h <= 512:
            from PIL import ImageOps

            pad = 8
            arr_bm = np.full((span_h + 2 * pad, span_w + 2 * pad), 255, dtype=np.uint8)
            for cx, cy in coords:
                arr_bm[int(cy - min_y) + pad, int(cx - min_x) + pad] = 0
            bim = Image.fromarray(arr_bm, mode="L")
            if max(span_w, span_h) < 128:
                scale_bm = max(2, 256 // max(span_w, span_h))
                bim = bim.resize((bim.width * scale_bm, bim.height * scale_bm), Image.NEAREST)
            bm_p = base_d / "xy_bitmap.png"
            bim.save(bm_p)
            bm_saved = str(bm_p)
            qr_hits = _decode_qr_pil(bim)
            if not qr_hits:
                qr_hits = _decode_qr_pil(ImageOps.invert(bim))
        result["xy_coords"] = {
            "count": len(coords),
            "bounds": [min_x, min_y, max_x, max_y],
            "plot_saved": str(xy_plot),
            "bitmap_saved": bm_saved,
            "qr_codes": qr_hits,
        }
        if not args.file and not args.tupper:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    if args.tupper:
        tp_s = str(args.tupper).strip()
        tp_p = Path(tp_s)
        if tp_p.is_file():
            tp_s = tp_p.read_text(encoding="utf-8", errors="ignore").strip()
        try:
            sys.set_int_max_str_digits(0)
        except AttributeError:
            pass
        k_val = int(re.sub(r"\s+", "", tp_s), 0)
        n_k = k_val // 17
        arr_t = np.full((17, 106), 255, dtype=np.uint8)
        set_px = 0
        for x in range(106):
            for y in range(17):
                if (n_k >> (17 * x + y)) & 1:
                    arr_t[16 - y, x] = 0
                    set_px += 1
        arr_t = arr_t[:, ::-1]
        tim = Image.fromarray(arr_t, mode="L").resize((106 * 4, 17 * 4), Image.NEAREST)
        t_out = (out_dir or Path(tempfile.gettempdir())) / "tupper.png"
        tim.save(t_out)
        result["tupper"] = {"k_digits": len(str(abs(k_val))), "set_pixels": set_px, "saved_to": str(t_out)}
        if not args.file:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    if not args.file:
        print(json.dumps({"ok": False, "error": "provide image file, --qr-matrix, --rgb-pixels, --qr-dir, --xy-coords, or --tupper"}, ensure_ascii=False))
        return 2
    fp = Path(args.file)
    if not fp.is_file():
        print(json.dumps({"ok": False, "error": f"file not found: {fp}"}, ensure_ascii=False))
        return 1
    result["file"] = str(fp)
    raw = fp.read_bytes()

    if args.jpeg or raw[:3] == b"\xff\xd8\xff":
        result["jpeg"] = _jpeg_segments(raw)
        if args.fix_jpg_height and raw[:2] == b"\xff\xd8":
            jbuf = bytearray(raw)
            jp = 2
            patched_j = None
            while jp + 4 <= len(jbuf):
                if jbuf[jp] != 0xFF:
                    jp += 1
                    continue
                while jp < len(jbuf) and jbuf[jp] == 0xFF:
                    jp += 1
                if jp >= len(jbuf):
                    break
                mk = jbuf[jp]
                jp += 1
                if mk in (0xD9, 0xDA):
                    break
                if mk in (0x00, 0x01) or (0xD0 <= mk <= 0xD7):
                    continue
                if jp + 2 > len(jbuf):
                    break
                slen = struct.unpack_from(">H", jbuf, jp)[0]
                if mk in (0xC0, 0xC1, 0xC2) and jp + 7 <= len(jbuf):
                    orig_h, orig_w = struct.unpack_from(">HH", jbuf, jp + 3)
                    new_h = int(args.fix_jpg_height)
                    struct.pack_into(">H", jbuf, jp + 3, new_h)
                    out_j = Path(args.out) if args.out else ((out_dir or Path(tempfile.gettempdir())) / f"{fp.stem}_h{new_h}.jpg")
                    out_j.parent.mkdir(parents=True, exist_ok=True)
                    out_j.write_bytes(bytes(jbuf))
                    patched_j = {
                        "marker": "SOF0" if mk == 0xC0 else ("SOF1" if mk == 0xC1 else "SOF2"),
                        "orig_height": orig_h,
                        "orig_width": orig_w,
                        "new_height": new_h,
                        "saved_to": str(out_j),
                    }
                    break
                jp += slen
            if patched_j:
                result["jpeg_height_fix"] = patched_j
    if raw[:2] == b"BM" and len(raw) >= 54:
        result["bmp"] = _bmp_inspect(raw)

    im = Image.open(fp)
    result["image"] = {"format": im.format, "mode": im.mode, "size": list(im.size)}

    if args.arnold:
        sq = im.convert("RGB")
        if sq.width != sq.height:
            result["arnold"] = {"error": f"image must be square, got {sq.size}"}
        else:
            N_a = sq.width
            base_arr = np.asarray(sq, dtype=np.uint8)
            yy, xx = np.meshgrid(np.arange(N_a), np.arange(N_a), indexing="ij")

            def _arnold_inv_step(arr_in: np.ndarray, a_p: int, b_p: int) -> np.ndarray:
                x_src = (xx + b_p * yy) % N_a
                y_src = (a_p * xx + (a_p * b_p + 1) * yy) % N_a
                return arr_in[y_src, x_src]

            def _tv(arr_in: np.ndarray) -> float:
                g = arr_in.mean(axis=2)
                return float(np.abs(np.diff(g, axis=0)).mean() + np.abs(np.diff(g, axis=1)).mean())

            d_out = out_dir or Path(tempfile.gettempdir())
            if str(args.arnold).strip().lower() == "auto":
                orig_tv = _tv(base_arr)
                best_tv = orig_tv
                best_it = 0
                best_a, best_b = 1, 1
                best_arr = base_arr
                cur_arr = base_arr
                for it in range(1, 61):
                    cur_arr = _arnold_inv_step(cur_arr, 1, 1)
                    if np.array_equal(cur_arr, base_arr):
                        break
                    tv = _tv(cur_arr)
                    if tv < best_tv:
                        best_tv = tv
                        best_it = it
                        best_a, best_b = 1, 1
                        best_arr = cur_arr
                if best_tv >= orig_tv * 0.35:
                    for cand_a, cand_b in ((1, 2), (2, 1), (2, 2), (3, 3), (1, 3), (3, 1)):
                        cur_arr = base_arr
                        for it in range(1, 26):
                            cur_arr = _arnold_inv_step(cur_arr, cand_a, cand_b)
                            if np.array_equal(cur_arr, base_arr):
                                break
                            tv = _tv(cur_arr)
                            if tv < best_tv:
                                best_tv = tv
                                best_it = it
                                best_a, best_b = cand_a, cand_b
                                best_arr = cur_arr
                out_a = d_out / "arnold_best.png"
                aim = Image.fromarray(best_arr, mode="RGB")
                aim.save(out_a)
                result["arnold"] = {
                    "mode": "auto", "best_a": best_a, "best_b": best_b, "best_iter": best_it,
                    "orig_tv": round(orig_tv, 3), "min_tv": round(best_tv, 3),
                    "saved_to": str(out_a), "qr_codes": _decode_qr_pil(aim),
                }
            else:
                parts_a = [int(x.strip()) for x in str(args.arnold).split(",")]
                if len(parts_a) != 3:
                    result["arnold"] = {"error": "--arnold must be 'auto' or 'a,b,iters'"}
                else:
                    ap_v, bp_v, iters_v = parts_a
                    cur_arr = base_arr
                    for _ in range(max(0, iters_v)):
                        cur_arr = _arnold_inv_step(cur_arr, ap_v, bp_v)
                    out_a = d_out / "arnold_inv.png"
                    aim = Image.fromarray(cur_arr, mode="RGB")
                    aim.save(out_a)
                    result["arnold"] = {
                        "mode": "explicit", "a": ap_v, "b": bp_v, "iters": iters_v,
                        "saved_to": str(out_a), "qr_codes": _decode_qr_pil(aim),
                    }

    if getattr(args, "gilbert", False):
        sq_g = im.convert("RGB")
        gw, gh = sq_g.size
        base_g = np.asarray(sq_g, dtype=np.uint8)

        def _gilbert2d(width: int, height: int) -> list[tuple[int, int]]:
            coords: list[tuple[int, int]] = []
            # Explicit stack for generalized Hilbert (Gilbert) curve (no recursion limit risk)
            def _sgn(v: int) -> int:
                return -1 if v < 0 else (1 if v > 0 else 0)
            stack: list[tuple[int, int, int, int, int, int]] = []
            if width >= height:
                stack.append((0, 0, width, 0, 0, height))
            else:
                stack.append((0, 0, 0, height, width, 0))
            while stack:
                x, y, ax, ay, bx, by = stack.pop()
                w = abs(ax + ay)
                h = abs(bx + by)
                dax, day = _sgn(ax), _sgn(ay)
                dbx, dby = _sgn(bx), _sgn(by)
                if h == 1:
                    for i in range(w):
                        coords.append((x + dax * i, y + day * i))
                    continue
                if w == 1:
                    for i in range(h):
                        coords.append((x + dbx * i, y + dby * i))
                    continue
                ax2, ay2 = ax // 2, ay // 2
                bx2, by2 = bx // 2, by // 2
                w2 = abs(ax2 + ay2)
                h2 = abs(bx2 + by2)
                if 2 * w > 3 * h:
                    if (w2 % 2) and (w > 2):
                        ax2 += dax
                        ay2 += day
                    stack.append((x + ax2, y + ay2, ax - ax2, ay - ay2, bx, by))
                    stack.append((x, y, ax2, ay2, bx, by))
                else:
                    if (h2 % 2) and (h > 2):
                        bx2 += dbx
                        by2 += dby
                    stack.append((x + (ax - dax) + (bx2 - dbx), y + (ay - day) + (by2 - dby), -bx2, -by2, -(ax - ax2), -(ay - ay2)))
                    stack.append((x + bx2, y + by2, ax, ay, bx - bx2, by - by2))
                    stack.append((x, y, bx2, by2, ax2, ay2))
            return coords

        def _tv_g(arr_in: np.ndarray) -> float:
            g = arr_in.mean(axis=2)
            return float(np.abs(np.diff(g, axis=0)).mean() + np.abs(np.diff(g, axis=1)).mean())

        coords = _gilbert2d(gw, gh)
        n_pix = len(coords)
        flat_src = np.empty((n_pix, 3), dtype=np.uint8)
        xs_c = np.array([c[0] for c in coords], dtype=np.int32)
        ys_c = np.array([c[1] for c in coords], dtype=np.int32)
        flat_src[:] = base_g[ys_c, xs_c]
        # Candidate 1: inverse of row-major -> gilbert
        inv_arr = flat_src.reshape(gh, gw, 3)
        # Candidate 2: forward gilbert -> row-major
        fwd_arr = np.empty_like(base_g)
        fwd_arr[ys_c, xs_c] = base_g.reshape(n_pix, 3)
        orig_tv = _tv_g(base_g)
        inv_tv = _tv_g(inv_arr)
        fwd_tv = _tv_g(fwd_arr)
        best_mode, best_arr, best_tv = ("inv", inv_arr, inv_tv) if inv_tv <= fwd_tv else ("fwd", fwd_arr, fwd_tv)
        d_out = out_dir or Path(tempfile.gettempdir())
        best_p = d_out / "gilbert_best.png"
        bim = Image.fromarray(best_arr, mode="RGB")
        bim.save(best_p)
        q_hits = _decode_qr_pil(bim)
        if not q_hits:
            from PIL import ImageOps
            q_hits = _decode_qr_pil(ImageOps.invert(bim))
        result["gilbert"] = {
            "size": [gw, gh],
            "best_mode": best_mode,
            "orig_tv": round(orig_tv, 3),
            "inv_tv": round(inv_tv, 3),
            "fwd_tv": round(fwd_tv, 3),
            "min_tv": round(best_tv, 3),
            "saved_to": str(best_p),
            "qr_codes": q_hits,
        }

    if args.xor_with:
        xp2 = Path(args.xor_with)
        if not xp2.is_file():
            result["xor_with"] = {"error": f"second image not found: {xp2}"}
        else:
            a1 = np.asarray(im.convert("RGB"), dtype=np.uint8)
            im2 = Image.open(xp2).convert("RGB")
            if im2.size != im.size:
                im2 = im2.resize(im.size)
            a2 = np.asarray(im2, dtype=np.uint8)
            x_arr = a1 ^ a2
            d_arr = np.abs(a1.astype(np.int16) - a2.astype(np.int16)).astype(np.uint8)
            base_d = out_dir or Path(tempfile.gettempdir())
            xp_out = base_d / "dual_xor.png"
            dp_out = base_d / "dual_diff.png"
            xim = Image.fromarray(x_arr, mode="RGB")
            dim = Image.fromarray(d_arr, mode="RGB")
            xim.save(xp_out)
            dim.save(dp_out)
            q_hits = _decode_qr_pil(xim)
            if not q_hits:
                from PIL import ImageOps
                q_hits = _decode_qr_pil(ImageOps.invert(xim))
            if not q_hits:
                q_hits = _decode_qr_pil(dim)
            result["xor_with"] = {
                "xor_saved": str(xp_out),
                "diff_saved": str(dp_out),
                "xor_nonzero_ratio": round(float(np.count_nonzero(x_arr)) / max(1, x_arr.size), 4),
                "qr_codes": q_hits,
            }

    if args.planes:
        rgba = im.convert("RGBA" if "A" in im.getbands() else "RGB")
        arr = np.asarray(rgba, dtype=np.uint8)
        bands = list(rgba.getbands())
        saved_planes: list[str] = []
        xor_composites: list[str] = []
        lsb_hits: list[dict] = []
        seen_hits: set[tuple[str, str]] = set()
        for ci, bname in enumerate(bands):
            ch = arr[:, :, ci]
            if out_dir:
                for bit in range(8):
                    bp = ((ch >> bit) & 1) * 255
                    pp = out_dir / f"plane_{bname}_{bit}.png"
                    Image.fromarray(bp.astype(np.uint8), mode="L").save(pp)
                    saved_planes.append(str(pp))
            for orient, bits in (
                (f"{bname}_rowmajor", (ch.ravel() & 1)),
                (f"{bname}_colmajor", (ch.T.ravel() & 1)),
                (f"{bname}_bottomup", (ch[::-1, :].ravel() & 1)),
            ):
                nb = (len(bits) // 8) * 8
                if nb < 8:
                    continue
                for bo in ("big", "little"):
                    packed = np.packbits(bits[:nb], bitorder=bo).tobytes()
                    flags = _extract_flags(packed)
                    magic = _sniff_magic(packed)
                    if flags or magic:
                        sig_k = (f"{orient}_{bo}", ",".join(flags) or ",".join(magic))
                        if sig_k not in seen_hits and len(lsb_hits) < 20:
                            seen_hits.add(sig_k)
                            lsb_hits.append({
                                "orient": f"{orient}_{bo}",
                                "flags": flags,
                                "magic": magic,
                                "preview": _safe_preview(packed, 100),
                            })
        # Interleaved RGB/RGBA LSB scan (big & little)
        inter_bits = arr.ravel() & 1
        nb_i = (len(inter_bits) // 8) * 8
        if nb_i >= 8:
            iname = "".join(bands)
            for bo in ("big", "little"):
                packed = np.packbits(inter_bits[:nb_i], bitorder=bo).tobytes()
                flags = _extract_flags(packed)
                magic = _sniff_magic(packed)
                if flags or magic:
                    if len(lsb_hits) < 20:
                        lsb_hits.append({
                            "orient": f"{iname}_interleaved_{bo}",
                            "flags": flags,
                            "magic": magic,
                            "preview": _safe_preview(packed, 100),
                        })
        # StegSolve-style channel XOR composites
        if out_dir and len(bands) >= 3:
            for lbl, c1, c2 in (("xor_RG.png", 0, 1), ("xor_RB.png", 0, 2), ("xor_GB.png", 1, 2)):
                xp = out_dir / lbl
                Image.fromarray((arr[:, :, c1] ^ arr[:, :, c2]).astype(np.uint8), mode="L").save(xp)
                xor_composites.append(str(xp))
        result["planes"] = {"saved_count": len(saved_planes), "xor_composites": xor_composites, "lsb_hits": lsb_hits}

    if args.fft:
        rgb = np.asarray(im.convert("RGB"), dtype=np.float32)
        gray = np.asarray(im.convert("L"), dtype=np.float32)
        f = np.fft.fftshift(np.fft.fft2(gray))
        mag = np.log1p(np.abs(f))
        mag = (mag - mag.min()) / (mag.max() - mag.min() + 1e-9) * 255.0
        fft_saved: list[str] = []
        if out_dir:
            gp = out_dir / "fft_spectrum.png"
            Image.fromarray(mag.astype(np.uint8), mode="L").save(gp)
            fft_saved.append(str(gp))
            if im.mode in ("RGB", "RGBA"):
                ch_mags = []
                for ci in range(3):
                    fc = np.fft.fftshift(np.fft.fft2(rgb[:, :, ci]))
                    mc = np.log1p(np.abs(fc))
                    mc = (mc - mc.min()) / (mc.max() - mc.min() + 1e-9) * 255.0
                    ch_mags.append(mc.astype(np.uint8))
                cp = out_dir / "fft_spectrum_rgb.png"
                Image.fromarray(np.stack(ch_mags, axis=-1), mode="RGB").save(cp)
                fft_saved.append(str(cp))
        result["fft"] = {"shape": list(mag.shape), "std": round(float(mag.std()), 3), "saved": fft_saved}

    if args.bwm:
        bwm_out: dict = {}
        if args.orig:
            orig_p = Path(args.orig)
            if orig_p.is_file():
                g_wm = np.asarray(im.convert("L"), dtype=np.float32)
                g_or = np.asarray(Image.open(orig_p).convert("L").resize(im.size), dtype=np.float32)
                diff = np.abs(np.fft.fftshift(np.fft.fft2(g_wm)) - np.fft.fftshift(np.fft.fft2(g_or)))
                diff_n = (diff - diff.min()) / (diff.max() - diff.min() + 1e-9) * 255.0
                bwm_out["fft_diff_max"] = round(float(diff.max()), 3)
                if out_dir:
                    dp = out_dir / "bwm_fft_diff.png"
                    Image.fromarray(diff_n.astype(np.uint8), mode="L").save(dp)
                    bwm_out["fft_diff_saved"] = str(dp)
                if args.wm_shape:
                    try:
                        from blind_watermark import WaterMark

                        sh = tuple(int(x) for x in args.wm_shape.split(","))
                        bwm = WaterMark(password_img=1, password_wm=1)
                        if out_dir:
                            wp = out_dir / "bwm_extracted.png"
                            bwm.extract(str(fp), wm_shape=sh, out_wm_name=str(wp))
                            bwm_out["bwm_extracted"] = str(wp)
                    except Exception as exc:
                        bwm_out["bwm_error"] = str(exc)
        if args.wm_len and int(args.wm_len) > 0:
            try:
                from blind_watermark import WaterMark

                bwm = WaterMark(password_img=1, password_wm=1)
                wm_text = bwm.extract(str(fp), wm_shape=int(args.wm_len), mode="str")
                bwm_out["extracted_str"] = str(wm_text)
            except Exception as exc:
                bwm_out["bwm_str_error"] = str(exc)
        if bwm_out:
            result["bwm"] = bwm_out

    if args.frames:
        n_frames = getattr(im, "n_frames", 1)
        durations: list[int] = []
        frame_arrs: list[np.ndarray] = []
        saved_frames: list[str] = []
        for idx in range(n_frames):
            im.seek(idx)
            durations.append(int(im.info.get("duration", 0)))
            fr = im.convert("RGB")
            frame_arrs.append(np.asarray(fr, dtype=np.uint8))
            if out_dir and idx < 200:
                fp_f = out_dir / f"frame_{idx:03d}.png"
                fr.save(fp_f)
                saved_frames.append(str(fp_f))
        delay_candidates: list[dict] = []
        uniq = sorted(set(durations))
        if len(uniq) == 2 and len(durations) >= 8:
            for zero_v, one_v in ((uniq[0], uniq[1]), (uniq[1], uniq[0])):
                bits = "".join("0" if d == zero_v else "1" for d in durations)
                nbytes = len(bits) // 8
                bs = bytes(int(bits[i * 8 : (i + 1) * 8], 2) for i in range(nbytes))
                delay_candidates.append({
                    "mapping": f"{zero_v}ms->0, {one_v}ms->1",
                    "score": _text_score(bs),
                    "preview": _safe_preview(bs, 120),
                })
            delay_candidates.sort(key=lambda x: x["score"], reverse=True)
        composites: list[str] = []
        if out_dir and len(frame_arrs) >= 2:
            acc_xor = frame_arrs[0].copy()
            for fa in frame_arrs[1:]:
                if fa.shape == acc_xor.shape:
                    acc_xor ^= fa
            xp = out_dir / "composite_xor.png"
            Image.fromarray(acc_xor, mode="RGB").save(xp)
            composites.append(str(xp))
            if frame_arrs[0].shape == frame_arrs[-1].shape:
                d_arr = np.abs(frame_arrs[-1].astype(np.int16) - frame_arrs[0].astype(np.int16)).astype(np.uint8)
                dp = out_dir / "composite_diff.png"
                Image.fromarray(d_arr, mode="RGB").save(dp)
                composites.append(str(dp))
            if 2 <= len(frame_arrs) <= 200:
                fh0, fw0 = frame_arrs[0].shape[:2]
                norm_fr = [
                    fa if fa.shape[:2] == (fh0, fw0) else np.asarray(Image.fromarray(fa).resize((fw0, fh0)), dtype=np.uint8)
                    for fa in frame_arrs
                ]
                nf = len(norm_fr)
                cols = nf if nf <= 16 else math.ceil(math.sqrt(nf))
                rows = math.ceil(nf / cols)
                strip = np.full((rows * fh0, cols * fw0, 3), 255, dtype=np.uint8)
                for idx_s, fa in enumerate(norm_fr):
                    rr, cc = divmod(idx_s, cols)
                    strip[rr * fh0 : (rr + 1) * fh0, cc * fw0 : (cc + 1) * fw0, :] = fa
                sp_out = out_dir / "composite_strip.png"
                Image.fromarray(strip, mode="RGB").save(sp_out)
                composites.append(str(sp_out))
        result["frames"] = {
            "count": n_frames,
            "durations_ms": durations[:200],
            "unique_durations_ms": uniq,
            "delay_binary_candidates": delay_candidates,
            "saved_count": len(saved_frames),
            "composites": composites,
        }

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# 4. audio
# --------------------------------------------------------------------------- #

_MORSE_MAP = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-....-": "-", "-..-.": "/",
    "-.-.--": "!", ".--.-.": "@",
}

_DTMF_ROWS = (697, 770, 852, 941)
_DTMF_COLS = (1209, 1336, 1477, 1633)
_DTMF_KEYS = [
    ["1", "2", "3", "A"],
    ["4", "5", "6", "B"],
    ["7", "8", "9", "C"],
    ["*", "0", "#", "D"],
]


def _wav_riff_inspect(fp: Path) -> dict | None:
    raw = fp.read_bytes()
    if len(raw) < 12 or raw[:4] != b"RIFF" or raw[8:12] != b"WAVE":
        return None
    riff_size = struct.unpack_from("<I", raw, 4)[0]
    chunks: list[dict] = []
    extra_chunks: list[dict] = []
    pos = 12
    n = len(raw)
    riff_end = min(n, 8 + riff_size) if riff_size >= 4 else n
    while pos + 8 <= riff_end and len(chunks) < 80:
        cid = raw[pos : pos + 4]
        clen = struct.unpack_from("<I", raw, pos + 4)[0]
        dstart = pos + 8
        dend = dstart + clen
        if dend > riff_end:
            chunks.append({"offset": pos, "id": cid.decode("latin1", "replace"), "length": clen, "truncated": True})
            break
        rec: dict = {"offset": pos, "id": cid.decode("latin1", "replace"), "length": clen}
        if cid not in (b"fmt ", b"data"):
            cdata = raw[dstart:dend]
            rec["flags"] = _extract_flags(cdata)
            rec["preview"] = _safe_preview(cdata, 160)
            extra_chunks.append(rec)
        chunks.append(rec)
        pos = dend + (clen & 1)
    trailing = raw[8 + riff_size :] if (riff_size >= 4 and 8 + riff_size < n) else b""
    return {
        "riff_size": riff_size,
        "file_size": n,
        "chunk_count": len(chunks),
        "chunks": chunks[:40],
        "extra_chunks": extra_chunks[:20],
        "trailing_after_riff": {
            "bytes": len(trailing),
            "magic": _sniff_magic(trailing),
            "flags": _extract_flags(trailing),
            "preview": _safe_preview(trailing, 160),
        } if trailing else {"bytes": 0},
    }


def _load_audio_pcm(fp: Path) -> tuple[int, int, object, str | None]:
    import numpy as np

    tmp_wav = None
    src = fp
    if fp.suffix.lower() != ".wav":
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            raise RuntimeError(f"non-WAV file {fp.name} requires ffmpeg in PATH")
        fd, tmp_wav = tempfile.mkstemp(suffix=".wav")
        os.close(fd)
        r = subprocess.run(
            [ffmpeg, "-y", "-i", str(fp), "-acodec", "pcm_s16le", tmp_wav],
            capture_output=True, text=True, timeout=60,
        )
        if r.returncode != 0:
            raise RuntimeError(f"ffmpeg failed: {r.stderr[:240]}")
        src = Path(tmp_wav)
    with wave.open(str(src), "rb") as wf:
        sr = wf.getframerate()
        nch = wf.getnchannels()
        sw = wf.getsampwidth()
        raw = wf.readframes(wf.getnframes())
    if sw == 1:
        raw_int = np.frombuffer(raw, dtype=np.uint8)
        arr = raw_int.astype(np.float32) - 128.0
    elif sw == 2:
        raw_int = np.frombuffer(raw, dtype="<i2")
        arr = raw_int.astype(np.float32)
    elif sw == 3:
        u8 = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3)
        s32 = u8[:, 0].astype(np.int32) | (u8[:, 1].astype(np.int32) << 8) | (u8[:, 2].astype(np.int32) << 16)
        s32 = np.where(s32 >= 0x800000, s32 - 0x1000000, s32)
        arr = s32.astype(np.float32)
        raw_int = s32
    elif sw == 4:
        raw_int = np.frombuffer(raw, dtype="<i4")
        arr = raw_int.astype(np.float32)
    else:
        raise RuntimeError(f"unsupported sample width: {sw}")
    return sr, nch, (arr.reshape(-1, nch), raw_int), tmp_wav


def _goertzel_power(samples, sr: int, freq: float) -> float:
    import numpy as np

    n = len(samples)
    w = 2.0 * math.pi * freq / sr
    coeff = 2.0 * math.cos(w)
    s_prev = 0.0
    s_prev2 = 0.0
    for x in samples:
        s = float(x) + coeff * s_prev - s_prev2
        s_prev2 = s_prev
        s_prev = s
    return s_prev2 * s_prev2 + s_prev * s_prev - coeff * s_prev * s_prev2


def _extract_mp3_header_bits(fp: Path) -> dict:
    import numpy as np

    raw = fp.read_bytes()
    n = len(raw)
    pos = 0
    if n >= 10 and raw[:3] == b"ID3":
        sz = ((raw[6] & 0x7F) << 21) | ((raw[7] & 0x7F) << 14) | ((raw[8] & 0x7F) << 7) | (raw[9] & 0x7F)
        pos = 10 + sz + (10 if (raw[5] & 0x10) else 0)
    br_v1_l3 = (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0)
    br_v2_l3 = (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0)
    sr_v1 = (44100, 48000, 32000)
    sr_v2 = (22050, 24000, 16000)
    sr_v25 = (11025, 12000, 8000)

    priv_bits: list[int] = []
    copy_bits: list[int] = []
    orig_bits: list[int] = []
    frames = 0
    while pos + 4 <= n:
        b0, b1, b2, b3 = raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]
        if b0 == 0xFF and (b1 & 0xE0) == 0xE0:
            ver = (b1 >> 3) & 3
            layer = (b1 >> 1) & 3
            br_i = (b2 >> 4) & 0xF
            sr_i = (b2 >> 2) & 3
            pad = (b2 >> 1) & 1
            if ver in (0, 2, 3) and layer == 1 and 1 <= br_i <= 14 and sr_i <= 2:
                br = (br_v1_l3 if ver == 3 else br_v2_l3)[br_i]
                sr_f = (sr_v1 if ver == 3 else (sr_v2 if ver == 2 else sr_v25))[sr_i]
                flen = max(4, (144000 if ver == 3 else 72000) * br // sr_f + pad)
                if pos + flen <= n:
                    frames += 1
                    priv_bits.append(b2 & 1)
                    copy_bits.append((b3 >> 3) & 1)
                    orig_bits.append((b3 >> 2) & 1)
                    pos += flen
                    continue
        pos += 1

    def _summarize(bits: list[int]) -> dict:
        out_b: dict = {"bit_count": len(bits), "bits_preview": "".join(str(x) for x in bits[:128])}
        nb = (len(bits) // 8) * 8
        if nb >= 8:
            arr_b = np.array(bits[:nb], dtype=np.uint8)
            for bo in ("big", "little"):
                bs = np.packbits(arr_b, bitorder=bo).tobytes()
                out_b[f"packed_{bo}"] = {
                    "flags": _extract_flags(bs),
                    "magic": _sniff_magic(bs),
                    "score": _text_score(bs),
                    "preview": _safe_preview(bs, 120),
                }
        return out_b

    return {
        "frame_count": frames,
        "private_bit": _summarize(priv_bits),
        "copyright_bit": _summarize(copy_bits),
        "original_bit": _summarize(orig_bits),
    }


def cmd_audio(args) -> int:
    import numpy as np

    fp = Path(args.file)
    if not fp.is_file():
        print(json.dumps({"ok": False, "error": f"file not found: {fp}"}, ensure_ascii=False))
        return 1
    out_dir = Path(args.out_dir) if args.out_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    result: dict = {"ok": True, "file": str(fp)}
    riff_info = _wav_riff_inspect(fp)
    if riff_info is not None:
        result["riff"] = riff_info
    if fp.suffix.lower() != ".wav":
        try:
            import mutagen

            mf = mutagen.File(str(fp))
            if mf and mf.tags:
                result["metadata"] = {str(k): str(v)[:160] for k, v in list(mf.tags.items())[:25]}
        except Exception:
            pass
    if args.mp3_bits or fp.suffix.lower() == ".mp3":
        result["mp3_header_bits"] = _extract_mp3_header_bits(fp)

    need_pcm = bool(
        args.spectrogram or args.dtmf or args.morse or args.lsb
        or args.stereo_diff or args.reverse or args.wave_bin or args.cepstrum
        or getattr(args, "enhance", False) or getattr(args, "asr", False)
    )
    if not need_pcm:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    tmp_wav = None
    try:
        sr, nch, (samples_2d, raw_int), tmp_wav = _load_audio_pcm(fp)
        mono = samples_2d.mean(axis=1)
        result["audio"] = {"sample_rate": sr, "channels": nch, "samples": int(len(mono)), "duration_s": round(len(mono) / max(1, sr), 3)}

        if args.spectrogram and out_dir:
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt
            from scipy import signal

            f, t, sxx = signal.spectrogram(mono, fs=sr, nperseg=min(1024, max(64, len(mono) // 16)))
            fig, ax = plt.subplots(figsize=(10, 4), dpi=120)
            ax.pcolormesh(t, f, 10 * np.log10(sxx + 1e-12), shading="gouraud", cmap="inferno")
            ax.set_ylabel("Hz")
            ax.set_xlabel("s")
            ax.set_title(fp.name)
            sp = out_dir / "spectrogram.png"
            fig.tight_layout()
            fig.savefig(sp)
            plt.close(fig)
            result["spectrogram_saved"] = str(sp)

        if args.dtmf:
            win = max(64, int(sr * 0.04))
            hop = max(32, int(sr * 0.02))
            hann = np.hanning(win)
            digits: list[str] = []
            prev_key = None
            consec = 0
            for start in range(0, len(mono) - win + 1, hop):
                frame = mono[start : start + win] * hann
                energy = float(np.sum(frame * frame)) + 1e-9
                if energy < 1e3:
                    prev_key = None
                    consec = 0
                    continue
                r_pw = [_goertzel_power(frame, sr, fq) for fq in _DTMF_ROWS]
                c_pw = [_goertzel_power(frame, sr, fq) for fq in _DTMF_COLS]
                ri = int(np.argmax(r_pw))
                ci = int(np.argmax(c_pw))
                rmax, cmax = r_pw[ri], c_pw[ci]
                r_other = max(p for j, p in enumerate(r_pw) if j != ri) + 1e-9
                c_other = max(p for j, p in enumerate(c_pw) if j != ci) + 1e-9
                if rmax / r_other > 6.0 and cmax / c_other > 6.0 and (rmax + cmax) / (win * energy * 0.5) > 0.15:
                    twist = rmax / (cmax + 1e-9)
                    if 0.1 < twist < 10.0:
                        key = _DTMF_KEYS[ri][ci]
                        if key == prev_key:
                            consec += 1
                            if consec == 2:
                                digits.append(key)
                        else:
                            prev_key = key
                            consec = 1
                        continue
                prev_key = None
                consec = 0
            dstr = "".join(digits)
            dtmf_out: dict = {"digits": dstr, "count": len(digits)}
            if len(dstr) >= 2 and all(c in "0123456789ABCDEF" for c in dstr) and len(dstr) % 2 == 0:
                try:
                    hb = bytes.fromhex(dstr)
                    if _printable_ratio(hb) > 0.7:
                        dtmf_out["hex_ascii"] = hb.decode("utf-8", errors="replace")
                except ValueError:
                    pass
            result["dtmf"] = dtmf_out

        if args.morse:
            win = max(1, int(sr * 0.01))
            nwin = len(mono) // win
            if nwin > 2:
                env = np.sqrt(np.mean(mono[: nwin * win].reshape(nwin, win) ** 2, axis=1))
                thr = (float(env.max()) + float(env.min())) * 0.35
                active = env > thr
                runs: list[tuple[bool, int]] = []
                cur = bool(active[0])
                cnt = 1
                for v in active[1:]:
                    bv = bool(v)
                    if bv == cur:
                        cnt += 1
                    else:
                        runs.append((cur, cnt))
                        cur = bv
                        cnt = 1
                runs.append((cur, cnt))
                on_lens = sorted(l for state, l in runs if state and l >= 2)
                if on_lens:
                    unit = float(np.percentile(on_lens, 25))
                    tokens: list[str] = []
                    cur_sym = ""
                    for state, l in runs:
                        if state:
                            if l < 1:
                                continue
                            cur_sym += "." if l < unit * 2.1 else "-"
                        else:
                            if not cur_sym:
                                continue
                            if l >= unit * 5.0:
                                tokens.append(cur_sym)
                                tokens.append("/")
                                cur_sym = ""
                            elif l >= unit * 2.1:
                                tokens.append(cur_sym)
                                cur_sym = ""
                    if cur_sym:
                        tokens.append(cur_sym)
                    decoded = "".join(" " if t == "/" else _MORSE_MAP.get(t, "?") for t in tokens).strip()
                    result["morse"] = {"symbols": " ".join(tokens), "decoded": decoded, "unit_frames_10ms": round(unit, 2)}

        if args.lsb:
            lsb_hits: list[dict] = []
            streams = [("interleaved", raw_int)]
            if nch >= 2:
                r2 = raw_int.reshape(-1, nch)
                streams.append(("left", r2[:, 0]))
                streams.append(("right", r2[:, 1]))
            for sname, vals in streams:
                for bit in (0, 1):
                    bits = (vals >> bit) & 1
                    nb = (len(bits) // 8) * 8
                    if nb < 8:
                        continue
                    for bo in ("big", "little"):
                        packed = np.packbits(bits[:nb].astype(np.uint8), bitorder=bo).tobytes()
                        flags = _extract_flags(packed)
                        magic = _sniff_magic(packed)
                        if flags or magic or _printable_ratio(packed[:64]) > 0.85:
                            if len(lsb_hits) < 20:
                                lsb_hits.append({
                                    "stream": f"{sname}_bit{bit}_{bo}",
                                    "flags": flags,
                                    "magic": magic,
                                    "preview": _safe_preview(packed, 120),
                                })
            result["lsb"] = lsb_hits

        if args.stereo_diff and nch >= 2 and out_dir:
            d_flt = samples_2d[:, 0] - samples_2d[:, 1]
            max_abs = float(np.max(np.abs(d_flt))) if len(d_flt) else 0.0
            if max_abs > 32767.0:
                d_flt = d_flt * (32767.0 / max_abs)
            diff = np.clip(d_flt, -32768, 32767).astype("<i2")
            dp = out_dir / "stereo_diff.wav"
            with wave.open(str(dp), "wb") as wf:
                wf.setnchannels(1)
                wf.setsampwidth(2)
                wf.setframerate(sr)
                wf.writeframes(diff.tobytes())
            result["stereo_diff_saved"] = str(dp)

        if args.reverse and out_dir:
            r_flt = samples_2d[::-1, :]
            max_abs = float(np.max(np.abs(r_flt))) if r_flt.size else 0.0
            if max_abs > 32767.0:
                r_flt = r_flt * (32767.0 / max_abs)
            rev = np.clip(r_flt, -32768, 32767).astype("<i2")
            rp = out_dir / "reversed.wav"
            with wave.open(str(rp), "wb") as wf:
                wf.setnchannels(nch)
                wf.setsampwidth(2)
                wf.setframerate(sr)
                wf.writeframes(rev.tobytes())
            result["reverse_saved"] = str(rp)

        if args.wave_bin:
            win = max(1, int(sr * 0.01))
            nwin = len(mono) // win
            wb_out: dict = {"bursts": 0}
            if nwin >= 2:
                env = np.sqrt(np.mean(mono[: nwin * win].reshape(nwin, win) ** 2, axis=1))
                emax = float(env.max())
                active = env > (emax * 0.15)
                peaks: list[float] = []
                cur_pk = 0.0
                in_b = False
                for val, act in zip(env, active):
                    if act:
                        in_b = True
                        if float(val) > cur_pk:
                            cur_pk = float(val)
                    elif in_b:
                        peaks.append(cur_pk)
                        cur_pk = 0.0
                        in_b = False
                if in_b:
                    peaks.append(cur_pk)
                wb_out["bursts"] = len(peaks)
                if len(peaks) >= 8 and min(peaks) > 0 and max(peaks) / min(peaks) > 1.35:
                    mid = (min(peaks) + max(peaks)) * 0.5
                    cands_wb: list[dict] = []
                    for low_b, high_b, lbl in (("0", "1", "low->0,high->1"), ("1", "0", "high->0,low->1")):
                        bstr = "".join(low_b if pk < mid else high_b for pk in peaks)
                        nb = len(bstr) // 8
                        bs = bytes(int(bstr[j * 8 : (j + 1) * 8], 2) for j in range(nb))
                        cands_wb.append({
                            "mapping": lbl,
                            "score": _text_score(bs),
                            "flags": _extract_flags(bs),
                            "preview": _safe_preview(bs, 160),
                        })
                    cands_wb.sort(key=lambda x: x["score"], reverse=True)
                    wb_out["threshold"] = round(mid, 2)
                    wb_out["candidates"] = cands_wb
            result["wave_bin"] = wb_out

        if args.cepstrum:
            seg = mono[: min(len(mono), sr * 4)]
            cep_out: dict = {"samples_used": int(len(seg))}
            if len(seg) >= max(64, int(sr * 0.05)):
                spec = np.fft.fft(seg)
                cep = np.fft.ifft(np.log(np.abs(spec) + 1e-12)).real
                lo = max(1, int(sr * 0.0005))
                hi = min(len(cep) // 2, int(sr * 0.04))
                if hi > lo:
                    sub_c = np.abs(cep[lo:hi])
                    top_idx = np.argsort(sub_c)[-5:][::-1]
                    cep_out["top_peaks"] = [
                        {"lag_samples": int(lo + i), "lag_ms": round((lo + i) * 1000.0 / sr, 3), "amp": round(float(sub_c[i]), 5)}
                        for i in top_idx
                    ]
            result["cepstrum"] = cep_out

        if getattr(args, "enhance", False):
            from scipy import signal as _sig

            def _save_wav_f32(path_out: Path, data_f: np.ndarray, rate: int) -> str:
                x = np.asarray(data_f, dtype=np.float32)
                pk = float(np.max(np.abs(x))) if x.size else 0.0
                if pk > 1e-9:
                    x = x / pk * 0.92
                pcm16 = np.clip(x * 32767.0, -32768, 32767).astype("<i2")
                with wave.open(str(path_out), "wb") as wf:
                    wf.setnchannels(1)
                    wf.setsampwidth(2)
                    wf.setframerate(int(rate))
                    wf.writeframes(pcm16.tobytes())
                return str(path_out)

            enh_dir = out_dir or Path(tempfile.gettempdir())
            enh_files: dict[str, str] = {}
            nyq = sr * 0.5
            lo_hz = min(300.0, nyq * 0.2)
            hi_hz = min(3400.0, nyq * 0.9)
            if hi_hz > lo_hz + 50 and len(mono) >= 64:
                sos = _sig.butter(4, [lo_hz, hi_hz], btype="bandpass", fs=sr, output="sos")
                bp = _sig.sosfiltfilt(sos, mono.astype(np.float64))
                enh_files["bandpass_300_3400"] = _save_wav_f32(enh_dir / "enhanced_bandpass.wav", bp, sr)
                # Lightweight spectral subtraction denoising via STFT
                nper = min(512, max(64, len(bp) // 8))
                _, _, Z = _sig.stft(bp, fs=sr, nperseg=nper)
                mag = np.abs(Z)
                noise_floor = np.percentile(mag, 20, axis=1, keepdims=True)
                mag_clean = np.maximum(mag - 1.2 * noise_floor, 0.05 * mag)
                Z_clean = mag_clean * np.exp(1j * np.angle(Z))
                _, den = _sig.istft(Z_clean, fs=sr, nperseg=nper)
                enh_files["denoise"] = _save_wav_f32(enh_dir / "enhanced_denoise.wav", den[: len(bp)], sr)
                # 0.8x slowed variant (time-stretch via resampling pitch-preserving? linear interp keeps clarity for fast speech)
                new_len = max(1, int(len(den) * 1.25))
                slow = np.interp(np.linspace(0, len(den) - 1, new_len), np.arange(len(den)), den)
                enh_files["slow_08x"] = _save_wav_f32(enh_dir / "enhanced_slow_08x.wav", slow, sr)
            if nch >= 2:
                l_ch = samples_2d[:, 0].astype(np.float64)
                r_ch = samples_2d[:, 1].astype(np.float64)
                enh_files["L_minus_R"] = _save_wav_f32(enh_dir / "enhanced_L_minus_R.wav", l_ch - r_ch, sr)
                enh_files["L_plus_R"] = _save_wav_f32(enh_dir / "enhanced_L_plus_R.wav", l_ch + r_ch, sr)
            result["enhance"] = {"saved": enh_files, "sample_rate": sr, "channels": nch}

        if getattr(args, "asr", False):
            import importlib.util as _ilu_asr
            installed = [m for m in ("faster_whisper", "whisper", "funasr", "sherpa_onnx", "vosk") if _ilu_asr.find_spec(m) is not None]
            asr_out: dict = {"installed_engines": installed, "transcripts": []}
            if not installed:
                asr_out["note"] = "No offline ASR package installed locally; use --enhance outputs or install faster-whisper/funasr locally."
            else:
                asr_target = str(fp)
                if "enhance" in result and result["enhance"].get("saved", {}).get("denoise"):
                    asr_target = result["enhance"]["saved"]["denoise"]
                if "faster_whisper" in installed:
                    try:
                        from faster_whisper import WhisperModel  # type: ignore
                        # Strictly offline (local_files_only=True) so contest runs never stall downloading weights
                        model = WhisperModel("small", local_files_only=True)
                        segs, info = model.transcribe(asr_target, beam_size=5)
                        txt = "".join(s.text for s in segs).strip()
                        asr_out["transcripts"].append({"engine": "faster_whisper", "lang": getattr(info, "language", ""), "text": txt})
                    except Exception as exc:
                        asr_out["transcripts"].append({"engine": "faster_whisper", "error": str(exc)[:200]})
                elif "whisper" in installed:
                    try:
                        import whisper  # type: ignore
                        cache_dir = Path.home() / ".cache" / "whisper"
                        pts = sorted(cache_dir.glob("*.pt")) if cache_dir.is_dir() else []
                        if pts:
                            mdl = whisper.load_model(str(pts[0]))
                            r_w = mdl.transcribe(asr_target)
                            asr_out["transcripts"].append({"engine": "whisper", "model": pts[0].name, "text": str(r_w.get("text") or "").strip()})
                        else:
                            asr_out["note"] = "whisper installed but no cached local .pt model in ~/.cache/whisper"
                    except Exception as exc:
                        asr_out["transcripts"].append({"engine": "whisper", "error": str(exc)[:200]})
                else:
                    asr_out["note"] = f"Detected {', '.join(installed)}; run engine-specific local model on enhanced WAVs."
            result["asr"] = asr_out
    finally:
        if tmp_wav and os.path.exists(tmp_wav):
            os.unlink(tmp_wav)

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# 5. pcap
# --------------------------------------------------------------------------- #

_HID_NORMAL = {
    0x04: "a", 0x05: "b", 0x06: "c", 0x07: "d", 0x08: "e", 0x09: "f", 0x0A: "g", 0x0B: "h",
    0x0C: "i", 0x0D: "j", 0x0E: "k", 0x0F: "l", 0x10: "m", 0x11: "n", 0x12: "o", 0x13: "p",
    0x14: "q", 0x15: "r", 0x16: "s", 0x17: "t", 0x18: "u", 0x19: "v", 0x1A: "w", 0x1B: "x",
    0x1C: "y", 0x1D: "z", 0x1E: "1", 0x1F: "2", 0x20: "3", 0x21: "4", 0x22: "5", 0x23: "6",
    0x24: "7", 0x25: "8", 0x26: "9", 0x27: "0", 0x28: "\n", 0x29: "<ESC>", 0x2A: "<BS>",
    0x2B: "\t", 0x2C: " ", 0x2D: "-", 0x2E: "=", 0x2F: "[", 0x30: "]", 0x31: "\\",
    0x33: ";", 0x34: "'", 0x35: "`", 0x36: ",", 0x37: ".", 0x38: "/",
    0x54: "/", 0x55: "*", 0x56: "-", 0x57: "+", 0x58: "\n",
    0x59: "1", 0x5A: "2", 0x5B: "3", 0x5C: "4", 0x5D: "5", 0x5E: "6", 0x5F: "7", 0x60: "8", 0x61: "9", 0x62: "0", 0x63: ".",
}
_HID_SHIFT = {
    0x04: "A", 0x05: "B", 0x06: "C", 0x07: "D", 0x08: "E", 0x09: "F", 0x0A: "G", 0x0B: "H",
    0x0C: "I", 0x0D: "J", 0x0E: "K", 0x0F: "L", 0x10: "M", 0x11: "N", 0x12: "O", 0x13: "P",
    0x14: "Q", 0x15: "R", 0x16: "S", 0x17: "T", 0x18: "U", 0x19: "V", 0x1A: "W", 0x1B: "X",
    0x1C: "Y", 0x1D: "Z", 0x1E: "!", 0x1F: "@", 0x20: "#", 0x21: "$", 0x22: "%", 0x23: "^",
    0x24: "&", 0x25: "*", 0x26: "(", 0x27: ")", 0x28: "\n", 0x2A: "<BS>", 0x2B: "\t",
    0x2C: " ", 0x2D: "_", 0x2E: "+", 0x2F: "{", 0x30: "}", 0x31: "|",
    0x33: ":", 0x34: '"', 0x35: "~", 0x36: "<", 0x37: ">", 0x38: "?",
}


def _decode_usb_kbd_lines(hex_lines: list[str]) -> tuple[str, list[str]]:
    out_chars: list[str] = []
    events: list[str] = []
    caps = False
    prev_keys: set[int] = set()
    for hl in hex_lines:
        hx = re.sub(r"[:\s]", "", hl.strip())
        if len(hx) < 16:
            continue
        try:
            b = bytes.fromhex(hx[:16])
        except ValueError:
            continue
        mod = b[0]
        shift = bool(mod & 0x22)
        cur_keys = {k for k in b[2:8] if k != 0}
        new_keys = [k for k in b[2:8] if k != 0 and k not in prev_keys]
        prev_keys = cur_keys
        for k in new_keys:
            if k == 0x39:
                caps = not caps
                events.append("<CAPS>")
            elif k == 0x2A:
                if out_chars:
                    out_chars.pop()
                events.append("<BS>")
            elif k in _HID_NORMAL:
                is_letter = 0x04 <= k <= 0x1D
                use_shift = (shift ^ caps) if is_letter else shift
                ch = (_HID_SHIFT if use_shift else _HID_NORMAL).get(k, _HID_NORMAL[k])
                if ch not in ("<ESC>",):
                    out_chars.append(ch)
                events.append(ch)
    return "".join(out_chars), events[:200]


def _decode_usb_mouse_points(hex_lines: list[str]) -> list[tuple[int, int, int]]:
    def _parse(use_16bit: bool) -> list[tuple[int, int, int]]:
        pts: list[tuple[int, int, int]] = []
        x = y = 0
        for hl in hex_lines:
            hx = re.sub(r"[:\s]", "", hl.strip())
            if len(hx) not in (8, 12, 16):
                continue
            try:
                b = bytes.fromhex(hx)
            except ValueError:
                continue
            if len(b) == 4:
                btn = b[0]
                dx, dy = struct.unpack_from("<bb", b, 1)
            elif len(b) == 6:
                btn = b[0]
                dx, dy = struct.unpack_from("<hh" if use_16bit else "<bb", b, 2)
            else:
                btn = b[1]
                dx, dy = struct.unpack_from("<hh" if use_16bit else "<bb", b, 2)
            x += dx
            y += dy
            pts.append((btn, x, y))
        return pts

    pts8 = _parse(False)
    if pts8 and all(p[1] == 0 and p[2] == 0 for p in pts8):
        pts16 = _parse(True)
        if any(p[1] != 0 or p[2] != 0 for p in pts16):
            return pts16
    return pts8


_STD_PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)


def _detect_and_repair_pcap(raw: bytes) -> tuple[bytes, dict | None]:
    if len(raw) < 24:
        return raw, None
    hdr = raw[:4]
    if hdr in _STD_PCAP_MAGICS:
        return raw, None
    ver = raw[4:8]
    if ver not in (b"\x02\x00\x04\x00", b"\x00\x02\x00\x04"):
        return raw, None
    nibble_swapped = bytes(((b & 0x0F) << 4) | (b >> 4) for b in hdr)
    best_nibble: tuple[int, bytes] | None = None
    for target in _STD_PCAP_MAGICS[:4]:
        if all(hdr[i] == target[i] or nibble_swapped[i] == target[i] for i in range(4)):
            dist = sum(1 for i in range(4) if hdr[i] != target[i])
            if best_nibble is None or dist < best_nibble[0]:
                best_nibble = (dist, target)
    if best_nibble is not None:
        _, target = best_nibble
        repaired = target + raw[4:]
        return repaired, {
            "original_magic": hdr.hex(),
            "repaired_magic": target.hex(),
            "nibble_swapped_bytes": best_nibble[0],
            "reason": "nibble_swapped_pcap_magic",
        }
    for target in _STD_PCAP_MAGICS[:4]:
        if hdr[::-1] == target:
            repaired = target + raw[4:]
            return repaired, {
                "original_magic": hdr.hex(),
                "repaired_magic": target.hex(),
                "reason": "byte_reversed_pcap_magic",
            }
    return raw, None


def _iter_pcap_packets(fp: Path):
    import dpkt

    raw = fp.read_bytes()
    repaired, _ = _detect_and_repair_pcap(raw)
    bio = io.BytesIO(repaired)
    magic = bio.read(4)
    bio.seek(0)
    reader = dpkt.pcapng.Reader(bio) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(bio)
    dlt = getattr(reader, "datalink", lambda: 1)()
    for ts, pkt in reader:
        yield ts, pkt, dlt


def _extract_ip_pkt(pkt: bytes, dlt: int):
    import dpkt

    if dlt == 101:  # LINKTYPE_RAW
        try:
            return dpkt.ip.IP(pkt)
        except Exception:
            return None
    if dlt == 276 and len(pkt) > 20:  # LINKTYPE_LINUX_SLL2
        try:
            if pkt[0:2] == b"\x08\x00":
                return dpkt.ip.IP(pkt[20:])
        except Exception:
            return None
    if dlt == 113:  # LINKTYPE_LINUX_SLL
        try:
            sll = dpkt.sll.SLL(pkt)
            return sll.data if isinstance(sll.data, dpkt.ip.IP) else None
        except Exception:
            return None
    if dlt == 0 and len(pkt) > 4:  # LINKTYPE_NULL
        try:
            return dpkt.ip.IP(pkt[4:])
        except Exception:
            return None
    try:
        eth = dpkt.ethernet.Ethernet(pkt)
        if isinstance(eth.data, dpkt.ip.IP):
            return eth.data
    except Exception:
        pass
    return None


def _maybe_gunzip(data: bytes) -> bytes:
    if data.startswith(b"\x1f\x8b"):
        try:
            return zlib.decompress(data, 16 + zlib.MAX_WBITS)
        except Exception:
            return data
    return data


def _extract_streams(fp: Path, out_dir: Path | None) -> dict:
    import dpkt
    import socket as _sock

    tcp_segs: dict[tuple, list[tuple[int, bytes]]] = {}
    udp_blobs: dict[tuple, bytearray] = {}
    for _ts, pkt, dlt in _iter_pcap_packets(fp):
        ip = _extract_ip_pkt(pkt, dlt)
        if ip is None:
            continue
        try:
            sip = _sock.inet_ntoa(ip.src)
            dip = _sock.inet_ntoa(ip.dst)
        except Exception:
            continue
        l4 = ip.data
        if isinstance(l4, dpkt.tcp.TCP) and l4.data:
            key = (sip, int(l4.sport), dip, int(l4.dport))
            tcp_segs.setdefault(key, []).append((int(l4.seq), bytes(l4.data)))
        elif isinstance(l4, dpkt.udp.UDP) and l4.data:
            key = (sip, int(l4.sport), dip, int(l4.dport))
            udp_blobs.setdefault(key, bytearray()).extend(bytes(l4.data))

    def _reasm_tcp(segs: list[tuple[int, bytes]]) -> bytes:
        segs.sort(key=lambda x: x[0])
        seen: set[tuple[int, bytes]] = set()
        out = bytearray()
        for seq, payload in segs:
            item = (seq, payload)
            if item not in seen:
                seen.add(item)
                out.extend(payload)
        return bytes(out)

    emb_sigs = (
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"PK\x03\x04", "ZIP"),
        (b"%PDF-", "PDF"),
        (b"\x1f\x8b\x08", "GZIP"),
        (b"\x7fELF", "ELF"),
    )
    kw_list = (b"Authorization:", b"password", b"passwd", b"secret", b"token", b"Set-Cookie")
    all_flags: set[str] = set()
    summaries: list[dict] = []

    def _handle(proto: str, idx: int, key: tuple, blob: bytes) -> None:
        if not blob:
            return
        fl = _extract_flags(blob)
        all_flags.update(fl)
        em = _sniff_magic(blob)
        for sig, nm in emb_sigs:
            if sig in blob and nm not in em:
                em.append(f"embedded:{nm}")
        kws = [kw.decode("ascii") for kw in kw_list if kw.lower() in blob.lower()]
        rec: dict = {
            "proto": proto,
            "src": f"{key[0]}:{key[1]}",
            "dst": f"{key[2]}:{key[3]}",
            "bytes": len(blob),
            "magic": em,
            "flags": fl,
            "keywords": kws,
            "preview": _safe_preview(blob, 180),
        }
        if out_dir and idx < 30:
            sdir = out_dir / "streams"
            sdir.mkdir(parents=True, exist_ok=True)
            sp = sdir / f"stream_{proto}_{idx:02d}.bin"
            sp.write_bytes(blob)
            rec["saved_to"] = str(sp)
        if proto == "tcp" and len(blob) >= 8:
            if blob[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
                try:
                    zdec = zlib.decompressobj().decompress(blob, 16 * 1024 * 1024)
                    if zdec:
                        z_magic = _sniff_magic(zdec)
                        if zdec[:4] in _STD_PCAP_MAGICS:
                            z_magic.append("pcap")
                        elif zdec[:8] == b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5":
                            z_magic.append("kdbx")
                        elif zdec[:6] == b"7z\xbc\xaf\x27\x1c":
                            z_magic.append("7z")
                        z_flags = _extract_flags(zdec)
                        all_flags.update(z_flags)
                        rec["zlib_decompressed_bytes"] = len(zdec)
                        rec["zlib_inner_magic"] = sorted(set(z_magic))
                        if z_flags:
                            rec["zlib_flags"] = z_flags
                        if out_dir and idx < 30:
                            zp = out_dir / "streams" / f"stream_tcp_{idx:02d}_zlib.bin"
                            zp.parent.mkdir(parents=True, exist_ok=True)
                            zp.write_bytes(zdec)
                            rec["zlib_saved_to"] = str(zp)
                except Exception:
                    pass
            if blob[:8] in (b"\x00\x00\x00\x00\x02\x01\x01\x00", b"\x00\x00\x00\x00\x01\x01\x01\x00"):
                rec["stripped_elf_header"] = True
                rec["elf_repair_hint"] = "first 4 bytes zeroed; restoring \\x7fELF yields valid ELF"
        summaries.append(rec)

    idx = 0
    for k, segs in tcp_segs.items():
        _handle("tcp", idx, k, _reasm_tcp(segs))
        idx += 1
    for k, ba in udp_blobs.items():
        _handle("udp", idx, k, bytes(ba))
        idx += 1

    return {
        "tcp_count": len(tcp_segs),
        "udp_count": len(udp_blobs),
        "flags": sorted(all_flags),
        "streams": summaries[:30],
    }


def _tshark_fields(pcap_path: Path, display_filter: str, fields: list[str], extra_opts: list[str] | None = None) -> list[str]:
    tshark = shutil.which("tshark")
    if not tshark:
        return []
    cmd = [tshark, "-r", str(pcap_path)]
    if extra_opts:
        cmd.extend(extra_opts)
    if display_filter:
        cmd.extend(["-Y", display_filter])
    cmd.extend(["-T", "fields", "-E", "separator=\t"])
    for fl in fields:
        cmd.extend(["-e", fl])
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45)
    return [ln for ln in r.stdout.splitlines() if ln.strip()]


def _analyze_vnc_pcap_streams(pcap_path: Path) -> dict:
    """Extract RFB/VNC Auth (type 2) challenge/response ($vnc$*) and Client/ServerCutText from PCAP."""
    import dpkt
    import socket as _sock

    # Collect directed TCP segments grouped by unordered endpoint pair
    conns: dict[tuple, dict[str, list[tuple[int, bytes]]]] = {}
    for _ts, pkt, dlt in _iter_pcap_packets(pcap_path):
        ip = _extract_ip_pkt(pkt, dlt)
        if ip is None or not isinstance(ip.data, dpkt.tcp.TCP):
            continue
        tcp = ip.data
        payload = bytes(tcp.data)
        if not payload:
            continue
        sip = _sock.inet_ntoa(ip.src)
        dip = _sock.inet_ntoa(ip.dst)
        sp, dp = int(tcp.sport), int(tcp.dport)
        ep_a = (sip, sp)
        ep_b = (dip, dp)
        key = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
        dir_lbl = "ab" if ep_a <= ep_b else "ba"
        conns.setdefault(key, {"ab": [], "ba": []})[dir_lbl].append((int(tcp.seq), payload))

    sessions: list[dict] = []
    john_hashes: list[str] = []
    all_flags: set[str] = set()

    def _reasm(segs: list[tuple[int, bytes]]) -> bytes:
        segs.sort(key=lambda x: x[0])
        seen_s: set[tuple[int, bytes]] = set()
        out_b = bytearray()
        for seq_n, data_b in segs:
            k_s = (seq_n, data_b)
            if k_s in seen_s:
                continue
            seen_s.add(k_s)
            out_b.extend(data_b)
        return bytes(out_b)

    for key, dirs in conns.items():
        s_ab = _reasm(dirs["ab"])
        s_ba = _reasm(dirs["ba"])
        if s_ab.startswith(b"RFB 003."):
            srv, cli, srv_ep, cli_ep = s_ab, s_ba, key[0], key[1]
        elif s_ba.startswith(b"RFB 003."):
            srv, cli, srv_ep, cli_ep = s_ba, s_ab, key[1], key[0]
        else:
            continue

        srv_ver = srv[:12].decode("ascii", "ignore").strip()
        cli_ver = cli[:12].decode("ascii", "ignore").strip() if cli.startswith(b"RFB ") else ""
        sess: dict = {
            "server": f"{srv_ep[0]}:{srv_ep[1]}",
            "client": f"{cli_ep[0]}:{cli_ep[1]}",
            "server_version": srv_ver,
            "client_version": cli_ver,
            "vnc_auth": None,
            "client_cut_text": [],
            "server_cut_text": [],
        }

        sp_pos = 12
        cp_pos = 12 if cli.startswith(b"RFB ") else 0
        minor = 8
        m_v = re.match(r"RFB 003\.0*(\d+)", srv_ver)
        if m_v:
            minor = int(m_v.group(1))
        sec_type = None
        if minor >= 7 and sp_pos < len(srv):
            nsec = srv[sp_pos]
            sp_pos += 1
            if nsec > 0 and sp_pos + nsec <= len(srv):
                offered = list(srv[sp_pos : sp_pos + nsec])
                sess["security_types_offered"] = offered
                sp_pos += nsec
                if cp_pos < len(cli):
                    sec_type = cli[cp_pos]
                    cp_pos += 1
        elif sp_pos + 4 <= len(srv):
            sec_type = struct.unpack_from(">I", srv, sp_pos)[0]
            sp_pos += 4

        sess["security_type_selected"] = sec_type
        if sec_type == 2 and sp_pos + 16 <= len(srv) and cp_pos + 16 <= len(cli):
            chal = srv[sp_pos : sp_pos + 16]
            resp = cli[cp_pos : cp_pos + 16]
            sp_pos += 16
            cp_pos += 16
            sec_res = None
            if sp_pos + 4 <= len(srv):
                sec_res = struct.unpack_from(">I", srv, sp_pos)[0]
                sp_pos += 4
            jhash = f"$vnc$*{chal.hex().upper()}*{resp.hex().upper()}"
            john_hashes.append(jhash)
            sess["vnc_auth"] = {
                "challenge_hex": chal.hex(),
                "response_hex": resp.hex(),
                "security_result": "OK" if sec_res == 0 else (f"FAIL({sec_res})" if sec_res is not None else "unknown"),
                "john_hash": jhash,
                "john_cmd": "john --format=vnc vnc.hash --wordlist=rockyou.txt",
            }
        # Scan client stream for ClientCutText (msg type 6: [6, pad, pad, pad, uint32 len, bytes])
        for m_ct in re.finditer(rb"\x06\x00\x00\x00(.{4})", cli, re.S):
            ln = struct.unpack(">I", m_ct.group(1))[0]
            st = m_ct.end()
            if 1 <= ln <= 4096 and st + ln <= len(cli):
                blob = cli[st : st + ln]
                if _printable_ratio(blob) >= 0.70:
                    txt = blob.decode("utf-8", errors="replace")
                    if txt not in sess["client_cut_text"]:
                        sess["client_cut_text"].append(txt[:300])
                        all_flags.update(_extract_flags(blob))
        # Scan server stream for ServerCutText (msg type 3: [3, pad, pad, pad, uint32 len, bytes])
        for m_st in re.finditer(rb"\x03\x00\x00\x00(.{4})", srv, re.S):
            ln = struct.unpack(">I", m_st.group(1))[0]
            st = m_st.end()
            if 1 <= ln <= 4096 and st + ln <= len(srv):
                blob = srv[st : st + ln]
                if _printable_ratio(blob) >= 0.70:
                    txt = blob.decode("utf-8", errors="replace")
                    if txt not in sess["server_cut_text"]:
                        sess["server_cut_text"].append(txt[:300])
                        all_flags.update(_extract_flags(blob))
        sessions.append(sess)

    return {
        "session_count": len(sessions),
        "john_hashes": john_hashes,
        "flags": sorted(all_flags),
        "note": "Check VNC Auth ($vnc$*) challenge/response first; ClientCutText may be decoy or secondary key material.",
        "sessions": sessions[:10],
    }


def cmd_pcap(args) -> int:
    orig_fp = Path(args.file)
    if not orig_fp.is_file():
        print(json.dumps({"ok": False, "error": f"file not found: {orig_fp}"}, ensure_ascii=False))
        return 1
    out_dir = Path(args.out_dir) if args.out_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
    tshark = shutil.which("tshark")
    result: dict = {"ok": True, "file": str(orig_fp), "engine": "tshark" if tshark else "dpkt"}

    fp = orig_fp
    _tmp_repaired: Path | None = None
    try:
        raw_pcap = orig_fp.read_bytes()
        repaired_pcap, repair_info = _detect_and_repair_pcap(raw_pcap)
        if repair_info is not None:
            result["pcap_header_repair"] = repair_info
            if getattr(args, "fix_pcap", None):
                fix_out = Path(args.fix_pcap)
                fix_out.parent.mkdir(parents=True, exist_ok=True)
                fix_out.write_bytes(repaired_pcap)
                repair_info["saved_to"] = str(fix_out)
                fp = fix_out
            else:
                fd, tmp_name = tempfile.mkstemp(prefix="vanguard_pcapfix_", suffix=".pcap")
                with os.fdopen(fd, "wb") as tf:
                    tf.write(repaired_pcap)
                _tmp_repaired = Path(tmp_name)
                fp = _tmp_repaired
    except Exception:
        pass

    extra_opts: list[str] = []
    if args.tls_keylog:
        extra_opts.extend(["-o", f"tls.keylog_file:{args.tls_keylog}"])

    if tshark:
        r_phs = subprocess.run([tshark, "-r", str(fp), "-q", "-z", "io,phs"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        phs_txt = r_phs.stdout
        result["protocol_hierarchy"] = phs_txt[:3000]
        result["hints"] = {
            "has_usb": "usb" in phs_txt.lower(),
            "has_icmp": "icmp" in phs_txt.lower(),
            "has_dns": "dns" in phs_txt.lower(),
            "has_http": "http" in phs_txt.lower(),
            "has_tls": "tls" in phs_txt.lower() or "ssl" in phs_txt.lower(),
            "has_bluetooth": "bt" in phs_txt.lower() or "bthci" in phs_txt.lower(),
            "has_quic": ("quic" in phs_txt.lower() or "http3" in phs_txt.lower()),
        }
        if result["hints"]["has_quic"] and not args.tls_keylog:
            result["quic_hint"] = "QUIC/HTTP3 detected: pass --tls-keylog <SSLKEYLOGFILE> to decrypt TLS 1.3 / HTTP3 streams"
    else:
        cnt = sum(1 for _ in _iter_pcap_packets(fp))
        result["packet_count"] = cnt

    if getattr(args, "frames", False):
        flows: dict[str, dict] = {}
        for _ts, pkt, dlt in _iter_pcap_packets(fp):
            ip_off = 14 if dlt == 1 else (16 if dlt == 113 else (4 if dlt == 0 else -1))
            if ip_off < 0 or ip_off + 20 > len(pkt):
                continue
            ver_ihl = pkt[ip_off]
            if (ver_ihl >> 4) != 4:
                continue
            ihl = (ver_ihl & 0x0F) * 4
            proto = pkt[ip_off + 9]
            if proto not in (6, 17):
                continue
            src_ip = ".".join(str(b) for b in pkt[ip_off + 12 : ip_off + 16])
            dst_ip = ".".join(str(b) for b in pkt[ip_off + 16 : ip_off + 20])
            l4_off = ip_off + ihl
            if proto == 6 and l4_off + 20 <= len(pkt):
                sp, dp = struct.unpack_from(">HH", pkt, l4_off)
                doff = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4
                payload = pkt[l4_off + doff :]
                pname = "TCP"
            elif proto == 17 and l4_off + 8 <= len(pkt):
                sp, dp = struct.unpack_from(">HH", pkt, l4_off)
                payload = pkt[l4_off + 8 :]
                pname = "UDP"
            else:
                continue
            if len(payload) < 4 or dp in (53, 80, 443) and sp not in (53,):
                # Skip plain DNS/HTTP noise unless non-standard ports or repeating magic
                if dp == 53 or sp == 53:
                    continue
                if payload[:4] in (b"GET ", b"POST", b"HTTP", b"PUT ", b"HEAD"):
                    continue
            ep_a = f"{src_ip}:{sp}"
            ep_b = f"{dst_ip}:{dp}"
            key = f"{pname} {ep_a} <-> {ep_b}" if ep_a <= ep_b else f"{pname} {ep_b} <-> {ep_a}"
            direction = "c2s" if ep_a <= ep_b else "s2c"
            fl = flows.setdefault(key, {"proto": pname, "a": min(ep_a, ep_b), "b": max(ep_a, ep_b), "c2s_pkts": 0, "s2c_pkts": 0, "bytes": 0, "magics": collections.Counter(), "samples": []})
            fl[f"{direction}_pkts"] += 1
            fl["bytes"] += len(payload)
            m4 = payload[:4]
            fl["magics"][m4.hex()] += 1
            if len(fl["samples"]) < 4:
                fl["samples"].append({"dir": direction, "len": len(payload), "head_hex": payload[:24].hex()})
        c2_candidates = []
        for fkey, fl in flows.items():
            top_m, top_cnt = fl["magics"].most_common(1)[0]
            if top_cnt >= 2 or fl["bytes"] >= 64:
                m_bytes = bytes.fromhex(top_m)
                ascii_m = m_bytes.decode("ascii") if all(32 <= b < 127 for b in m_bytes) else ""
                hdr_hint = ""
                if fl["samples"] and fl["samples"][0]["len"] >= 22:
                    s0 = bytes.fromhex(fl["samples"][0]["head_hex"])
                    if len(s0) >= 22:
                        c_len = int.from_bytes(s0[20:22], "big")
                        if 0 < c_len <= 16384 and abs((c_len + 22 + 32) - fl["samples"][0]["len"]) <= 2:
                            hdr_hint = "magic(4)|ver(1)|type(1)|seq(2)|nonce(12)|len_be(2)|ct|hmac32"
                c2_candidates.append({
                    "flow": fkey,
                    "top_magic_hex": top_m,
                    "top_magic_ascii": ascii_m,
                    "magic_repeats": top_cnt,
                    "c2s_pkts": fl["c2s_pkts"],
                    "s2c_pkts": fl["s2c_pkts"],
                    "total_bytes": fl["bytes"],
                    "layout_hint": hdr_hint,
                    "samples": fl["samples"],
                })
        c2_candidates.sort(key=lambda x: (x["magic_repeats"], x["total_bytes"]), reverse=True)
        frames_out = {"flows_with_repeated_magic": len(c2_candidates), "top_flows": c2_candidates[:20]}
        if out_dir and c2_candidates:
            out_j = out_dir / "frames_summary.json"
            out_j.write_text(json.dumps(frames_out, ensure_ascii=False, indent=2), encoding="utf-8")
            frames_out["saved_to"] = str(out_j)
        result["frames"] = frames_out

    if args.usb_kbd:
        lines = _tshark_fields(fp, "usbhid.data || usb.capdata", ["usbhid.data", "usb.capdata"])
        hex_vals = [next((p for p in ln.split("\t") if p.strip()), "") for ln in lines]
        if not hex_vals and not tshark:
            for _ts, pkt, _dlt in _iter_pcap_packets(fp):
                if len(pkt) >= 8:
                    hex_vals.append(pkt[-8:].hex())
        typed, events = _decode_usb_kbd_lines(hex_vals)
        result["usb_kbd"] = {"reports": len(hex_vals), "typed_text": typed, "events_preview": events}

    if args.usb_mouse:
        lines = _tshark_fields(fp, "usbhid.data || usb.capdata", ["usbhid.data", "usb.capdata"])
        hex_vals = [next((p for p in ln.split("\t") if p.strip()), "") for ln in lines]
        pts = _decode_usb_mouse_points(hex_vals)
        mouse_out: dict = {"points": len(pts)}
        if pts and out_dir:
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt

            fig, axes = plt.subplots(2, 2, figsize=(10, 8), dpi=120)
            specs = [
                (axes[0, 0], "All", pts),
                (axes[0, 1], "Left Button", [p for p in pts if p[0] & 1]),
                (axes[1, 0], "Right Button", [p for p in pts if p[0] & 2]),
                (axes[1, 1], "Middle Button", [p for p in pts if p[0] & 4]),
            ]
            for ax, title, subset in specs:
                if subset:
                    xs = [p[1] for p in subset]
                    ys = [p[2] for p in subset]
                    ax.scatter(xs, ys, s=2)
                ax.set_title(title)
                ax.invert_yaxis()
                ax.set_aspect("equal", adjustable="datalim")
            mp = out_dir / "usb_mouse.png"
            fig.tight_layout()
            fig.savefig(mp)
            plt.close(fig)
            mouse_out["plot_saved"] = str(mp)
        result["usb_mouse"] = mouse_out

    if args.icmp:
        lines = _tshark_fields(fp, "icmp.type == 8 || icmp.type == 0", ["icmp.type", "data.data"])
        payload = bytearray()
        per_pkt_raw: list[bytes] = []
        hex_decoded_pkts: list[bytes] = []
        hex_like_cnt = 0
        for ln in lines:
            parts = ln.split("\t")
            if len(parts) < 2 or not parts[1]:
                continue
            raw_p = bytes.fromhex(re.sub(r"[:\s]", "", parts[1]))
            if b"abcdefghijklmnopqrstuvwabcdefghi" in raw_p:
                continue
            payload.extend(raw_p)
            per_pkt_raw.append(raw_p)
            stripped_p = raw_p.strip()
            if stripped_p and len(stripped_p) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", stripped_p):
                try:
                    hex_decoded_pkts.append(bytes.fromhex(stripped_p.decode("ascii")))
                    hex_like_cnt += 1
                except ValueError:
                    pass
        icmp_info: dict = {
            "bytes": len(payload),
            "packets": len(per_pkt_raw),
            "magic": _sniff_magic(bytes(payload)),
            "flags": _extract_flags(bytes(payload)),
            "preview": _safe_preview(bytes(payload), 200),
        }
        if hex_decoded_pkts:
            concat_hex = b"".join(hex_decoded_pkts)
            first_blob = hex_decoded_pkts[0]
            first_sigs = _sniff_magic(first_blob)
            if first_blob[:4] in (b"\xe3\x00\x00\x00", b"\x63\x00\x00\x00"):
                first_sigs.append("PYTHON_MARSHAL")
            concat_sigs = _sniff_magic(concat_hex)
            if concat_hex[:4] in (b"\xe3\x00\x00\x00", b"\x63\x00\x00\x00"):
                concat_sigs.append("PYTHON_MARSHAL")
            saved_icmp: list[str] = []
            if out_dir:
                p_first = out_dir / "icmp_decoded_0.bin"
                p_first.write_bytes(first_blob)
                saved_icmp.append(str(p_first))
                if len(hex_decoded_pkts) > 1:
                    p_all = out_dir / "icmp_decoded_all.bin"
                    p_all.write_bytes(concat_hex)
                    saved_icmp.append(str(p_all))
            icmp_info["icmp_hex_summary"] = {
                "hex_packet_count": hex_like_cnt,
                "first_bytes": len(first_blob),
                "first_magic": first_sigs,
                "first_head_hex": first_blob[:16].hex(),
                "concat_bytes": len(concat_hex),
                "concat_magic": concat_sigs,
                "saved": saved_icmp,
            }
        result["icmp"] = icmp_info

    if args.dns:
        lines = _tshark_fields(fp, "dns.flags.response == 0 && dns.qry.name", ["dns.qry.name"])
        seen_names: list[str] = []
        for nm in lines:
            nm = nm.strip().lower().rstrip(".")
            if nm and (not seen_names or seen_names[-1] != nm):
                seen_names.append(nm)
        apex_counts: dict[str, int] = {}
        for nm in seen_names:
            parts = nm.split(".")
            if len(parts) >= 3:
                apex = ".".join(parts[-2:])
                apex_counts[apex] = apex_counts.get(apex, 0) + 1
        top_apex = max(apex_counts, key=apex_counts.get) if apex_counts else ""
        labels = [nm[: -(len(top_apex) + 1)] for nm in seen_names if top_apex and nm.endswith("." + top_apex)]
        joined = "".join(lb.replace(".", "") for lb in labels)
        cands: dict[str, str] = {}
        try:
            hx = bytes.fromhex(joined)
            if _printable_ratio(hx) > 0.6:
                cands["hex"] = _safe_preview(hx, 200)
        except Exception:
            pass
        try:
            b32 = base64.b32decode(joined.upper() + "=" * ((8 - len(joined) % 8) % 8))
            if _printable_ratio(b32) > 0.6:
                cands["base32"] = _safe_preview(b32, 200)
        except Exception:
            pass
        result["dns"] = {"unique_queries": len(seen_names), "top_apex": top_apex, "label_count": len(labels), "joined_preview": joined[:160], "decoded": cands}

    if args.http:
        lines = _tshark_fields(fp, "http.request", ["frame.number", "http.request.method", "http.host", "http.request.uri"], extra_opts)
        obj_dir = None
        if out_dir and tshark:
            obj_dir = out_dir / "http_objects"
            obj_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run([tshark, "-r", str(fp), *extra_opts, "--export-objects", f"http,{obj_dir}"], capture_output=True, timeout=30)
        result["http"] = {
            "request_count": len(lines),
            "requests": lines[:40],
            "objects_dir": str(obj_dir) if obj_dir else "",
            "exported_files": sorted(p.name for p in obj_dir.iterdir())[:40] if (obj_dir and obj_dir.is_dir()) else [],
        }

    if args.streams:
        result["streams"] = _extract_streams(fp, out_dir)

    if args.sqli_blind:
        import dpkt
        import socket as _sock

        req_queue: dict[tuple, list[tuple[float, str]]] = {}
        http_recs: list[dict] = []
        for ts_p, pkt, dlt in _iter_pcap_packets(fp):
            ip = _extract_ip_pkt(pkt, dlt)
            if ip is None or not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            payload = bytes(ip.data.data)
            if not payload:
                continue
            sip = _sock.inet_ntoa(ip.src)
            dip = _sock.inet_ntoa(ip.dst)
            sp_p, dp_p = int(ip.data.sport), int(ip.data.dport)
            if payload.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ")):
                line1 = payload.split(b"\r\n", 1)[0].decode("latin1", "replace")
                parts_l = line1.split()
                uri = parts_l[1] if len(parts_l) >= 2 else ""
                body_p = ""
                if b"\r\n\r\n" in payload:
                    body_p = payload.split(b"\r\n\r\n", 1)[1].decode("latin1", "replace")
                full_uri = uri + ("&" + body_p if body_p else "")
                req_queue.setdefault((sip, sp_p, dip, dp_p), []).append((float(ts_p), full_uri))
            elif payload.startswith(b"HTTP/1."):
                rev_k = (dip, dp_p, sip, sp_p)
                if req_queue.get(rev_k):
                    req_ts, req_uri = req_queue[rev_k].pop(0)
                    hdr_b, body_b = payload.split(b"\r\n\r\n", 1) if b"\r\n\r\n" in payload else (payload, b"")
                    st_m = re.match(rb"HTTP/1\.\d\s+(\d{3})", hdr_b)
                    st_code = int(st_m.group(1)) if st_m else 0
                    cl_m = re.search(rb"Content-Length:\s*(\d+)", hdr_b, re.I)
                    rlen = int(cl_m.group(1)) if cl_m else len(body_b)
                    http_recs.append({
                        "uri": req_uri,
                        "status": st_code,
                        "resp_len": rlen,
                        "elapsed": max(0.0, float(ts_p) - req_ts),
                    })
        # Include unpaired requests (e.g., pre-filtered captures)
        for _k, qlist in req_queue.items():
            for _ts_r, req_uri in qlist:
                http_recs.append({"uri": req_uri, "status": 0, "resp_len": 0, "elapsed": 0.0})
        result["sqli_blind"] = _reconstruct_sqli_blind(http_recs)

    if args.ttl:
        ttls: list[int] = []
        for _ts_p, pkt, dlt in _iter_pcap_packets(fp):
            ip = _extract_ip_pkt(pkt, dlt)
            if ip is not None:
                ttls.append(int(ip.ttl))
        result["ttl"] = _decode_ttl_values(ttls)

    if args.webshell:
        raw_blobs: list[str] = []
        if tshark:
            raw_blobs = _tshark_fields(
                fp,
                'http && (http.file_data || http.request.method == "POST" || http.response.code)',
                ["frame.number", "http.request.uri", "http.file_data"],
                extra_opts,
            )
        else:
            import dpkt

            for idx, (_ts, pkt, dlt) in enumerate(_iter_pcap_packets(fp), 1):
                try:
                    ip = _extract_ip_pkt(pkt, dlt)
                    if ip is None or not isinstance(ip.data, dpkt.tcp.TCP):
                        continue
                    tcp_p = bytes(ip.data.data)
                    if b"\r\n\r\n" not in tcp_p:
                        continue
                    if tcp_p.startswith(b"POST ") or b"\nPOST " in tcp_p:
                        hdr, body = tcp_p.split(b"\r\n\r\n", 1)
                        uri_m = re.search(rb"POST\s+(\S+)", hdr)
                        uri = uri_m.group(1).decode("latin1") if uri_m else "/"
                        if body:
                            raw_blobs.append(f"{idx}\t{uri}\t{body.hex()}")
                    elif tcp_p.startswith(b"HTTP/1."):
                        _hdr, body = tcp_p.split(b"\r\n\r\n", 1)
                        if body:
                            raw_blobs.append(f"{idx}\tRESPONSE\t{body.hex()}")
                except Exception:
                    continue

        def _mk_key(pw: bytes) -> list[bytes]:
            return [hashlib.md5(pw).hexdigest()[:16].encode("ascii"), pw[:16].ljust(16, b"\x00")]

        keys: list[bytes] = [b"e45e329feb5d925b"]  # Behinder default key (rebeyond)
        godz_keys: list[bytes] = [
            hashlib.md5(b"key").hexdigest()[:16].encode("ascii"),
            hashlib.md5(b"xc").hexdigest()[:16].encode("ascii"),
            b"e45e329feb5d925b",
        ]
        if args.key:
            raw_k = args.key.encode("utf-8")
            for k in reversed(_mk_key(raw_k)):
                if k in keys:
                    keys.remove(k)
                keys.insert(0, k)
                if k in godz_keys:
                    godz_keys.remove(k)
                godz_keys.insert(0, k)

        def _try_decrypt_payload(ct: bytes, key_list: list[bytes], allow_xor: bool = False) -> tuple[str, str, bytes] | None:
            from Crypto.Cipher import AES

            best: tuple[float, str, str, bytes] | None = None

            def _consider(mode_name: str, key_b: bytes, pt_raw: bytes) -> None:
                nonlocal best
                pt_u = _maybe_gunzip(pt_raw)
                kw_hit = any(tok in pt_u for tok in (b"eval", b"system", b"echo ", b"methodName", b"run("))
                if _printable_ratio(pt_u) > 0.72 or FLAG_RE.search(pt_u) or kw_hit:
                    sc = _text_score(pt_u) + (10.0 if kw_hit else 0.0)
                    if best is None or sc > best[0]:
                        best = (sc, mode_name, key_b.decode("latin1"), pt_u)

            if len(ct) >= 16 and len(ct) % 16 == 0:
                for k in key_list:
                    for mode_name, cipher in (
                        ("AES-ECB", AES.new(k, AES.MODE_ECB)),
                        ("AES-CBC-zeroIV", AES.new(k, AES.MODE_CBC, iv=b"\x00" * 16)),
                    ):
                        pt = cipher.decrypt(ct)
                        pad = pt[-1]
                        pt_u = pt[:-pad] if (1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad)) else pt
                        _consider(mode_name, k, pt_u)
            if allow_xor and len(ct) >= 4:
                for k in key_list:
                    pt_x = bytes(b ^ k[i % len(k)] for i, b in enumerate(ct))
                    _consider("PHP_XOR_BASE64", k, pt_x)
            return (best[1], best[2], best[3]) if best is not None else None

        findings: list[dict] = []
        for ln in raw_blobs:
            parts = ln.split("\t")
            if len(parts) < 3 or not parts[2]:
                continue
            fnum, uri, hdata = parts[0], parts[1] or "RESPONSE", re.sub(r"[:\s]", "", parts[2])
            try:
                body = bytes.fromhex(hdata)
            except ValueError:
                continue
            txt = body.decode("latin1", errors="ignore").strip()
            # AntSword detection
            if "@ini_set" in txt or "base64_decode" in txt:
                decoded_as = []
                for m in re.findall(r"([A-Za-z0-9+/=]{16,})", urllib.parse.unquote(txt)):
                    try:
                        d = base64.b64decode(m + "=" * ((4 - len(m) % 4) % 4))
                        if _printable_ratio(d) > 0.7:
                            decoded_as.append(_safe_preview(d, 200))
                    except Exception:
                        pass
                findings.append({"frame": fnum, "uri": uri, "type": "AntSword", "decoded": decoded_as[:4]})
                continue
            # Godzilla wrapper (16-hex prefix + base64 + 16-hex suffix) or pass=<b64>
            gz_dec = None
            m_wrap = re.search(r"[0-9a-fA-F]{16}([A-Za-z0-9+/=\r\n]{8,})[0-9a-fA-F]{16}", txt)
            m_pass = re.search(r"(?:^|&)(?:pass|pwd|cmd|key)=([^&\s]+)", txt)
            if m_wrap:
                try:
                    ct_g = base64.b64decode(re.sub(r"\s+", "", m_wrap.group(1)))
                    gz_dec = _try_decrypt_payload(ct_g, godz_keys, allow_xor=True)
                except Exception:
                    gz_dec = None
            elif m_pass:
                try:
                    b64_s = urllib.parse.unquote(m_pass.group(1))
                    b64_s = re.sub(r"\s+", "", b64_s)
                    b64_s += "=" * ((4 - len(b64_s) % 4) % 4)
                    ct_g = base64.b64decode(b64_s)
                    gz_dec = _try_decrypt_payload(ct_g, godz_keys, allow_xor=True)
                except Exception:
                    gz_dec = None
            if gz_dec is not None:
                mname, kstr, pt_g = gz_dec
                findings.append({
                    "frame": fnum, "uri": uri, "type": f"Godzilla ({mname})",
                    "key": kstr, "decrypted": _safe_preview(pt_g, 240), "flags": _extract_flags(pt_g),
                })
                continue
            if "pass=" in txt or m_wrap:
                findings.append({"frame": fnum, "uri": uri, "type": "Godzilla_suspect", "preview": _safe_preview(body, 140)})
                continue
            # Behinder / raw Godzilla AES or XOR Base64 payload
            compact_t = re.sub(r"\s+", "", txt)
            if len(compact_t) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=]{8,}", compact_t):
                try:
                    ct = base64.b64decode(compact_t + "=" * ((4 - len(compact_t) % 4) % 4))
                    hit = _try_decrypt_payload(ct, keys, allow_xor=False)
                    if hit is None and args.key:
                        hit = _try_decrypt_payload(ct, godz_keys, allow_xor=True)
                    if hit is not None:
                        mname, kstr, pt_u = hit
                        ws_brand = "Godzilla" if mname == "PHP_XOR_BASE64" else "Behinder"
                        findings.append({
                            "frame": fnum, "uri": uri, "type": f"{ws_brand} ({mname})",
                            "key": kstr, "decrypted": _safe_preview(pt_u, 240), "flags": _extract_flags(pt_u),
                        })
                except Exception:
                    pass
        result["webshell"] = {
            "analyzed_bodies": len(raw_blobs),
            "findings": findings[:30],
            "cobaltstrike_hint": r"If CobaltStrike HTTP C2 detected, try: cshttpdecrypt.exe (optional)",
        }

    if getattr(args, "vnc", False):
        result["vnc"] = _analyze_vnc_pcap_streams(fp)
    else:
        # Lightweight auto-hint check for RFB/VNC streams
        if fp.stat().st_size <= 16 * 1024 * 1024 and b"RFB 003." in fp.read_bytes():
            result.setdefault("hints", {})["has_vnc"] = True
            result["vnc_hint"] = "RFB/VNC handshake detected: pass --vnc to extract $vnc$* auth hash and ClientCutText"

    if _tmp_repaired is not None:
        try:
            _tmp_repaired.unlink(missing_ok=True)
        except Exception:
            pass

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# 6. textsteg
# --------------------------------------------------------------------------- #

_ZW_CHARS = ["\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\ufeff", "\u2060", "\u2061", "\u2062", "\u2063", "\u2064", "\u180e", "\u00ad"]
_CSV_WORDS = ["富强", "民主", "文明", "和谐", "自由", "平等", "公正", "法治", "爱国", "敬业", "诚信", "友善"]
_BACON_MAP = {format(i, "05b").replace("0", "A").replace("1", "B"): chr(65 + i) for i in range(26)}
_REV_MORSE = {v: k for k, v in _MORSE_MAP.items()}


_CLOUD_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_TAP_GRID = [
    ["A", "B", "C", "D", "E"],
    ["F", "G", "H", "I", "J"],
    ["L", "M", "N", "O", "P"],
    ["Q", "R", "S", "T", "U"],
    ["V", "W", "X", "Y", "Z"],
]
_XX_ALPHA = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _decode_ttl_values(vals: list[int]) -> dict:
    if not vals:
        return {"count": 0, "unique_values": [], "candidates": []}
    uniq = sorted(set(vals))
    cands: list[dict] = []

    def _bucket(v: int) -> int | None:
        if 62 <= v <= 64:
            return 0
        if 126 <= v <= 128:
            return 1
        if 190 <= v <= 192:
            return 2
        if 253 <= v <= 255:
            return 3
        return None

    mapped = [_bucket(v) for v in vals]
    if len(vals) >= 4 and all(m is not None for m in mapped):
        bstr = "".join(format(int(m), "02b") for m in mapped)  # type: ignore[arg-type]
        nb = (len(bstr) // 8) * 8
        raw = bytes(int(bstr[i : i + 8], 2) for i in range(0, nb, 8))
        cand: dict = {
            "mapping": "ttl_top2bits_64_128_192_255",
            "score": _text_score(raw),
            "magic": _sniff_magic(raw),
            "flags": _extract_flags(raw),
            "preview": _safe_preview(raw, 160),
        }
        compact_hex = re.sub(rb"\s+", b"", raw)
        if len(compact_hex) >= 4 and len(compact_hex) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", compact_hex):
            try:
                uh = bytes.fromhex(compact_hex.decode("ascii"))
                cand["unhexlified_magic"] = _sniff_magic(uh)
                cand["unhexlified_flags"] = _extract_flags(uh)
                cand["unhexlified_preview"] = _safe_preview(uh, 160)
                cand["score"] = max(cand["score"], _text_score(uh))
            except Exception:
                pass
        cands.append(cand)

    if len(uniq) == 2 and len(vals) >= 8:
        for z_v, o_v in ((uniq[0], uniq[1]), (uniq[1], uniq[0])):
            bstr = "".join("0" if v == z_v else "1" for v in vals)
            nb = (len(bstr) // 8) * 8
            raw = bytes(int(bstr[i : i + 8], 2) for i in range(0, nb, 8))
            cands.append({
                "mapping": f"binary_{z_v}->0_{o_v}->1",
                "score": _text_score(raw),
                "magic": _sniff_magic(raw),
                "flags": _extract_flags(raw),
                "preview": _safe_preview(raw, 160),
            })

    cands.sort(key=lambda x: x["score"], reverse=True)
    return {"count": len(vals), "unique_values": uniq[:20], "candidates": cands[:6]}


def _reconstruct_sqli_blind(records: list[dict]) -> dict:
    num_re = re.compile(
        r"(?:ascii|ord)(?:/\*\*/|\s)*\((?:/\*\*/|\s)*(?:substr|substring|mid)(?:/\*\*/|\s)*\([^,]+,(?:/\*\*/|\s)*(\d+)(?:/\*\*/|\s)*,(?:/\*\*/|\s)*1(?:/\*\*/|\s)*\)[^=<>!]{0,30}?\)(?:/\*\*/|\s)*(!=|<>|>=|<=|=|>|<)(?:/\*\*/|\s)*(\d{1,3})",
        re.I,
    )
    lit_re = re.compile(
        r"(?:substr|substring|mid)(?:/\*\*/|\s)*\([^,]+,(?:/\*\*/|\s)*(\d+)(?:/\*\*/|\s)*,(?:/\*\*/|\s)*1(?:/\*\*/|\s)*\)(?:/\*\*/|\s)*(!=|<>|=)(?:/\*\*/|\s)*['\"](.)['\"]",
        re.I,
    )
    parsed: list[dict] = []
    for rec in records:
        u = str(rec.get("uri") or "")
        for _ in range(2):
            nu = urllib.parse.unquote(u)
            if nu == u:
                break
            u = nu
        m_num = num_re.search(u)
        m_lit = lit_re.search(u) if not m_num else None
        if m_num:
            parsed.append({
                "pos": int(m_num.group(1)),
                "op": m_num.group(2),
                "val": int(m_num.group(3)),
                "resp_len": int(rec.get("resp_len") or 0),
                "status": int(rec.get("status") or 0),
                "elapsed": float(rec.get("elapsed") or 0.0),
            })
        elif m_lit:
            parsed.append({
                "pos": int(m_lit.group(1)),
                "op": m_lit.group(2),
                "val": ord(m_lit.group(3)),
                "resp_len": int(rec.get("resp_len") or 0),
                "status": int(rec.get("status") or 0),
                "elapsed": float(rec.get("elapsed") or 0.0),
            })
    if not parsed:
        return {"matched_requests": 0, "best_oracle": "", "reconstructed": "", "flags": [], "candidates": []}

    _neg_op = {">": "<=", ">=": "<", "<": ">=", "<=": ">", "!=": "=", "<>": "=", "=": "!="}

    def _solve_bounds(true_sub: list[dict], false_sub: list[dict]) -> str:
        by_pos: dict[int, list[tuple[str, int]]] = {}
        for item in true_sub:
            by_pos.setdefault(item["pos"], []).append((item["op"], item["val"]))
        for item in false_sub:
            inv = _neg_op.get(item["op"])
            if inv:
                by_pos.setdefault(item["pos"], []).append((inv, item["val"]))
        if not by_pos:
            return ""
        chars: list[str] = []
        conflicts = 0
        for pos in sorted(by_pos):
            ops = by_pos[pos]
            eqs = [v for op, v in ops if op == "=" and 1 <= v <= 126]
            if eqs:
                chars.append(chr(eqs[-1]))
                continue
            lo, hi = 32, 126
            neq: set[int] = set()
            for op, v in ops:
                if op == ">":
                    lo = max(lo, v + 1)
                elif op == ">=":
                    lo = max(lo, v)
                elif op == "<":
                    hi = min(hi, v - 1)
                elif op == "<=":
                    hi = min(hi, v)
                elif op in ("!=", "<>"):
                    neq.add(v)
            while lo in neq and lo <= hi:
                lo += 1
            while hi in neq and hi >= lo:
                hi -= 1
            if lo > hi:
                conflicts += 1
                continue
            if lo == hi or hi - lo <= 1:
                chars.append(chr(lo))
            elif not false_sub:
                if any(op in (">", ">=") for op, _ in ops):
                    chars.append(chr(lo))
                elif any(op in ("<", "<=") for op, _ in ops):
                    chars.append(chr(hi))
        if conflicts * 2 > len(by_pos):
            return ""
        return "".join(chars)

    cands: list[dict] = []
    if any(p["elapsed"] >= 1.5 for p in parsed):
        t_sub = [p for p in parsed if p["elapsed"] >= 1.5]
        f_sub = [p for p in parsed if p["elapsed"] < 1.5]
        s_t = _solve_bounds(t_sub, f_sub)
        if s_t:
            b_t = s_t.encode("utf-8", "replace")
            cands.append({"oracle": "elapsed>=1.5s", "score": _text_score(b_t), "text": s_t, "flags": _extract_flags(b_t)})

    len_counts: dict[int, int] = {}
    for p in parsed:
        len_counts[p["resp_len"]] = len_counts.get(p["resp_len"], 0) + 1
    top_lens = [k for k, _ in sorted(len_counts.items(), key=lambda x: -x[1])[:3]]
    if len(top_lens) >= 2:
        for L in top_lens:
            true_sub = [p for p in parsed if p["resp_len"] == L]
            false_sub = [p for p in parsed if p["resp_len"] != L]
            s_l = _solve_bounds(true_sub, false_sub)
            if s_l:
                b_l = s_l.encode("utf-8", "replace")
                cands.append({"oracle": f"resp_len=={L}", "score": _text_score(b_l), "text": s_l, "flags": _extract_flags(b_l)})

    st_counts: dict[int, int] = {}
    for p in parsed:
        st_v = p["status"]
        if st_v:
            st_counts[st_v] = st_counts.get(st_v, 0) + 1
    top_sts = [k for k, _ in sorted(st_counts.items(), key=lambda x: -x[1])[:2]]
    if len(top_sts) >= 2:
        for st_v in top_sts:
            true_sub = [p for p in parsed if p["status"] == st_v]
            false_sub = [p for p in parsed if p["status"] != st_v and p["status"] != 0]
            s_st = _solve_bounds(true_sub, false_sub)
            if s_st:
                b_st = s_st.encode("utf-8", "replace")
                cands.append({"oracle": f"status=={st_v}", "score": _text_score(b_st), "text": s_st, "flags": _extract_flags(b_st)})

    if not cands:
        s_all = _solve_bounds(parsed, [])
        if s_all:
            b_a = s_all.encode("utf-8", "replace")
            cands.append({"oracle": "all_matched", "score": _text_score(b_a), "text": s_all, "flags": _extract_flags(b_a)})

    cands.sort(key=lambda x: x["score"], reverse=True)
    best = cands[0] if cands else {"oracle": "", "text": "", "flags": []}
    return {
        "matched_requests": len(parsed),
        "best_oracle": best["oracle"],
        "reconstructed": best["text"],
        "flags": best["flags"],
        "candidates": cands[:4],
    }


def _decode_csv_values(text: str) -> str | None:
    # Core Socialist Values decoder (sym233/core-values-encoder):
    # 0..9 -> single word 0..9; nibbles 10..15 -> [10, n-10] or [11, n-6] (also tolerate [11, n-10] for nxt < 4)
    toks = re.findall("|".join(_CSV_WORDS), text)
    if len(toks) < 4:
        return None
    nums = [_CSV_WORDS.index(t) for t in toks]
    duo: list[int] = []
    i = 0
    while i < len(nums):
        if nums[i] < 10:
            duo.append(nums[i])
            i += 1
        elif nums[i] == 10 and i + 1 < len(nums):
            duo.append(10 + nums[i + 1])
            i += 2
        elif nums[i] == 11 and i + 1 < len(nums):
            nxt = nums[i + 1]
            duo.append((nxt + 6) if nxt >= 4 else (nxt + 10))
            i += 2
        else:
            break
    if not duo or len(duo) % 2 != 0 or any(x < 0 or x > 15 for x in duo):
        return None
    hex_str = "".join(f"{x:x}" for x in duo)
    try:
        return bytes.fromhex(hex_str).decode("utf-8", errors="replace")
    except Exception:
        return None


def _run_brainfuck(code: str, max_steps: int = 200000) -> str:
    code = "".join(c for c in code if c in "><+-.,[]")
    if not code:
        return ""
    jumps: dict[int, int] = {}
    stk: list[int] = []
    for idx, ch in enumerate(code):
        if ch == "[":
            stk.append(idx)
        elif ch == "]" and stk:
            j = stk.pop()
            jumps[j] = idx
            jumps[idx] = j
    tape = bytearray(4096)
    dp = pc = steps = 0
    out: list[int] = []
    while pc < len(code) and steps < max_steps:
        steps += 1
        ch = code[pc]
        if ch == ">":
            dp = (dp + 1) % 4096
        elif ch == "<":
            dp = (dp - 1) % 4096
        elif ch == "+":
            tape[dp] = (tape[dp] + 1) & 0xFF
        elif ch == "-":
            tape[dp] = (tape[dp] - 1) & 0xFF
        elif ch == ".":
            out.append(tape[dp])
        elif ch == "[" and tape[dp] == 0:
            pc = jumps.get(pc, pc)
        elif ch == "]" and tape[dp] != 0:
            pc = jumps.get(pc, pc)
        pc += 1
    return bytes(out).decode("utf-8", errors="replace")


def _ook_to_bf(text: str) -> str:
    toks = re.findall(r"Ook[.!?]", text)
    if len(toks) < 2:
        return ""
    mp = {
        ("Ook.", "Ook?"): ">", ("Ook?", "Ook."): "<", ("Ook.", "Ook."): "+",
        ("Ook!", "Ook!"): "-", ("Ook!", "Ook."): ".", ("Ook.", "Ook!"): ",",
        ("Ook!", "Ook?"): "[", ("Ook?", "Ook!"): "]",
    }
    return "".join(mp.get((toks[i], toks[i + 1]), "") for i in range(0, len(toks) - 1, 2))


_BIDI_CPS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}


def _decode_variation_selectors(text: str) -> bytes:
    """Decode Variation Selectors (U+FE00..FE0F -> 0..15, U+E0100..E01EF -> 16..255)."""
    vals = bytearray()
    for ch in text:
        cp = ord(ch)
        if 0xFE00 <= cp <= 0xFE0F:
            vals.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            vals.append(cp - 0xE0100 + 16)
    return bytes(vals)


def _detect_bidi_controls(text: str) -> dict | None:
    hits: list[tuple[int, str]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in _BIDI_CPS:
            hits.append((idx, f"U+{cp:04X}"))
    if not hits:
        return None
    return {
        "count": len(hits),
        "codepoints": sorted({cp for _, cp in hits}),
        "positions": [idx for idx, _ in hits[:32]],
        "warning": "BiDi control chars present — preserve byte-for-byte in literals/keys; do not strip",
    }


def _try_unicode_encoding_repairs(raw_bytes: bytes | None, text: str) -> list[dict]:
    """Detect UTF-16 LE/BE endianness swaps and common Chinese mojibake (UTF-8 read as GBK/Latin-1)."""
    repairs: list[dict] = []
    seen: set[str] = {text.strip()}

    def _cjk_count(s: str) -> int:
        return sum(1 for ch in s if 0x4E00 <= ord(ch) <= 0x9FFF)

    base_raw = raw_bytes if raw_bytes is not None else text.encode("utf-8", errors="ignore")
    base_score = _text_score(base_raw[:512])
    base_cjk = _cjk_count(text[:512])

    # 1. UTF-16 endianness swap check
    if raw_bytes is not None and 4 <= len(raw_bytes) <= 65536 and len(raw_bytes) % 2 == 0:
        for enc in ("utf-16-be", "utf-16-le"):
            try:
                dec = raw_bytes.decode(enc)
                if not dec or "\x00" in dec:
                    continue
                db = dec.encode("utf-8", errors="replace")
                pr = _printable_ratio(db[:512])
                cjk = _cjk_count(dec[:512])
                fl = _extract_flags(db)
                if dec.strip() not in seen and (fl or (pr >= 0.85 and _text_score(db[:512]) > base_score + 0.5) or cjk > base_cjk + 1):
                    seen.add(dec.strip())
                    repairs.append({
                        "via": f"utf16_decode({enc})",
                        "score": _text_score(db[:512]),
                        "cjk_chars": cjk,
                        "preview": dec[:200],
                        "flags": fl,
                    })
            except UnicodeDecodeError:
                pass
        # Explicit byte-pair swap
        swapped = bytearray(len(raw_bytes))
        swapped[0::2] = raw_bytes[1::2]
        swapped[1::2] = raw_bytes[0::2]
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                dec = bytes(swapped).decode(enc)
                if not dec or "\x00" in dec:
                    continue
                db = dec.encode("utf-8", errors="replace")
                pr = _printable_ratio(db[:512])
                cjk = _cjk_count(dec[:512])
                fl = _extract_flags(db)
                if dec.strip() not in seen and (fl or (pr >= 0.85 and _text_score(db[:512]) > base_score + 0.5) or cjk > base_cjk + 1):
                    seen.add(dec.strip())
                    repairs.append({
                        "via": f"utf16_endian_swap({enc})",
                        "score": _text_score(db[:512]),
                        "cjk_chars": cjk,
                        "preview": dec[:200],
                        "flags": fl,
                    })
            except UnicodeDecodeError:
                pass

    # 2. Mojibake repair (UTF-8 mistakenly decoded as GBK / GB18030 / Latin-1)
    if any(ord(ch) > 127 for ch in text[:2048]):
        for wrong_enc in ("gbk", "latin-1", "gb18030", "cp1252"):
            try:
                fixed = text.encode(wrong_enc).decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                continue
            if not fixed or fixed.strip() in seen:
                continue
            fb = fixed.encode("utf-8", errors="replace")
            cjk = _cjk_count(fixed[:512])
            fl = _extract_flags(fb)
            if fl or cjk >= max(1, base_cjk) or (fixed != text and len(fixed) < len(text) and _printable_ratio(fb[:512]) >= 0.7):
                seen.add(fixed.strip())
                repairs.append({
                    "via": f"mojibake({wrong_enc}->utf-8)",
                    "score": _text_score(fb[:512]),
                    "cjk_chars": cjk,
                    "preview": fixed[:200],
                    "flags": fl,
                })
    return repairs[:10]


def _decode_zw(text: str) -> dict:
    seq = [ch for ch in text if ch in _ZW_CHARS]
    uniq = list(dict.fromkeys(seq))
    cands: list[dict] = []

    # Unicode Tag block smuggling (U+E0000..U+E007F)
    tag_chars = [chr(ord(ch) - 0xE0000) for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    if len(tag_chars) >= 2:
        tb = "".join(tag_chars).encode("utf-8", "replace")
        cands.append({
            "mapping": "unicode_tags_E0000",
            "score": _text_score(tb),
            "preview": _safe_preview(tb, 160),
        })

    # Unicode Variation Selectors stego (U+FE00..U+FE0F + U+E0100..U+E01EF)
    vs_bytes = _decode_variation_selectors(text)
    if len(vs_bytes) >= 2:
        cands.append({
            "mapping": "unicode_variation_selectors",
            "bytes": len(vs_bytes),
            "score": _text_score(vs_bytes),
            "preview": _safe_preview(vs_bytes, 160),
            "flags": _extract_flags(vs_bytes),
        })

    bidi_info = _detect_bidi_controls(text)

    # 3-char delimiter-separated binary
    if len(uniq) == 3:
        for delim in uniq:
            others = [u for u in uniq if u != delim]
            groups = [g for g in "".join(seq).split(delim) if g]
            if len(groups) < 2:
                continue
            for a, b in ((others[0], others[1]), (others[1], others[0])):
                vals = []
                ok_g = True
                for g in groups:
                    bstr = "".join("0" if c == a else "1" for c in g)
                    try:
                        v = int(bstr, 2)
                    except ValueError:
                        ok_g = False
                        break
                    if not (1 <= v <= 127):
                        ok_g = False
                        break
                    vals.append(v)
                if ok_g and len(vals) >= 2:
                    bs = bytes(vals)
                    cands.append({
                        "mapping": f"delim=U+{ord(delim):04X}, U+{ord(a):04X}->0, U+{ord(b):04X}->1",
                        "score": _text_score(bs),
                        "preview": _safe_preview(bs, 160),
                    })

    # 4-char quaternary (2-bit per symbol)
    if len(uniq) == 4:
        orders = [
            ("order_appear", uniq),
            ("order_appear_rev", list(reversed(uniq))),
            ("order_sorted", sorted(uniq)),
            ("order_sorted_rev", list(reversed(sorted(uniq)))),
        ]
        seen_ord: set[tuple[str, ...]] = set()
        for label, syms in orders:
            tkey = tuple(syms)
            if tkey in seen_ord:
                continue
            seen_ord.add(tkey)
            mp = {ch: format(idx, "02b") for idx, ch in enumerate(syms)}
            bits = "".join(mp[c] for c in seq if c in mp)
            if len(bits) >= 8:
                bs = bytes(int(bits[i : i + 8], 2) for i in range(0, (len(bits) // 8) * 8, 8))
                cands.append({
                    "mapping": f"quat_{label}",
                    "score": _text_score(bs),
                    "preview": _safe_preview(bs, 160),
                })

    # 2-char binary (top 2 most frequent ZW chars)
    if len(uniq) >= 2:
        counts = sorted(((seq.count(u), u) for u in uniq), reverse=True)
        z0, z1 = counts[0][1], counts[1][1]
        for a, b in ((z0, z1), (z1, z0)):
            bits = "".join("0" if c == a else ("1" if c == b else "") for c in seq)
            for width in (8, 7):
                if len(bits) >= width:
                    bs = bytes(int(bits[i : i + width], 2) for i in range(0, (len(bits) // width) * width, width))
                    cands.append({
                        "mapping": f"U+{ord(a):04X}->0, U+{ord(b):04X}->1, {width}bit",
                        "score": _text_score(bs),
                        "preview": _safe_preview(bs, 160),
                    })
    cands.sort(key=lambda x: x["score"], reverse=True)
    zw_res: dict = {
        "zw_count": len(seq),
        "tag_count": len(tag_chars),
        "variation_selector_bytes": len(vs_bytes),
        "unique_codepoints": [f"U+{ord(u):04X}" for u in uniq],
        "candidates": cands[:10],
    }
    if bidi_info is not None:
        zw_res["bidi_controls"] = bidi_info
    return zw_res


def _decode_b32steg(text: str) -> dict:
    b32_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    bits = ""
    used_lines = 0
    for ln in text.splitlines():
        s = ln.strip().upper()
        if len(s) < 8 or len(s) % 8 != 0 or not re.fullmatch(r"[A-Z2-7]+={0,6}", s):
            continue
        used_lines += 1
        eq = s.count("=")
        if eq == 1:
            bits += format(b32_alpha.index(s[-2]) & 0x07, "03b")
        elif eq == 3:
            bits += format(b32_alpha.index(s[-4]) & 0x01, "01b")
        elif eq == 4:
            bits += format(b32_alpha.index(s[-5]) & 0x0F, "04b")
        elif eq == 6:
            bits += format(b32_alpha.index(s[-7]) & 0x03, "02b")
    nbytes = len(bits) // 8
    raw = bytes(int(bits[i * 8 : (i + 1) * 8], 2) for i in range(nbytes)) if nbytes else b""
    return {
        "valid_b32_lines": used_lines,
        "extracted_bits": len(bits),
        "decoded_preview": _safe_preview(raw, 200) if raw else "",
        "flags": _extract_flags(raw),
    }


def _decode_b64steg(text: str) -> dict:
    b64_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    bits = ""
    used_lines = 0
    for ln in text.splitlines():
        s = ln.strip()
        if len(s) < 4 or len(s) % 4 != 0 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s):
            continue
        used_lines += 1
        eq = s.count("=")
        if eq == 1:
            val = b64_alpha.index(s[-2])
            bits += format(val & 0x3, "02b")
        elif eq == 2:
            val = b64_alpha.index(s[-3])
            bits += format(val & 0xF, "04b")
    nbytes = len(bits) // 8
    raw = bytes(int(bits[i * 8 : (i + 1) * 8], 2) for i in range(nbytes)) if nbytes else b""
    return {
        "valid_b64_lines": used_lines,
        "extracted_bits": len(bits),
        "decoded_preview": _safe_preview(raw, 200) if raw else "",
        "flags": _extract_flags(raw),
    }


def _decode_snow(text: str, file_path: str | None, password: str | None) -> dict:
    ws_bits_0 = ""
    for ln in text.splitlines():
        m = re.search(r"([ \t]+)$", ln)
        if m:
            ws_bits_0 += "".join("0" if c == " " else "1" for c in m.group(1))
    cands: list[dict] = []
    if len(ws_bits_0) >= 8:
        for inv, label in ((False, "space->0,tab->1"), (True, "tab->0,space->1")):
            bstr = "".join("1" if (c == "0") == inv else "0" for c in ws_bits_0)
            raw = bytes(int(bstr[i : i + 8], 2) for i in range(0, (len(bstr) // 8) * 8, 8))
            cands.append({"mapping": label, "score": _text_score(raw), "preview": _safe_preview(raw, 160)})
    cands.sort(key=lambda x: x["score"], reverse=True)
    snow_cli = ""
    if SNOW_EXE.is_file() and file_path:
        cmd = [str(SNOW_EXE), "-C"]
        if password:
            cmd.extend(["-p", password])
        cmd.append(file_path)
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        if r.returncode == 0 and r.stdout.strip():
            snow_cli = r.stdout.strip()[:400]
    return {"trailing_ws_bits": len(ws_bits_0), "binary_candidates": cands[:4], "snow_exe_output": snow_cli}


def _single_layer_decoders(s: str) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    t = s.strip()
    if not t:
        return out
    compact = re.sub(r"\s+", "", t)

    # Hex
    if len(compact) >= 4 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        try:
            out.append(("hex", bytes.fromhex(compact)))
        except Exception:
            pass
    # Base64 / Base64url
    if len(compact) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        pad = compact + "=" * ((4 - len(compact) % 4) % 4)
        for nm, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
            try:
                out.append((nm, fn(pad)))
            except Exception:
                pass
    # Base32
    if len(compact) >= 8 and re.fullmatch(r"[A-Za-z2-7=]+", compact):
        try:
            out.append(("base32", base64.b32decode(compact.upper() + "=" * ((8 - len(compact) % 8) % 8))))
        except Exception:
            pass
    # Base85 / Ascii85
    for nm, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
        try:
            out.append((nm, fn(compact.encode("ascii"))))
        except Exception:
            pass
    # Base45 / Base58 / Base91
    try:
        import base45
        out.append(("base45", base45.b45decode(t)))
    except Exception:
        pass
    try:
        import base58
        out.append(("base58", base58.b58decode(compact)))
    except Exception:
        pass
    try:
        import base91
        out.append(("base91", bytes(base91.decode(t))))
    except Exception:
        pass
    # Base92 (pure-Python 13-bit pair decoder)
    _b92_alpha = "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_abcdefghijklmnopqrstuvwxyz{|}"
    if len(compact) >= 2 and all(ch in _b92_alpha or ch == "~" for ch in compact) and compact != "~":
        try:
            bitstr = ""
            for i in range(0, len(compact), 2):
                if i + 1 >= len(compact):
                    if compact[i] != "~":
                        v = _b92_alpha.index(compact[i])
                        bitstr += format(v, "06b")
                else:
                    v = _b92_alpha.index(compact[i]) * 91 + _b92_alpha.index(compact[i + 1])
                    bitstr += format(v, "013b")
            raw92 = bytes(int(bitstr[j : j + 8], 2) for j in range(0, (len(bitstr) // 8) * 8, 8))
            if raw92 and (FLAG_RE.search(raw92) or _printable_ratio(raw92) >= 0.8):
                out.append(("base92", raw92))
        except Exception:
            pass
    # Base36 / Base62
    if 4 <= len(compact) <= 256 and re.fullmatch(r"[0-9A-Za-z]+", compact):
        try:
            n36 = int(compact, 36)
            b36 = n36.to_bytes((n36.bit_length() + 7) // 8 or 1, "big")
            if FLAG_RE.search(b36) or _printable_ratio(b36) >= 0.85:
                out.append(("base36", b36))
        except Exception:
            pass
        try:
            _b62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            n62 = 0
            for ch in compact:
                n62 = n62 * 62 + _b62.index(ch)
            b62 = n62.to_bytes((n62.bit_length() + 7) // 8 or 1, "big")
            if FLAG_RE.search(b62) or _printable_ratio(b62) >= 0.85:
                out.append(("base62", b62))
        except Exception:
            pass
    # Uuencode
    uu_lines = [ln for ln in t.splitlines() if ln.strip()]
    if "begin " in t or (len(uu_lines) >= 1 and all(32 <= ord(ln[0]) <= 96 for ln in uu_lines if ln != "`" and ln != "end")):
        try:
            u_buf = bytearray()
            for ln in uu_lines:
                if ln.startswith("begin ") or ln in ("`", "end"):
                    continue
                u_buf.extend(binascii.a2b_uu(ln + "\n"))
            if u_buf and (FLAG_RE.search(bytes(u_buf)) or _printable_ratio(bytes(u_buf)) >= 0.7):
                out.append(("uuencode", bytes(u_buf)))
        except Exception:
            pass
    # XXencode
    if all(ch in _XX_ALPHA + "\r\n " for ch in t) and len(uu_lines) >= 1 and any(ln[0] in _XX_ALPHA for ln in uu_lines):
        try:
            xx_buf = bytearray()
            ok_xx = True
            for ln in uu_lines:
                s_ln = ln.strip()
                if not s_ln or s_ln.startswith("begin ") or s_ln in ("+", "end"):
                    continue
                count = _XX_ALPHA.index(s_ln[0])
                if count == 0 or count > 45:
                    continue
                body = s_ln[1:]
                if len(body) < 4:
                    ok_xx = False
                    break
                cur_row = bytearray()
                for j in range(0, len(body), 4):
                    chunk = body[j : j + 4]
                    if len(chunk) < 4:
                        break
                    v0, v1, v2, v3 = (_XX_ALPHA.index(c) for c in chunk)
                    cur_row.append(((v0 << 2) | (v1 >> 4)) & 0xFF)
                    cur_row.append((((v1 & 0xF) << 4) | (v2 >> 2)) & 0xFF)
                    cur_row.append((((v2 & 0x3) << 6) | v3) & 0xFF)
                xx_buf.extend(cur_row[:count])
            if ok_xx and xx_buf and (FLAG_RE.search(bytes(xx_buf)) or _printable_ratio(bytes(xx_buf)) >= 0.75):
                out.append(("xxencode", bytes(xx_buf)))
        except Exception:
            pass
    # Escape %uXXXX & Unicode \uXXXX / \u{XXXX} / U+XXXX
    if any(tok in t for tok in ("%u", "\\u", "U+")):
        u_dec = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), t)
        u_dec = re.sub(r"\\u\{([0-9a-fA-F]{1,6})\}", lambda m: chr(int(m.group(1), 16)), u_dec)
        u_dec = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), u_dec)
        u_dec = re.sub(r"U\+([0-9a-fA-F]{4,6})", lambda m: chr(int(m.group(1), 16)), u_dec)
        if u_dec != t:
            out.append(("unicode_escape", u_dec.encode("utf-8", "replace")))
    # Cloud-Shadow Cipher (01248)
    if re.fullmatch(r"[01248\s]+", t) and "0" in t and any(d in t for d in "1248"):
        cs_groups = [g for g in re.sub(r"\s+", "", t).split("0") if g]
        cs_sums = [sum(int(ch) for ch in g) for g in cs_groups]
        if cs_sums and all(1 <= s_v <= 26 for s_v in cs_sums):
            out.append(("cloud_shadow", "".join(_CLOUD_ALPHA[s_v - 1] for s_v in cs_sums).encode("ascii")))
    # Tap Code (5x5 Polybius, digits 1..5)
    tp_digits = re.findall(r"[1-5]", t)
    if re.fullmatch(r"[1-5\s,;\-/]+", t) and len(tp_digits) >= 4 and len(tp_digits) % 2 == 0:
        tap_chars = [_TAP_GRID[int(tp_digits[j]) - 1][int(tp_digits[j + 1]) - 1] for j in range(0, len(tp_digits), 2)]
        out.append(("tap_code", "".join(tap_chars).encode("ascii")))
    # Base100 emoji
    if all(0x1F300 <= ord(ch) <= 0x1F4FF for ch in t) and len(t) >= 2:
        try:
            raw = bytearray()
            for ch in t:
                b = ch.encode("utf-8")
                if len(b) == 4:
                    raw.append((b[2] - 0x8F) * 64 + (b[3] - 0x80) - 55)
            if raw:
                out.append(("base100", bytes(raw)))
        except Exception:
            pass
    # Binary / Octal / Decimal
    if re.fullmatch(r"[01\s]+", t):
        bs_s = re.sub(r"\s+", "", t)
        if len(bs_s) >= 8 and len(bs_s) % 8 == 0:
            out.append(("binary", bytes(int(bs_s[i : i + 8], 2) for i in range(0, len(bs_s), 8))))
    toks = t.split()
    if len(toks) >= 2 and all(re.fullmatch(r"\d{1,3}", x) for x in toks):
        vals = [int(x) for x in toks]
        if all(0 <= v <= 255 for v in vals):
            out.append(("decimal", bytes(vals)))
    # Periodic-table atomic numbers (1..118 -> element symbols)
    _ELEMENTS = (
        "H", "He", "Li", "Be", "B", "C", "N", "O", "F", "Ne",
        "Na", "Mg", "Al", "Si", "P", "S", "Cl", "Ar", "K", "Ca",
        "Sc", "Ti", "V", "Cr", "Mn", "Fe", "Co", "Ni", "Cu", "Zn",
        "Ga", "Ge", "As", "Se", "Br", "Kr", "Rb", "Sr", "Y", "Zr",
        "Nb", "Mo", "Tc", "Ru", "Rh", "Pd", "Ag", "Cd", "In", "Sn",
        "Sb", "Te", "I", "Xe", "Cs", "Ba", "La", "Ce", "Pr", "Nd",
        "Pm", "Sm", "Eu", "Gd", "Tb", "Dy", "Ho", "Er", "Tm", "Yb",
        "Lu", "Hf", "Ta", "W", "Re", "Os", "Ir", "Pt", "Au", "Hg",
        "Tl", "Pb", "Bi", "Po", "At", "Rn", "Fr", "Ra", "Ac", "Th",
        "Pa", "U", "Np", "Pu", "Am", "Cm", "Bk", "Cf", "Es", "Fm",
        "Md", "No", "Lr", "Rf", "Db", "Sg", "Bh", "Hs", "Mt", "Ds",
        "Rg", "Cn", "Nh", "Fl", "Mc", "Lv", "Ts", "Og",
    )
    if re.fullmatch(r"[\d\s,;:/|\-\[\]()]+", t):
        ptoks = re.findall(r"\d+", t)
        if len(ptoks) >= 3:
            pvals = [int(x) for x in ptoks]
            if all(1 <= v <= 118 for v in pvals) and any(v <= 31 for v in pvals):
                out.append(("periodic_elements", "".join(_ELEMENTS[v - 1] for v in pvals).encode("ascii")))
    # URL / HTML / QP
    if "%" in t:
        u = urllib.parse.unquote(t)
        if u != t:
            out.append(("url", u.encode("utf-8", "replace")))
    if "&" in t and ";" in t:
        hu = html.unescape(t)
        if hu != t:
            out.append(("html", hu.encode("utf-8", "replace")))
    if "=" in t:
        try:
            q = quopri.decodestring(t.encode("latin1"))
            if q != t.encode("latin1") and _printable_ratio(q) > 0.7:
                out.append(("quoted-printable", q))
        except Exception:
            pass
    # Morse
    if re.fullmatch(r"[.\-/\s]+", t) and ("." in t or "-" in t):
        ms = "".join(" " if tok == "/" else _MORSE_MAP.get(tok, "") for tok in t.split())
        if ms:
            out.append(("morse", ms.encode("ascii", "replace")))
    # Bacon
    bc = re.sub(r"\s+", "", t).upper()
    if len(bc) >= 10 and len(bc) % 5 == 0 and re.fullmatch(r"[AB]+", bc):
        dec = "".join(_BACON_MAP.get(bc[i : i + 5], "?") for i in range(0, len(bc), 5))
        out.append(("bacon", dec.encode("ascii", "replace")))
    # Brainfuck / Ook!
    if "Ook" in t:
        bf = _ook_to_bf(t)
        if bf:
            res = _run_brainfuck(bf)
            if res:
                out.append(("ook", res.encode("utf-8", "replace")))
    elif len(t) >= 10 and set(t) <= set("><+-.,[]\r\n\t "):
        res = _run_brainfuck(t)
        if res:
            out.append(("brainfuck", res.encode("utf-8", "replace")))
    # Core Socialist Values
    csv_dec = _decode_csv_values(t)
    if csv_dec:
        out.append(("socialist_values", csv_dec.encode("utf-8", "replace")))
    # Unicode Braille
    if any(0x2800 <= ord(ch) <= 0x28FF for ch in t):
        br_bytes = bytes((ord(ch) - 0x2800) & 0xFF for ch in t if 0x2800 <= ord(ch) <= 0x28FF)
        out.append(("braille_raw", br_bytes))
    # ROT13 / ROT47 / Atbash / Caesar (1..25) / Rail Fence (2..10)
    if re.search(r"[A-Za-z]", t):
        r13 = t.translate(str.maketrans(string.ascii_uppercase + string.ascii_lowercase, string.ascii_uppercase[13:] + string.ascii_uppercase[:13] + string.ascii_lowercase[13:] + string.ascii_lowercase[:13]))
        out.append(("rot13", r13.encode("utf-8", "replace")))
        atb = t.translate(str.maketrans(string.ascii_uppercase + string.ascii_lowercase, string.ascii_uppercase[::-1] + string.ascii_lowercase[::-1]))
        out.append(("atbash", atb.encode("utf-8", "replace")))
        if len(t) <= 2000:
            best_c: tuple[float, int, bytes] | None = None
            for k in range(1, 26):
                if k == 13:
                    continue
                tb = str.maketrans(
                    string.ascii_uppercase + string.ascii_lowercase,
                    string.ascii_uppercase[k:] + string.ascii_uppercase[:k] + string.ascii_lowercase[k:] + string.ascii_lowercase[:k],
                )
                cb = t.translate(tb).encode("utf-8", "replace")
                sc = _text_score(cb)
                if best_c is None or sc > best_c[0]:
                    best_c = (sc, k, cb)
            if best_c is not None:
                out.append((f"caesar_{best_c[1]}", best_c[2]))
        if len(t) <= 2000:
            base_q_sc = _text_score(t.encode("utf-8", "replace"))
            _qw_src = "qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM"
            _qw_dst = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            q_dec = t.translate(str.maketrans(_qw_src, _qw_dst)).encode("utf-8", "replace")
            q_enc = t.translate(str.maketrans(_qw_dst, _qw_src)).encode("utf-8", "replace")
            q_best = max((("qwerty_dec", q_dec), ("qwerty_enc", q_enc)), key=lambda x: _text_score(x[1]))
            if FLAG_RE.search(q_best[1]) or _text_score(q_best[1]) >= base_q_sc + 0.8:
                out.append(q_best)
        if len(t) <= 1000:
            base_af_sc = _text_score(t.encode("utf-8", "replace"))
            best_af: tuple[float, int, int, bytes] | None = None
            for a_c in (3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
                a_inv = pow(a_c, -1, 26)
                for b_c in range(26):
                    chars_af = []
                    for ch in t:
                        if "A" <= ch <= "Z":
                            chars_af.append(chr(65 + (a_inv * (ord(ch) - 65 - b_c)) % 26))
                        elif "a" <= ch <= "z":
                            chars_af.append(chr(97 + (a_inv * (ord(ch) - 97 - b_c)) % 26))
                        else:
                            chars_af.append(ch)
                    ab = "".join(chars_af).encode("utf-8", "replace")
                    sc_af = _text_score(ab)
                    if best_af is None or sc_af > best_af[0]:
                        best_af = (sc_af, a_c, b_c, ab)
            if best_af is not None and (FLAG_RE.search(best_af[3]) or best_af[0] >= base_af_sc + 1.5):
                out.append((f"affine_a{best_af[1]}_b{best_af[2]}", best_af[3]))
    if any(33 <= ord(c) <= 126 for c in t):
        r47 = "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in t)
        out.append(("rot47", r47.encode("utf-8", "replace")))
    if 6 <= len(t) <= 500 and "\n" not in t:
        base_sc = _text_score(t.encode("utf-8", "replace"))
        best_rf: tuple[float, int, bytes] | None = None
        L = len(t)
        for rails in range(2, min(11, L)):
            pat = []
            r_idx, step = 0, 1
            for _ in range(L):
                pat.append(r_idx)
                if r_idx == 0:
                    step = 1
                elif r_idx == rails - 1:
                    step = -1
                r_idx += step
            counts_r = [pat.count(r) for r in range(rails)]
            rows_r: list[list[str]] = []
            off_r = 0
            for c_r in counts_r:
                rows_r.append(list(t[off_r : off_r + c_r]))
                off_r += c_r
            pos_r = [0] * rails
            dec_rf = []
            for r_cur in pat:
                dec_rf.append(rows_r[r_cur][pos_r[r_cur]])
                pos_r[r_cur] += 1
            rf_b = "".join(dec_rf).encode("utf-8", "replace")
            sc_rf = _text_score(rf_b)
            if best_rf is None or sc_rf > best_rf[0]:
                best_rf = (sc_rf, rails, rf_b)
        if best_rf is not None and (FLAG_RE.search(best_rf[2]) or best_rf[0] > base_sc + 1.0):
            out.append((f"railfence_{best_rf[1]}", best_rf[2]))
    return out


def cmd_textsteg(args) -> int:
    text = args.text or ""
    raw_file_bytes: bytes | None = None
    if args.file:
        fp = Path(args.file)
        if not fp.is_file():
            print(json.dumps({"ok": False, "error": f"file not found: {fp}"}, ensure_ascii=False))
            return 1
        raw_file_bytes = fp.read_bytes()
        text = raw_file_bytes.decode("utf-8", errors="replace")
    mode = args.mode
    out: dict = {"ok": True, "mode": mode, "input_len": len(text)}

    if getattr(args, "alphabet", None):
        alpha = str(args.alphabet).strip()
        if len(alpha) == 64 and len(set(alpha)) == 64:
            std_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            trans = str.maketrans(alpha, std_alpha)
            compact_cb = re.sub(r"\s+", "", text).translate(trans)
            compact_cb += "=" * ((4 - len(compact_cb) % 4) % 4)
            try:
                raw_cb = base64.b64decode(compact_cb)
                out["custom_base64"] = {
                    "alphabet_len": 64,
                    "bytes": len(raw_cb),
                    "magic": _sniff_magic(raw_cb),
                    "flags": _extract_flags(raw_cb),
                    "preview": _safe_preview(raw_cb, 200),
                }
            except Exception as exc:
                out["custom_base64"] = {"error": str(exc)}
        else:
            out["custom_base64"] = {"error": f"alphabet must have 64 unique chars (got len={len(alpha)}, uniq={len(set(alpha))})"}

    if mode in ("auto", "zw"):
        out["zw"] = _decode_zw(text)
    if mode in ("auto", "zw", "esoteric"):
        enc_repairs = _try_unicode_encoding_repairs(raw_file_bytes, text)
        if enc_repairs:
            out["unicode_repairs"] = enc_repairs
    if mode in ("auto", "b64steg"):
        out["b64steg"] = _decode_b64steg(text)
    if mode in ("auto", "b64steg", "b32steg"):
        out["b32steg"] = _decode_b32steg(text)
    if mode in ("auto", "snow"):
        out["snow"] = _decode_snow(text, args.file, args.password)
    _ttl_valid_set = {62, 63, 64, 126, 127, 128, 190, 191, 192, 253, 254, 255}
    if mode == "ttl":
        tvals = [int(x) for x in re.findall(r"\d+", text)]
        if tvals and all(0 <= v <= 255 for v in tvals):
            out["ttl"] = _decode_ttl_values(tvals)
    elif (
        mode == "auto"
        and re.fullmatch(r"[\d\s,;]+", text.strip())
        and len(re.findall(r"\d+", text)) >= 8
    ):
        tvals = [int(x) for x in re.findall(r"\d+", text)]
        if tvals and all(0 <= v <= 255 for v in tvals) and (
            all(v in _ttl_valid_set for v in tvals) or len(set(tvals)) == 2
        ):
            out["ttl"] = _decode_ttl_values(tvals)
    if mode in ("auto", "esoteric", "cipher"):
        scored = []
        for via, raw_b in _single_layer_decoders(text):
            scored.append({"via": via, "score": _text_score(raw_b), "preview": _safe_preview(raw_b, 200), "flags": _extract_flags(raw_b)})
        scored.sort(key=lambda x: x["score"], reverse=True)
        out["decoders"] = scored[:12]
    if mode in ("auto", "chain"):
        cur = text.strip()
        trace: list[dict] = []
        seen = {cur}
        skip_chain_via = {"rot13", "rot47", "atbash", "braille_raw"}
        for _step in range(8):
            cands = [
                (via, b)
                for via, b in _single_layer_decoders(cur)
                if (via not in skip_chain_via and not via.startswith(("caesar_", "railfence_", "qwerty_", "affine_"))) or FLAG_RE.search(b)
            ]
            best = None
            best_sc = -1e9
            for via, b in cands:
                s_dec = b.decode("utf-8", errors="replace").strip()
                if not s_dec or s_dec in seen:
                    continue
                sc = _text_score(b)
                if sc > best_sc and _printable_ratio(b) >= 0.7:
                    best_sc = sc
                    best = (via, s_dec, b)
            if best is None:
                break
            via, s_dec, raw_b = best
            seen.add(s_dec)
            trace.append({"via": via, "score": best_sc, "preview": s_dec[:200], "flags": _extract_flags(raw_b)})
            cur = s_dec
            if FLAG_STR_RE.search(cur):
                break
        out["chain"] = {"steps": len(trace), "trace": trace, "final": cur[:300]}

    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# 7. forensics (PDF / Office / Docker whiteout / SQLite / Git / EVTX / Registry)
# --------------------------------------------------------------------------- #

def _parse_sqlite_wal(wal_path: Path) -> dict:
    """Parse SQLite Write-Ahead Log (-wal) header/frames and carve printable strings & flags."""
    raw = wal_path.read_bytes()
    if len(raw) < 32:
        return {"ok": False, "error": f"file too small for SQLite WAL: {len(raw)} B"}
    magic = raw[:4]
    if magic not in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
        return {"ok": False, "error": f"unexpected WAL magic: {magic.hex()}"}
    fmt_ver, page_size, ckpt_seq, salt1, salt2, csum1, csum2 = struct.unpack(">IIIIIII", raw[4:32])
    if page_size == 0 or page_size > 65536:
        page_size = 4096
    frame_size = 24 + page_size
    frame_count = max(0, (len(raw) - 32) // frame_size)
    # Also scan full WAL buffer for printable runs & flags even if partial trailing frame exists.
    flags_hit = _extract_flags(raw)
    strings_hit: list[str] = []
    for m_s in re.finditer(rb"[\x20-\x7e]{6,120}", raw[32:]):
        s = m_s.group(0).decode("ascii", errors="ignore").strip()
        if s and s not in strings_hit:
            strings_hit.append(s)
            if len(strings_hit) >= 50:
                break
    return {
        "ok": True,
        "magic": magic.hex(),
        "endian": "big_checksum" if magic == b"\x37\x7f\x06\x83" else "little_checksum",
        "format_version": fmt_ver,
        "page_size": page_size,
        "checkpoint_seq": ckpt_seq,
        "frame_count": frame_count,
        "flags": sorted(set(flags_hit)),
        "strings_sample": strings_hit,
    }


def _scan_boltdb_etcd(fp: Path) -> dict:
    """Read-only BoltDB / Kubernetes etcd snapshot inspector (keys, flags, private-key redaction)."""
    raw = fp.read_bytes()[: 16 * 1024 * 1024]
    bolt_magic = b"\xed\xda\x0c\xed"
    has_magic_p0 = len(raw) >= 20 and raw[16:20] == bolt_magic
    has_magic_p1 = len(raw) >= 4116 and raw[4112:4116] == bolt_magic
    key_paths: list[str] = []
    for m_k in re.finditer(rb"/registry/[A-Za-z0-9._/\-]{2,120}", raw):
        kp = m_k.group(0).decode("ascii", errors="ignore")
        if kp not in key_paths:
            key_paths.append(kp)
            if len(key_paths) >= 60:
                break
    redacted_raw = re.sub(
        rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        b"[REDACTED_PRIVATE_KEY]",
        raw,
        flags=re.S,
    )
    flags_hit = _extract_flags(redacted_raw)
    previews: list[str] = []
    for m_p in re.finditer(rb"[\x20-\x7e]{8,140}", redacted_raw):
        s = m_p.group(0).decode("ascii", errors="ignore").strip()
        if any(tok in s.lower() for tok in ("/registry/", "flag{", "ctf{", "secret", "token", "serviceaccount", "etcd")):
            if s not in previews:
                previews.append(s)
                if len(previews) >= 40:
                    break
    return {
        "ok": True,
        "bolt_magic_found": has_magic_p0 or has_magic_p1,
        "magic_page": 0 if has_magic_p0 else (1 if has_magic_p1 else None),
        "bytes_scanned": len(raw),
        "registry_keys_count": len(key_paths),
        "registry_keys": key_paths,
        "flags": sorted(set(flags_hit)),
        "previews": previews,
    }


def cmd_forensics(args) -> int:
    fp = Path(args.file)
    if not fp.exists():
        print(json.dumps({"ok": False, "error": f"path not found: {fp}"}, ensure_ascii=False))
        return 1
    out_dir = Path(args.out_dir) if args.out_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    kind = args.kind
    if kind == "auto":
        ext = fp.suffix.lower()
        if fp.is_dir() and (
            fp.name == ".git"
            or (fp / ".git").is_dir()
            or ((fp / "HEAD").is_file() and (fp / "objects").is_dir())
        ):
            kind = "git"
        elif ext == ".pdf":
            kind = "pdf"
        elif ext in (".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt"):
            kind = "office"
        elif ext in (".sqlite", ".sqlite3", ".db"):
            if fp.is_file() and fp.read_bytes()[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
                kind = "sqlite_wal"
            elif fp.is_file():
                _bhead = fp.read_bytes()[:4120]
                if (len(_bhead) >= 20 and _bhead[16:20] == b"\xed\xda\x0c\xed") or (len(_bhead) >= 4116 and _bhead[4112:4116] == b"\xed\xda\x0c\xed"):
                    kind = "etcd"
                else:
                    kind = "sqlite"
            else:
                kind = "sqlite"
        elif fp.name.lower().endswith(("-wal", ".wal")):
            kind = "sqlite_wal"
        elif ext == ".evtx":
            kind = "evtx"
        elif ext in (".jsonl", ".ndjson"):
            sample_j = fp.read_text(encoding="utf-8", errors="ignore")[:4096] if fp.is_file() else ""
            kind = "sysmon_ir" if ('"EventID"' in sample_j and ('"ProcessGuid"' in sample_j or "Sysmon" in sample_j)) else "weblog"
        elif ext == ".log":
            sample = fp.read_text(encoding="utf-8", errors="ignore")[:2048] if fp.is_file() else ""
            kind = "weblog" if re.search(r'"(?:GET|POST|PUT|HEAD)\s+\S+\s+HTTP/', sample) else "docker"
        elif ext == ".kdbx":
            kind = "kdbx"
        elif ext == ".7z":
            kind = "7z"
        elif ext in (".marshal", ".pyc"):
            kind = "marshal"
        elif ext in (".tar", ".tgz") or fp.is_dir():
            kind = "docker"
        else:
            hdr = fp.read_bytes()[:4120] if fp.is_file() else b""
            if hdr.startswith(b"%PDF-"):
                kind = "pdf"
            elif hdr.startswith(b"SQLite format 3"):
                kind = "sqlite"
            elif hdr[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
                kind = "sqlite_wal"
            elif (len(hdr) >= 20 and hdr[16:20] == b"\xed\xda\x0c\xed") or (len(hdr) >= 4116 and hdr[4112:4116] == b"\xed\xda\x0c\xed"):
                kind = "etcd"
            elif hdr.startswith(b"ElfFile\x00"):
                kind = "evtx"
            elif hdr.startswith(b"regf"):
                kind = "reg"
            elif hdr[:8] == b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5":
                kind = "kdbx"
            elif hdr[:6] == b"\x37\x7a\xbc\xaf\x27\x1c":
                kind = "7z"
            elif hdr[:4] in (b"\xe3\x00\x00\x00", b"\x63\x00\x00\x00"):
                kind = "marshal"
            else:
                kind = "docker"

    res: dict = {"ok": True, "file": str(fp), "kind": kind}

    if kind == "7z":
        s7: dict = {"ok": False, "entries": [], "encrypted_header": False}
        try:
            import py7zr

            pw = args.password or None
            with py7zr.SevenZipFile(fp, mode="r", password=pw) as szf:
                s7["ok"] = True
                s7["encrypted"] = bool(szf.needs_password())
                infos = szf.list()
                s7["entry_count"] = len(infos)
                s7["entries"] = [
                    {
                        "name": inf.filename,
                        "size": int(inf.uncompressed),
                        "compressed": int(inf.compressed or 0),
                        "is_dir": bool(inf.is_directory),
                    }
                    for inf in infos[:100]
                ]
                if out_dir and (pw or not szf.needs_password()):
                    szf.extractall(path=out_dir)
                    s7["extracted_to"] = str(out_dir)
        except Exception as exc:
            emsg = str(exc)
            if "password" in emsg.lower() or "PasswordRequired" in type(exc).__name__:
                s7["encrypted_header"] = True
            s7["error"] = f"{type(exc).__name__}: {emsg}"
        res["7z"] = s7

    elif kind == "pdf":
        import fitz

        raw = fp.read_bytes()
        eof_cnt = raw.count(b"%%EOF")
        doc = fitz.open(str(fp))
        invisible: list[str] = []
        annots: list[str] = []
        full_text: list[str] = []
        for pno, page in enumerate(doc):
            full_text.append(page.get_text())
            d = page.get_text("dict")
            for blk in d.get("blocks", []):
                for ln in blk.get("lines", []):
                    for sp in ln.get("spans", []):
                        col = int(sp.get("color", 0))
                        sz = float(sp.get("size", 12.0))
                        stxt = sp.get("text", "").strip()
                        if stxt and (col == 0xFFFFFF or col >= 0xF5F5F5 or sz < 2.0):
                            invisible.append(f"p{pno + 1}(color=0x{col:06x},size={sz:.1f}): {stxt}")
            for an in (page.annots() or []):
                info = an.info or {}
                if info.get("content"):
                    annots.append(f"p{pno + 1}: {info['content']}")
        embedded: list[str] = []
        for name in doc.embfile_names():
            embedded.append(name)
            if out_dir:
                (out_dir / f"emb_{Path(name).name}").write_bytes(doc.embfile_get(name))
        joined = "\n".join(full_text + invisible + annots)
        all_flags = list(_extract_flags(joined.encode("utf-8", "replace") + raw))
        earlier_revisions: list[dict] = []
        if eof_cnt >= 2:
            eof_ends: list[int] = []
            pos_e = 0
            while True:
                idx_e = raw.find(b"%%EOF", pos_e)
                if idx_e < 0:
                    break
                end_e = idx_e + 5
                while end_e < len(raw) and raw[end_e : end_e + 1] in (b"\r", b"\n"):
                    end_e += 1
                eof_ends.append(end_e)
                pos_e = end_e
            final_lines = {ln.strip() for ln in joined.splitlines() if ln.strip()}
            for rev_idx, rev_end in enumerate(eof_ends[:-1][:12], start=1):
                rev_bytes = raw[:rev_end]
                if out_dir:
                    (out_dir / f"pdf_rev_{rev_idx}.pdf").write_bytes(rev_bytes)
                rev_info: dict = {"revision": rev_idx, "byte_end": rev_end}
                try:
                    rdoc = fitz.open(stream=rev_bytes, filetype="pdf")
                    rev_text_parts: list[str] = []
                    for rpage in rdoc:
                        rev_text_parts.append(rpage.get_text())
                        for ran in (rpage.annots() or []):
                            rinfo = ran.info or {}
                            if rinfo.get("content"):
                                rev_text_parts.append(str(rinfo["content"]))
                    rev_pages = len(rdoc)
                    rdoc.close()
                    rev_joined = "\n".join(rev_text_parts)
                    rev_flags = _extract_flags(rev_joined.encode("utf-8", "replace") + rev_bytes)
                    diff_lines = [ln.strip() for ln in rev_joined.splitlines() if ln.strip() and ln.strip() not in final_lines]
                    rev_info.update({
                        "pages": rev_pages,
                        "diff_lines_count": len(diff_lines),
                        "diff_preview": " | ".join(diff_lines[:8])[:320],
                        "flags": rev_flags,
                    })
                    for rf in rev_flags:
                        if rf not in all_flags:
                            all_flags.append(rf)
                except Exception as exc:
                    rev_info["error"] = f"{type(exc).__name__}: {exc}"
                earlier_revisions.append(rev_info)
        res["pdf"] = {
            "pages": len(doc),
            "eof_revisions": eof_cnt,
            "metadata": doc.metadata,
            "has_js": b"/JavaScript" in raw or b"/JS" in raw or b"/OpenAction" in raw,
            "invisible_spans": invisible[:40],
            "annotations": annots[:40],
            "embedded_files": embedded,
            "flags": all_flags,
        }
        if earlier_revisions:
            res["pdf"]["earlier_revisions"] = earlier_revisions
        doc.close()

    elif kind == "office":
        office_out: dict = {"hidden_sheets": [], "comments": [], "vanish_or_deltext": [], "custom_xml": [], "vba_detected": False}
        if zipfile.is_zipfile(fp):
            with zipfile.ZipFile(fp, "r") as zf:
                names = zf.namelist()
                office_out["entries"] = names[:80]
                for nm in names:
                    low = nm.lower()
                    if low.endswith(".xml") and any(k in low for k in ("comment", "docprops", "customxml", "workbook.xml", "document.xml", "word/header", "word/footer")):
                        xml_t = zf.read(nm).decode("utf-8", errors="replace")
                        if "workbook.xml" in low:
                            for m in re.finditer(r'<sheet[^>]*state="(?:hidden|veryHidden)"[^>]*>', xml_t):
                                office_out["hidden_sheets"].append(m.group(0))
                        if "comment" in low:
                            office_out["comments"].append(re.sub(r"<[^>]+>", " ", xml_t)[:300])
                        if "customxml" in low:
                            office_out["custom_xml"].append(re.sub(r"<[^>]+>", " ", xml_t)[:300])
                        if "document.xml" in low or "word/header" in low or "word/footer" in low:
                            for m in re.finditer(r"<w:delText[^>]*>(.*?)</w:delText>", xml_t):
                                office_out["vanish_or_deltext"].append(m.group(1))
                            try:
                                import xml.etree.ElementTree as ET

                                root_x = ET.fromstring(xml_t)
                                for elem in root_x.iter():
                                    if elem.tag.rsplit("}", 1)[-1] != "r":
                                        continue
                                    is_hidden = False
                                    for sub_e in elem.iter():
                                        ln_tag = sub_e.tag.rsplit("}", 1)[-1]
                                        if ln_tag == "vanish":
                                            v_attr = None
                                            for ak, av in sub_e.attrib.items():
                                                if ak.rsplit("}", 1)[-1] == "val":
                                                    v_attr = av.strip().lower()
                                            if v_attr not in ("0", "false"):
                                                is_hidden = True
                                        elif ln_tag == "color":
                                            for ak, av in sub_e.attrib.items():
                                                if ak.rsplit("}", 1)[-1] == "val" and av.strip().lower() == "ffffff":
                                                    is_hidden = True
                                        elif ln_tag == "sz":
                                            for ak, av in sub_e.attrib.items():
                                                if ak.rsplit("}", 1)[-1] == "val":
                                                    try:
                                                        if float(av.strip()) <= 4.0:
                                                            is_hidden = True
                                                    except ValueError:
                                                        pass
                                    if is_hidden:
                                        rtxt = "".join(
                                            (te.text or "")
                                            for te in elem.iter()
                                            if te.tag.rsplit("}", 1)[-1] in ("t", "delText")
                                        )
                                        if rtxt:
                                            office_out["vanish_or_deltext"].append(rtxt)
                            except Exception:
                                if "w:vanish" in xml_t:
                                    office_out["vanish_or_deltext"].append("<w:vanish hidden text present>")
                        fl = FLAG_STR_RE.findall(xml_t)
                        if fl:
                            office_out.setdefault("flags", []).extend(fl)
        try:
            from oletools.olevba import VBA_Parser

            vp = VBA_Parser(str(fp))
            if vp.detect_vba_macros():
                office_out["vba_detected"] = True
                macros = []
                for (_fn, _st, vfn, code) in vp.extract_macros():
                    macros.append({"name": vfn, "preview": code[:400]})
                office_out["macros"] = macros[:10]
            vp.close()
        except Exception as exc:
            office_out["vba_error"] = str(exc)
        res["office"] = office_out

    elif kind == "docker":
        layer_files: dict[str, list[tuple[int, tarfile.TarInfo, bytes]]] = {}
        whiteouts: list[dict] = []
        env_vars: list[str] = []
        history: list[str] = []
        recovered: list[dict] = []

        def _scan_layer_tar(tf_obj: tarfile.TarFile, lidx: int) -> None:
            for member in tf_obj.getmembers():
                nm = member.name.lstrip("./")
                base = Path(nm).name
                if base.startswith(".wh.") and not base.startswith(".wh..wh."):
                    target_name = nm[: -len(base)] + base[4:]
                    whiteouts.append({"layer_idx": lidx, "whiteout": nm, "deleted_path": target_name})
                elif member.isfile() and member.size <= 2 * 1024 * 1024:
                    fobj = tf_obj.extractfile(member)
                    if fobj:
                        layer_files.setdefault(nm, []).append((lidx, member, fobj.read()))

        if fp.is_file():
            with tarfile.open(fp, "r:*") as outer:
                members = {m.name.lstrip("./"): m for m in outer.getmembers()}
                layer_order: list[str] = []
                if "manifest.json" in members:
                    mf = json.loads(outer.extractfile(members["manifest.json"]).read().decode("utf-8", "replace"))
                    if mf and isinstance(mf, list):
                        cfg_name = mf[0].get("Config", "").lstrip("./")
                        layer_order = [l.lstrip("./") for l in mf[0].get("Layers", [])]
                        if cfg_name in members:
                            cfg = json.loads(outer.extractfile(members[cfg_name]).read().decode("utf-8", "replace"))
                            env_vars = (cfg.get("config") or {}).get("Env") or []
                            history = [h.get("created_by", "")[:140] for h in cfg.get("history") or []]
                if not layer_order:
                    layer_order = sorted(k for k in members if k.endswith("layer.tar") or k.endswith(".tar"))
                if layer_order:
                    for idx, lname in enumerate(layer_order):
                        if lname in members:
                            lbytes = outer.extractfile(members[lname]).read()
                            with tarfile.open(fileobj=io.BytesIO(lbytes), mode="r:*") as ltar:
                                _scan_layer_tar(ltar, idx)
                else:
                    # Direct filesystem export tar
                    _scan_layer_tar(outer, 0)

        for wo in whiteouts:
            dp = wo["deleted_path"]
            prevs = [x for x in layer_files.get(dp, []) if x[0] < wo["layer_idx"]]
            if prevs:
                lidx, _m, content = prevs[-1]
                rec_info: dict = {
                    "deleted_path": dp,
                    "recovered_from_layer": lidx,
                    "bytes": len(content),
                    "flags": _extract_flags(content),
                    "preview": _safe_preview(content, 200),
                }
                if out_dir:
                    rdir = out_dir / "recovered_deleted"
                    rdir.mkdir(parents=True, exist_ok=True)
                    safe_fn = dp.replace("/", "__").replace("\\", "__")
                    out_f = rdir / safe_fn
                    out_f.write_bytes(content)
                    rec_info["saved_to"] = str(out_f)
                recovered.append(rec_info)

        res["docker"] = {
            "env_vars": env_vars[:40],
            "history": history[:30],
            "whiteouts": whiteouts,
            "recovered_deleted": recovered,
        }

    elif kind == "sqlite":
        uri = fp.resolve().as_uri() + "?mode=ro&immutable=1"
        con = sqlite3.connect(uri, uri=True)
        tables = []
        flags_found: list[str] = []
        for (tname,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            cnt = con.execute(f'SELECT COUNT(*) FROM "{tname}"').fetchone()[0]
            tables.append({"table": tname, "rows": cnt})
            for row in con.execute(f'SELECT * FROM "{tname}" LIMIT 500'):
                for v in row:
                    if isinstance(v, (str, bytes)):
                        vb = v.encode("utf-8", "replace") if isinstance(v, str) else v
                        flags_found.extend(_extract_flags(vb))
        con.close()
        freelist_info = ""
        if SQLITE_FORENSICS_PY.is_file():
            r = subprocess.run([sys.executable, "-I", str(SQLITE_FORENSICS_PY), str(fp)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
            freelist_info = (r.stdout or r.stderr)[:1200]
        sq_out: dict = {"tables": tables, "flags": sorted(set(flags_found)), "sqlite_forensics_output": freelist_info}
        sib_wal = Path(str(fp) + "-wal")
        if sib_wal.is_file():
            sq_out["wal"] = _parse_sqlite_wal(sib_wal)
            sq_out["flags"] = sorted(set(sq_out["flags"]) | set(sq_out["wal"].get("flags") or []))
        res["sqlite"] = sq_out

    elif kind == "sqlite_wal":
        res["sqlite_wal"] = _parse_sqlite_wal(fp)

    elif kind == "etcd":
        res["etcd"] = _scan_boltdb_etcd(fp)

    elif kind == "git":
        git_exe = shutil.which("git")
        if not git_exe:
            print(json.dumps({"ok": False, "error": "git executable not found in PATH"}, ensure_ascii=False))
            return 1
        gdir = (fp / ".git") if (fp / ".git").is_dir() else fp

        def _git(*gargs: str) -> str:
            r = subprocess.run(
                [git_exe, "-c", "safe.directory=*", "--git-dir", str(gdir), *gargs],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
            )
            return r.stdout

        commits = [ln for ln in _git("log", "--all", "--oneline", "-n", "50").splitlines() if ln.strip()]
        stashes = [ln for ln in _git("stash", "list").splitlines() if ln.strip()]
        branches = [ln for ln in _git("branch", "-a").splitlines() if ln.strip()]
        tags = [ln for ln in _git("tag", "-l").splitlines() if ln.strip()]
        fsck_out = _git("fsck", "--full", "--no-reflogs", "--unreachable", "--dangling")
        all_flags: set[str] = set()
        dangling_objs: list[dict] = []
        parsed_objs = re.findall(r"(?:dangling|unreachable)\s+(blob|commit|tree)\s+([0-9a-f]{40})", fsck_out)
        for otype, sha in parsed_objs[:60]:
            body = _git("cat-file", "-p", sha)
            fl = _extract_flags(body.encode("utf-8", "replace"))
            all_flags.update(fl)
            dangling_objs.append({"type": otype, "sha": sha, "flags": fl, "preview": body[:240]})
        log_p = _git("log", "--all", "-p", "-n", "30")
        all_flags.update(_extract_flags(log_p.encode("utf-8", "replace")))
        res["git"] = {
            "git_dir": str(gdir),
            "branches": branches[:20],
            "tags": tags[:20],
            "commits": commits[:50],
            "stashes": stashes[:20],
            "dangling_count": len(parsed_objs),
            "dangling_objects": dangling_objs,
            "flags": sorted(all_flags),
        }

    elif kind == "evtx":
        from Evtx.Evtx import Evtx

        eid_re = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
        interesting_ids = {"1", "3", "10", "11", "13", "22", "4624", "4625", "4688", "4104", "7045", "1102", "4720", "4732"}
        ps_re = re.compile(r"(?:-enc|-encodedcommand|FromBase64String)", re.I)
        counts: dict[str, int] = {}
        interesting: list[dict] = []
        flags_set: set[str] = set()
        scanned = 0
        with Evtx(str(fp)) as evtx:
            for rec in evtx.records():
                scanned += 1
                if scanned > 5000:
                    break
                xml_t = rec.xml()
                m_id = eid_re.search(xml_t)
                eid = m_id.group(1) if m_id else "unknown"
                counts[eid] = counts.get(eid, 0) + 1
                fl = FLAG_STR_RE.findall(xml_t)
                if fl:
                    flags_set.update(fl)
                ps_hit = bool(ps_re.search(xml_t))
                if (eid in interesting_ids or fl or ps_hit) and len(interesting) < 30:
                    interesting.append({
                        "event_id": eid,
                        "flags": fl,
                        "powershell_encoded": ps_hit,
                        "preview": xml_t[:320],
                    })
        res["evtx"] = {
            "records_scanned": min(scanned, 5000),
            "event_id_counts": dict(sorted(counts.items(), key=lambda x: -x[1])[:25]),
            "interesting_events": interesting,
            "flags": sorted(flags_set),
        }

    elif kind == "reg":
        from regipy.registry import RegistryHive

        hive = RegistryHive(str(fp))
        persist_kws = ("run", "runonce", "services", "userassist", "typedpaths", "bam", "sam", "environment", "shell")
        keys_scanned = 0
        interesting_vals: list[dict] = []
        flags_set: set[str] = set()
        stack = [(hive.root, hive.root.name)]
        while stack and keys_scanned < 3000:
            key, path = stack.pop()
            keys_scanned += 1
            low_path = path.lower()
            is_persist = any(kw in low_path for kw in persist_kws)
            try:
                for val in key.iter_values():
                    vname = str(val.name or "(Default)")
                    vdata = val.value
                    if isinstance(vdata, (bytes, bytearray)):
                        sdata = vdata.decode("utf-8", errors="ignore")
                    elif isinstance(vdata, (list, tuple)):
                        sdata = " | ".join(str(x) for x in vdata)
                    else:
                        sdata = str(vdata)
                    fl = FLAG_STR_RE.findall(vname + " " + sdata)
                    if fl:
                        flags_set.update(fl)
                    if (fl or is_persist) and len(interesting_vals) < 40 and sdata.strip():
                        interesting_vals.append({
                            "path": path,
                            "name": vname,
                            "value": sdata[:240],
                            "flags": fl,
                        })
            except Exception:
                pass
            try:
                for subk in key.iter_subkeys():
                    stack.append((subk, f"{path}\\{subk.name}"))
            except Exception:
                pass
        res["reg"] = {
            "root_key": hive.root.name,
            "keys_scanned": keys_scanned,
            "interesting_values": interesting_vals,
            "flags": sorted(flags_set),
        }

    elif kind == "weblog":
        log_re = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)\s+HTTP/[^"]+"\s+(\d{3})\s+(\d+|-)')
        tail_dur_re = re.compile(r"\s(\d+\.\d{2,6})\s*$")
        susp_re = re.compile(r"(?:union|select|sleep|benchmark|\.\./|eval|cmd=|shell|passwd|flag)", re.I)
        ip_counts: dict[str, int] = {}
        st_counts: dict[str, int] = {}
        last_ts_by_ip: dict[str, float] = {}
        susp_hits: list[str] = []
        flags_set: set[str] = set()
        log_recs: list[dict] = []
        total_lines = 0
        with open(fp, "r", encoding="utf-8", errors="replace") as lf:
            for ln in lf:
                total_lines += 1
                if total_lines > 50000:
                    break
                fl = FLAG_STR_RE.findall(ln)
                if fl:
                    flags_set.update(fl)
                m_l = log_re.match(ln)
                if not m_l:
                    continue
                ip_s, ts_str, _meth, uri_s, st_s, sz_s = m_l.groups()
                ip_counts[ip_s] = ip_counts.get(ip_s, 0) + 1
                st_counts[st_s] = st_counts.get(st_s, 0) + 1
                rlen = 0 if sz_s == "-" else int(sz_s)
                elapsed_v = 0.0
                m_dur = tail_dur_re.search(ln)
                if m_dur:
                    elapsed_v = float(m_dur.group(1))
                else:
                    try:
                        cur_ts = datetime.datetime.strptime(ts_str.split()[0], "%d/%b/%Y:%H:%M:%S").timestamp()
                        prev_ts = last_ts_by_ip.get(ip_s)
                        last_ts_by_ip[ip_s] = cur_ts
                        if prev_ts is not None:
                            dt = cur_ts - prev_ts
                            if 1.5 <= dt <= 30.0:
                                elapsed_v = dt
                    except Exception:
                        pass
                log_recs.append({"uri": uri_s, "status": int(st_s), "resp_len": rlen, "elapsed": elapsed_v})
                if susp_re.search(urllib.parse.unquote(uri_s)) and len(susp_hits) < 30:
                    susp_hits.append(ln.strip()[:260])
        res["weblog"] = {
            "total_lines": total_lines,
            "parsed_requests": len(log_recs),
            "top_ips": sorted(ip_counts.items(), key=lambda x: -x[1])[:10],
            "status_counts": st_counts,
            "suspicious_hits": susp_hits,
            "flags": sorted(flags_set),
            "sqli_blind": _reconstruct_sqli_blind(log_recs),
        }

    elif kind == "kdbx":
        raw_k = fp.read_bytes()
        is_sig_ok = raw_k[:8] == b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5"
        ver_major = struct.unpack_from("<H", raw_k, 10)[0] if (is_sig_ok and len(raw_k) >= 12) else None
        ver_minor = struct.unpack_from("<H", raw_k, 8)[0] if (is_sig_ok and len(raw_k) >= 12) else None
        kinfo: dict = {
            "signature_ok": is_sig_ok,
            "size_bytes": len(raw_k),
            "version": f"kdbx{ver_major}.{ver_minor}" if ver_major is not None else "unknown",
            "unlocked": False,
        }
        pw = getattr(args, "password", None)
        if pw:
            try:
                from pykeepass import PyKeePass

                kp = PyKeePass(str(fp), password=str(pw))
                kinfo["unlocked"] = True
                groups_out = []
                b64_hits = []
                flags_hit: set[str] = set()
                for g in kp.groups:
                    gn = str(g.notes or "").strip()
                    if gn:
                        flags_hit.update(_extract_flags(gn.encode("utf-8", "ignore")))
                        for mb in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", gn):
                            b64_hits.append({"scope": f"group:{g.name}", "value": mb[:160]})
                    groups_out.append({"name": g.name, "path": g.path, "has_notes": bool(gn), "notes": gn[:500]})
                entries_out = []
                for e in kp.entries:
                    en = str(e.notes or "").strip()
                    if en:
                        flags_hit.update(_extract_flags(en.encode("utf-8", "ignore")))
                    entries_out.append({
                        "title": e.title,
                        "username": e.username,
                        "url": e.url,
                        "group": e.group.name if e.group else "",
                        "notes_preview": en[:300],
                    })
                kinfo["groups"] = groups_out[:100]
                kinfo["entries"] = entries_out[:100]
                kinfo["b64_candidates"] = b64_hits[:40]
                kinfo["flags"] = sorted(flags_hit)
            except Exception as exc:
                kinfo["unlock_error"] = str(exc)
        else:
            kinfo["hint"] = "pass --password <pw> to unlock and inspect entries and group.notes (or keepass2john / hashcat -m 34301 for KDBX4)"
        res["kdbx"] = kinfo

    elif kind == "marshal":
        minfo: dict = {"size_bytes": fp.stat().st_size, "safe_static_only": True}
        try:
            import xdis.load as _xl
            import xdis.unmarshal as _xu
            from xdis.magics import magic2int as _xmagic2int, magics as _xmagics

            def _summarize_code(co, depth=0):
                if depth > 4:
                    return "<depth_limit>"
                consts_out = []
                for cv in list(getattr(co, "co_consts", ()) or ())[:40]:
                    if hasattr(cv, "co_code"):
                        consts_out.append({"nested_code": getattr(cv, "co_name", "?"), "summary": _summarize_code(cv, depth + 1)})
                    else:
                        consts_out.append(repr(cv)[:160])
                return {
                    "co_name": getattr(co, "co_name", ""),
                    "co_names": [str(x) for x in list(getattr(co, "co_names", ()) or ())[:40]],
                    "co_varnames": [str(x) for x in list(getattr(co, "co_varnames", ()) or ())[:40]],
                    "co_consts": consts_out,
                    "co_code_len": len(getattr(co, "co_code", b"") or b""),
                }

            co_obj = None
            used_ver = ""
            if fp.suffix.lower() == ".pyc":
                ver_t, _ts, _m, co_obj, _pypy, _src, _sip = _xl.load_module(str(fp))
                used_ver = str(ver_t)
            else:
                raw_m = fp.read_bytes()
                for vcand in ("3.12", "3.11", "3.10", "3.9", "3.8"):
                    if vcand not in _xmagics:
                        continue
                    try:
                        co_obj = _xu.load_code(io.BytesIO(raw_m), _xmagic2int(_xmagics[vcand]))
                        used_ver = vcand
                        break
                    except Exception:
                        continue
            if co_obj is None:
                minfo["ok"] = False
                minfo["error"] = "could not unmarshal code object with xdis (3.8-3.12)"
            else:
                minfo["ok"] = True
                minfo["python_version_guess"] = used_ver
                minfo["code"] = _summarize_code(co_obj)
        except Exception as exc:
            minfo["ok"] = False
            minfo["error"] = str(exc)
        res["marshal"] = minfo

    elif kind == "sysmon_ir":
        ir_info: dict = {"sources": [], "process_tree": [], "network_conns": [], "file_creates": [], "registry_sets": [], "dns_exfil_sessions": [], "artifact_inventory": []}
        jsonl_blobs: list[tuple[str, str]] = []
        zip_comments: list[dict] = []
        if fp.is_file() and fp.suffix.lower() == ".zip":
            with zipfile.ZipFile(fp, "r") as zf:
                if zf.comment:
                    zc = zf.comment
                    zc_cnt = collections.Counter(zc)
                    zc_n = max(1, len(zc))
                    zc_ent = round(-sum((v / zc_n) * math.log2(v / zc_n) for v in zc_cnt.values()), 3)
                    zci: dict = {"source": str(fp), "length": len(zc), "sha256": hashlib.sha256(zc).hexdigest(), "entropy": zc_ent, "preview": zc[:120].decode("ascii", "replace")}
                    zc_clean = re.sub(rb"\s+", b"", zc)
                    if len(zc_clean) >= 16 and len(zc_clean) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/=]+", zc_clean):
                        try:
                            dec = base64.b64decode(zc_clean, validate=True)
                            zci["b64_decoded_bytes"] = len(dec)
                            zci["b64_head_hex"] = dec[:24].hex()
                        except Exception:
                            pass
                    zip_comments.append(zci)
                    ir_info["artifact_inventory"].append({"kind": "zip_comment", **zci, "note": "Unexplained ZIP comment — inspect before brute-forcing KDFs!"})
                for name in zf.namelist():
                    ir_info["sources"].append(name)
                    if name.lower().endswith((".jsonl", ".ndjson")):
                        jsonl_blobs.append((name, zf.read(name).decode("utf-8", errors="replace")))
        elif fp.is_dir():
            for p_j in sorted(fp.rglob("*.jsonl")):
                ir_info["sources"].append(str(p_j))
                jsonl_blobs.append((p_j.name, p_j.read_text(encoding="utf-8", errors="replace")))
        elif fp.is_file():
            ir_info["sources"].append(str(fp))
            jsonl_blobs.append((fp.name, fp.read_text(encoding="utf-8", errors="replace")))

        noise_count = 0
        total_events = 0
        dns_chunks: dict[str, dict[int, str]] = collections.defaultdict(dict)
        dns_meta: dict[str, dict] = {}
        chunk_re = re.compile(r"^([a-z0-9-]+)\.([a-f0-9]{4,16})\.(\d{1,5})\.(\d{1,5})\.([a-zA-Z0-9+/=_-]+)\.([0-9a-fA-F]{6,8})\.(.+)$")
        reg_arrays: dict[str, list] = collections.defaultdict(list)
        for src_name, text in jsonl_blobs:
            for ln in text.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    ev = json.loads(ln)
                except Exception:
                    continue
                total_events += 1
                img = str(ev.get("Image") or "")
                eid = int(ev.get("EventID") or 0)
                if eid == 22:
                    qn = str(ev.get("QueryName") or "")
                    mc = chunk_re.match(qn)
                    if mc:
                        imp, sess, seq_s, tot_s, ch_data, crc_s, dom = mc.groups()
                        skey = f"{imp}.{sess}.{dom}"
                        dns_chunks[skey][int(seq_s)] = ch_data
                        dns_meta[skey] = {"implant": imp, "session": sess, "total": int(tot_s), "domain": dom, "sample_crc": crc_s}
                        continue
                if "\\Noise\\" in img or "/noise/" in img.lower():
                    noise_count += 1
                    tgt = str(ev.get("TargetObject") or "")
                    if eid == 13 and re.search(r"\\v\d+$", tgt):
                        reg_arrays[tgt.rsplit("\\", 1)[0]].append((tgt.rsplit("\\", 1)[1], ev.get("Details")))
                    continue
                if eid == 1:
                    ir_info["process_tree"].append({"time": ev.get("UtcTime"), "image": img, "parent": ev.get("ParentImage"), "cmd": str(ev.get("CommandLine") or "")[:240], "hashes": ev.get("Hashes")})
                elif eid == 3:
                    ir_info["network_conns"].append({"time": ev.get("UtcTime"), "image": img, "src": ev.get("SourceIp"), "dst": ev.get("DestinationIp"), "dport": ev.get("DestinationPort")})
                elif eid == 11:
                    ir_info["file_creates"].append({"time": ev.get("UtcTime"), "image": img, "file": ev.get("TargetFilename"), "hashes": ev.get("Hashes")})
                    if ev.get("Hashes"):
                        ir_info["artifact_inventory"].append({"kind": "file_drop", "file": ev.get("TargetFilename"), "hashes": ev.get("Hashes")})
                elif eid == 13:
                    det = str(ev.get("Details") or "")
                    ir_info["registry_sets"].append({"time": ev.get("UtcTime"), "image": img, "target": ev.get("TargetObject"), "details": det[:200]})
                    if "QWORD" in det.upper() or re.search(r"seed|key|token|cfg", str(ev.get("TargetObject") or ""), re.I):
                        ir_info["artifact_inventory"].append({"kind": "registry_value", "target": ev.get("TargetObject"), "details": det[:200]})

        for skey, cmap in dns_chunks.items():
            meta = dns_meta[skey]
            seqs = sorted(cmap)
            joined = "".join(cmap[s] for s in seqs)
            sess_out: dict = {**meta, "unique_chunks": len(seqs), "min_seq": seqs[0], "max_seq": seqs[-1], "joined_len": len(joined)}
            decoded_blob: bytes | None = None
            enc_used = ""
            # Try RFC4648 base32 (case-insensitive)
            b32_up = joined.upper()
            if re.fullmatch(r"[A-Z2-7]+", b32_up):
                pad = (8 - len(b32_up) % 8) % 8
                try:
                    decoded_blob = base64.b32decode(b32_up + "=" * pad)
                    enc_used = "base32"
                except Exception:
                    pass
                if decoded_blob is None:
                    try:
                        # Continuous 5-bit stream trimming trailing fill bits
                        bits = "".join(f"{'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.index(ch):05b}" for ch in b32_up)
                        decoded_blob = bytes(int(bits[i:i + 8], 2) for i in range(0, (len(bits) // 8) * 8, 8))
                        enc_used = "base32_bitstream"
                    except Exception:
                        pass
            if decoded_blob is None and re.fullmatch(r"[0-9a-fA-F]+", joined) and len(joined) % 2 == 0:
                decoded_blob = bytes.fromhex(joined)
                enc_used = "hex"
            if decoded_blob:
                sess_out["decoded_encoding"] = enc_used
                sess_out["decoded_bytes"] = len(decoded_blob)
                sess_out["decoded_magic_hex"] = decoded_blob[:16].hex()
                sess_out["decoded_magic_ascii"] = "".join(chr(b) if 32 <= b < 127 else "." for b in decoded_blob[:8])
                if out_dir:
                    out_bin = out_dir / f"sysmon_dns_{meta['session']}.bin"
                    out_bin.write_bytes(decoded_blob)
                    sess_out["saved_to"] = str(out_bin)
                ir_info["artifact_inventory"].append({"kind": "dns_reassembled_container", "session": meta["session"], "bytes": len(decoded_blob), "magic_ascii": sess_out["decoded_magic_ascii"]})
            ir_info["dns_exfil_sessions"].append(sess_out)

        ir_info["total_events"] = total_events
        ir_info["noise_events_filtered"] = noise_count
        if zip_comments:
            ir_info["zip_comments"] = zip_comments
        res["sysmon_ir"] = ir_info

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# CLI registration
# --------------------------------------------------------------------------- #

def register_subparsers(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("png", help="PNG signature/0x0d0a check, chunks, PLTE, APNG, trailing/IDAT, CRC32/height repair")
    p.add_argument("file")
    p.add_argument("--fix-crc", action="store_true")
    p.add_argument("--fix-height-from-idat", action="store_true")
    p.add_argument("--out")
    p.add_argument("--out-dir", help="optional dir to carve forward and byte-reversed trailing artifacts")
    p.add_argument("--max-dim", type=int, default=4096)
    p.add_argument("--dump-idat")
    p.add_argument("--extract-apng")
    p.set_defaults(func=cmd_png)

    p = sub.add_parser("zipkit", help="ZIP/RAR4 audit, KPA, O(1) 1-6B CRC32 solver, nested unpack, crack")
    p.add_argument("file")
    p.add_argument("--crc-brute", action="store_true")
    p.add_argument("--max-len", type=int, default=6)
    p.add_argument("--charset", choices=["printable", "alnum", "digits", "hex"], default="printable")
    p.add_argument("--crack", action="store_true")
    p.add_argument("--wordlist")
    p.add_argument("--numeric", type=int)
    p.add_argument("--fix-rar", action="store_true")
    p.add_argument("--hashcat", action="store_true", help="extract zip2john hash stripped for hashcat -m 13600/172xx")
    p.add_argument("--out")
    p.add_argument("--nested-out")
    p.set_defaults(func=cmd_zipkit)

    p = sub.add_parser("imgdeep", help="Bit-planes, 2D FFT, BWM, Arnold, XY, XOR, Tupper, JPEG height, GIF/QR")
    p.add_argument("file", nargs="?")
    p.add_argument("--out-dir")
    p.add_argument("--planes", action="store_true")
    p.add_argument("--fft", action="store_true")
    p.add_argument("--frames", action="store_true")
    p.add_argument("--jpeg", action="store_true")
    p.add_argument("--bwm", action="store_true")
    p.add_argument("--orig")
    p.add_argument("--wm-shape", help="H,W for blind_watermark")
    p.add_argument("--wm-len", type=int, help="bit length for single-image blind_watermark text extraction")
    p.add_argument("--qr-matrix", help="file path or inline 0/1 QR matrix")
    p.add_argument("--rgb-pixels", help="file path with (R,G,B) or R,G,B pixel tuples to rebuild image/QR")
    p.add_argument("--dims", help="optional W,H override for --rgb-pixels")
    p.add_argument("--qr-dir", help="directory of QR fragment images (auto 50px quiet zone + invert retry)")
    p.add_argument("--arnold", help="'auto' or 'a,b,iters' inverse Arnold Cat Map")
    p.add_argument("--gilbert", action="store_true", help="2D Gilbert (generalized Hilbert) curve unscramble + QR decode")
    p.add_argument("--xy-coords", help="file path with (x,y) coords to plot / rebuild bitmap")
    p.add_argument("--xor-with", help="second image path for dual-image XOR/diff")
    p.add_argument("--tupper", help="Tupper formula big integer k or file path")
    p.add_argument("--fix-jpg-height", type=int, help="patch JPEG SOF0/SOF2 height")
    p.add_argument("--out", help="optional output path for --fix-jpg-height")
    p.set_defaults(func=cmd_imgdeep)

    p = sub.add_parser("audio", help="Spectrogram, DTMF, Morse, LSB, MP3 header bits, wave binary, cepstrum")
    p.add_argument("file")
    p.add_argument("--out-dir")
    p.add_argument("--spectrogram", action="store_true")
    p.add_argument("--dtmf", action="store_true")
    p.add_argument("--morse", action="store_true")
    p.add_argument("--lsb", action="store_true")
    p.add_argument("--stereo-diff", action="store_true")
    p.add_argument("--reverse", action="store_true")
    p.add_argument("--mp3-bits", action="store_true")
    p.add_argument("--wave-bin", action="store_true")
    p.add_argument("--cepstrum", action="store_true")
    p.add_argument("--enhance", action="store_true", help="export bandpass 300-3400Hz, STFT denoise, 0.8x slow, and L-R/L+R WAVs")
    p.add_argument("--asr", action="store_true", help="run locally cached offline ASR engine if installed")
    p.set_defaults(func=cmd_audio)

    p = sub.add_parser("pcap", help="PCAP overview, USB, ICMP/DNS, SQLi blind, TTL, TLS, streams, WebShell")
    p.add_argument("file")
    p.add_argument("--out-dir")
    p.add_argument("--usb-kbd", action="store_true")
    p.add_argument("--usb-mouse", action="store_true")
    p.add_argument("--icmp", action="store_true")
    p.add_argument("--dns", action="store_true")
    p.add_argument("--http", action="store_true")
    p.add_argument("--streams", action="store_true")
    p.add_argument("--frames", action="store_true", help="detect repeating 4-byte binary C2 frame magics per flow")
    p.add_argument("--sqli-blind", action="store_true")
    p.add_argument("--ttl", action="store_true")
    p.add_argument("--webshell", action="store_true")
    p.add_argument("--vnc", action="store_true", help="extract RFB/VNC Auth ($vnc$*) challenge/response and CutText")
    p.add_argument("--fix-pcap", help="save auto-repaired PCAP magic output path")
    p.add_argument("--key", help="custom Behinder/Godzilla key")
    p.add_argument("--tls-keylog", help="SSLKEYLOGFILE path")
    p.set_defaults(func=cmd_pcap)

    p = sub.add_parser("textsteg", help="Zero-width, Base64/32 stego, SNOW, TTL, Base16..100, esoteric, chain")
    p.add_argument("text", nargs="?", default="")
    p.add_argument("--file")
    p.add_argument("--password", help="SNOW password")
    p.add_argument("--alphabet", help="custom 64-char Base64 alphabet for translation decode")
    p.add_argument("--mode", choices=["auto", "zw", "b64steg", "b32steg", "snow", "ttl", "esoteric", "cipher", "chain"], default="auto")
    p.set_defaults(func=cmd_textsteg)

    p = sub.add_parser("forensics", help="PDF/Office/Docker whiteout/SQLite+WAL/etcd BoltDB/Git/EVTX/Registry/WebLog/KDBX/Marshal/7z/Sysmon-IR forensics")
    p.add_argument("file")
    p.add_argument("--kind", choices=["auto", "pdf", "office", "docker", "sqlite", "sqlite_wal", "etcd", "git", "evtx", "reg", "weblog", "kdbx", "marshal", "7z", "sysmon_ir"], default="auto")
    p.add_argument("--password", help="optional password for --kind kdbx or 7z")
    p.add_argument("--out-dir")
    p.set_defaults(func=cmd_forensics)


def normalize_misckit_argv(raw_argv: list[str]) -> list[str]:
    if not raw_argv or raw_argv[0] != "textsteg":
        return raw_argv
    opts: list[str] = []
    pos: list[str] = []
    val_flags = {"--file", "--password", "--mode", "--alphabet"}
    bool_flags = {"-h", "--help"}
    i = 1
    after_sep = False
    while i < len(raw_argv):
        tok = raw_argv[i]
        if after_sep:
            pos.append(tok)
            i += 1
            continue
        if tok == "--":
            after_sep = True
            i += 1
            continue
        if tok in val_flags and i + 1 < len(raw_argv):
            opts.append(f"{tok}={raw_argv[i + 1]}")
            i += 2
            continue
        if any(tok.startswith(f"{vf}=") for vf in val_flags) or tok in bool_flags:
            opts.append(tok)
            i += 1
            continue
        pos.append(tok)
        i += 1
    if pos:
        return ["textsteg", *opts, "--", *pos]
    return ["textsteg", *opts]


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="misckit", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    register_subparsers(sub)
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = ap.parse_args(normalize_misckit_argv(raw_argv))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
