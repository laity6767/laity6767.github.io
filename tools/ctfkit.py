#!/usr/bin/env python3
"""ctfkit - fast local CTF toolkit for the VANGUARD DSH agent.

Subcommands (run with the local CTF venv Python, e.g. `python -I ctfkit.py ...`):

  doctor                     Show the local CTF toolchain status.
  triage FILE [--deep]       Identify file type, hashes, entropy, embedded signatures, trailing data.
  unpack FILE --out DIR      Safe recursive unpack: fixes ZIP GBK names & pseudo-encryption, batch triage.
  stego FILE [--deep]        Quick stego scan: trailing data, metadata, QR/barcodes, RGB/RGBA/A LSB planes.
  bininfo FILE               Fast ELF/PE triage: mitigations, pwn hints, PyInstaller, slack, crypto constants.
  decompile FILE [opts]      Headless IDA Pro 9.2 Hex-Rays F5 / disasm dump via ida_dump.py.
  netprobe HOST PORT [opts]  Reachability triage + active greeting probe for silent TCP ports (RFB/Redis/etc).
  screen SUBCMD [opts]       Headless screenshot triage: ascii, diff, crop, qr-prep, ocr, info.
  totp SECRET_OR_URI [opts]  RFC 6238 TOTP generator (Base32 or otpauth://) with counter-offset sweep.
  vnc probe|shot|act [opts]  Pure-Python RFB 3.8 client: DES bit-reversed auth, Raw capture, X11 DSL.
  codec TEXT                 Try common decodings (base/hex/bin/dec/caesar/html/xor) and rank.
  xor --file F [--brute]     Single-byte XOR brute force, or keyed XOR (--key/--key-hex).
  tokens --tok T --ids ...   Decode HuggingFace tokenizer.json ids (BPE/Unigram/SentencePiece).
  jwt TOKEN [opts]           Inspect JWT header/payload/risks and verify/crack HMAC secrets.
  session TOKEN [opts]       Decode/verify Flask itsdangerous cookies, PHP/Java serialized blobs, JWT.
  audit PATH [--max-files N] Fast white-box Web source scan: routes, env/flag refs, risky sinks.
  aiforensics ...            Safe AI model forensics (inspect/diff/data) via aikit.py (no pickle exec).
  webrecon URL [opts]        Batched HTTP fingerprint, catch-all baseline filter, JS route inventory.
  portscan HOST [opts]       Concurrent TCP connectivity check with non-destructive banner read.
  cloudcheck TARGET [opts]   Read-only URL (S3/Azure SAS/OIDC) or local IaC/K8s/IAM config auditor.
  wslrun [opts]              Zero-quote LF-normalized WSL runner with probe, staging, pull-back, env injection.
  remote SUBCMD [opts]       AES-256-GCM shared SSH/SFTP remote compute engine (list/probe/exec/upload/download).
  case init|set|claim|...    Concurrency-safe blackboard, observe/postmortem, 5-section handoff.
  ctfd list|pull [opts]      Read-only CTFd challenge listing & attachment pull (token via CTF_TOKEN env).
  cve QUERY|--show ID        Offline read-only FTS5 lookup over 213K CVEs (cve.db).
  poc QUERY|--show ID        Offline read-only FTS5 lookup over 9.5K PoCs & negative intel (knowledge.db).
  nuclei QUERY|--show ID     Offline lookup across 14.5K local Nuclei YAML templates.
  kb build|stats|route|...   Unified corpus FTS5 + DSH unpacked rg.exe + bounded safe reader.
  arsenal [--category CAT]   Local ARTEX PE tools, Python 3.13, wordlists, DBs, standalone scripts.
  wafcheck [opts]            13-vendor WAF fingerprinter with 200-OK FP guard & bypass matrix.
  png FILE [opts]            PNG signature/0x0d0a check, chunks, APNG, IDAT, IHDR CRC32 repair.
  zipkit FILE [opts]         ZIP/RAR4/RAR5 audit, --fix-rar, --nested-out, KPA/bkcrack, O(1) 1-6B CRC32, crack.
  imgdeep [FILE] [opts]      Bit-planes, 2D FFT, BWM, Arnold, XY, XOR, Tupper, JPG SOF height, GIF/QR.
  audio FILE [opts]          Spectrogram, DTMF, Morse, WAV LSB, MP3 header bits, wave-bin, cepstrum, diff, reverse.
  pcap FILE [opts]           PCAP/SLL2 overview, USB, ICMP/DNS, SQLi blind, TTL, TLS, streams, WebShell decrypt.
  textsteg [TEXT] [opts]     Zero-width, Base64/32 stego, SNOW, TTL, XXencode, Unicode, ciphers, recursive chain.
  forensics FILE [opts]      PDF, Office vanish/white/small-sz, Docker whiteout, SQLite, Git, EVTX, Reg, WebLog.
  flag ...                   Record an exact flag candidate: repr, byte length, SHA-256, hex.

This is an assistant, not an oracle: always verify a candidate against the challenge.
"""
from __future__ import annotations

import argparse
import base64
import bz2
import codecs
import concurrent.futures
import contextlib
import datetime
import gzip
import hashlib
import hmac
import html
import importlib.metadata
import importlib.util
import io
import ipaddress
import json
import lzma
import math
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
_KBKIT_MOD = None


def _load_kbkit():
    """Load sibling kbkit.py safely even under `python -I` isolated mode."""
    global _KBKIT_MOD
    if _KBKIT_MOD is not None:
        return _KBKIT_MOD
    kb_path = HERE / "kbkit.py"
    spec = importlib.util.spec_from_file_location("kbkit", kb_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load kbkit from {kb_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["kbkit"] = mod
    spec.loader.exec_module(mod)
    _KBKIT_MOD = mod
    return mod


_MISCKIT_MOD = None


def _load_misckit():
    """Load sibling misckit.py safely even under `python -I` isolated mode."""
    global _MISCKIT_MOD
    if _MISCKIT_MOD is not None:
        return _MISCKIT_MOD
    mk_path = HERE / "misckit.py"
    spec = importlib.util.spec_from_file_location("misckit", mk_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load misckit from {mk_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["misckit"] = mod
    spec.loader.exec_module(mod)
    _MISCKIT_MOD = mod
    return mod
_AIKIT_MOD = None


def _load_aikit():
    """Load sibling aikit.py safely even under `python -I` isolated mode."""
    global _AIKIT_MOD
    if _AIKIT_MOD is not None:
        return _AIKIT_MOD
    ai_path = HERE / "aikit.py"
    spec = importlib.util.spec_from_file_location("aikit", ai_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load aikit from {ai_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["aikit"] = mod
    spec.loader.exec_module(mod)
    _AIKIT_MOD = mod
    return mod


_RECONKIT_MOD = None


def _load_reconkit():
    """Load sibling reconkit.py safely even under `python -I` isolated mode."""
    global _RECONKIT_MOD
    if _RECONKIT_MOD is not None:
        return _RECONKIT_MOD
    rk_path = HERE / "reconkit.py"
    spec = importlib.util.spec_from_file_location("reconkit", rk_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load reconkit from {rk_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["reconkit"] = mod
    spec.loader.exec_module(mod)
    _RECONKIT_MOD = mod
    return mod


_PERF_GOV_MOD = None


def _load_perf_gov():
    """Load sibling perf_governor.py safely even under `python -I` isolated mode."""
    global _PERF_GOV_MOD
    if _PERF_GOV_MOD is not None:
        return _PERF_GOV_MOD
    pg_path = HERE / "perf_governor.py"
    spec = importlib.util.spec_from_file_location("perf_governor", pg_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load perf_governor from {pg_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["perf_governor"] = mod
    spec.loader.exec_module(mod)
    _PERF_GOV_MOD = mod
    return mod


def _dyn_workers(kind: str = "cpu", hard_cap: int = 8, min_workers: int = 2) -> int:
    try:
        return int(_load_perf_gov().effective_workers(kind=kind, hard_cap=hard_cap, min_workers=min_workers))
    except Exception:
        return max(min_workers, min(hard_cap, os.cpu_count() or 4))


def cmd_sysload(args) -> int:
    try:
        snap = _load_perf_gov().snapshot(getattr(args, "profile", None))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"perf_governor unavailable: {exc}"}, ensure_ascii=False))
        return 1
    print(json.dumps(snap, ensure_ascii=False, indent=2))
    return 0


_REMOTE_EXEC_MOD = None


def _load_remote_exec():
    """Load sibling remote_exec.py safely even under `python -I` isolated mode."""
    global _REMOTE_EXEC_MOD
    if _REMOTE_EXEC_MOD is not None:
        return _REMOTE_EXEC_MOD
    re_path = HERE / "remote_exec.py"
    spec = importlib.util.spec_from_file_location("remote_exec", re_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load remote_exec from {re_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["remote_exec"] = mod
    spec.loader.exec_module(mod)
    _REMOTE_EXEC_MOD = mod
    return mod


IDA_HEADLESS_EXE = Path(os.environ.get("VANGUARD_IDA_EXE") or (shutil.which("idat64") or shutil.which("idat") or "__unconfigured__"))
IDA_DUMP_SCRIPT = HERE / "ida_dump.py"
LATTICE_SCRIPT = HERE / "lattice_math.py"

PNG_IEND_FULL = b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"

COMMON_JWT_SECRETS = [
    "", "secret", "123456", "password", "admin", "key", "jwt_secret", "ctf",
    "flag", "changeme", "test", "qwerty", "supersecret", "your-256-bit-secret",
    "mysecretkey", "secretkey", "development", "dev", "12345678", "root",
]

CRYPTO_CONSTANTS: list[tuple[str, bytes]] = [
    ("AES S-box", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    ("AES Inv S-box", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
    ("SM4 S-box", bytes.fromhex("d690e9fecce13db716b614c228fb2c05")),
    ("SM4 FK", bytes.fromhex("a3b1bac656aa3350")),
    ("CRC32C (LE)", bytes.fromhex("783bf682")),
    ("Keccak/SHA3 RC", bytes.fromhex("8180008000000080")),
    ("TEA/XTEA delta (LE)", bytes.fromhex("b979379e")),
    ("TEA/XTEA delta (BE)", bytes.fromhex("9e3779b9")),
    ("TEA/XTEA dec-sum (LE)", bytes.fromhex("4786c861")),
    ("SHA-256 H0 (LE)", bytes.fromhex("67e6096a")),
    ("SHA-256 H0 (BE)", bytes.fromhex("6a09e667")),
    ("MD5 A0 (LE)", bytes.fromhex("0123456789abcdef")),
    ("SM3 IV0 (BE)", bytes.fromhex("7380166f")),
    ("SM3 IV0 (LE)", bytes.fromhex("6f168073")),
    ("Standard Base64 table", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    ("ChaCha20/Salsa20 constant", b"expand 32-byte k"),
    ("SHA-1 H0 (BE)", bytes.fromhex("67452301efcdab89")),
    ("SHA-1 H0 (LE)", bytes.fromhex("0123456789abcdef")),
    ("SHA-512 H0 (BE)", bytes.fromhex("6a09e667f3bcc908")),
    ("CRC32 IEEE table head (LE)", bytes.fromhex("00000000963007772c610eeeba510999")),
    ("Blowfish P0 (BE)", bytes.fromhex("243f6a8885a308d3")),
    ("Blowfish P0 (LE)", bytes.fromhex("886a3f24d308a385")),
    ("SM2 prime (BE)", bytes.fromhex("fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff")),
    ("SM2 prime (LE)", bytes.fromhex("ffffffffffffffff00000000fffffffffffffffffffffffffffffffffeffffff")),
    ("FNV-1a 32-bit offset (LE)", bytes.fromhex("c59d1c81")),
]

_RUNTIME_MARKERS: list[tuple[str, bytes]] = [
    ("UPX", b"UPX!"),
    ("Go", b"Go build ID:"),
    ("Go", b"runtime.main"),
    ("go_pclntab", b".gopclntab"),
    ("Rust", b"rustc/"),
    (".NET CLR", b"mscoree.dll"),
    ("Nuitka", b"__nuitka_binary_dir"),
    ("WASM", b"\x00asm\x01\x00\x00\x00"),
    ("PyInstaller", b"MEI\x0c\x0b\x0a\x0b\x0e"),
    ("Godot PCK", b"GDPC"),
    ("PyArmor", b"__pyarmor__"),
    ("PyArmor", b"pyarmor_runtime"),
    ("Cython", b"__pyx_"),
    ("eBPF", b"bpf_prog_load"),
    ("eBPF BTF", b".BTF"),
    ("Protobuf-c", b"protobuf_c_message"),
    ("Flutter/Dart", b"_kDartVmSnapshotData"),
    ("Flutter/Dart", b"libflutter.so"),
    ("Unity IL2CPP", b"global-metadata.dat"),
    ("Unity IL2CPP", b"il2cpp_"),
    ("LuaJIT", b"\x1bLJ"),
    ("Nim", b"nim_program_result"),
    ("Bun", b"---- Bun! ----"),
    ("Electron ASAR", b"app.asar"),
]

_ANTIDEBUG_MARKERS: list[str] = [
    "ptrace", "TracerPid", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess", "OutputDebugString", "SetUnhandledExceptionFilter",
    "r_brk", "LD_PRELOAD", "AddVectoredExceptionHandler", "RtlAddVectoredExceptionHandler",
    "KiUserExceptionDispatcher", "NtSetInformationThread",
]

_PWN_DANGEROUS_IMPORTS: set[str] = {
    "gets", "strcpy", "strncpy", "strcat", "sprintf", "snprintf", "scanf", "__isoc99_scanf",
    "read", "malloc", "free", "calloc", "realloc", "system", "execve", "mprotect", "mmap",
    "prctl", "seccomp", "io_uring_setup",
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return round(ok / len(data), 4)


def preview(data: bytes, limit: int = 120) -> str:
    s = data[:limit].decode("utf-8", errors="replace")
    return "".join(ch if (ch.isprintable() or ch in "\n\r\t") else "." for ch in s)


def _text_score(data: bytes) -> float:
    """Heuristic natural-language / flag score per byte."""
    if not data:
        return 0.0
    total = 0.0
    for b in data:
        if b in b" etaoinshrdlu":
            total += 3.0
        elif 65 <= b <= 90 or 97 <= b <= 122:
            total += 2.0
        elif 48 <= b <= 57 or b in b"{}_-:;.,!?/\\()[]<>'\"":
            total += 1.0
        elif b in (9, 10, 13):
            total += 1.0
        elif 32 <= b < 127:
            total += 0.2
        else:
            total -= 2.0
    return total / len(data)


SIGS = [
    (0, b"\x7fELF", "ELF executable"),
    (0, b"MZ", "PE/MZ (Windows executable)"),
    (0, b"PK\x03\x04", "ZIP container (also docx/xlsx/jar/apk)"),
    (0, b"PK\x05\x06", "ZIP end-of-central-directory only"),
    (0, b"\x1f\x8b", "gzip"),
    (0, b"BZh", "bzip2"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"Rar!", "rar"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image"),
    (0, b"\xff\xd8\xff", "JPEG image"),
    (0, b"GIF87a", "GIF image"),
    (0, b"GIF89a", "GIF image"),
    (0, b"BM", "BMP image (weak)"),
    (0, b"%PDF-", "PDF document"),
    (0, b"OggS", "OGG container"),
    (0, b"fLaC", "FLAC audio"),
    (0, b"ID3", "MP3 (ID3)"),
    (0, b"\x0a\x0d\x0d\x0a", "PCAPNG"),
    (0, b"\xd4\xc3\xb2\xa1", "PCAP (little-endian)"),
    (0, b"\xa1\xb2\xc3\xd4", "PCAP (big-endian)"),
    (0, b"SQLite format 3\x00", "SQLite database"),
    (0, b"\x00asm", "WebAssembly"),
    (0, b"dex\n", "Android DEX"),
    (0, b"\xca\xfe\xba\xbe", "Java class / Mach-O fat"),
    (0, b"!<arch>\n", "ar archive"),
    (0, b"{\\rtf", "RTF document"),
    (0, b"\x30\x82", "DER-ish ASN.1 (weak)"),
    (0, b"-----BEGIN", "PEM text"),
    (0, b"%%!", "PostScript"),
]


def sniff(data: bytes) -> list[str]:
    hits: list[str] = []
    for off, sig, label in SIGS:
        if data[off:off + len(sig)] == sig:
            hits.append(label)
    if data[:4] == b"RIFF" and len(data) >= 12:
        kind = data[8:12]
        if kind == b"WAVE":
            hits.append("WAV audio")
        elif kind == b"WEBP":
            hits.append("WEBP image")
        elif kind == b"AVI ":
            hits.append("AVI video")
        else:
            hits.append("RIFF container")
    if len(data) >= 262 and data[257:262] == b"ustar":
        hits.append("TAR archive")
    return hits or ["unknown"]


def find_all(data: bytes, needle: bytes, limit: int = 8) -> list[int]:
    out = []
    start = 0
    while len(out) < limit:
        i = data.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out


def trailing_info(data: bytes) -> dict:
    info: dict = {}
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        i = data.rfind(PNG_IEND_FULL)
        if i >= 0:
            end = i + len(PNG_IEND_FULL)
        else:
            j = data.rfind(b"IEND")
            end = j + 8 if j >= 0 else -1
        if end >= 0:
            info["format"] = "PNG"
            info["trailing_bytes"] = len(data) - end
            if len(data) > end:
                trail = data[end:]
                info["trailing_preview"] = preview(trail[:120])
                rev_hits = []
                rtrail = trail[::-1]
                for lbl, mg in (("reversed_jpeg", b"\xff\xd8\xff"), ("reversed_png", b"\x89PNG\r\n\x1a\n"), ("reversed_zip", b"PK\x03\x04")):
                    idx_r = rtrail.find(mg)
                    if idx_r >= 0:
                        rev_hits.append({"kind": lbl, "rev_offset": idx_r})
                if rev_hits:
                    info["reversed_magic_hits"] = rev_hits
    elif data[:3] == b"\xff\xd8\xff":
        i = data.rfind(b"\xff\xd9")
        if i >= 0:
            end = i + 2
            info["format"] = "JPEG"
            info["trailing_bytes"] = len(data) - end
            if len(data) > end:
                info["trailing_preview"] = preview(data[end:end + 120])
    elif data[:4] == b"%PDF":
        i = data.rfind(b"%%EOF")
        if i >= 0:
            end = i + 5
            info["format"] = "PDF"
            info["trailing_bytes"] = len(data) - end
            if len(data) > end:
                info["trailing_preview"] = preview(data[end:end + 120])
    elif data[:4] == b"PK\x03\x04":
        i = data.rfind(b"PK\x05\x06")
        if i >= 0 and i + 22 <= len(data):
            comment_len = int.from_bytes(data[i + 20:i + 22], "little")
            end = i + 22 + comment_len
            info["format"] = "ZIP"
            info["trailing_bytes"] = len(data) - end
            if len(data) > end:
                info["trailing_preview"] = preview(data[end:end + 120])
    return info


def read_bytes_bounded(path: Path, cap: int = 256 * 1024 * 1024) -> tuple[bytes, bool, int]:
    """Read file up to `cap`; if larger, read head + tail cleanly."""
    size = path.stat().st_size
    if size <= cap:
        return path.read_bytes(), False, size
    with path.open("rb") as f:
        head = f.read(8 * 1024 * 1024)
        tail_off = max(0, size - 4 * 1024 * 1024)
        f.seek(tail_off)
        tail = f.read()
    return head + b"\n...<truncated>...\n" + tail, True, size


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_join(root: Path, member_name: str) -> Path:
    rel = member_name.replace("\\", "/").lstrip("/")
    if not rel:
        raise ValueError("empty archive member path")
    root_real = os.path.realpath(root)
    dst_real = os.path.realpath(os.path.join(root_real, rel))
    if os.path.commonpath([root_real, dst_real]) != root_real:
        raise ValueError(f"path traversal blocked: {member_name}")
    return Path(dst_real)


def _qr_preprocess_pil(im, scale: int = 4):
    """Binarise, tightly crop (handling light-on-dark QR), pad quiet zone, and nearest-neighbour upscale."""
    from PIL import Image, ImageOps

    gray = ImageOps.autocontrast(im.convert("L"))
    binary = gray.point(lambda v: 255 if v > 128 else 0)
    # Detect inverted (dark-background) symbol by inspecting border corners.
    w, h = binary.size
    corners = [binary.getpixel((0, 0)), binary.getpixel((max(0, w - 1), 0)),
               binary.getpixel((0, max(0, h - 1))), binary.getpixel((max(0, w - 1), max(0, h - 1)))]
    if sum(1 for c in corners if c == 0) >= 3:
        binary = ImageOps.invert(binary)
    bbox = ImageOps.invert(binary).getbbox()
    if bbox:
        binary = binary.crop(bbox)
    max_dim = max(1, max(binary.size))
    eff_scale = max(1, min(scale, 2000 // max_dim)) if scale > 1 else 1
    if eff_scale > 1:
        binary = binary.resize((binary.width * eff_scale, binary.height * eff_scale), Image.NEAREST)
    pad = max(8, eff_scale * 4)
    binary = ImageOps.expand(binary, border=pad, fill=255)
    return binary, list(bbox) if bbox else None, eff_scale


def _decode_qr_once(im) -> list[dict]:
    results: list[dict] = []
    seen: set[str] = set()
    try:
        import zxingcpp  # type: ignore

        for item in zxingcpp.read_barcodes(im):
            val = item.text
            if val and val not in seen:
                seen.add(val)
                pos = []
                try:
                    for pt in (item.position.top_left, item.position.top_right,
                               item.position.bottom_right, item.position.bottom_left):
                        pos.append([int(pt.x), int(pt.y)])
                except Exception:
                    pos = []
                results.append({
                    "engine": "zxingcpp",
                    "type": str(item.format),
                    "data": val,
                    "bytes_hex": item.bytes.hex() if getattr(item, "bytes", None) else "",
                    "valid": bool(getattr(item, "valid", True)),
                    "position": pos,
                })
    except Exception:
        pass
    try:
        from pyzbar.pyzbar import decode as zbar_decode  # type: ignore

        for item in zbar_decode(im):
            val = item.data.decode("utf-8", errors="replace")
            if val and val not in seen:
                seen.add(val)
                results.append({"engine": "pyzbar", "type": str(item.type), "data": val})
    except Exception:
        pass
    if not results:
        try:
            import cv2  # type: ignore
            import numpy as np  # type: ignore

            arr = np.array(im.convert("RGB"))[:, :, ::-1]
            det = cv2.QRCodeDetector()
            val, _pts, _ = det.detectAndDecode(arr)
            if val and val not in seen:
                seen.add(val)
                results.append({"engine": "cv2", "type": "QRCODE", "data": val})
        except Exception:
            pass
    return results


def _decode_qr_from_pil(im) -> list[dict]:
    results = _decode_qr_once(im)
    if results:
        return results
    try:
        prepped, _bbox, _sc = _qr_preprocess_pil(im, scale=4)
        retry = _decode_qr_once(prepped)
        for item in retry:
            item["preprocessed"] = True
        return retry
    except Exception:
        return []


# --------------------------------------------------------------------------- #
# doctor
# --------------------------------------------------------------------------- #

LIB_PROBES = [
    "pwn", "angr", "capstone", "unicorn", "z3", "Crypto", "sympy", "gmpy2",
    "gmssl", "cryptography", "numpy", "scipy", "sklearn", "PIL", "cv2",
    "scapy", "impacket", "lief", "pefile", "androguard", "frida", "torch",
    "transformers", "tensorflow", "tokenizers", "safetensors", "onnx",
    "onnxruntime", "h5py", "pyzbar", "zxingcpp", "rapidocr_onnxruntime",
    "ddddocr", "torchattacks", "openai", "httpx", "playwright", "flask_unsign",
    "oletools", "mutagen", "base45", "blind_watermark", "fitz", "dpkt",
]

DIST_NAME_MAP = {
    "PIL": "Pillow",
    "Crypto": "pycryptodome",
    "z3": "z3-solver",
    "cv2": "opencv-python",
    "pwn": "pwntools",
    "sklearn": "scikit-learn",
    "flask_unsign": "flask-unsign",
    "zxingcpp": "zxing-cpp",
    "rapidocr_onnxruntime": "rapidocr-onnxruntime",
    "fitz": "PyMuPDF",
    "blind_watermark": "blind-watermark",
}


def cmd_doctor(_args) -> int:
    libs: dict = {}
    for name in LIB_PROBES:
        found = importlib.util.find_spec(name) is not None
        ver = None
        if found:
            try:
                ver = importlib.metadata.version(DIST_NAME_MAP.get(name, name))
            except Exception:
                ver = "?"
        libs[name] = ver if found else None

    cmds = [
        "strings", "objdump", "readelf", "tshark", "gdb", "git", "ffmpeg",
        "7z", "java", "adb", "ROPgadget", "checksec", "curl", "wsl", "docker",
        "nmap", "exiftool", "sox", "yara", "jq", "openssl", "sqlmap", "ffuf",
        "gobuster", "apktool", "magick",
    ]
    commands = {c: shutil.which(c) for c in cmds}

    _dsh_home = Path(os.environ.get("DSH_HOME") or (Path.home() / ".dsh"))
    _corpus_root = Path(os.environ.get("VANGUARD_CORPUS_ROOT") or (_dsh_home / "offline-corpus"))
    known_dirs = {
        "ida_gui": shutil.which("ida64") or shutil.which("ida") or os.environ.get("VANGUARD_IDA_GUI") or "",
        "ida_headless": str(IDA_HEADLESS_EXE),
        "ida_dump_script": str(IDA_DUMP_SCRIPT),
        "lattice_math": str(LATTICE_SCRIPT),
        "kbkit": str(HERE / "kbkit.py"),
        "misckit": str(HERE / "misckit.py"),
        "aikit": str(HERE / "aikit.py"),
        "reconkit": str(HERE / "reconkit.py"),
        "vanguard_mcp": str(HERE / "vanguard_mcp.py"),
        "mitan_finger_db": os.environ.get("VANGUARD_MITAN_FINGER_DB") or "",
        "tscan_finger_dirs": os.environ.get("VANGUARD_TSCAN_FINGER_DIRS") or str(Path.home() / ".config" / "TscanPlus" / "config" / "FingerDir.yaml"),
        "dnspy_console": shutil.which("dnSpy.Console") or shutil.which("dnSpy.Console.exe") or "",
        "snow_exe": shutil.which("snow") or str(_corpus_root / "bin" / "snow.exe"),
        "jadx_gui": shutil.which("jadx-gui") or "",
        "ctf_venv_python": sys.executable,
        "sagemath_env": os.environ.get("VANGUARD_SAGE_PYTHON") or shutil.which("sage") or "",
    }
    paths = {k: bool(v) and os.path.exists(v) for k, v in known_dirs.items()}

    wsl_ok = False
    wsl_tools: list[str] = []
    wsl_python_libs: list[str] = []
    try:
        # Avoid shell variables: wsl.exe mangles `$name` in an argument string.
        wsl_cmd = (
            "command -v r2 gdb gdb-multiarch qemu-system-x86_64 qemu-x86_64 qemu-arm strace ltrace python3 file "
            "vol upx zsteg binwalk exiftool checksec patchelf one_gadget make gcc tshark zbarimg foremost "
            "seccomp-tools ropper pngcheck qrencode steghide stegseek qpdf tesseract multimon-ng minimodem snow "
            "fls icat testdisk ffuf nuclei nikto whatweb xxd john hashcat; "
            "test -f /usr/share/wordlists/rockyou.txt && echo /usr/share/wordlists/rockyou.txt; "
            "echo __PYLIBS__; "
            "python3 -c \"import importlib.util as u; "
            "print(','.join(k for k in ('volatility3','fpylll','sage','z3','pwn','Crypto','sympy','gmpy2') if u.find_spec(k)))\""
        )
        r = subprocess.run(
            ["wsl", "-d", "Kali-Linux", "--", "bash", "-lc", wsl_cmd],
            capture_output=True, text=True, timeout=30,
        )
        lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
        if "__PYLIBS__" in lines:
            idx = lines.index("__PYLIBS__")
            wsl_tools = lines[:idx]
            if idx + 1 < len(lines):
                wsl_python_libs = [x for x in lines[idx + 1].split(",") if x]
        else:
            wsl_tools = lines
        wsl_ok = any(t.replace("\\", "/").endswith("/r2") for t in wsl_tools)
    except Exception:
        pass

    try:
        offline_intel = _load_kbkit().doctor_summary()
    except Exception as exc:
        offline_intel = {"error": str(exc)}

    try:
        _rn = _load_remote_exec().list_nodes()
        remote_summary = {
            "remoteExecEnabled": _rn.get("remoteExecEnabled"),
            "saved_nodes": len(_rn.get("saved_nodes") or []),
            "ssh_config_nodes": len(_rn.get("ssh_config_nodes") or []),
            "total": len(_rn.get("nodes") or []),
        }
    except Exception as exc:
        remote_summary = {"error": str(exc)}

    dynamic_perf: dict = {}
    try:
        dynamic_perf = _load_perf_gov().snapshot()
    except Exception as exc:
        dynamic_perf = {"error": str(exc)}

    out = {
        "python": sys.executable,
        "python_version": sys.version.split()[0],
        "libraries": libs,
        "commands": commands,
        "paths": paths,
        "offline_intel": offline_intel,
        "remote_nodes_count": remote_summary,
        "dynamic_perf": dynamic_perf,
        "wsl_kali": {
            "ok": wsl_ok,
            "tools": wsl_tools,
            "python_libs": wsl_python_libs,
        },
        "notes": [
            "Windows venv has lief/pefile/zxingcpp/rapidocr_onnxruntime/ddddocr/gmssl/onnx/h5py/torchattacks/pyzbar.",
            "lattice_math.py accelerates LLL/CVP/RSA/known-factor Coppersmith via gmpy2.",
            "ctfkit.py provides 42 subcommands incl. sysload, protobuf, reconkit (webrecon/finger/jsrecon/portscan/cloudcheck/wslrun --probe/--pull-src/--pull-dst), remote (list/probe/exec/upload/download Linux+Windows SSH/SFTP), aikit (aiforensics incl. watermark), 7 MISC engines (png reversed-trailing carve / zipkit --hashcat / imgdeep / audio / pcap --vnc / textsteg / forensics), kbkit (cve/poc/nuclei/kb/arsenal/wafcheck), and vanguard_mcp.py (28 tools, eager) stdio MCP server.",
            "Headless IDA Pro 9.2 Hex-Rays F5 export available via `ctfkit.py decompile` + `ida_dump.py`; headless .NET via dnSpy.Console.exe.",
            "WSL Kali has qemu-system-x86_64, qemu-x86_64, qemu-arm, gdb-multiarch, strace, ltrace, fpylll, vol, upx, r2, stegseek, qpdf, tesseract, multimon-ng, minimodem, snow, rockyou.txt.",
            "WSL heavy I/O should run inside native `/tmp/ctf-*` rather than slow `/mnt/*` 9P mounts.",
            "PowerShell 5.1 has no &&; no local ollama service is running.",
        ],
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# triage
# --------------------------------------------------------------------------- #

EMBED_SIG_NEEDLES = [
    (b"PK\x03\x04", "zip"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x7fELF", "elf"),
    (b"flag{", "flag{"),
    (b"FLAG{", "FLAG{"),
    (b"CISCN{", "CISCN{"),
    (b"ciscn{", "ciscn{"),
    (b"DASCTF{", "DASCTF{"),
    (b"QWB{", "QWB{"),
    (b"ctf{", "ctf{"),
    (b"CTF{", "CTF{"),
    (b"ISCTF{", "ISCTF{"),
    (b"HTB{", "HTB{"),
    (b"picoCTF{", "picoCTF{"),
    (b"DUCTF{", "DUCTF{"),
    (b"Dice{", "Dice{"),
    (b"SEKAI{", "SEKAI{"),
    (b"HITCON{", "HITCON{"),
    (b"DEFCON{", "DEFCON{"),
    (b"corctf{", "corctf{"),
    (b"lactf{", "lactf{"),
    (b"kalmar{", "kalmar{"),
    (b"uoftctf{", "uoftctf{"),
    (b"N1CTF{", "N1CTF{"),
    (b"0CTF{", "0CTF{"),
    (b"XCTF{", "XCTF{"),
    (b"RCTF{", "RCTF{"),
    (b"SCTF{", "SCTF{"),
    (b"CCB{", "CCB{"),
    (b"jumb", "c2pa_jumbf"),
    (b"c2pa", "c2pa_manifest"),
]


_EVIDENCE_SCANNER = None


def _embedded_stream_scan(p: Path, data: bytes, size: int) -> list[dict]:
    """Decode compressed streams hidden at arbitrary offsets, including inside opaquely high-entropy tails."""
    global _EVIDENCE_SCANNER
    if _EVIDENCE_SCANNER is None:
        scanner_path = Path(__file__).resolve().with_name("evidence_scan.py")
        if not scanner_path.is_file():
            return []
        spec = importlib.util.spec_from_file_location("_vanguard_evidence_scan", scanner_path)
        if spec is None or spec.loader is None:
            return []
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _EVIDENCE_SCANNER = module
    full_cap = 32 * 1024 * 1024
    if size <= full_cap:
        chunks = [(0, data)]
    else:
        # Large artifacts: inspect generous head and tail windows without delaying triage.
        with p.open("rb") as fh:
            head = fh.read(16 * 1024 * 1024)
            tail_off = max(len(head), size - 4 * 1024 * 1024)
            fh.seek(tail_off)
            tail = fh.read()
        chunks = [(0, head), (tail_off, tail)]
    rows: list[dict] = []

    def _shift(items: list[dict], base: int) -> list[dict]:
        for item in items:
            item["offset"] += base
            if item.get("nested"):
                _shift_nested(item["nested"])
        return items

    def _shift_nested(items: list[dict]) -> None:
        # Offsets inside decompressed buffers are relative to that buffer.
        for item in items:
            if item.get("nested"):
                _shift_nested(item["nested"])

    for base_off, chunk in chunks:
        found = _EVIDENCE_SCANNER.scan_blob(
            chunk,
            source=str(p),
            max_out=16 * 1024 * 1024,
            max_depth=2,
            out_dir=None,
        )
        rows.extend(_shift(found, base_off))
    return rows


def _triage_summary(p: Path, deep: bool = False) -> dict:
    cap = 256 * 1024 * 1024
    size = p.stat().st_size
    truncated = size > cap
    if not truncated:
        data = p.read_bytes()
        slices = [(0, data)]
        trail_buf = data
    else:
        with p.open("rb") as f:
            head = f.read(8 * 1024 * 1024)
            tail_off = max(0, size - 4 * 1024 * 1024)
            f.seek(tail_off)
            tail = f.read()
        data = head
        slices = [(0, head), (tail_off, tail)]
        trail_buf = head[:32] + tail

    sigs = sniff(data)
    sample = data[:4 * 1024 * 1024]
    ent = shannon_entropy(sample)
    strings = re.findall(rb"[\x20-\x7e]{6,}", sample)

    sig_hits: dict[str, list[int]] = {}
    for needle, label in EMBED_SIG_NEEDLES:
        found: list[int] = []
        for base_off, chunk in slices:
            for loc in find_all(chunk, needle, limit=6):
                found.append(base_off + loc)
                if len(found) >= 6:
                    break
            if len(found) >= 6:
                break
        if found:
            sig_hits[label] = found

    out = {
        "file": str(p),
        "size": size,
        "truncated": truncated,
        "sha256": sha256_file(p),
        "magic": sigs,
        "entropy_bits_per_byte": ent,
        "printable_ratio": printable_ratio(sample),
        "strings_count": len(strings),
        "embedded_signatures": sig_hits,
        "trailing": trailing_info(trail_buf),
    }
    try:
        streams = _embedded_stream_scan(p, data, size)
        if streams:
            out["embedded_compressed_streams"] = streams
            out["stream_scan_hint"] = (
                "Embedded compressed stream(s) decoded. Read text_excerpt/preview first; "
                "materialize all nested payloads with tools/evidence_scan.py <file> --out <dir>."
            )
    except Exception as exc:
        out["stream_scan_error"] = str(exc)[:160]
    bidi_seqs = (
        b"\xe2\x80\xaa", b"\xe2\x80\xab", b"\xe2\x80\xac", b"\xe2\x80\xad", b"\xe2\x80\xae",
        b"\xe2\x81\xa6", b"\xe2\x81\xa7", b"\xe2\x81\xa8", b"\xe2\x81\xa9",
    )
    bidi_cnt = sum(sample.count(seq) for seq in bidi_seqs)
    if bidi_cnt > 0:
        out["bidi_controls_count"] = bidi_cnt
        out["bidi_warning"] = "BiDi control bytes detected — preserve byte-for-byte; do not strip"
    if any("PDF" in s for s in sigs):
        eof_cnt = data.count(b"%%EOF")
        if eof_cnt >= 2:
            out["pdf_eof_revisions"] = eof_cnt
            out["pdf_revision_hint"] = "Multiple %%EOF markers — run misc_forensics(kind='pdf') to inspect earlier revisions without modifying original"
    if any("ZIP" in s for s in sigs) or p.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(p, "r") as zf:
                if zf.comment:
                    zc = zf.comment
                    zc_info: dict = {
                        "length": len(zc),
                        "entropy": round(shannon_entropy(zc), 3),
                        "sha256": hashlib.sha256(zc).hexdigest(),
                        "preview": preview(zc, 160),
                    }
                    zc_clean = re.sub(rb"\s+", b"", zc)
                    if len(zc_clean) >= 16 and len(zc_clean) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/=]+", zc_clean):
                        try:
                            dec = base64.b64decode(zc_clean, validate=True)
                            zc_info["b64_decoded_bytes"] = len(dec)
                            zc_info["b64_decoded_entropy"] = round(shannon_entropy(dec), 3)
                            zc_info["b64_decoded_sha256"] = hashlib.sha256(dec).hexdigest()
                            zc_info["b64_head_hex"] = dec[:24].hex()
                            zc_info["b64_printable_ratio"] = printable_ratio(dec)
                        except Exception:
                            pass
                    if len(zc_clean) >= 16 and len(zc_clean) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", zc_clean):
                        try:
                            hdec = bytes.fromhex(zc_clean.decode("ascii"))
                            zc_info["hex_decoded_bytes"] = len(hdec)
                            zc_info["hex_head_hex"] = hdec[:24].hex()
                        except Exception:
                            pass
                    if zc_info["entropy"] >= 5.0 or zc_info.get("b64_decoded_bytes", 0) >= 64:
                        zc_info["hint"] = "Non-trivial ZIP archive comment detected (do not ignore as noise; may hold key/ciphertext/RSA blob!)"
                    out["zip_comment_info"] = zc_info
                mem_comments = []
                for info in zf.infolist():
                    if info.comment:
                        mem_comments.append({"member": info.filename, "len": len(info.comment), "preview": preview(info.comment, 120)})
                    if len(mem_comments) >= 20:
                        break
                if mem_comments:
                    out["zip_member_comments"] = mem_comments
        except Exception:
            pass
    if data[:4] == b"\x0a\x0d\x0d\x0a" and not truncated:
        try:
            pos = 0
            p_comments: list[str] = []
            while pos + 12 <= len(data) and len(p_comments) < 30:
                btype = int.from_bytes(data[pos:pos + 4], "little")
                blen = int.from_bytes(data[pos + 4:pos + 8], "little")
                if blen < 12 or pos + blen > len(data):
                    break
                # SHB=0x0a0d0d0a, IDB=1, EPB=6 -> options start after fixed header
                opt_off = 28 if btype == 0x0a0d0d0a else (20 if btype == 1 else (32 if btype == 6 else -1))
                if opt_off > 0 and pos + opt_off < pos + blen - 4:
                    op = pos + opt_off
                    op_end = pos + blen - 4
                    while op + 4 <= op_end:
                        ocode = int.from_bytes(data[op:op + 2], "little")
                        olen = int.from_bytes(data[op + 2:op + 4], "little")
                        op += 4
                        if ocode == 0:
                            break
                        if op + olen > op_end:
                            break
                        if ocode == 1 and olen > 0:
                            p_comments.append(data[op:op + olen].decode("utf-8", errors="replace")[:200])
                        op += (olen + 3) & ~3
                pos += blen
            if p_comments:
                out["pcapng_comments"] = p_comments
        except Exception:
            pass
    if p.suffix.lower() in (".jsonl", ".ndjson", ".json") and b'"EventID"' in sample and (b'"ProcessGuid"' in sample or b"Sysmon" in sample):
        out["sysmon_ir_hint"] = "Sysmon JSONL detected — run misc_forensics(kind='sysmon_ir') for process tree, DNS chunk reassembly, and artifact inventory"
    if deep:
        out["strings_sample"] = [s.decode("ascii", "replace")[:160] for s in strings[:20]]
    return out


def cmd_triage(args) -> int:
    p = Path(args.file)
    if not p.is_file():
        print(f"no such file: {p}", file=sys.stderr)
        return 2
    print(json.dumps(_triage_summary(p, deep=args.deep), ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# unpack (recursive safe archive extractor + ZIP GBK + pseudo-encryption fix)
# --------------------------------------------------------------------------- #

def _fix_zip_name(info: zipfile.ZipInfo) -> str:
    name = info.filename
    if info.flag_bits & 0x800:
        return name
    try:
        return name.encode("cp437").decode("gbk")
    except Exception:
        return name


def _clear_zip_pseudo_encryption(raw_zip: bytes) -> bytes | None:
    """Surgically clear bit-0 encryption flags in ZIP central dir and local headers."""
    eocd = raw_zip.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(raw_zip):
        return None
    cd_size = struct.unpack_from("<I", raw_zip, eocd + 12)[0]
    cd_off = struct.unpack_from("<I", raw_zip, eocd + 16)[0]
    if cd_off + cd_size > len(raw_zip):
        return None

    buf = bytearray(raw_zip)
    pos = cd_off
    end = cd_off + cd_size
    modified = False
    while pos + 46 <= end:
        if buf[pos:pos + 4] != b"PK\x01\x02":
            break
        flag = struct.unpack_from("<H", buf, pos + 8)[0]
        fn_len, ex_len, cm_len = struct.unpack_from("<HHH", buf, pos + 28)
        local_off = struct.unpack_from("<I", buf, pos + 42)[0]
        if flag & 1:
            struct.pack_into("<H", buf, pos + 8, flag & ~1)
            modified = True
        if local_off + 30 <= len(buf) and buf[local_off:local_off + 4] == b"PK\x03\x04":
            lflag = struct.unpack_from("<H", buf, local_off + 6)[0]
            if lflag & 1:
                struct.pack_into("<H", buf, local_off + 6, lflag & ~1)
                modified = True
        pos += 46 + fn_len + ex_len + cm_len
    return bytes(buf) if modified else None


def _extract_zip_file(archive: Path, out_dir: Path, limits: dict, password: bytes | None = None) -> tuple[list[Path], dict]:
    extracted: list[Path] = []
    meta = {"pseudo_encrypted": False, "encrypted_real": False, "comments": []}

    def _do_extract(zf: zipfile.ZipFile, pwd: bytes | None = None) -> None:
        if zf.comment:
            meta["comments"].append(preview(zf.comment, 200))
        for info in zf.infolist():
            if info.comment:
                meta["comments"].append(f"{info.filename}: {preview(info.comment, 120)}")
            if limits["files"] >= limits["max_files"]:
                break
            fixed_name = _fix_zip_name(info)
            dst = _safe_join(out_dir, fixed_name)
            if info.is_dir():
                dst.mkdir(parents=True, exist_ok=True)
                continue
            if info.file_size > limits["max_bytes"]:
                raise ValueError(f"archive member too large: {fixed_name} ({info.file_size} bytes)")
            dst.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r", pwd=pwd) as src, dst.open("wb") as out_f:
                shutil.copyfileobj(src, out_f)
            limits["files"] += 1
            extracted.append(dst)

    try:
        with zipfile.ZipFile(archive, "r") as zf:
            _do_extract(zf, pwd=password)
        return extracted, meta
    except RuntimeError as e:
        if "encrypted" not in str(e).lower() and "bad password" not in str(e).lower():
            raise
    except zipfile.BadZipFile:
        raise

    if password is not None:
        try:
            import pyzipper  # type: ignore

            extracted.clear()
            with pyzipper.AESZipFile(archive, "r") as azf:
                azf.setpassword(password)
                for info in azf.infolist():
                    if limits["files"] >= limits["max_files"]:
                        break
                    fixed_name = _fix_zip_name(info)
                    dst = _safe_join(out_dir, fixed_name)
                    if info.is_dir():
                        dst.mkdir(parents=True, exist_ok=True)
                        continue
                    if info.file_size > limits["max_bytes"]:
                        raise ValueError(f"archive member too large: {fixed_name} ({info.file_size} bytes)")
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    with azf.open(info, "r") as src, dst.open("wb") as out_f:
                        shutil.copyfileobj(src, out_f)
                    limits["files"] += 1
                    extracted.append(dst)
            meta["aes_zip_password_used"] = True
            return extracted, meta
        except Exception as exc:
            meta["encrypted_real"] = True
            meta["error"] = str(exc)[:200]
            return [], meta

    # Attempt pseudo-encryption repair in memory without modifying original file.
    patched = _clear_zip_pseudo_encryption(archive.read_bytes())
    if patched is not None:
        try:
            with zipfile.ZipFile(io.BytesIO(patched), "r") as zf2:
                if zf2.testzip() is None:
                    extracted.clear()
                    _do_extract(zf2, pwd=None)
                    meta["pseudo_encrypted"] = True
                    return extracted, meta
        except Exception:
            pass

    meta["encrypted_real"] = True
    return [], meta


def _extract_7z_file(archive: Path, out_dir: Path, limits: dict, password: str | None = None) -> tuple[list[Path], dict]:
    extracted: list[Path] = []
    meta: dict = {"engine": "py7zr", "encrypted_real": False}
    if importlib.util.find_spec("py7zr") is None:
        if shutil.which("7z"):
            cmd = ["7z", "x", "-y", f"-o{out_dir}"]
            if password is not None:
                cmd.append(f"-p{password}")
            cmd.append(str(archive))
            r = subprocess.run(cmd, capture_output=True, text=True)
            meta["engine"] = "7z_cli"
            if r.returncode == 0:
                return [p for p in out_dir.rglob("*") if p.is_file()], meta
            meta["error"] = (r.stderr or r.stdout)[:200]
            return [], meta
        meta["error"] = "neither py7zr nor 7z CLI available"
        return [], meta

    import py7zr  # type: ignore

    try:
        with py7zr.SevenZipFile(archive, mode="r", password=password) as szf:
            if szf.needs_password() and password is None:
                meta["encrypted_real"] = True
                return [], meta
            targets: list[str] = []
            for finfo in szf.list():
                if limits["files"] + len(targets) >= limits["max_files"]:
                    break
                if finfo.is_directory:
                    dst_dir = _safe_join(out_dir, finfo.filename)
                    dst_dir.mkdir(parents=True, exist_ok=True)
                    continue
                if (finfo.uncompressed or 0) > limits["max_bytes"]:
                    raise ValueError(f"7z member too large: {finfo.filename} ({finfo.uncompressed} bytes)")
                _safe_join(out_dir, finfo.filename)
                targets.append(finfo.filename)
            if targets:
                szf.extract(path=out_dir, targets=targets)
                for rel in targets:
                    dst = _safe_join(out_dir, rel)
                    if dst.is_file():
                        limits["files"] += 1
                        extracted.append(dst)
        return extracted, meta
    except (py7zr.exceptions.PasswordRequired,):
        meta["encrypted_real"] = True
        return [], meta
    except Exception as exc:
        msg = str(exc)
        if "password" in msg.lower() or "wrong" in msg.lower() and "crc" in msg.lower():
            meta["encrypted_real"] = True
        meta["error"] = msg[:200]
        return [], meta


def _extract_single_stream(archive: Path, out_dir: Path, kind: str) -> list[Path]:
    stem = archive.name
    for suf in (".gz", ".bz2", ".xz"):
        if stem.lower().endswith(suf):
            stem = stem[:-len(suf)]
            break
    if stem == archive.name:
        stem = archive.stem + ".out"
    dst = _safe_join(out_dir, stem)
    dst.parent.mkdir(parents=True, exist_ok=True)
    opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[kind]
    with opener(archive, "rb") as src, dst.open("wb") as out_f:
        shutil.copyfileobj(src, out_f)
    return [dst]


def _extract_tar_file(archive: Path, out_dir: Path, limits: dict) -> list[Path]:
    extracted: list[Path] = []
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            if limits["files"] >= limits["max_files"]:
                break
            if not (member.isfile() or member.isdir()):
                continue
            dst = _safe_join(out_dir, member.name)
            if member.isdir():
                dst.mkdir(parents=True, exist_ok=True)
                continue
            if member.size > limits["max_bytes"]:
                raise ValueError(f"tar member too large: {member.name}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is not None:
                with src, dst.open("wb") as out_f:
                    shutil.copyfileobj(src, out_f)
                limits["files"] += 1
                extracted.append(dst)
    return extracted


def cmd_unpack(args) -> int:
    src_path = Path(args.file)
    if not src_path.is_file():
        print(f"no such file: {src_path}", file=sys.stderr)
        return 2
    out_root = Path(args.out).resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    limits = {"files": 0, "max_files": 512, "max_bytes": 256 * 1024 * 1024}
    archive_notes: list[dict] = []
    all_files: list[Path] = []
    seen_archives: set[Path] = set()

    pwd_str: str | None = getattr(args, "password", None)
    pwd_bytes: bytes | None = pwd_str.encode("utf-8") if pwd_str is not None else None

    def process_archive(arch: Path, dest_dir: Path, depth: int) -> None:
        arch_res = arch.resolve()
        if depth > args.max_depth or arch_res in seen_archives:
            return
        seen_archives.add(arch_res)
        head = arch.read_bytes()[:512]
        sigs = sniff(head)
        note: dict = {"archive": str(arch), "depth": depth, "magic": sigs}
        new_files: list[Path] = []
        sig_blob = " ".join(sigs).lower()

        if "7z" in sig_blob or arch.suffix.lower() == ".7z":
            files, meta = _extract_7z_file(arch, dest_dir, limits, password=pwd_str)
            note.update(meta)
            new_files = files
        elif "ZIP container" in sigs[0] or zipfile.is_zipfile(arch):
            files, meta = _extract_zip_file(arch, dest_dir, limits, password=pwd_bytes)
            note.update(meta)
            new_files = files
        elif tarfile.is_tarfile(arch):
            new_files = _extract_tar_file(arch, dest_dir, limits)
        elif "gzip" in sig_blob:
            new_files = _extract_single_stream(arch, dest_dir, "gzip")
        elif "bzip2" in sig_blob:
            new_files = _extract_single_stream(arch, dest_dir, "bzip2")
        elif "xz" in sig_blob:
            new_files = _extract_single_stream(arch, dest_dir, "xz")
        elif "rar" in sig_blob and shutil.which("7z"):
            cmd7 = ["7z", "x", "-y", f"-o{dest_dir}"]
            if pwd_str is not None:
                cmd7.append(f"-p{pwd_str}")
            cmd7.append(str(arch))
            r = subprocess.run(cmd7, capture_output=True, text=True)
            if r.returncode == 0:
                new_files = [p for p in dest_dir.rglob("*") if p.is_file()]
            else:
                note["error"] = (r.stderr or r.stdout)[:200]
        archive_notes.append(note)

        for f in new_files:
            all_files.append(f)
            f_sigs = sniff(f.read_bytes()[:512])
            if depth + 1 <= args.max_depth and (
                any(k in s for s in f_sigs for k in ("ZIP", "gzip", "bzip2", "xz", "TAR", "7z", "rar"))
                or f.suffix.lower() in (".7z", ".zip", ".tar", ".gz", ".bz2", ".xz")
                or tarfile.is_tarfile(f)
            ):
                sub_dir = f.parent / f"{f.stem}_unpacked"
                process_archive(f, sub_dir, depth + 1)

    process_archive(src_path, out_root, 0)

    # Deduplicate extracted files & generate compact triage (+ QR check for images)
    unique_files = sorted({p.resolve() for p in all_files if p.is_file()})
    summaries: list[dict] = []
    for fp in unique_files[:200]:
        t = _triage_summary(fp, deep=False)
        item: dict = {
            "rel_path": str(fp.relative_to(out_root)) if fp.is_relative_to(out_root) else str(fp),
            "abs_path": str(fp),
            "size": t["size"],
            "magic": t["magic"],
            "entropy": t["entropy_bits_per_byte"],
            "flag_hits": {k: v for k, v in t["embedded_signatures"].items() if "{" in k},
        }
        if t["trailing"].get("trailing_bytes", 0) > 0:
            item["trailing"] = t["trailing"]
        if any(m in s for s in t["magic"] for m in ("PNG", "JPEG", "BMP", "WEBP")):
            try:
                from PIL import Image

                qrs = _decode_qr_from_pil(Image.open(fp))
                if qrs:
                    item["qr_codes"] = qrs
            except Exception:
                pass
        summaries.append(item)

    out = {
        "source": str(src_path),
        "out_dir": str(out_root),
        "archives": archive_notes,
        "extracted_count": len(unique_files),
        "files": summaries,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# stego
# --------------------------------------------------------------------------- #

def _lsb_stream(channel: bytes, bit: int, lsb_first: bool = False, limit: int = 600_000) -> bytes:
    bits = [(b >> bit) & 1 for b in channel[:limit]]
    n = len(bits) // 8
    out = bytearray(n)
    if lsb_first:
        for i in range(n):
            v = 0
            base = i * 8
            for j in range(8):
                v |= bits[base + j] << j
            out[i] = v
    else:
        for i in range(n):
            v = 0
            base = i * 8
            for j in range(8):
                v = (v << 1) | bits[base + j]
            out[i] = v
    return bytes(out)


def _extract_image_metadata(info: dict) -> dict[str, str]:
    meta: dict[str, str] = {}
    for k in sorted(info.keys()):
        if len(meta) >= 20:
            break
        v = info[k]
        if isinstance(v, str):
            meta[str(k)] = v[:300]
        elif isinstance(v, bytes):
            meta[str(k)] = preview(v, 300)
        elif isinstance(v, (int, float, bool)):
            meta[str(k)] = str(v)
        elif isinstance(v, (tuple, list)):
            meta[str(k)] = str(v)[:300]
    return meta


def cmd_stego(args) -> int:
    p = Path(args.file)
    if not p.is_file():
        print(f"no such file: {p}", file=sys.stderr)
        return 2
    data, _, _ = read_bytes_bounded(p)
    report: dict = {
        "file": str(p),
        "trailing": trailing_info(data),
        "text_metadata": {},
        "qr_codes": [],
        "candidates": [],
    }

    try:
        from PIL import Image
    except Exception:
        report["image"] = "PIL not available"
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    try:
        im = Image.open(p)
        report["image"] = {
            "format": im.format,
            "mode": im.mode,
            "size": list(im.size),
            "frames": getattr(im, "n_frames", 1),
            "info_keys": sorted(str(k) for k in im.info.keys())[:20],
        }
        report["text_metadata"] = _extract_image_metadata(im.info)
        report["qr_codes"] = _decode_qr_from_pil(im)

        raw = im.tobytes()
        if im.mode == "L":
            channels = {"L": raw}
        elif im.mode == "P":
            channels = {"P": raw}
        elif im.mode == "RGB":
            n = len(raw) // 3
            channels = {
                "R": raw[0::3][:n],
                "G": raw[1::3][:n],
                "B": raw[2::3][:n],
                "RGB": raw,
            }
        elif im.mode == "RGBA":
            n = len(raw) // 4
            rgb = bytearray(n * 3)
            r_ch = raw[0::4][:n]
            g_ch = raw[1::4][:n]
            b_ch = raw[2::4][:n]
            a_ch = raw[3::4][:n]
            rgb[0::3] = r_ch
            rgb[1::3] = g_ch
            rgb[2::3] = b_ch
            channels = {
                "R": r_ch,
                "G": g_ch,
                "B": b_ch,
                "A": a_ch,
                "RGB": bytes(rgb),
                "RGBA": raw,
            }
        else:
            channels = {}

        bits = range(0, 4) if args.deep else range(0, 2)
        cands = []
        for cname, ch in channels.items():
            for bit in bits:
                for order_name, lsb_first in (("msb", False), ("lsb", True)):
                    stream = _lsb_stream(ch, bit, lsb_first=lsb_first)
                    sample = stream[:512]
                    pr = printable_ratio(sample)
                    ts = round(_text_score(sample), 4)
                    cands.append({
                        "channel": cname,
                        "bit": bit,
                        "bitorder": order_name,
                        "printable_ratio": pr,
                        "text_score": ts,
                        "preview": preview(stream, 80),
                    })
        cands.sort(key=lambda x: x["text_score"] + 0.5 * x["printable_ratio"], reverse=True)
        report["candidates"] = cands[:12]

        if args.save:
            outdir = Path(args.save)
            outdir.mkdir(parents=True, exist_ok=True)
            for c in cands[:4]:
                if c["printable_ratio"] > 0.85:
                    ch = channels[c["channel"]]
                    saved_bytes = _lsb_stream(ch, c["bit"], lsb_first=(c["bitorder"] == "lsb"))
                    fname = f"lsb_{c['channel']}_bit{c['bit']}_{c['bitorder']}.bin"
                    (outdir / fname).write_bytes(saved_bytes)
            report["saved_to"] = str(outdir)
    except Exception as e:
        report["image"] = f"not decoded as image: {e}"

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# bininfo (ELF / PE mitigations, slack, imports, crypto constant scan)
# --------------------------------------------------------------------------- #

def _scan_crypto_constants(raw: bytes) -> list[dict]:
    hits: list[dict] = []
    for label, pat in CRYPTO_CONSTANTS:
        offs = find_all(raw, pat, limit=4)
        if offs:
            hits.append({"name": label, "offsets": [f"0x{o:x}" for o in offs]})
    # Look for custom Base64-like 64-byte unique alphabets containing alphanumeric runs
    std_b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for m in re.finditer(rb"[A-Za-z0-9+/=_\-]{64}", raw):
        blk = m.group(0)
        if blk != std_b64 and len(set(blk)) == 64:
            if sum(1 for b in blk if 65 <= b <= 90 or 97 <= b <= 122 or 48 <= b <= 57) >= 60:
                hits.append({
                    "name": "Suspected custom Base64 alphabet",
                    "offsets": [f"0x{m.start():x}"],
                    "preview": blk.decode("ascii", "replace"),
                })
                if len(hits) > 16:
                    break
    return hits


def _categorize_imports(imp_names: list[str]) -> dict[str, list[str]]:
    cats = {
        "input_copy": ("gets", "strcpy", "strcat", "sprintf", "vsprintf", "snprintf", "scanf", "sscanf", "read", "recv", "fgets", "memcpy"),
        "exec": ("system", "execve", "execl", "popen", "WinExec", "CreateProcess", "ShellExecute"),
        "anti_debug": ("ptrace", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString"),
        "mem_prot": ("mprotect", "VirtualProtect", "VirtualAlloc", "mmap"),
    }
    found: dict[str, list[str]] = {k: [] for k in cats}
    for name in imp_names:
        nl = name.lower()
        for k, kws in cats.items():
            if any(kw.lower() in nl for kw in kws) and name not in found[k]:
                found[k].append(name)
    return {k: v[:20] for k, v in found.items() if v}


def cmd_bininfo(args) -> int:
    p = Path(args.file)
    if not p.is_file():
        print(f"no such file: {p}", file=sys.stderr)
        return 2
    raw = p.read_bytes()
    pyi_detected = b"MEI\x0c\x0b\x0a\x0b\x0e" in raw
    runtime_hints = sorted({nm for nm, sig in _RUNTIME_MARKERS if sig in raw})
    antidebug_hints = [mk for mk in _ANTIDEBUG_MARKERS if mk.encode("ascii") in raw]
    custom_b64_tables: list[str] = []
    for m_b64 in re.finditer(rb"[A-Za-z0-9+/_\-]{64}", raw):
        cand_b = m_b64.group(0)
        if cand_b == b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/":
            continue
        if len(set(cand_b)) == 64:
            cs = cand_b.decode("ascii", errors="ignore")
            if cs not in custom_b64_tables:
                custom_b64_tables.append(cs)
                if len(custom_b64_tables) >= 5:
                    break
    out: dict = {
        "file": str(p),
        "size": len(raw),
        "sha256": sha256_file(p),
        "magic": sniff(raw[:512]),
        "pyinstaller_detected": pyi_detected,
        "runtime_hints": runtime_hints,
        "antidebug_hints": antidebug_hints,
        "custom_base64_tables": custom_b64_tables,
        "crypto_constants": _scan_crypto_constants(raw),
    }
    if pyi_detected:
        out["pyinstaller_hint"] = "PyInstaller MEI archive detected: unpack via pyi-archive_viewer / marshal + dis (avoid pip install)"

    try:
        import lief  # type: ignore

        binary = lief.parse(str(p))
        if binary is None:
            out["parsed"] = False
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0

        if isinstance(binary, lief.ELF.Binary):
            hdr = binary.header
            imp_names = [s.name for s in binary.imported_symbols if s.name]
            sec_list = []
            for sec in binary.sections:
                ent = shannon_entropy(bytes(sec.content))
                flags = [str(f).split(".")[-1] for f in sec.flags_list]
                sec_list.append({
                    "name": sec.name,
                    "va": f"0x{sec.virtual_address:x}",
                    "size": sec.size,
                    "entropy": ent,
                    "high_entropy": ent > 7.2,
                    "rwx": "WRITE" in flags and "EXECINSTR" in flags,
                })
            slack_segments = []
            rwx_segments = []
            for seg in binary.segments:
                sflags = str(seg.flags)
                if seg.has(lief.ELF.Segment.FLAGS.W) and seg.has(lief.ELF.Segment.FLAGS.X):
                    rwx_segments.append({
                        "type": str(seg.type).split(".")[-1],
                        "va": f"0x{seg.virtual_address:x}",
                        "memsz": int(seg.virtual_size),
                        "flags": sflags,
                    })
                if seg.type == lief.ELF.Segment.TYPE.LOAD:
                    aligned = (seg.virtual_address + seg.virtual_size + 0xFFF) & ~0xFFF
                    end_va = seg.virtual_address + seg.physical_size
                    if aligned > end_va:
                        slack_segments.append({
                            "va": f"0x{seg.virtual_address:x}",
                            "filesz": seg.physical_size,
                            "memsz": seg.virtual_size,
                            "page_slack_bytes": aligned - end_va,
                            "flags": sflags,
                        })
            has_nx = any(
                seg.type == lief.ELF.Segment.TYPE.GNU_STACK and not seg.has(lief.ELF.Segment.FLAGS.X)
                for seg in binary.segments
            )
            has_relro = any(seg.type == lief.ELF.Segment.TYPE.GNU_RELRO for seg in binary.segments)
            bind_now = False
            try:
                for entry in binary.dynamic_entries:
                    if entry.tag == lief.ELF.DynamicEntry.TAG.BIND_NOW:
                        bind_now = True
                    elif entry.tag == lief.ELF.DynamicEntry.TAG.FLAGS and hasattr(entry, "value"):
                        if int(entry.value) & 0x8:
                            bind_now = True
                    elif entry.tag == lief.ELF.DynamicEntry.TAG.FLAGS_1 and hasattr(entry, "value"):
                        if int(entry.value) & 0x1:
                            bind_now = True
            except Exception:
                pass
            symtab_count = sum(1 for s in binary.symtab_symbols) if hasattr(binary, "symtab_symbols") else 0
            is_pie = hdr.file_type == lief.ELF.Header.FILE_TYPE.DYN
            relro_mode = "Full" if (has_relro and bind_now) else ("Partial" if has_relro else "None")
            has_canary = any("__stack_chk_fail" in s for s in imp_names)
            pwn_hints: list[str] = []
            if not is_pie:
                pwn_hints.append("No PIE: fixed code/GOT addresses")
            if relro_mode in ("Partial", "None"):
                pwn_hints.append("Writable GOT: GOT overwrite viable")
            else:
                pwn_hints.append("Full RELRO: GOT read-only; pivot to FSOP / exit_funcs / stack / ret2libc")
            if has_nx:
                pwn_hints.append("NX enabled: use ROP / ret2libc / ORW instead of stack shellcode")
            else:
                pwn_hints.append("NX disabled: shellcode execution possible on stack/RWX")
            if has_canary:
                pwn_hints.append("Canary enabled: leak canary first, target heap, or byte-brute forking server")
            interp = ""
            try:
                interp = str(binary.interpreter or "")
            except Exception:
                pass
            rpaths: list[str] = []
            try:
                for entry in binary.dynamic_entries:
                    if entry.tag in (lief.ELF.DynamicEntry.TAG.RPATH, lief.ELF.DynamicEntry.TAG.RUNPATH):
                        val_rp = getattr(entry, "name", "") or getattr(entry, "rpath", "") or getattr(entry, "runpath", "")
                        if val_rp:
                            rpaths.append(str(val_rp))
            except Exception:
                pass
            m_gl = re.search(rb"GNU C Library.*release version (\d+\.\d+)", raw)
            gl_hint = m_gl.group(1).decode("ascii") if m_gl else ""
            pwn_dang = sorted({s for s in imp_names if s in _PWN_DANGEROUS_IMPORTS})
            if gl_hint:
                try:
                    gl_tup = tuple(int(x) for x in gl_hint.split(".")[:2])
                    if gl_tup >= (2, 39):
                        pwn_hints.append(
                            "glibc >= 2.39: Safe-Linking needs heap leak; no __free_hook/__malloc_hook; global_max_fast hardened; consider House of Apple 2 / House of Tangerine FSOP"
                        )
                except ValueError:
                    pass
            gnu_build_id = ""
            try:
                for note in getattr(binary, "notes", []):
                    ntype = getattr(note, "type", None)
                    if ntype == lief.ELF.Note.TYPE.GNU_BUILD_ID or str(ntype).endswith("GNU_BUILD_ID"):
                        desc = bytes(getattr(note, "description", b""))
                        if desc:
                            gnu_build_id = desc.hex()
                            break
            except Exception:
                pass
            std_elf_secs = {
                ".text", ".rodata", ".data", ".bss", ".init", ".fini",
                ".dynsym", ".dynstr", ".shstrtab", ".strtab", ".symtab",
                ".comment", ".dynamic", ".interp", ".tdata", ".tbss",
                ".ctors", ".dtors", ".jcr", ".gopclntab", ".go.buildinfo",
                ".noptrdata", ".noptrbss", ".typelink", ".itablink",
                ".data.rel.ro", ".fini_array", ".init_array", ".preinit_array",
                ".eh_frame", ".eh_frame_hdr", ".got", ".got.plt", ".plt",
                ".plt.got", ".plt.sec", ".hash", ".rodata.str1.1", ".rodata.str1.8",
            }
            std_elf_prefixes = (".plt", ".got", ".init", ".fini", ".rela", ".rel.", ".gnu", ".eh_frame", ".note", ".debug_")
            custom_sections = []
            for sec in binary.sections:
                sname = str(sec.name or "")
                if not sname or sec.size <= 0:
                    continue
                if sname in std_elf_secs or sname.startswith(std_elf_prefixes):
                    continue
                ent_c = shannon_entropy(bytes(sec.content))
                custom_sections.append({
                    "name": sname,
                    "file_offset": f"0x{int(getattr(sec, 'offset', 0)):x}",
                    "va": f"0x{sec.virtual_address:x}",
                    "size": int(sec.size),
                    "entropy": ent_c,
                })
            if "io_uring_setup" in pwn_dang or b"io_uring" in raw:
                pwn_hints.append("io_uring detected: inspect SQ/CQ ring setup & seccomp interaction")
            seccomp_syms = sorted({
                s for s in imp_names if s in ("seccomp_init", "seccomp_load", "seccomp_rule_add", "seccomp_rule_add_exact", "prctl")
            })
            seccomp_detected = bool(seccomp_syms) or (b"seccomp_load" in raw) or (b"seccomp_rule_add" in raw)
            if seccomp_detected:
                pwn_hints.append("seccomp/prctl detected: inspect BPF filter rules and allowed syscalls statically")
            libc_key_symbols: dict[str, str] = {}
            bin_sh_offset = ""
            exp_names = set()
            try:
                exp_names = {s.name for s in getattr(binary, "dynamic_symbols", []) if s.name and getattr(s, "value", 0)}
            except Exception:
                pass
            if ("libc" in p.name.lower()) or ({"system", "_IO_2_1_stdout_"} <= exp_names):
                want_syms = {
                    "system", "puts", "printf", "read", "write", "open", "setcontext",
                    "_IO_2_1_stdout_", "_IO_2_1_stdin_", "_IO_2_1_stderr_",
                    "_IO_wfile_jumps", "_IO_file_jumps", "__free_hook", "__malloc_hook",
                    "__environ", "main_arena",
                }
                try:
                    for sym in getattr(binary, "dynamic_symbols", []):
                        if sym.name in want_syms and int(getattr(sym, "value", 0)) > 0:
                            libc_key_symbols[sym.name] = f"0x{int(sym.value):x}"
                except Exception:
                    pass
                sh_idx = raw.find(b"/bin/sh\x00")
                if sh_idx >= 0:
                    bin_sh_offset = f"0x{sh_idx:x}"
            static_linked = (not interp) and (len(imp_names) == 0)
            if static_linked:
                pwn_hints.append("Static ELF: direct ret2syscall / fixed ROP gadgets; inspect seccomp BPF")
            if rwx_segments:
                pwn_hints.append(f"RWX segment(s) detected ({len(rwx_segments)}): direct code execution page present")
            out.update({
                "format": "ELF",
                "arch": str(hdr.machine_type).split(".")[-1],
                "bits": 64 if hdr.identity_class == lief.ELF.Header.CLASS.ELF64 else 32,
                "endian": "little" if hdr.identity_data == lief.ELF.Header.ELF_DATA.LSB else "big",
                "entrypoint": f"0x{hdr.entrypoint:x}",
                "interpreter": interp,
                "static_linked": static_linked,
                "rwx_segments": rwx_segments[:10],
                "rpath_runpath": rpaths,
                "glibc_version_hint": gl_hint,
                "gnu_build_id": gnu_build_id,
                "seccomp_detected": seccomp_detected,
                "seccomp_symbols": seccomp_syms,
                "custom_sections": custom_sections[:20],
                "pwn_dangerous_imports": pwn_dang,
                "mitigations": {
                    "nx": has_nx,
                    "pie": is_pie,
                    "relro": relro_mode,
                    "canary": has_canary,
                    "stripped": symtab_count == 0,
                },
                "pwn_hints": pwn_hints,
                "sections": sec_list[:30],
                "load_slack": slack_segments,
                "sensitive_imports": _categorize_imports(imp_names),
            })
            if libc_key_symbols or bin_sh_offset:
                out["libc_key_symbols"] = libc_key_symbols
                if bin_sh_offset:
                    out["bin_sh_offset"] = bin_sh_offset
        elif isinstance(binary, lief.PE.Binary):
            hdr = binary.header
            opt = binary.optional_header
            imp_names = []
            for imp in binary.imports:
                for entry in imp.entries:
                    if entry.name:
                        imp_names.append(entry.name)
            sec_list = []
            for sec in binary.sections:
                ent = shannon_entropy(bytes(sec.content))
                chars = str(sec.characteristics)
                sec_list.append({
                    "name": sec.name,
                    "va": f"0x{sec.virtual_address:x}",
                    "raw_size": sec.sizeof_raw_data,
                    "entropy": ent,
                    "high_entropy": ent > 7.2,
                    "rwx": ("MEM_WRITE" in chars and "MEM_EXECUTE" in chars),
                })
            dll_chars = str(opt.dll_characteristics_lists) if hasattr(opt, "dll_characteristics_lists") else str(opt.dll_characteristics)
            dotnet_detected = False
            try:
                dd_clr = binary.data_directory(lief.PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER)
                dotnet_detected = bool(dd_clr is not None and int(getattr(dd_clr, "size", 0)) > 0)
            except Exception:
                dotnet_detected = b"mscoree.dll" in raw
            tls_callbacks: list[str] = []
            try:
                if getattr(binary, "has_tls", False) and getattr(binary, "tls", None):
                    tls_callbacks = [f"0x{int(cb):x}" for cb in (binary.tls.callbacks or [])][:16]
            except Exception:
                pass
            overlay_info: dict | None = None
            try:
                max_raw_end = max((int(sec.pointerto_raw_data) + int(sec.sizeof_raw_data) for sec in binary.sections), default=0)
                if 0 < max_raw_end < len(raw):
                    ov_sz = len(raw) - max_raw_end
                    overlay_info = {
                        "offset": f"0x{max_raw_end:x}",
                        "size": ov_sz,
                        "magic": sniff(raw[max_raw_end:max_raw_end + 64]),
                    }
            except Exception:
                pass
            win_exc_set = {
                "AddVectoredExceptionHandler", "RtlAddVectoredExceptionHandler",
                "SetUnhandledExceptionFilter", "IsDebuggerPresent",
                "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                "OutputDebugStringA", "OutputDebugStringW",
            }
            win_exc_hits = sorted({s for s in imp_names if s in win_exc_set})
            windows_hints: list[str] = []
            if dotnet_detected:
                windows_hints.append("Use dnSpy.Console on Windows node for .NET decompilation")
            if tls_callbacks:
                windows_hints.append("TLS callbacks present: inspect pre-entry initialization routines")
            if overlay_info:
                windows_hints.append("Trailing PE overlay bytes detected: inspect for embedded archives, PyInstaller, or stego payloads")
            if win_exc_hits:
                windows_hints.append(f"Exception/anti-debug imports detected ({', '.join(win_exc_hits[:6])}): inspect handlers before patching")
            out.update({
                "format": "PE",
                "arch": str(hdr.machine).split(".")[-1],
                "bits": 64 if opt.magic == lief.PE.PE_TYPE.PE32_PLUS else 32,
                "endian": "little",
                "entrypoint": f"0x{opt.addressof_entrypoint:x}",
                "imagebase": f"0x{opt.imagebase:x}",
                "dotnet_detected": dotnet_detected,
                "tls_callbacks": tls_callbacks,
                "overlay": overlay_info,
                "windows_analysis_hints": windows_hints,
                "mitigations": {
                    "nx_dep": "NX_COMPAT" in dll_chars,
                    "aslr": "DYNAMIC_BASE" in dll_chars,
                    "cfg": "GUARD_CF" in dll_chars,
                    "no_seh": "NO_SEH" in dll_chars,
                    "security_cookie": any("security_cookie" in s.lower() or "gsfailure" in s.lower() for s in imp_names),
                },
                "sections": sec_list[:30],
                "sensitive_imports": _categorize_imports(imp_names),
            })
        else:
            out["format"] = type(binary).__name__
    except Exception as e:
        out["lief_error"] = str(e)

    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# decompile (Headless IDA Pro 9.2 F5 exporter)
# --------------------------------------------------------------------------- #

def cmd_decompile(args) -> int:
    p = Path(args.file)
    if not p.is_file():
        print(f"no such file: {p}", file=sys.stderr)
        return 2
    if not IDA_HEADLESS_EXE.is_file():
        print(f"IDA headless not found: {IDA_HEADLESS_EXE}", file=sys.stderr)
        return 2
    if not IDA_DUMP_SCRIPT.is_file():
        print(f"ida_dump.py not found: {IDA_DUMP_SCRIPT}", file=sys.stderr)
        return 2

    target = p.resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as td_str:
        td = Path(td_str)
        tmp_i64 = td / f"{target.stem}.i64"
        tmp_log = td / f"{target.stem}_ida.log"
        json_out = (out_dir / f"{target.stem}_ida.json") if out_dir else (td / f"{target.stem}_ida.json")
        c_out = (out_dir / f"{target.stem}_decompiled.c") if out_dir else (td / f"{target.stem}_decompiled.c")

        env = os.environ.copy()
        env["CTFKIT_IDA_OUT"] = str(json_out)
        env["CTFKIT_IDA_C_OUT"] = str(c_out)
        env["CTFKIT_IDA_MAX"] = str(args.max)
        if args.funcs:
            env["CTFKIT_IDA_FUNCS"] = args.funcs

        cmd = [
            str(IDA_HEADLESS_EXE),
            "-A",
            f"-S{IDA_DUMP_SCRIPT}",
            f"-L{tmp_log}",
            f"-o{tmp_i64}",
            str(target),
        ]
        try:
            r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=args.timeout)
        except subprocess.TimeoutExpired:
            print(f"IDA headless timed out after {args.timeout}s", file=sys.stderr)
            return 124

        if not json_out.is_file():
            log_tail = tmp_log.read_text(encoding="utf-8", errors="replace")[-1000:] if tmp_log.is_file() else ""
            print(f"IDA failed (rc={r.returncode}); log tail:\n{log_tail}", file=sys.stderr)
            return 1

        data = json.loads(json_out.read_text(encoding="utf-8"))
        summary: dict = {
            "ok": data.get("ok"),
            "file": str(target),
            "ida_rc": r.returncode,
            "arch": data.get("arch"),
            "bits": data.get("bits"),
            "hexrays_available": data.get("hexrays_available"),
            "total_functions": data.get("total_functions"),
            "decompiled_count": data.get("decompiled_count"),
            "decompiled_names": data.get("decompiled_names"),
            "interesting_strings": (data.get("interesting_strings") or [])[:30],
            "json_file": str(json_out) if out_dir else None,
            "c_file": str(c_out) if out_dir and c_out.is_file() else None,
        }
        if not out_dir:
            summary["decompiled"] = data.get("decompiled") or []
        if not data.get("ok"):
            summary["error"] = data.get("error")
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if data.get("ok") else 1


# --------------------------------------------------------------------------- #
# codec
# --------------------------------------------------------------------------- #

def _cand(name: str, data: bytes) -> dict | None:
    if not data:
        return None
    sample = data[:512]
    return {
        "via": name,
        "bytes": len(data),
        "printable": printable_ratio(sample),
        "text_score": round(_text_score(sample), 3),
        "preview": preview(data, 120),
    }


def _caesar_shift(text: str, shift: int) -> str:
    out = []
    for ch in text:
        o = ord(ch)
        if 65 <= o <= 90:
            out.append(chr(65 + (o - 65 - shift) % 26))
        elif 97 <= o <= 122:
            out.append(chr(97 + (o - 97 - shift) % 26))
        else:
            out.append(ch)
    return "".join(out)


_B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {c: i for i, c in enumerate(_B58_ALPHABET)}
_FLAG_HINT_RE = re.compile(r"(?:flag|FLAG|ctf|CTF|CISCN|DASCTF|QWB|ISCTF|RCTF|HTB|CCB|NSSCTF|WMCTF)\{[^}\r\n]{1,200}\}")


def _b58decode(s: str) -> bytes | None:
    if not s or not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{6,}", s):
        return None
    n = 0
    for ch in s.encode("ascii"):
        v = _B58_MAP.get(ch)
        if v is None:
            return None
        n = n * 58 + v
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def _codec_single_step(s: str, include_raw: bool = True, include_xor: bool = True) -> list[dict]:
    out: list[dict] = []

    def add(name: str, data: bytes | None) -> None:
        c = _cand(name, data) if data is not None else None
        if c:
            out.append(c)

    if include_raw:
        add("raw", s.encode("utf-8", "replace"))
    compact = re.sub(r"\s+", "", s)
    if re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) % 2 == 0:
        try:
            add("hex", bytes.fromhex(compact))
        except ValueError:
            pass

    if compact:
        b64_pad = compact + "=" * (-len(compact) % 4)
        try:
            add("base64", base64.b64decode(b64_pad.encode("ascii"), validate=True))
        except Exception:
            pass
        if ("-" in compact or "_" in compact) and re.fullmatch(r"[A-Za-z0-9\-_=]+", b64_pad):
            try:
                add("base64url", base64.urlsafe_b64decode(b64_pad.encode("ascii")))
            except Exception:
                pass
        b32_pad = compact.upper() + "=" * (-len(compact) % 8)
        try:
            add("base32", base64.b32decode(b32_pad.encode("ascii")))
        except Exception:
            pass
        b58_res = _b58decode(compact)
        if b58_res:
            add("base58", b58_res)
        for enc, fn in (("base85", base64.b85decode), ("a85", base64.a85decode)):
            try:
                add(enc, fn(compact.encode("ascii")))
            except Exception:
                pass

    unq = urllib.parse.unquote(s)
    if unq != s or include_raw:
        add("url-decode", unq.encode("utf-8", "replace"))
    unesc = html.unescape(s)
    if unesc != s:
        add("html-unescape", unesc.encode("utf-8", "replace"))
    rot = codecs.decode(s, "rot_13")
    if rot != s or include_raw:
        add("rot13", rot.encode("utf-8", "replace"))
    rev = s[::-1]
    if rev != s or include_raw:
        add("reverse", rev.encode("utf-8", "replace"))

    caesar_cands = []
    for k in range(1, 26):
        if k == 13:
            continue
        shifted = _caesar_shift(s, k).encode("utf-8", "replace")
        caesar_cands.append((_text_score(shifted[:512]), k, shifted))
    caesar_cands.sort(reverse=True, key=lambda item: item[0])
    for ts, k, shifted in caesar_cands[:2]:
        if ts > _text_score(s.encode("utf-8", "replace")) or ts > 1.2:
            add(f"caesar(-{k})", shifted)

    parts = [x for x in re.split(r"[\s,]+", s) if x]
    if parts and all(re.fullmatch(r"[01]{7,8}", x) for x in parts):
        try:
            add("binary-ascii", bytes(int(x, 2) for x in parts))
        except Exception:
            pass
    elif len(compact) >= 16 and len(compact) % 8 == 0 and re.fullmatch(r"[01]+", compact):
        try:
            add("binary-ascii", bytes(int(compact[i:i + 8], 2) for i in range(0, len(compact), 8)))
        except Exception:
            pass

    if parts and all(re.fullmatch(r"\d{1,3}", x) and 0 <= int(x) <= 255 for x in parts):
        try:
            add("decimal-ascii", bytes(int(x) for x in parts))
        except Exception:
            pass

    if parts and all(re.fullmatch(r"0[xX][0-9a-fA-F]{1,2}", x) for x in parts):
        try:
            add("hex-list", bytes(int(x, 16) for x in parts))
        except Exception:
            pass

    if include_xor:
        raw = s.encode("utf-8", "replace")
        xor_best = []
        for k in range(1, 256):
            d = bytes(b ^ k for b in raw)
            xor_best.append((printable_ratio(d[:512]), _text_score(d[:512]), k, d))
        xor_best.sort(reverse=True, key=lambda item: (item[0], item[1]))
        for pr, _ts, k, d in xor_best[:3]:
            if pr > 0.85:
                add(f"xor(0x{k:02x})", d)

    out.sort(key=lambda c: (c["printable"], c["text_score"]), reverse=True)
    return out


def cmd_codec(args) -> int:
    if getattr(args, "file", None):
        s = Path(args.file).read_text(encoding="utf-8", errors="replace").strip()
    elif getattr(args, "text", None) is not None:
        s = args.text.strip()
    elif getattr(args, "pos_text", None) is not None:
        s = args.pos_text.strip()
    else:
        print("give text, --text, or --file", file=sys.stderr)
        return 2

    out = _codec_single_step(s, include_raw=True, include_xor=True)
    base_score = (printable_ratio(s.encode("utf-8", "replace")[:512]), _text_score(s.encode("utf-8", "replace")[:512]))
    chains: list[dict] = []
    max_depth = max(1, min(5, int(getattr(args, "max_depth", 3) or 3)))
    if not getattr(args, "no_chain", False) and max_depth >= 2 and len(s) <= 4096:
        seen: set[str] = {s}
        frontier: list[tuple[list[str], str, float, float]] = [([], s, base_score[0], base_score[1])]
        for _depth in range(max_depth):
            next_layer: list[tuple[list[str], str, float, float]] = []
            for steps, cur, _pr, _ts in frontier:
                step_cands = _codec_single_step(cur, include_raw=False, include_xor=(len(steps) == 0))
                # Prioritize structured encodings + high-printable outputs
                for c in step_cands:
                    cname = c["via"]
                    if cname == "raw":
                        continue
                    nxt = str(c.get("preview") or "")
                    # Skip truncated previews so chained transforms stay lossless
                    if c.get("bytes", 0) > len(nxt):
                        continue
                    if not nxt or nxt == cur or nxt in seen or c["printable"] < 0.75:
                        continue
                    seen.add(nxt)
                    n_steps = steps + [cname]
                    has_flag = bool(_FLAG_HINT_RE.search(nxt))
                    score_pair = (float(c["printable"]), float(c["text_score"]))
                    if len(n_steps) >= 2 and (has_flag or score_pair > base_score):
                        chains.append({
                            "steps": n_steps,
                            "chain": " -> ".join(n_steps),
                            "flag_hit": has_flag,
                            "printable": c["printable"],
                            "text_score": c["text_score"],
                            "preview": nxt[:260],
                        })
                    if has_flag:
                        continue
                    prio = 1.0 if cname in ("url-decode", "base64", "base64url", "base32", "base58", "hex", "base85", "a85", "binary-ascii", "decimal-ascii", "hex-list") else 0.0
                    next_layer.append((n_steps, nxt, c["printable"] + prio, c["text_score"]))
            next_layer.sort(key=lambda item: (item[2], item[3]), reverse=True)
            frontier = next_layer[:6]
            if not frontier:
                break
        chains.sort(key=lambda ch: (1 if ch["flag_hit"] else 0, ch["printable"], ch["text_score"]), reverse=True)

    res: dict = {"input_len": len(s), "candidates": out[:16]}
    if chains:
        res["chains"] = chains[:10]
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# xor
# --------------------------------------------------------------------------- #

def _xor_apply(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("empty key")
    reps = len(data) // len(key) + 1
    return bytes(a ^ b for a, b in zip(data, (key * reps)[:len(data)]))


def cmd_xor(args) -> int:
    if args.file:
        data = Path(args.file).read_bytes()
    elif args.text is not None:
        data = args.text.encode("utf-8")
    else:
        print("give --file or --text", file=sys.stderr)
        return 2
    out: dict = {"input_bytes": len(data), "results": []}
    if args.key is not None or args.key_hex is not None:
        key = args.key.encode("utf-8") if args.key is not None else bytes.fromhex(args.key_hex)
        dec = _xor_apply(data, key)
        item = {
            "key": args.key if args.key is not None else args.key_hex,
            "bytes": len(dec),
            "printable": printable_ratio(dec[:512]),
            "preview": preview(dec, 200),
            "hex": dec[:64].hex(),
        }
        if args.out:
            Path(args.out).write_bytes(dec)
            item["saved"] = str(Path(args.out).resolve())
        out["results"].append(item)
    if args.brute:
        sample = data[:4096]
        scored = []
        for k in range(1, 256):
            d = bytes(b ^ k for b in sample)
            ts = _text_score(d[:512])
            scored.append((ts + 0.2 * printable_ratio(d[:512]), k, d))
        scored.sort(reverse=True, key=lambda t: t[0])
        out["brute_top"] = [
            {
                "key": f"0x{k:02x}",
                "printable": round(printable_ratio(d[:512]), 4),
                "text_score": round(s, 3),
                "preview": preview(d, 160),
            }
            for s, k, d in scored[:8]
        ]
    if not args.brute and args.key is None and args.key_hex is None:
        print("give --brute and/or --key/--key-hex", file=sys.stderr)
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# tokens (HuggingFace tokenizers tokenizer.json: id -> text)
# --------------------------------------------------------------------------- #

def _byte_decoder() -> dict[str, int]:
    bs = list(range(33, 127)) + list(range(161, 173)) + list(range(174, 256))
    cs = bs[:]
    n = 0
    for b in range(256):
        if b not in bs:
            bs.append(b)
            cs.append(256 + n)
            n += 1
    return {chr(c): b for b, c in zip(bs, cs)}


_BYTE_DECODER = _byte_decoder()


def byte_level_decode(text: str) -> str:
    raw = bytearray()
    for ch in text:
        if ch in _BYTE_DECODER:
            raw.append(_BYTE_DECODER[ch])
        else:
            raw.extend(ch.encode("utf-8", errors="replace"))
    return bytes(raw).decode("utf-8", errors="replace")


def _decoder_types(dec_obj) -> set[str]:
    types: set[str] = set()
    if isinstance(dec_obj, dict):
        t = dec_obj.get("type")
        if isinstance(t, str):
            types.add(t)
        for sub in dec_obj.get("decoders") or []:
            types |= _decoder_types(sub)
    return types


def _manual_decode_tokens(data: dict, ids: list[int]) -> tuple[list[str], list[int], str]:
    model = data.get("model") or {}
    vocab = model.get("vocab") or {}
    if isinstance(vocab, dict):
        id2tok = {int(i): str(t) for t, i in vocab.items()}
    elif isinstance(vocab, list):
        id2tok = {
            i: (str(item[0]) if isinstance(item, (list, tuple)) and item else str(item))
            for i, item in enumerate(vocab)
        }
    else:
        id2tok = {}

    added_ids: set[int] = set()
    for a in data.get("added_tokens") or []:
        if isinstance(a, dict) and "id" in a and "content" in a:
            tid = int(a["id"])
            id2tok[tid] = str(a["content"])
            added_ids.add(tid)

    missing = sorted({i for i in ids if i not in id2tok})
    pieces = [id2tok.get(i, "") for i in ids]

    dec_types = _decoder_types(data.get("decoder"))
    non_added = [id2tok.get(i, "") for i in ids if i not in added_ids]
    is_metaspace = "Metaspace" in dec_types or any("\u2581" in p for p in non_added)
    is_unigram = model.get("type") == "Unigram" or isinstance(vocab, list)
    use_byte_level = "ByteLevel" in dec_types or (not is_metaspace and not is_unigram)

    out_chunks: list[str] = []
    buf: list[str] = []

    def flush_buf() -> None:
        if not buf:
            return
        joined = "".join(buf)
        buf.clear()
        if is_metaspace or (is_unigram and "ByteLevel" not in dec_types):
            out_chunks.append(joined.replace("\u2581", " "))
        elif use_byte_level:
            out_chunks.append(byte_level_decode(joined))
        else:
            out_chunks.append(joined)

    for tid in ids:
        tok_str = id2tok.get(tid, "")
        if tid in added_ids:
            flush_buf()
            out_chunks.append(tok_str)
        else:
            buf.append(tok_str)
    flush_buf()

    return pieces, missing, "".join(out_chunks)


def cmd_tokens(args) -> int:
    tok_path = Path(args.tok)
    if not tok_path.is_file():
        print(f"no such tokenizer.json: {tok_path}", file=sys.stderr)
        return 2
    data = json.loads(tok_path.read_text(encoding="utf-8"))

    ids: list[int] = []
    if args.ids:
        ids = [int(x) for x in re.split(r"[\s,]+", args.ids.strip()) if x]
    elif args.ids_file:
        ids = [int(x) for x in re.split(r"[\s,]+", Path(args.ids_file).read_text(encoding="utf-8").strip()) if x]
    elif args.source:
        txt = Path(args.source).read_text(encoding="utf-8", errors="ignore")
        m = re.findall(r'"role"\s*:\s*"assistant"\s*,\s*"content"\s*:\s*"([0-9,\s]+)"', txt)
        if not m:
            print("no assistant message with numeric content found", file=sys.stderr)
            return 2
        ids = [int(x) for x in re.split(r"[,\s]+", m[-1].strip()) if x]
    else:
        print("give --ids / --ids-file / --source", file=sys.stderr)
        return 2

    engine = "manual"
    pieces: list[str] = []
    missing: list[int] = []
    decoded = ""

    if not args.manual:
        try:
            from tokenizers import Tokenizer  # type: ignore

            tok = Tokenizer.from_file(str(tok_path))
            decoded = tok.decode(ids, skip_special_tokens=False)
            pieces = [tok.id_to_token(i) or "" for i in ids]
            missing = sorted({i for i in ids if tok.id_to_token(i) is None})
            engine = "tokenizers"
        except Exception:
            engine = "manual"

    if engine == "manual":
        pieces, missing, decoded = _manual_decode_tokens(data, ids)

    flags = re.findall(r"[A-Za-z0-9_]{2,24}\{[^{}\r\n]{1,200}\}", decoded)
    out = {
        "tokenizer": str(tok_path),
        "engine": engine,
        "ids": len(ids),
        "missing_ids": missing[:20],
        "tokens_preview": pieces[:40],
        "decoded_preview": decoded[:400],
        "flag_lookalikes": flags[:5],
    }
    if args.out:
        Path(args.out).write_text(decoded, encoding="utf-8")
        out["saved"] = str(Path(args.out).resolve())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# jwt
# --------------------------------------------------------------------------- #

def _b64url_decode(seg: str) -> bytes:
    pad = seg + "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(pad.encode("ascii"))


def _verify_hmac_jwt(signing_input: bytes, sig: bytes, alg: str, secret: str) -> bool:
    digest_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
    digest = digest_map.get(alg)
    if digest is None:
        return False
    expected = hmac.new(secret.encode("utf-8"), signing_input, digest).digest()
    return hmac.compare_digest(expected, sig)


def _verify_flask_itsdangerous(signed_body: bytes, sig_bytes: bytes, secret: str) -> str | None:
    sb = secret.encode("utf-8")
    salt = b"cookie-session"
    for mode, key in (
        ("hmac", hmac.new(sb, salt, hashlib.sha1).digest()),
        ("django-concat", hashlib.sha1(salt + b"signer" + sb).digest()),
        ("concat", hashlib.sha1(salt + sb).digest()),
    ):
        expected = hmac.new(key, signed_body, hashlib.sha1).digest()
        if hmac.compare_digest(expected, sig_bytes):
            return mode
    return None


_DJANGO_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _django_b62_decode(s: str) -> int | None:
    if not s:
        return None
    val = 0
    for ch in s:
        idx = _DJANGO_B62.find(ch)
        if idx < 0:
            return None
        val = val * 62 + idx
    return val


def _verify_django_signed(
    signing_input: bytes,
    sig_bytes: bytes,
    secret: str,
    salts: list[str],
) -> tuple[str, str] | None:
    if len(sig_bytes) == 32:
        alg_name, hasher = "sha256", hashlib.sha256
    elif len(sig_bytes) == 20:
        alg_name, hasher = "sha1", hashlib.sha1
    else:
        return None
    sb = secret.encode("utf-8")
    for salt in salts:
        key = hasher((salt + "signer").encode("utf-8") + sb).digest()
        expected = hmac.new(key, signing_input, hasher).digest()
        if hmac.compare_digest(expected, sig_bytes):
            return salt, alg_name
    return None


def cmd_session(args) -> int:
    raw_in = args.token.strip()
    out: dict = {"ok": True, "input_len": len(raw_in), "kind": "unknown"}

    # 1. Flask / Werkzeug itsdangerous cookie ([.]<b64>.<ts>.<sig>)
    is_zlib = raw_in.startswith(".")
    body_str = raw_in[1:] if is_zlib else raw_in
    parts = body_str.split(".")
    if len(parts) == 3 and all(re.fullmatch(r"[A-Za-z0-9_-]+", pt) for pt in parts):
        try:
            pb = _b64url_decode(parts[0])
            dec_b = zlib.decompress(pb) if is_zlib else pb
            ts_b = _b64url_decode(parts[1])
            sig_b = _b64url_decode(parts[2])
            txt = dec_b.decode("utf-8", errors="replace")
            try:
                parsed_pl = json.loads(txt)
            except Exception:
                parsed_pl = None
            if parsed_pl is not None or is_zlib:
                ts_int = int.from_bytes(ts_b, "big") if len(ts_b) <= 8 else None
                signing_inp = (("." if is_zlib else "") + f"{parts[0]}.{parts[1]}").encode("ascii")
                candidates = list(COMMON_JWT_SECRETS)
                if args.secret is not None:
                    candidates.insert(0, args.secret)
                if args.wordlist:
                    wl = Path(args.wordlist)
                    if wl.is_file():
                        candidates.extend(ln.rstrip("\r\n") for ln in wl.read_text(encoding="utf-8", errors="ignore").splitlines())
                cracked = None
                kdf_mode = None
                for cand in candidates:
                    km = _verify_flask_itsdangerous(signing_inp, sig_b, cand)
                    if km:
                        cracked = cand
                        kdf_mode = km
                        break
                out.update({
                    "kind": "flask_itsdangerous",
                    "compressed": is_zlib,
                    "payload": parsed_pl if parsed_pl is not None else txt[:400],
                    "timestamp_raw": ts_int,
                    "sig_len": len(sig_b),
                    "key_derivation": kdf_mode,
                    "sig_valid": (cracked == args.secret) if args.secret is not None else (cracked is not None),
                    "cracked_secret": cracked,
                })
                print(json.dumps(out, ensure_ascii=False, indent=2))
                return 0
        except Exception:
            pass

    # 2. PHP serialized string
    unq = urllib.parse.unquote(raw_in)
    if re.match(r'^(?:[Oa]:\d+:|[sibd]:\d+|N;)', unq):
        classes = re.findall(r'O:\d+:"([^"]+)"', unq)
        props = re.findall(r's:\d+:"([^"]+)";', unq)
        out.update({
            "kind": "php_serialize",
            "classes": list(dict.fromkeys(classes))[:20],
            "strings_or_props": props[:40],
            "preview": unq[:400],
        })
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    # 3. Java serialization (hex aced0005 or Base64 rO0AB)
    jb: bytes | None = None
    if raw_in.lower().startswith("aced0005"):
        try:
            jb = bytes.fromhex(re.sub(r"\s+", "", raw_in))
        except Exception:
            jb = None
    elif raw_in.startswith("rO0AB"):
        try:
            jb = base64.b64decode(raw_in + "=" * ((4 - len(raw_in) % 4) % 4))
        except Exception:
            jb = None
    if jb and jb.startswith(b"\xac\xed\x00\x05"):
        jstrs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[A-Za-z0-9_.$]{4,80}", jb)]
        out.update({
            "kind": "java_serialize",
            "bytes": len(jb),
            "version": int.from_bytes(jb[2:4], "big"),
            "class_or_string_hints": list(dict.fromkeys(jstrs))[:30],
        })
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    # 4. Django signed cookie ([.]<payload>[:<b62_ts>]:<b64url_sig>)
    dj_raw = urllib.parse.unquote(raw_in).strip('"')
    dj_parts = dj_raw.split(":")
    if len(dj_parts) in (2, 3) and dj_parts[0] and re.fullmatch(r"[A-Za-z0-9_-]+", dj_parts[-1]):
        try:
            dj_sig_b = _b64url_decode(dj_parts[-1])
        except Exception:
            dj_sig_b = b""
        if len(dj_sig_b) in (20, 32):
            dj_ts: int | None = None
            ts_ok = True
            if len(dj_parts) == 3:
                dj_ts = _django_b62_decode(dj_parts[1])
                ts_ok = dj_ts is not None
            if ts_ok:
                val_part = dj_parts[0]
                dj_compressed = False
                dj_parsed_ok = False
                dj_payload: object = val_part[:400]
                if val_part.startswith("."):
                    try:
                        dec_b = zlib.decompress(_b64url_decode(val_part[1:]))
                        txt = dec_b.decode("utf-8", errors="replace")
                        try:
                            dj_payload = json.loads(txt)
                        except Exception:
                            dj_payload = txt[:400]
                        dj_compressed = True
                        dj_parsed_ok = True
                    except Exception:
                        dj_parsed_ok = False
                else:
                    try:
                        dec_b = _b64url_decode(val_part)
                        txt = dec_b.decode("utf-8", errors="replace")
                        dj_payload = json.loads(txt)
                        dj_parsed_ok = True
                    except Exception:
                        dj_payload = val_part[:400]
                        dj_parsed_ok = False
                if dj_parsed_ok or (len(dj_parts) == 3 and dj_ts is not None and 946684800 <= dj_ts <= 4102444800):
                    raw_salts: list[str] = []
                    custom_salt = getattr(args, "salt", None)
                    if custom_salt:
                        raw_salts.extend([custom_salt, f"django.http.cookies{custom_salt}"])
                    raw_salts.extend([
                        "django.contrib.sessions.backends.signed_cookies",
                        "django.http.cookies",
                        "django.core.signing",
                        "",
                    ])
                    salts = list(dict.fromkeys(raw_salts))
                    candidates = list(COMMON_JWT_SECRETS)
                    if args.secret is not None:
                        candidates.insert(0, args.secret)
                    if args.wordlist:
                        wl = Path(args.wordlist)
                        if wl.is_file():
                            candidates.extend(ln.rstrip("\r\n") for ln in wl.read_text(encoding="utf-8", errors="ignore").splitlines())
                    signing_inp = (f"{dj_parts[0]}:{dj_parts[1]}" if len(dj_parts) == 3 else dj_parts[0]).encode("utf-8")
                    cracked = None
                    matched_salt = None
                    for cand in candidates:
                        res_dj = _verify_django_signed(signing_inp, dj_sig_b, cand, salts)
                        if res_dj is not None:
                            cracked = cand
                            matched_salt, _ = res_dj
                            break
                    out.update({
                        "kind": "django_signed_cookie",
                        "signer": "TimestampSigner" if len(dj_parts) == 3 else "Signer",
                        "compressed": dj_compressed,
                        "payload": dj_payload,
                        "timestamp": dj_ts,
                        "sig_alg": "sha256" if len(dj_sig_b) == 32 else "sha1",
                        "sig_len": len(dj_sig_b),
                        "matched_salt": matched_salt,
                        "sig_valid": (cracked == args.secret) if args.secret is not None else (cracked is not None),
                        "cracked_secret": cracked,
                    })
                    print(json.dumps(out, ensure_ascii=False, indent=2))
                    return 0

    # 5. JWT fallback
    if len(raw_in.split(".")) in (2, 3) and not is_zlib:
        try:
            hdr = json.loads(_b64url_decode(raw_in.split(".")[0]).decode("utf-8", errors="replace"))
            if isinstance(hdr, dict) and "alg" in hdr:
                return cmd_jwt(args)
        except Exception:
            pass

    # 6. Custom <b64_json>.<b64_sig> HMAC-SHA256 session cookie detector
    cus_parts = unq.split(".")
    if len(cus_parts) == 2 and all(len(pt) >= 4 for pt in cus_parts):
        try:
            p0_raw = base64.b64decode(cus_parts[0].replace("-", "+").replace("_", "/") + "=" * ((4 - len(cus_parts[0]) % 4) % 4))
            p1_sig = base64.b64decode(cus_parts[1].replace("-", "+").replace("_", "/") + "=" * ((4 - len(cus_parts[1]) % 4) % 4))
            if len(p1_sig) == 32:
                parsed_c = json.loads(p0_raw.decode("utf-8"))
                if isinstance(parsed_c, dict):
                    key_candidates: list[tuple[str, bytes]] = []
                    if args.secret is not None:
                        key_candidates.append(("secret", args.secret.encode("utf-8")))
                    kdf_salt_s = getattr(args, "kdf_salt", None)
                    kdf_hex_s = getattr(args, "kdf_hex", None)
                    if kdf_salt_s and kdf_hex_s:
                        try:
                            ks_b = kdf_salt_s.encode("utf-8")
                            kh_b = bytes.fromhex(re.sub(r"\s+", "", kdf_hex_s))
                            key_candidates.append(("kdf_hmac_sha256", hmac.new(ks_b, kh_b + ks_b, hashlib.sha256).digest()))
                        except ValueError:
                            pass
                    sig_valid = False
                    matched_key_src = None
                    matched_scope = None
                    b64_msg = cus_parts[0].encode("ascii", errors="ignore")
                    for src_lbl, kb in key_candidates:
                        for scope_lbl, msg_b in (("b64_payload", b64_msg), ("raw_json", p0_raw)):
                            mac = hmac.new(kb, msg_b, hashlib.sha256).digest()
                            if hmac.compare_digest(mac, p1_sig):
                                sig_valid = True
                                matched_key_src = src_lbl
                                matched_scope = scope_lbl
                                break
                        if sig_valid:
                            break
                    out.update({
                        "kind": "custom_b64_hmac",
                        "payload": parsed_c,
                        "sig_len": len(p1_sig),
                        "sig_valid": sig_valid if key_candidates else None,
                        "matched_key_source": matched_key_src,
                        "matched_scope": matched_scope,
                    })
                    print(json.dumps(out, ensure_ascii=False, indent=2))
                    return 0
        except Exception:
            pass

    # 7. Generic Base64/JSON fallback
    try:
        dec = base64.b64decode(raw_in + "=" * ((4 - len(raw_in) % 4) % 4))
        if printable_ratio(dec) > 0.7:
            out.update({"kind": "base64_blob", "preview": preview(dec, 300)})
    except Exception:
        pass
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


_AUDIT_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
_AUDIT_EXTS = {
    ".py", ".php", ".js", ".ts", ".mjs", ".cjs", ".go", ".java", ".jsp", ".html",
    ".yml", ".yaml", ".env", ".xml", ".gradle", ".kts", ".json", ".toml", ".mod",
    ".properties", ".conf", ".ftl", ".vm", ".twig", ".erb", ".cshtml", ".aspx",
    ".cs", ".rb", ".rs",
}
_AUDIT_ROUTE_RE = re.compile(
    r"""(?:@(?:app|bp|router|blueprint)\.(?:route|get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]|"""
    r"""(?:app|router)\.(?:get|post|put|delete|use|all|patch)\s*\(\s*['"]([^'"]+)['"]|"""
    r"""@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?['"]([^'"]+)['"]|"""
    r"""@Path\s*\(\s*['"]([^'"]+)['"]|@WebServlet\s*\(\s*(?:urlPatterns\s*=\s*)?['"]([^'"]+)['"]|"""
    r"""\b(?:re_path|path|url)\s*\(\s*r?['"]([^'"]{1,80})['"]|"""
    r"""Route::(?:get|post|put|delete|any|patch)\s*\(\s*['"]([^'"]+)['"]|"""
    r"""(?:http\.HandleFunc|(?:r|g|e)\.(?:GET|POST|PUT|DELETE|PATCH))\s*\(\s*['"]([^'"]+)['"]|"""
    r"""export\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\b)"""
)
_AUDIT_SINKS: dict[str, re.Pattern[str]] = {
    "cmd_exec": re.compile(r"\b(?:os\.system|subprocess\.(?:Popen|run|call|check_output)|shell_exec|passthru|proc_open|exec|child_process|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|os/exec)\b"),
    "eval_ssti": re.compile(r"\b(?:eval|render_template_string|Template\s*\(|Function\s*\(|SpelExpressionParser|Ognl\.getValue|twig|freemarker|groovy\.lang\.GroovyShell|ScriptEngineManager)\b"),
    "deserial": re.compile(r"\b(?:pickle\.loads?|yaml\.load\(|unserialize|ObjectInputStream|readObject|torch\.load|node-serialize|JSON\.parseObject|enableDefaultTyping|activateDefaultTyping|XMLDecoder|XStream|Hessian)\b|phar://"),
    "sqli_raw": re.compile(r"(?:\b(?:cursor\.execute|mysqli?_query|PDO::query|db\.Query|createQuery|createNativeQuery|executeQuery)\s*\([^)]*(?:\+|%|format|f['\"]|\.\s*\$)|\$\{[A-Za-z0-9_.]+\})"),
    "file_op": re.compile(r"\b(?:send_file|send_from_directory|file_get_contents|file_put_contents|include(?:_once)?|require(?:_once)?|os\.Open|Paths\.get|new\s+File\(|ZipInputStream|getNextEntry|tarfile\.extractall|shutil\.unpack_archive)\b"),
    "ssrf_req": re.compile(r"\b(?:requests\.(?:get|post)|urllib\.request\.urlopen|curl_exec|http\.Get|axios\.(?:get|post)|fetch|HttpURLConnection|RestTemplate|WebClient|OkHttpClient)\s*\("),
    "xxe_xml": re.compile(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|etree\.fromstring|XMLParser|simplexml_load_string|DOMDocument)\b"),
    "jndi_jdbc": re.compile(r"(?:\bInitialContext\b|\blookup\s*\(|\bDriverManager\.getConnection\b|jdbc:(?:mysql|h2|postgresql|mariadb|sqlite))"),
    "proto_merge": re.compile(r"(?:\bObject\.assign\b|\b_\.merge\b|\bdeepmerge\b|__proto__|constructor\.prototype)"),
    "auth_guard": re.compile(r"\b(?:SecurityFilterChain|WebSecurityConfigurerAdapter|ShiroFilterFactoryBean|before_request|MIDDLEWARE|login_required|PreAuthorize|addInterceptors)\b|Access-Control-Allow-Origin"),
    "weak_crypto_jwt": re.compile(r"(?:verify_signature['\"]?\s*[:=]\s*False|algorithms\s*=\s*\[?['\"]none|MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)|AES/ECB|MODE_ECB)"),
    "upload_handler": re.compile(r"\b(?:MultipartFile|request\.files|move_uploaded_file|multer\(|FormFile)\b"),
    "template_view": re.compile(r"\b(?:Thymeleaf|VelocityEngine|FreeMarker|Mustache|handlebars|pug\.render)\b"),
    "secret_flag": re.compile(r"(?:getenv\s*\(|os\.environ|process\.env|SECRET_KEY|/flag\b|flag\.txt|FLAG\b)"),
    "default_secret": re.compile(r"(?:environ\.get|getenv)\s*\([^)]*(?:SECRET|KEY|TOKEN)[^)]*,\s*['\"][^'\"]+['\"]", re.I),
    "subprocess_shell": re.compile(r"\bshell\s*=\s*True\b"),
    "ssrf_ip_check": re.compile(r"(?:127\.0\.0\.1|localhost|::1|startswith\s*\(\s*['\"]http|blocked.*internal)", re.I),
    "blacklist_filter": re.compile(r"\b(?:SEARCH|TEMPLATE|SQL|CMD|PATH|HOST|URL)_?BLACKLIST\b|\bFORBIDDEN_(?:WORDS|CHARS|TOKENS)\b", re.I),
}
_AUDIT_HIGH_SINKS = {"cmd_exec", "deserial", "eval_ssti", "jndi_jdbc", "sqli_raw", "xxe_xml"}


def _parse_dependencies(files: list[Path], base: Path) -> list[dict]:
    import xml.etree.ElementTree as ET

    deps: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(eco: str, name: str, ver: str, src: str) -> None:
        nm = str(name or "").strip()
        vr = str(ver or "").strip()
        if not nm or len(nm) < 2:
            return
        key = (eco, nm.lower(), vr)
        if key not in seen and len(deps) < 200:
            seen.add(key)
            deps.append({"ecosystem": eco, "name": nm, "version": vr[:60], "file": src})

    for fp in files:
        fname = fp.name.lower()
        rel = fp.name if base.is_file() else fp.relative_to(base).as_posix()
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if fname == "pom.xml":
            try:
                root = ET.fromstring(text)
                def _tag(t: str) -> str:
                    return t.split("}", 1)[-1]
                props: dict[str, str] = {}
                for el in root.iter():
                    if _tag(el.tag) == "properties":
                        for ch in list(el):
                            if ch.text and ch.text.strip():
                                props[_tag(ch.tag)] = ch.text.strip()
                def _resolve_prop(val: str) -> str:
                    def _sub(m: re.Match[str]) -> str:
                        return props.get(m.group(1), m.group(0))
                    return re.sub(r"\$\{([^}]+)\}", _sub, val)
                for el in root.iter():
                    if _tag(el.tag) == "dependency":
                        gid = aid = ver = ""
                        for ch in list(el):
                            tg = _tag(ch.tag)
                            tv = (ch.text or "").strip()
                            if tg == "groupId":
                                gid = tv
                            elif tg == "artifactId":
                                aid = tv
                            elif tg == "version":
                                ver = _resolve_prop(tv)
                        if aid:
                            _add("maven", f"{gid}:{aid}" if gid else aid, ver, rel)
            except Exception:
                pass
        elif fname in ("build.gradle", "build.gradle.kts"):
            for m in re.finditer(r"""['"]([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9_.+-]*)['"]""", text):
                _add("gradle", f"{m.group(1)}:{m.group(2)}", m.group(3), rel)
        elif fname == "package.json":
            try:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    for sec in ("dependencies", "devDependencies"):
                        mp = obj.get(sec)
                        if isinstance(mp, dict):
                            for k, v in mp.items():
                                _add("npm", str(k), str(v), rel)
            except Exception:
                pass
        elif fname == "composer.json":
            try:
                obj = json.loads(text)
                if isinstance(obj, dict) and isinstance(obj.get("require"), dict):
                    for k, v in obj["require"].items():
                        if str(k).lower() != "php" and not str(k).startswith("ext-"):
                            _add("composer", str(k), str(v), rel)
            except Exception:
                pass
        elif fname == "go.mod":
            for ln in text.splitlines():
                ls = ln.strip()
                m = re.match(r"^(?:require\s+)?([A-Za-z0-9_./-]+)\s+(v[0-9][A-Za-z0-9_.+-]*)", ls)
                if m and not ls.startswith("//") and "/" in m.group(1):
                    _add("go", m.group(1), m.group(2), rel)
        elif fname == "requirements.txt" or (fname.startswith("requirements-") and fname.endswith(".txt")):
            for ln in text.splitlines():
                ls = ln.split("#", 1)[0].strip()
                m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(==|>=|~=|<=)\s*([0-9][A-Za-z0-9_.+-]*)", ls)
                if m:
                    _add("pypi", m.group(1), f"{m.group(2)}{m.group(3)}" if m.group(2) != "==" else m.group(3), rel)
        elif fname == "pyproject.toml":
            in_deps = False
            for ln in text.splitlines():
                ls = ln.split("#", 1)[0].strip()
                if re.match(r"^dependencies\s*=\s*\[", ls):
                    in_deps = True
                if in_deps:
                    for m in re.finditer(r"""['"]([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=|<=)\s*([0-9][A-Za-z0-9_.+-]*)['"]""", ls):
                        _add("pypi", m.group(1), m.group(2), rel)
                    if "]" in ls:
                        in_deps = False
    return deps


def _lookup_dep_cves(
    deps: list[dict],
    cve_db_path: Path,
    *,
    max_deps: int = 15,
    per_dep: int = 3,
) -> list[dict]:
    import sqlite3

    if not deps or not cve_db_path.is_file():
        return []
    uri = "file:" + urllib.parse.quote(cve_db_path.as_posix(), safe="/:") + "?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=2.0)
        con.row_factory = sqlite3.Row
    except Exception:
        return []
    hints: list[dict] = []
    seen_terms: set[str] = set()
    try:
        for d in deps:
            if len(seen_terms) >= max_deps:
                break
            raw_nm = d["name"]
            term = raw_nm.split(":")[-1].split("/")[-1].lstrip("@")
            term_clean = re.sub(r"[^A-Za-z0-9_.-]", "", term).lower()
            if len(term_clean) < 3 or term_clean in seen_terms:
                continue
            seen_terms.add(term_clean)
            fts_tok = '"' + term_clean.replace('"', "") + '"'
            rows = con.execute(
                "SELECT cve.id, cve.year, cve.vendor, cve.products, cve.desc "
                "FROM cve_fts JOIN cve ON cve.rowid = cve_fts.rowid "
                "WHERE cve_fts MATCH ? ORDER BY cve.year DESC LIMIT ?",
                (fts_tok, per_dep),
            ).fetchall()
            if rows:
                hints.append({
                    "dependency": raw_nm,
                    "version": d["version"],
                    "ecosystem": d["ecosystem"],
                    "file": d["file"],
                    "cves": [
                        {
                            "id": r["id"],
                            "year": r["year"],
                            "vendor": r["vendor"],
                            "products": str(r["products"] or "")[:100],
                            "desc": str(r["desc"] or "")[:180],
                        }
                        for r in rows
                    ],
                })
    except Exception:
        return hints
    finally:
        con.close()
    return hints


def _pb_read_varint(buf: bytes, pos: int) -> tuple[int | None, int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n and shift < 70:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return None, pos


def _decode_protobuf_wire(blob: bytes, max_depth: int = 6, depth: int = 0) -> tuple[list[dict], bool]:
    """Decode Protobuf wire format without a .proto schema. Returns (fields, clean_full_parse)."""
    import struct

    fields: list[dict] = []
    pos = 0
    n = len(blob)
    if n == 0:
        return [], False
    while pos < n:
        if len(fields) >= 256:
            return fields, False
        tag, next_pos = _pb_read_varint(blob, pos)
        if tag is None or tag == 0:
            return fields, False
        field_no = tag >> 3
        wtype = tag & 0x7
        if field_no == 0 or field_no > 0x1FFFFFFF or wtype not in (0, 1, 2, 5):
            return fields, False
        pos = next_pos
        if wtype == 0:
            v, pos2 = _pb_read_varint(blob, pos)
            if v is None:
                return fields, False
            pos = pos2
            sint = (v >> 1) ^ -(v & 1)
            fields.append({"field": field_no, "wire_type": 0, "type": "varint", "value": v, "sint64": sint})
        elif wtype == 1:
            if pos + 8 > n:
                return fields, False
            raw8 = blob[pos : pos + 8]
            pos += 8
            u64 = struct.unpack("<Q", raw8)[0]
            dbl = struct.unpack("<d", raw8)[0]
            rec1: dict = {"field": field_no, "wire_type": 1, "type": "fixed64", "uint64": u64, "hex": raw8.hex()}
            if math.isfinite(dbl):
                rec1["double"] = dbl
            fields.append(rec1)
        elif wtype == 2:
            ln, pos2 = _pb_read_varint(blob, pos)
            if ln is None or pos2 + ln > n:
                return fields, False
            sub = blob[pos2 : pos2 + ln]
            pos = pos2 + ln
            rec2: dict = {"field": field_no, "wire_type": 2, "type": "length_delimited", "length": ln, "hex": sub[:64].hex()}
            try:
                txt = sub.decode("utf-8")
                if ln > 0 and printable_ratio(sub) >= 0.90:
                    rec2["utf8"] = txt[:240]
            except UnicodeDecodeError:
                pass
            if depth < max_depth and ln >= 2 and "utf8" not in rec2:
                nested, ok_n = _decode_protobuf_wire(sub, max_depth=max_depth, depth=depth + 1)
                if ok_n and nested:
                    rec2["nested"] = nested
            elif depth < max_depth and ln >= 2:
                nested, ok_n = _decode_protobuf_wire(sub, max_depth=max_depth, depth=depth + 1)
                if ok_n and nested and all(nf["field"] <= 1000 for nf in nested):
                    # Only prefer nested if UTF-8 looks control-heavy or clearly structured
                    if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in rec2.get("utf8", "")):
                        rec2["nested"] = nested
            fields.append(rec2)
        elif wtype == 5:
            if pos + 4 > n:
                return fields, False
            raw4 = blob[pos : pos + 4]
            pos += 4
            u32 = struct.unpack("<I", raw4)[0]
            flt = struct.unpack("<f", raw4)[0]
            rec5: dict = {"field": field_no, "wire_type": 5, "type": "fixed32", "uint32": u32, "hex": raw4.hex()}
            if math.isfinite(flt):
                rec5["float"] = round(flt, 6)
            fields.append(rec5)
    return fields, pos == n


def cmd_protobuf(args) -> int:
    tgt = str(args.target).strip()
    src_mode = "hex"
    if args.hex:
        cleaned = re.sub(r"[\s:_-]+", "", tgt)
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        try:
            blob = bytes.fromhex(cleaned)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": f"invalid hex: {exc}"}, ensure_ascii=False))
            return 1
    else:
        fp = Path(tgt)
        if fp.is_file():
            src_mode = "file"
            blob = fp.read_bytes()
        else:
            cleaned = re.sub(r"[\s:_-]+", "", tgt)
            if cleaned.lower().startswith("0x"):
                cleaned = cleaned[2:]
            try:
                blob = bytes.fromhex(cleaned)
            except ValueError:
                print(json.dumps({"ok": False, "error": f"file not found and not valid hex: {tgt}"}, ensure_ascii=False))
                return 1
    fields, clean_full = _decode_protobuf_wire(blob, max_depth=max(1, min(10, int(args.max_depth))))
    schema_map: dict[int, set[str]] = {}
    strings_seen: list[str] = []

    def _walk(flist: list[dict]) -> None:
        for f in flist:
            fno = int(f["field"])
            wt_label = str(f["type"])
            if "nested" in f:
                wt_label = "message"
            elif "utf8" in f:
                wt_label = "string"
            schema_map.setdefault(fno, set()).add(wt_label)
            if "utf8" in f and f["utf8"] not in strings_seen:
                strings_seen.append(f["utf8"])
            if "nested" in f:
                _walk(f["nested"])

    _walk(fields)
    flag_re = re.compile(
        r"(?:flag|ctf|ciscn|dasctf|qwb|isctf|ccb|shctf|hbc|htb|picoctf|ductf|dice|sekai|hitcon|defcon|corctf|uoftctf|lactf|kalmar|asis|n1ctf|0ctf|xctf|sctf|susctf|suctf|actf|mrctf|vnctf|xyctf|swpuctf|hzctf|minil|l3hctf|moectf|basectf|polar|litctf|bjdctf|nssctf|wmctf|bytectf|rctf|gkctf)\{[^\x00-\x1f\x7f\}]{1,160}\}",
        re.I,
    )
    flags_hit: list[str] = []
    for s in strings_seen:
        for m_f in flag_re.findall(s):
            if m_f not in flags_hit:
                flags_hit.append(m_f)
    print(json.dumps({
        "ok": True,
        "source": src_mode,
        "bytes": len(blob),
        "clean_full_parse": clean_full,
        "field_count": len(fields),
        "schema_guess": {str(k): sorted(v) for k, v in sorted(schema_map.items())},
        "strings": strings_seen[:50],
        "flags": flags_hit,
        "fields": fields[:80],
    }, ensure_ascii=False, indent=2))
    return 0


def _scan_audit_file(fp: Path, target: Path) -> tuple[str, list[dict], list[dict], list[dict], int, int, set[str]]:
    rel = fp.name if target.is_file() else fp.relative_to(target).as_posix()
    f_routes: list[dict] = []
    f_sinks: list[dict] = []
    f_flags: list[dict] = []
    auth_g = 0
    sink_cats: set[str] = set()
    try:
        lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return rel, f_routes, f_sinks, f_flags, 0, 0, sink_cats
    for ln_no, ln in enumerate(lines, 1):
        if len(ln) > 1000:
            continue
        for m_r in _AUDIT_ROUTE_RE.finditer(ln):
            rt = next((g for g in m_r.groups() if g), "")
            if rt:
                f_routes.append({"file": rel, "line": ln_no, "route": rt})
        for cat, pat in _AUDIT_SINKS.items():
            if pat.search(ln):
                rec = {"category": cat, "file": rel, "line": ln_no, "snippet": ln.strip()[:180]}
                if cat == "secret_flag":
                    f_flags.append(rec)
                else:
                    f_sinks.append(rec)
                    if cat == "auth_guard":
                        auth_g += 1
                    else:
                        sink_cats.add(cat)
    return rel, f_routes, f_sinks, f_flags, len(f_routes), auth_g, sink_cats


def cmd_audit(args) -> int:
    target = Path(args.path)
    if not target.exists():
        print(json.dumps({"ok": False, "error": f"path not found: {target}"}, ensure_ascii=False))
        return 1
    files: list[Path] = []
    max_files = max(1, min(1000, int(args.max_files)))
    if target.is_file():
        files = [target]
    else:
        for p in sorted(target.rglob("*")):
            if len(files) >= max_files:
                break
            if any(part in _AUDIT_SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and p.suffix.lower() in _AUDIT_EXTS and p.stat().st_size <= 1_048_576:
                files.append(p)

    routes: list[dict] = []
    sinks: list[dict] = []
    flag_refs: list[dict] = []
    file_stats: dict[str, dict] = {}

    if len(files) >= 16:
        n_workers = _dyn_workers("cpu", hard_cap=8, min_workers=2)
        with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as pool:
            scanned = list(pool.map(lambda f: _scan_audit_file(f, target), files))
    else:
        scanned = [_scan_audit_file(f, target) for f in files]

    for rel, f_routes, f_sinks, f_flags, n_rt, auth_g, sink_cats in scanned:
        if f_routes or f_sinks:
            added_sinks = 0
            for rec in f_routes:
                if len(routes) < 120:
                    routes.append(rec)
            for rec in f_sinks:
                if len(sinks) < 200:
                    sinks.append(rec)
                    if rec["category"] != "auth_guard":
                        added_sinks += 1
            file_stats[rel] = {
                "routes": min(n_rt, 120),
                "auth_guards": auth_g,
                "sink_cats": sink_cats,
                "sink_count": added_sinks if added_sinks else sum(1 for r in f_sinks if r["category"] != "auth_guard"),
            }
        for rec in f_flags:
            if len(flag_refs) < 80:
                flag_refs.append(rec)

    deps = _parse_dependencies(files, target)
    cve_hints: list[dict] = []
    if not getattr(args, "no_cve", False) and deps:
        cve_override = getattr(args, "cve_db", None)
        cve_path = Path(cve_override) if cve_override else (
            (Path(os.environ["VANGUARD_ARTEX_ROOT"]) / "redteam" / "cve.db") if os.environ.get("VANGUARD_ARTEX_ROOT") else Path("__unconfigured__")
        )
        cve_hints = _lookup_dep_cves(deps, cve_path)

    worklist: list[dict] = []
    for rel, fs in file_stats.items():
        cats = sorted(fs["sink_cats"])
        if fs["sink_count"] == 0 and fs["routes"] == 0:
            continue
        if (fs["routes"] > 0 and fs["sink_count"] > 0) or (fs["sink_cats"] & _AUDIT_HIGH_SINKS):
            prio = "high"
            prank = 0
        elif fs["sink_count"] > 0:
            prio = "medium"
            prank = 1
        else:
            prio = "low"
            prank = 2
        worklist.append({
            "_rank": prank,
            "file": rel,
            "priority": prio,
            "routes": fs["routes"],
            "auth_guards": fs["auth_guards"],
            "sink_categories": cats,
            "sink_count": fs["sink_count"],
        })
    worklist.sort(key=lambda x: (x["_rank"], -x["sink_count"], -x["routes"], x["file"]))
    audit_worklist = [{k: v for k, v in item.items() if k != "_rank"} for item in worklist[:40]]

    print(json.dumps({
        "ok": True,
        "target": str(target),
        "files_scanned": len(files),
        "routes_count": len(routes),
        "routes": routes,
        "sinks_count": len(sinks),
        "sinks": sinks,
        "flag_env_refs": flag_refs,
        "dependencies_count": len(deps),
        "dependencies": deps,
        "dependency_cve_hints": cve_hints,
        "reachability_note": "version/name match != vulnerable; verify actual import, call path, and controllable input in source",
        "audit_worklist": audit_worklist,
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_jwt(args) -> int:
    token = args.token.strip()
    parts = token.split(".")
    if len(parts) not in (2, 3):
        print(f"invalid JWT format: expected 2 or 3 dot-separated parts, got {len(parts)}", file=sys.stderr)
        return 2

    def parse_part(seg: str) -> tuple[object, str]:
        raw = _b64url_decode(seg)
        text = raw.decode("utf-8", errors="replace")
        try:
            return json.loads(text), text
        except Exception:
            return text, text

    try:
        header, header_raw = parse_part(parts[0])
        payload, payload_raw = parse_part(parts[1])
        sig_bytes = _b64url_decode(parts[2]) if len(parts) == 3 and parts[2] else b""
    except Exception as e:
        print(f"JWT base64url decode failed: {e}", file=sys.stderr)
        return 2

    findings: list[str] = []
    alg = header.get("alg") if isinstance(header, dict) else None
    if isinstance(alg, str) and alg.lower() == "none":
        findings.append("alg=none (unsigned token accepted if verifier fails to restrict algorithms)")
    elif alg in ("HS256", "HS384", "HS512"):
        findings.append(f"symmetric HMAC algorithm ({alg}): check weak secret or RS->HS algorithm confusion")
    elif not alg:
        findings.append("missing alg field in header")

    if isinstance(header, dict):
        for risk_hdr in ("kid", "jku", "x5u", "jwk", "crit"):
            if risk_hdr in header:
                findings.append(f"header contains '{risk_hdr}': check path traversal/SQLi/SSRF/untrusted key")

    if isinstance(payload, dict) and "exp" not in payload:
        findings.append("payload has no 'exp' claim (non-expiring token)")

    sig_valid = None
    cracked_secret = None
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

    if alg in ("HS256", "HS384", "HS512") and len(parts) == 3:
        if args.secret is not None:
            sig_valid = _verify_hmac_jwt(signing_input, sig_bytes, alg, args.secret)
            if sig_valid:
                cracked_secret = args.secret
        if cracked_secret is None:
            candidates = list(COMMON_JWT_SECRETS)
            if args.wordlist:
                wl = Path(args.wordlist)
                if not wl.is_file():
                    print(f"no such wordlist: {wl}", file=sys.stderr)
                    return 2
                with wl.open("r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        candidates.append(line.rstrip("\r\n"))
            for cand in candidates:
                if _verify_hmac_jwt(signing_input, sig_bytes, alg, cand):
                    cracked_secret = cand
                    sig_valid = True
                    break

    out = {
        "parts": len(parts),
        "header": header,
        "payload": payload,
        "signature_hex": sig_bytes.hex(),
        "findings": findings,
        "signature_valid": sig_valid,
        "cracked_secret": cracked_secret,
    }
    if not isinstance(header, dict):
        out["header_raw"] = header_raw
    if not isinstance(payload, dict):
        out["payload_raw"] = payload_raw
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# case (concurrency-safe blackboard + Guardian gate + rejected flag guard)
# --------------------------------------------------------------------------- #

GUARDIAN_HEDGE_TOKENS = (
    "可能", "疑似", "也许", "大概", "probably", "might", "maybe",
    "looks like", "unverified", "static only",
)

METACOG_FRAMEWORKS = [
    "1. Value reversal (check inverted assumptions: auth/price/role/trust direction)",
    "2. Stack-specific developer laziness (default creds, weak normalization, missing authz on secondary route)",
    "3. Orthogonal Cartesian cross-product (combine two low-severity primitives across layers)",
    "4. Single-point deep mutation (param names, HTTP verbs, encodings, carriers, timing)",
    "5. Adversarial coverage interrogation (is this route verified safe, or merely untested?)",
]


def _ledger_path(dir_str: str) -> Path:
    return Path(dir_str).resolve() / "ledger.json"


@contextlib.contextmanager
def _ledger_lock(path: Path, timeout_s: float = 5.0, stale_s: float = 30.0):
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_suffix(path.suffix + ".lock")
    deadline = time.monotonic() + timeout_s
    fd = None
    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, f"{os.getpid()}:{time.time()}".encode("ascii"))
            break
        except FileExistsError:
            try:
                age = time.time() - lock_path.stat().st_mtime
                if age > stale_s:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                continue
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out acquiring ledger lock: {lock_path}")
            time.sleep(0.05)
    try:
        yield
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _load_ledger(path: Path) -> dict:
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        data.setdefault("revision", 0)
        return data
    return {
        "contest": "",
        "updated_at": "",
        "revision": 0,
        "challenges": {},
    }


def _save_ledger(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data["revision"] = int(data.get("revision", 0)) + 1
    data["updated_at"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{time.monotonic_ns()}")
    tmp.write_text(payload, encoding="utf-8")
    for attempt in range(5):
        try:
            os.replace(str(tmp), str(path))
            return
        except PermissionError:
            if attempt == 4:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(0.03 * (attempt + 1))


def _ensure_case_entry(chals: dict, cid: str) -> dict:
    entry = chals.setdefault(cid, {
        "title": "",
        "category": "",
        "status": "new",
        "owner": "",
        "candidate": "",
        "rejected": [],
        "notes": [],
        "findings": [],
        "ruled_out": [],
        "lease": {},
        "observations": [],
        "postmortems": [],
        "budget": {},
    })
    entry.setdefault("findings", [])
    entry.setdefault("ruled_out", [])
    entry.setdefault("lease", {})
    entry.setdefault("observations", [])
    entry.setdefault("postmortems", [])
    entry.setdefault("budget", {})
    return entry


def _compute_obs_summary(observations: list[dict], budget: dict) -> dict:
    consec_err = 0
    for ob in reversed(observations):
        if ob.get("outcome") == "err":
            consec_err += 1
        else:
            break
    consec_nc = 0
    for ob in reversed(observations):
        if ob.get("outcome") == "no_change":
            consec_nc += 1
        else:
            break
    last_sig = observations[-1].get("sig", "") if observations else ""
    recent = observations[-10:]
    repeat_sig_count = sum(1 for ob in recent if last_sig and ob.get("sig", "") == last_sig) if last_sig else 0
    elapsed_s = float(budget.get("elapsed_s") or 0.0)
    budget_s = float(budget.get("budget_s") or 900.0)
    budget_ratio = round(elapsed_s / budget_s, 3) if budget_s > 0 else 0.0
    if budget_ratio >= 0.95 or repeat_sig_count >= 4 or consec_err >= 4:
        governance = "park_and_release_slot"
    elif consec_nc >= 4 or budget_ratio >= 0.70:
        governance = "compact_or_review"
    elif repeat_sig_count >= 2 or consec_err >= 2:
        governance = "switch_angle"
    else:
        governance = "continue"
    return {
        "total": len(observations),
        "consecutive_errors": consec_err,
        "consecutive_no_change": consec_nc,
        "last_sig": last_sig,
        "repeat_sig_count": repeat_sig_count,
        "budget_ratio": budget_ratio,
        "latest_governance": governance,
    }


def _guardian_evaluate(claim: str, state: str, cmd: str | None, evidence_path: str | None, quote: str | None) -> tuple[str, bool, list[str]]:
    if state != "confirmed":
        return state, False, []
    reasons: list[str] = []
    if len(claim.strip()) < 12:
        reasons.append("claim_too_short(<12)")
    low = claim.lower()
    hedges = [tok for tok in GUARDIAN_HEDGE_TOKENS if tok in low]
    if hedges:
        reasons.append(f"speculative_wording:{','.join(hedges)}")
    if not ((cmd and cmd.strip()) or (evidence_path and evidence_path.strip()) or (quote and quote.strip())):
        reasons.append("missing_evidence(require --cmd, --evidence-path, or --quote)")
    if reasons:
        return "potential", True, reasons
    return "confirmed", False, []


def cmd_case(args) -> int:
    lp = _ledger_path(args.dir)
    with _ledger_lock(lp):
        ledger = _load_ledger(lp)
        chals = ledger.setdefault("challenges", {})

        if args.case_cmd == "init":
            if args.name:
                ledger["contest"] = args.name
            _save_ledger(lp, ledger)
            print(json.dumps({"ok": True, "ledger": str(lp), "contest": ledger["contest"], "revision": ledger["revision"], "count": len(chals)}, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "list":
            summary = [
                {
                    "id": cid,
                    "title": info.get("title", ""),
                    "category": info.get("category", ""),
                    "status": info.get("status", "new"),
                    "owner": info.get("owner", ""),
                    "rejected_count": len(info.get("rejected", [])),
                    "confirmed_count": sum(1 for f in info.get("findings", []) if f.get("state") == "confirmed"),
                    "ruled_out_count": len(info.get("ruled_out", [])),
                    "candidate": info.get("candidate", ""),
                }
                for cid, info in sorted(chals.items())
            ]
            print(json.dumps({"ledger": str(lp), "contest": ledger.get("contest", ""), "revision": ledger.get("revision", 0), "challenges": summary}, ensure_ascii=False, indent=2))
            return 0

        cid = str(args.id)
        entry = _ensure_case_entry(chals, cid)

        if args.case_cmd == "set":
            if args.title is not None:
                entry["title"] = args.title
            if args.category is not None:
                entry["category"] = args.category
            if args.status is not None:
                entry["status"] = args.status
            if args.owner is not None:
                entry["owner"] = args.owner
            if args.candidate is not None:
                entry["candidate"] = args.candidate
            if args.note is not None:
                entry.setdefault("notes", []).append(args.note)
            _save_ledger(lp, ledger)
            print(json.dumps({"ok": True, "id": cid, "revision": ledger["revision"], "entry": entry}, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "claim":
            now = time.time()
            ttl = max(1, int(args.ttl))
            lease = entry.get("lease") or {}
            cur_owner = lease.get("owner", "")
            cur_exp = float(lease.get("expires_ts") or 0.0)
            if cur_owner and cur_owner != args.owner and cur_exp > now and not args.force:
                print(json.dumps({
                    "ok": False,
                    "reason": "ALREADY_CLAIMED",
                    "id": cid,
                    "current_owner": cur_owner,
                    "expires_at": datetime.datetime.fromtimestamp(cur_exp).astimezone().isoformat(timespec="seconds"),
                    "revision": ledger.get("revision", 0),
                }, ensure_ascii=False, indent=2))
                return 1
            exp_ts = now + ttl
            exp_iso = datetime.datetime.fromtimestamp(exp_ts).astimezone().isoformat(timespec="seconds")
            entry["lease"] = {"owner": args.owner, "claimed_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "expires_ts": exp_ts, "expires_at": exp_iso}
            entry["owner"] = args.owner
            _save_ledger(lp, ledger)
            print(json.dumps({"ok": True, "id": cid, "owner": args.owner, "expires_at": exp_iso, "revision": ledger["revision"]}, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "finding":
            eff_state, demoted, demote_reasons = _guardian_evaluate(
                args.claim, args.state, args.cmd_str, args.evidence_path, args.quote,
            )
            record = {
                "idx": len(entry["findings"]),
                "claim": args.claim,
                "requested_state": args.state,
                "state": eff_state,
                "demoted": demoted,
                "demote_reasons": demote_reasons,
                "cmd": args.cmd_str or "",
                "exit_code": args.exit_code,
                "evidence_path": args.evidence_path or "",
                "quote": (args.quote or "")[:4000],
                "falsify": args.falsify or "",
                "chain_id": args.chain_id or "",
                "retests": [],
                "last_retest_verdict": "",
                "ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            }
            entry["findings"].append(record)
            _save_ledger(lp, ledger)
            print(json.dumps({
                "ok": True,
                "id": cid,
                "revision": ledger["revision"],
                "finding_idx": record["idx"],
                "effective_state": eff_state,
                "demoted": demoted,
                "demote_reasons": demote_reasons,
                "finding": record,
            }, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "rule-out":
            hyp = args.hypothesis.strip()
            ro = entry["ruled_out"]
            existing = next((r for r in ro if r.get("hypothesis", "").strip().lower() == hyp.lower()), None)
            if existing is None:
                rec = {
                    "hypothesis": hyp,
                    "evidence": args.evidence,
                    "negative_tag": args.negative_tag,
                    "ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                }
                ro.append(rec)
                _save_ledger(lp, ledger)
            else:
                rec = existing
            print(json.dumps({
                "ok": True,
                "id": cid,
                "revision": ledger["revision"],
                "ruled_out_count": len(ro),
                "duplicate": existing is not None,
                "record": rec,
            }, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "retest":
            idx = int(args.finding_idx)
            findings = entry["findings"]
            if idx < 0 or idx >= len(findings):
                print(json.dumps({"ok": False, "error": f"finding_idx out of range: {idx} (len={len(findings)})"}, ensure_ascii=False))
                return 1
            rt = {
                "verdict": args.verdict,
                "evidence": args.evidence,
                "ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            }
            findings[idx].setdefault("retests", []).append(rt)
            findings[idx]["last_retest_verdict"] = args.verdict
            _save_ledger(lp, ledger)
            print(json.dumps({
                "ok": True,
                "id": cid,
                "revision": ledger["revision"],
                "finding_idx": idx,
                "last_retest_verdict": args.verdict,
                "retest_count": len(findings[idx]["retests"]),
            }, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "observe":
            obs_list = entry.setdefault("observations", [])
            budget = entry.setdefault("budget", {})
            budget_s = float(args.budget_s if args.budget_s is not None else (budget.get("budget_s") or 900.0))
            if budget_s <= 0:
                budget_s = 900.0
            elapsed_s = float(args.elapsed_s) if args.elapsed_s is not None else float(budget.get("elapsed_s") or 0.0)
            budget["budget_s"] = budget_s
            budget["elapsed_s"] = elapsed_s
            ob = {
                "idx": len(obs_list),
                "tool": args.tool or "",
                "sig": (args.sig or "").strip(),
                "outcome": args.outcome,
                "elapsed_s": elapsed_s,
                "budget_s": budget_s,
                "note": (args.note or "")[:400],
                "ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            }
            obs_list.append(ob)
            summary = _compute_obs_summary(obs_list, budget)
            ob["governance"] = summary["latest_governance"]
            _save_ledger(lp, ledger)
            print(json.dumps({
                "ok": True,
                "id": cid,
                "revision": ledger["revision"],
                "observation": ob,
                "governance": summary["latest_governance"],
                "observation_summary": summary,
            }, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "postmortem":
            pms = entry.setdefault("postmortems", [])
            dead_ends = [d.strip() for d in (args.dead_end or []) if d and d.strip()]
            pm = {
                "idx": len(pms),
                "reason": (args.reason or "").strip(),
                "tried": (args.tried or "").strip(),
                "next_angle": (args.next_angle or "").strip(),
                "dead_ends": dead_ends,
                "ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            }
            pms.append(pm)
            ro = entry.setdefault("ruled_out", [])
            merged = 0
            for hyp in dead_ends:
                if not any(r.get("hypothesis", "").strip().lower() == hyp.lower() for r in ro):
                    ro.append({
                        "hypothesis": hyp,
                        "evidence": f"postmortem[{pm['idx']}]: {pm['reason'] or 'dead end'}",
                        "negative_tag": "other",
                        "ts": pm["ts"],
                    })
                    merged += 1
            _save_ledger(lp, ledger)
            print(json.dumps({
                "ok": True,
                "id": cid,
                "revision": ledger["revision"],
                "postmortem_idx": pm["idx"],
                "dead_ends_merged": merged,
                "ruled_out_count": len(ro),
                "postmortem": pm,
            }, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "handoff":
            confirmed = [f for f in entry["findings"] if f.get("state") == "confirmed"]
            potential = [f for f in entry["findings"] if f.get("state") == "potential"]
            ruled_out = entry["ruled_out"]
            pms = entry.get("postmortems", [])
            obs_summary = _compute_obs_summary(entry.get("observations", []), entry.get("budget", {}))
            stall_detected = (
                (len(confirmed) == 0 and (len(ruled_out) >= 3 or len(potential) >= 3))
                or obs_summary["latest_governance"] in ("compact_or_review", "park_and_release_slot")
            )
            handoff_5sec = {
                "confirmed_facts": [f.get("claim", "") for f in confirmed[-10:]],
                "artifacts_and_pending": [n for n in entry.get("notes", [])[-8:]] + [
                    f.get("evidence_path", "") for f in (confirmed + potential) if f.get("evidence_path")
                ][-8:],
                "dead_ends": [r.get("hypothesis", "") for r in ruled_out[-12:]],
                "current_progress": {
                    "status": entry.get("status", "new"),
                    "governance": obs_summary["latest_governance"],
                    "last_postmortem": pms[-1] if pms else None,
                    "open_potential_count": len(potential),
                },
                "flag_progress": {
                    "candidate": entry.get("candidate", ""),
                    "rejected_count": len(entry.get("rejected", [])),
                    "status": entry.get("status", "new"),
                },
            }
            print(json.dumps({
                "ok": True,
                "id": cid,
                "title": entry.get("title", ""),
                "category": entry.get("category", ""),
                "status": entry.get("status", "new"),
                "owner": entry.get("owner", ""),
                "lease": entry.get("lease", {}),
                "revision": ledger.get("revision", 0),
                "candidate": entry.get("candidate", ""),
                "confirmed_findings": confirmed,
                "potential_findings": potential,
                "ruled_out": ruled_out,
                "rejected_count": len(entry.get("rejected", [])),
                "stall_detected": stall_detected,
                "metacog_prompt_hint": METACOG_FRAMEWORKS if stall_detected else [],
                "postmortems": pms,
                "observation_summary": obs_summary,
                "handoff_5sec": handoff_5sec,
            }, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "brief":
            confirmed = [f.get("claim", "") for f in entry["findings"] if f.get("state") == "confirmed"]
            dead_ends = [r.get("hypothesis", "") for r in entry["ruled_out"]]
            pms = entry.get("postmortems", [])
            next_angle = pms[-1].get("next_angle", "") if pms else ""
            attempt_n = max(1, int(args.attempt))
            budget_m = max(1, int(args.budget_min))
            mode_s = str(args.mode or "fresh")
            tgt_s = (args.target or "").strip()
            lines = [
                f"# Task Brief: {cid}" + (f" ({tgt_s})" if tgt_s else ""),
                f"Mode: `{mode_s}` | Attempt: `{attempt_n}` | Soft timebox: `{budget_m} min` (park/report early if no new confirmed fact).",
                "",
                "## Rules & Eager Tools (strict)",
                f"- Workdir: `ctf-work/{cid}/` only. Keep ONE reusable `client.py` (avoid throwaway script spam and multiline `python -c`).",
                "- No `Start-Sleep` polling; no full-drive `Get-ChildItem -Recurse` (use `arsenal`/`doctor`/`glob`); no `&&` in PowerShell 5.1.",
                "- Prefer eager `mcp__vanguard_ctf__*` tools directly: `web_quick_recon`, `web_fingerprint`, `web_js_recon`, `web_session_audit`, `wsl_safe_run`, `kb_lookup`, `case_board`.",
                "- Single-model mode: stay on the current model (never switch or discover models); beat hard tasks via clean-slate context reset, eager MCP tool offloading, and at most 2 orthogonal parallel workers on the same model.",
                "- 10-min checkpoint: if 0 new confirmed facts after 10 min, stop repeating similar probes and pivot layer/representation.",
                "- Verify before loop: any search/solver script >5s must pass a 1-second local sanity check (sign/order/encoding/bounds) before scaling.",
                "- Last-mile container check when `/flag` is absent: inspect `/proc/1/environ`, `/proc/mounts`, `/etc/hosts`, `/proc/net/route`, `/proc/net/tcp`, and app configs.",
            ]
            if confirmed:
                lines.append("")
                lines.append("## Confirmed Facts (trust & build on)")
                for cf in confirmed[-10:]:
                    lines.append(f"- {cf}")
            if dead_ends:
                lines.append("")
                lines.append("## Ruled-Out Dead Ends (DO NOT REPEAT)")
                for de in dead_ends[-12:]:
                    lines.append(f"- {de}")
            if next_angle:
                lines.append("")
                lines.append(f"## Next Angle From Last Postmortem\n- {next_angle}")
            if mode_s == "challenger" or attempt_n >= 2:
                lines.append("")
                lines.append("## Metacognitive Pivot Prompts")
                for mh in METACOG_FRAMEWORKS:
                    lines.append(f"- {mh}")
            rec_action = "fresh_context_challenger_pivot" if (attempt_n >= 2 or mode_s == "challenger") else "spawn_worker"
            print(json.dumps({
                "ok": True,
                "id": cid,
                "mode": mode_s,
                "attempt": attempt_n,
                "budget_min": budget_m,
                "confirmed_count": len(confirmed),
                "dead_ends_count": len(dead_ends),
                "recommended_action": rec_action,
                "brief_text": "\n".join(lines),
            }, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "reject":
            raw_flag = args.flag.encode("utf-8")
            h = hashlib.sha256(raw_flag).hexdigest()
            rej = entry.setdefault("rejected", [])
            if not any(r.get("sha256") == h for r in rej):
                rej.append({
                    "sha256": h,
                    "repr": repr(raw_flag),
                    "reason": args.reason or "rejected by platform",
                    "ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                })
            _save_ledger(lp, ledger)
            print(json.dumps({"ok": True, "id": cid, "revision": ledger["revision"], "rejected_sha256": h, "rejected_count": len(rej)}, ensure_ascii=False, indent=2))
            return 0

        if args.case_cmd == "submit-check":
            raw_flag = args.flag.encode("utf-8")
            h = hashlib.sha256(raw_flag).hexdigest()
            hit = next((r for r in entry.get("rejected", []) if r.get("sha256") == h), None)
            if hit is not None:
                print(json.dumps({
                    "allowed": False,
                    "reason": "ALREADY_REJECTED",
                    "id": cid,
                    "sha256": h,
                    "repr": repr(raw_flag),
                    "previous": hit,
                }, ensure_ascii=False, indent=2))
                return 1
            print(json.dumps({
                "allowed": True,
                "id": cid,
                "sha256": h,
                "repr": repr(raw_flag),
            }, ensure_ascii=False, indent=2))
            return 0

    return 2


# --------------------------------------------------------------------------- #
# ctfd (CTFd challenge lister, safe attachment auto-puller & switchable submit)
# --------------------------------------------------------------------------- #

class _SameOriginAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Drop Authorization/Cookie headers when following redirects to another origin."""

    def __init__(self, allowed_origin: tuple[str, str]):
        super().__init__()
        self.allowed_origin = allowed_origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        p = urllib.parse.urlparse(new_req.full_url)
        if (p.scheme.lower(), p.netloc.lower()) != self.allowed_origin:
            for hdr in ("Authorization", "Cookie"):
                new_req.headers.pop(hdr, None)
                new_req.unredirected_hdrs.pop(hdr, None)
        return new_req


def _parse_cd_filename(header_val: str | None) -> str:
    raw = (header_val or "").strip()
    if not raw:
        return ""
    m_ext = re.search(r"filename\*\s*=\s*([^;]+)", raw, re.I)
    if m_ext:
        val = m_ext.group(1).strip().strip('"')
        m_parts = re.match(r"^[^']*'[^']*'(.*)$", val)
        if m_parts:
            val = m_parts.group(1)
        val = urllib.parse.unquote(val).strip()
        if val:
            return os.path.basename(val.replace("\\", "/"))
    m_std = re.search(r'filename\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^;]+))', raw, re.I)
    if m_std:
        val = (m_std.group(1) if m_std.group(1) is not None else m_std.group(2)).strip()
        if val:
            return os.path.basename(val.replace("\\", "/"))
    return ""


def _ctfd_opener(base_url: str) -> urllib.request.OpenerDirector:
    p = urllib.parse.urlparse(base_url)
    return urllib.request.build_opener(_SameOriginAuthRedirectHandler((p.scheme.lower(), p.netloc.lower())))


def _ctfd_request(
    base_url: str,
    path: str,
    token: str,
    cookie: str = "",
    method: str = "GET",
    payload: object | None = None,
) -> tuple[int, object]:
    url = base_url.rstrip("/") + path
    headers = {
        "Accept": "application/json",
        "User-Agent": "ctfkit/2026.27.1",
    }
    if token:
        headers["Authorization"] = f"Token {token}"
    if cookie:
        headers["Cookie"] = cookie
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = _ctfd_opener(base_url)
    with opener.open(req, timeout=20) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(body)


def cmd_ctfd(args) -> int:
    base_url = (args.url or os.environ.get("CTF_URL") or "").strip()
    if not base_url:
        print("missing CTFd base URL: pass --url or set CTF_URL env var", file=sys.stderr)
        return 2
    token = os.environ.get("CTF_TOKEN", "").strip()
    cookie = os.environ.get("CTF_COOKIE", "").strip()

    if args.ctfd_cmd == "submit":
        cid = str(args.challenge_id).strip()
        flag = str(args.flag)
        auto_env = os.environ.get("CTF_AUTO_SUBMIT", "").strip().lower() in {"1", "true", "yes", "on"}
        enabled = bool(args.auto_submit) or auto_env
        if not enabled:
            print(json.dumps({
                "ok": True,
                "submitted": False,
                "auto_submit_enabled": False,
                "challenge_id": cid,
                "reason": "auto-submit is OFF; pass --auto-submit or set CTF_AUTO_SUBMIT=1 to submit",
            }, ensure_ascii=False, indent=2))
            return 0
        if args.work:
            lp = _ledger_path(str(Path(args.work).resolve()))
            ledger = _load_ledger(lp)
            prev_rej = ((ledger.get("challenges") or {}).get(cid) or {}).get("rejected") or []
            if flag in prev_rej:
                print(json.dumps({
                    "ok": False,
                    "submitted": False,
                    "auto_submit_enabled": True,
                    "challenge_id": cid,
                    "error": "flag was previously rejected in case ledger",
                }, ensure_ascii=False, indent=2), file=sys.stderr)
                return 1
        cid_val: int | str = int(cid) if cid.isdigit() else cid
        try:
            status, resp = _ctfd_request(
                base_url,
                "/api/v1/challenges/attempt",
                token,
                cookie=cookie,
                method="POST",
                payload={"challenge_id": cid_val, "submission": flag},
            )
        except urllib.error.HTTPError as e:
            body_err = e.read().decode("utf-8", errors="replace")[:1000]
            print(json.dumps({
                "ok": False,
                "submitted": True,
                "auto_submit_enabled": True,
                "http_status": e.code,
                "status": "error",
                "message": body_err,
            }, ensure_ascii=False, indent=2), file=sys.stderr)
            return 1
        except Exception as e:
            print(f"CTFd submit request failed: {e}", file=sys.stderr)
            return 1
        data_obj = resp.get("data", {}) if isinstance(resp, dict) else {}
        sub_status = str(data_obj.get("status") or "unknown").lower() if isinstance(data_obj, dict) else "unknown"
        sub_msg = str(data_obj.get("message") or "") if isinstance(data_obj, dict) else ""
        print(json.dumps({
            "ok": True,
            "submitted": True,
            "auto_submit_enabled": True,
            "http_status": status,
            "status": sub_status,
            "message": sub_msg,
            "data": data_obj,
        }, ensure_ascii=False, indent=2))
        return 0

    try:
        status, resp = _ctfd_request(base_url, "/api/v1/challenges", token, cookie=cookie)
    except urllib.error.HTTPError as e:
        print(f"CTFd HTTP {e.code} on /api/v1/challenges", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"CTFd request failed: {e}", file=sys.stderr)
        return 1

    items = resp.get("data", []) if isinstance(resp, dict) else []
    ranked = sorted(
        items,
        key=lambda c: (
            bool(c.get("solved_by_me", False)),
            -(int(c.get("solves") or 0)),
            int(c.get("value") or 0),
        ),
    )

    if args.ctfd_cmd == "list":
        brief = [
            {
                "id": c.get("id"),
                "name": c.get("name"),
                "category": c.get("category"),
                "value": c.get("value"),
                "solves": c.get("solves"),
                "solved_by_me": bool(c.get("solved_by_me", False)),
            }
            for c in ranked
        ]
        print(json.dumps({"url": base_url, "http_status": status, "count": len(brief), "challenges": brief}, ensure_ascii=False, indent=2))
        return 0

    if args.ctfd_cmd == "pull":
        out_dir = Path(args.out).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        lp = _ledger_path(str(out_dir))
        ledger = _load_ledger(lp)
        ledger["contest"] = ledger.get("contest") or base_url
        chals = ledger.setdefault("challenges", {})

        wanted_ids: set[str] | None = None
        if args.id:
            wanted_ids = {x.strip() for x in args.id.split(",") if x.strip()}

        base_parsed = urllib.parse.urlparse(base_url)
        base_origin = (base_parsed.scheme.lower(), base_parsed.netloc.lower())
        opener = _ctfd_opener(base_url)

        pulled: list[dict] = []
        for c in ranked:
            cid = str(c.get("id"))
            if wanted_ids is not None and cid not in wanted_ids:
                continue
            _, det_resp = _ctfd_request(base_url, f"/api/v1/challenges/{cid}", token, cookie=cookie)
            det = det_resp.get("data", {}) if isinstance(det_resp, dict) else {}

            c_dir = out_dir / cid
            c_dir.mkdir(parents=True, exist_ok=True)
            files_info: list[dict] = []
            if not getattr(args, "no_download", False):
                for f_ref in det.get("files") or []:
                    f_url = urllib.parse.urljoin(base_url.rstrip("/") + "/", str(f_ref).lstrip("/"))
                    fp = urllib.parse.urlparse(f_url)
                    req = urllib.request.Request(f_url, headers={"User-Agent": "ctfkit/2026.27.1"})
                    if (fp.scheme.lower(), fp.netloc.lower()) == base_origin:
                        if token:
                            req.add_header("Authorization", f"Token {token}")
                        if cookie:
                            req.add_header("Cookie", cookie)
                    with opener.open(req, timeout=30) as f_resp:
                        cd_name = _parse_cd_filename(f_resp.headers.get("Content-Disposition"))
                        fname = cd_name or os.path.basename(fp.path) or "attachment.bin"
                        dst = _safe_join(c_dir, fname)
                        blob = f_resp.read(256 * 1024 * 1024 + 1)
                        if len(blob) > 256 * 1024 * 1024:
                            raise ValueError(f"attachment exceeds 256MB cap: {fname}")
                    dst.write_bytes(blob)
                    files_info.append({
                        "name": fname,
                        "path": str(dst),
                        "bytes": len(blob),
                        "sha256": hashlib.sha256(blob).hexdigest(),
                    })

            (c_dir / "challenge.json").write_text(
                json.dumps({
                    "id": cid,
                    "name": det.get("name", c.get("name")),
                    "category": det.get("category", c.get("category")),
                    "value": det.get("value", c.get("value")),
                    "description": det.get("description", ""),
                    "connection_info": det.get("connection_info", ""),
                    "files": files_info,
                }, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            entry = chals.setdefault(cid, {
                "title": det.get("name", ""),
                "category": det.get("category", ""),
                "status": "triaged",
                "owner": "",
                "candidate": "",
                "rejected": [],
                "notes": [],
            })
            entry["title"] = det.get("name", entry.get("title", ""))
            entry["category"] = det.get("category", entry.get("category", ""))
            if entry.get("status") == "new":
                entry["status"] = "triaged"
            pulled.append({"id": cid, "name": entry["title"], "dir": str(c_dir), "files": files_info})

        _save_ledger(lp, ledger)
        print(json.dumps({"url": base_url, "out_dir": str(out_dir), "pulled_count": len(pulled), "pulled": pulled}, ensure_ascii=False, indent=2))
        return 0

    return 2


# --------------------------------------------------------------------------- #
# netprobe (reachability triage + active greeting probe for silent TCP ports)
# --------------------------------------------------------------------------- #

NETPROBE_PROTOCOLS = {
    "rfb": (b"RFB 003.008\n", lambda d: d.startswith(b"RFB 00"), "RFB/VNC remote framebuffer"),
    "http": (b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n", lambda d: d.startswith(b"HTTP/"), "HTTP/1.x web server"),
    "smtp": (b"EHLO probe\r\n", lambda d: d.startswith((b"220", b"250")), "SMTP mail submission"),
    "pop3": (b"CAPA\r\n", lambda d: d.startswith(b"+OK"), "POP3 mailbox"),
    "imap": (b"a1 CAPABILITY\r\n", lambda d: d.startswith(b"*"), "IMAP mailbox"),
    "redis": (b"PING\r\n", lambda d: d.startswith(b"+PONG"), "Redis key-value store"),
    "memcached": (b"version\r\n", lambda d: d.startswith(b"VERSION"), "Memcached cache"),
    "ftp": (b"", lambda d: d.startswith(b"220"), "FTP control channel"),
    "ssh": (b"", lambda d: d.startswith(b"SSH-"), "SSH transport"),
    "mysql": (b"", lambda d: len(d) >= 5 and d[4] == 0x0A, "MySQL/MariaDB handshake"),
    "telnet": (b"", lambda d: d.startswith(b"\xff"), "Telnet negotiation"),
}


def _local_ipv4s() -> list[str]:
    addrs: set[str] = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.4)
            s.connect(("8.8.8.8", 80))
            addrs.add(s.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except OSError:
        pass
    return sorted(addrs)


def _classify_target_ip(host: str, local_addrs: list[str]) -> dict:
    try:
        target = ipaddress.ip_address(host)
    except ValueError:
        return {"kind": "hostname"}
    nets = []
    for a in local_addrs:
        try:
            nets.append(ipaddress.ip_network(f"{a}/24", strict=False))
        except ValueError:
            continue
    return {
        "kind": f"ipv{target.version}",
        "loopback": target.is_loopback,
        "private": target.is_private,
        "same_slash24": any(target in n for n in nets) if target.version == 4 else None,
        "local_networks": [str(n) for n in nets],
    }


def _netprobe_single(host: str, port: int, name: str, timeout: float) -> dict:
    greeting, pred, label = NETPROBE_PROTOCOLS[name]
    entry: dict = {
        "protocol": name,
        "label": label,
        "greeting": greeting.decode("latin-1").strip() or "(passive)",
        "matched": False,
    }
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        if greeting:
            sock.sendall(greeting)
        data = b""
        try:
            while len(data) < 256:
                chunk = sock.recv(256 - len(data))
                if not chunk:
                    break
                data += chunk
                if pred(data):
                    break
        except socket.timeout:
            pass
        entry["response_bytes"] = len(data)
        entry["response_hex"] = data[:64].hex()
        entry["response_text"] = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:96])
        entry["matched"] = bool(data) and pred(data)
    except socket.timeout:
        entry["error"] = "timeout"
    except ConnectionRefusedError:
        entry["error"] = "connection_refused"
    except OSError as exc:
        entry["error"] = str(exc)
    finally:
        sock.close()
    return entry


def cmd_netprobe(args) -> int:
    host = args.host.strip()
    port = int(args.port)
    timeout = float(args.timeout)
    proto_spec = (args.proto or "auto").strip().lower()
    if proto_spec in ("", "auto", "all", "-"):
        names = list(NETPROBE_PROTOCOLS)
        forced = False
    else:
        names = [x.strip() for x in proto_spec.split(",") if x.strip()]
        bad = [x for x in names if x not in NETPROBE_PROTOCOLS]
        if bad:
            print(json.dumps({"ok": False, "error": f"unknown protocols: {bad}", "known": list(NETPROBE_PROTOCOLS)}))
            return 2
        forced = True

    local_addrs = _local_ipv4s()
    proxies = {k: os.environ[k] for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY") if os.environ.get(k)}
    cls = _classify_target_ip(host, local_addrs)

    # Phase 1: TCP reachability check.
    conn: dict
    try:
        with socket.create_connection((host, port), timeout=timeout):
            conn = {"connected": True}
    except socket.timeout:
        conn = {"connected": False, "error": "timeout"}
    except ConnectionRefusedError:
        conn = {"connected": False, "error": "connection_refused"}
    except OSError as exc:
        conn = {"connected": False, "error": str(exc)}

    if conn.get("connected"):
        verdict = "listening"
    elif conn.get("error") == "connection_refused":
        verdict = "port_closed"
    elif conn.get("error") == "timeout" and cls.get("same_slash24") is False and not cls.get("loopback"):
        verdict = "off_subnet_dead_end"
    elif conn.get("error") == "timeout":
        verdict = "filtered"
    else:
        verdict = "unreachable"

    # Phase 2: Active greeting probe (run when connected, or when forced / filtered).
    results: list[dict] = []
    if conn.get("connected") or forced or verdict == "filtered":
        for name in names:
            item = _netprobe_single(host, port, name, timeout)
            results.append(item)
            if item.get("matched") and not forced:
                break

    matches = [r for r in results if r.get("matched")]
    ranked = matches or [r for r in results if r.get("response_bytes")]
    out = {
        "ok": True,
        "host": host,
        "port": port,
        "local_addresses": local_addrs,
        "target": cls,
        "proxies": proxies,
        "connection": conn,
        "verdict": verdict,
        "best_guess": ranked[0]["protocol"] if ranked else None,
        "best_label": ranked[0]["label"] if ranked else None,
        "matches": matches,
        "results": results,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# screen (headless screenshot triage: ascii, diff, crop, qr-prep, ocr, info)
# --------------------------------------------------------------------------- #

_ASCII_RAMP = " .:-=+*#%@"


def cmd_screen(args) -> int:
    from PIL import Image, ImageChops

    scmd = args.screen_cmd
    p = Path(args.image)
    if not p.is_file():
        print(json.dumps({"ok": False, "error": f"image not found: {p}"}))
        return 2

    if scmd == "info":
        im = Image.open(p)
        gray = im.convert("L")
        hist = gray.histogram()
        total = max(1, sum(hist))
        mean = sum(i * c for i, c in enumerate(hist)) / total
        out = {
            "ok": True,
            "mode": "info",
            "size": list(im.size),
            "image_mode": im.mode,
            "mean_brightness": round(mean, 2),
            "greyscale_levels": sum(1 for c in hist if c),
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if scmd == "ascii":
        im = Image.open(p).convert("L")
        cols = max(8, int(args.cols))
        rows = max(1, int(cols * im.height / max(1, im.width) * 0.5))
        small = im.resize((cols, rows))
        px = list(small.getdata())
        lines = [
            "".join(_ASCII_RAMP[px[r * cols + c] * (len(_ASCII_RAMP) - 1) // 255] for c in range(cols))
            for r in range(rows)
        ]
        art = "\n".join(lines)
        out = {"ok": True, "mode": "ascii", "cols": cols, "rows": rows, "map": art}
        if args.out:
            Path(args.out).write_text(art, encoding="utf-8")
            out["out"] = str(Path(args.out).resolve())
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if scmd == "diff":
        p2 = Path(args.image2)
        if not p2.is_file():
            print(json.dumps({"ok": False, "error": f"second image not found: {p2}"}))
            return 2
        left = Image.open(p).convert("L")
        right = Image.open(p2).convert("L")
        if left.size != right.size:
            print(json.dumps({"ok": False, "error": "size_mismatch", "left": list(left.size), "right": list(right.size)}))
            return 1
        diff = ImageChops.difference(left, right)
        hist = diff.histogram()
        total = left.width * left.height
        changed_px = sum(hist[16:])
        ratio = changed_px / max(1, total)
        thr = float(args.threshold)
        out = {
            "ok": True,
            "mode": "diff",
            "size": list(left.size),
            "changed_pixels": changed_px,
            "total_pixels": total,
            "changed_ratio": round(ratio, 6),
            "threshold_percent": thr,
            "changed": (ratio * 100.0) >= thr,
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if scmd == "crop":
        parts = [int(v.strip()) for v in args.box.split(",") if v.strip()]
        if len(parts) != 4:
            print(json.dumps({"ok": False, "error": "--box must be x,y,w,h"}))
            return 2
        x, y, w, h = parts
        im = Image.open(p).crop((x, y, x + w, y + h))
        scale = float(args.scale)
        if scale > 0 and scale != 1.0:
            resample = Image.NEAREST if args.nearest else Image.LANCZOS
            im = im.resize((max(1, int(im.width * scale)), max(1, int(im.height * scale))), resample)
        op = Path(args.out)
        op.parent.mkdir(parents=True, exist_ok=True)
        im.save(op)
        print(json.dumps({"ok": True, "mode": "crop", "out": str(op.resolve()), "size": list(im.size), "nearest": bool(args.nearest)}, ensure_ascii=False, indent=2))
        return 0

    if scmd == "qr-prep":
        im = Image.open(p)
        prepped, bbox, eff_scale = _qr_preprocess_pil(im, scale=int(args.scale))
        qr_codes = _decode_qr_once(prepped)
        if not qr_codes:
            qr_codes = _decode_qr_once(im)
        out: dict = {
            "ok": True,
            "mode": "qr-prep",
            "size": list(prepped.size),
            "content_box": bbox,
            "scale": eff_scale,
            "qr_codes": qr_codes,
        }
        if args.out:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            prepped.save(op)
            out["out"] = str(op.resolve())
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    if scmd == "ocr":
        engine_pref = args.engine
        conf = float(args.conf)
        errors: list[str] = []
        used = ""
        lines_out: list[dict] = []
        elapsed_sec = 0.0

        def _try_rapid() -> bool:
            nonlocal used, lines_out, elapsed_sec
            import numpy as np  # type: ignore
            from rapidocr_onnxruntime import RapidOCR  # type: ignore

            eng = RapidOCR()
            arr = np.array(Image.open(p).convert("RGB"))
            res, elap = eng(arr)
            if isinstance(elap, (list, tuple)):
                elapsed_sec = round(sum(float(x) for x in elap), 4)
            else:
                elapsed_sec = round(float(elap or 0.0), 4)
            for item in res or []:
                box, text, score = item[0], str(item[1]), float(item[2])
                if score < conf:
                    continue
                xs = [pt[0] for pt in box]
                ys = [pt[1] for pt in box]
                lines_out.append({
                    "text": text,
                    "score": round(score, 4),
                    "box": [round(min(xs)), round(min(ys)), round(max(xs)), round(max(ys))],
                })
            used = "rapidocr"
            return True

        def _try_ddddocr() -> bool:
            nonlocal used, lines_out, elapsed_sec
            import ddddocr  # type: ignore

            t0 = time.monotonic()
            ocr = ddddocr.DdddOcr(show_ad=False)
            txt = str(ocr.classification(p.read_bytes()))
            elapsed_sec = round(time.monotonic() - t0, 4)
            if txt:
                lines_out.append({"text": txt, "score": 1.0, "box": []})
            used = "ddddocr"
            return True

        def _try_tesseract() -> bool:
            nonlocal used, lines_out, elapsed_sec
            import pytesseract  # type: ignore

            t0 = time.monotonic()
            data = pytesseract.image_to_data(Image.open(p), output_type=pytesseract.Output.DICT)
            elapsed_sec = round(time.monotonic() - t0, 4)
            for idx, raw_txt in enumerate(data.get("text", [])):
                txt = (raw_txt or "").strip()
                if not txt:
                    continue
                try:
                    c_raw = float(data["conf"][idx])
                except (ValueError, TypeError):
                    c_raw = -1.0
                score = c_raw / 100.0 if c_raw >= 0 else 0.0
                if c_raw >= 0 and score < conf:
                    continue
                lx, ty = int(data["left"][idx]), int(data["top"][idx])
                lines_out.append({
                    "text": txt,
                    "score": round(score, 4),
                    "box": [lx, ty, lx + int(data["width"][idx]), ty + int(data["height"][idx])],
                })
            used = "tesseract"
            return True

        runners = {
            "rapid": [_try_rapid],
            "ddddocr": [_try_ddddocr],
            "tesseract": [_try_tesseract],
            "auto": [_try_rapid, _try_ddddocr, _try_tesseract],
        }[engine_pref]
        for fn in runners:
            try:
                if fn():
                    break
            except Exception as exc:
                errors.append(f"{fn.__name__}: {type(exc).__name__}: {exc}")
        if not used:
            print(json.dumps({"ok": False, "error": "all OCR engines failed", "details": errors}, ensure_ascii=False))
            return 1
        joined = "\n".join(x["text"] for x in lines_out)
        out = {
            "ok": True,
            "mode": "ocr",
            "engine": used,
            "text": joined,
            "box_count": len(lines_out),
            "lines": lines_out,
            "elapsed": elapsed_sec,
        }
        if args.out:
            Path(args.out).write_text(joined, encoding="utf-8")
            out["out"] = str(Path(args.out).resolve())
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    print(json.dumps({"ok": False, "error": f"unknown screen subcommand: {scmd}"}))
    return 2


# --------------------------------------------------------------------------- #
# totp (RFC 6238 Base32 / otpauth:// generator with counter-offset sweep)
# --------------------------------------------------------------------------- #

_TOTP_ALGOS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def cmd_totp(args) -> int:
    raw = args.secret.strip()
    label = None
    issuer = None
    secret_b32 = raw
    uri_digits = None
    uri_period = None
    uri_algo = None
    if raw.lower().startswith("otpauth://"):
        parsed = urllib.parse.urlparse(raw)
        qs = urllib.parse.parse_qs(parsed.query)
        secret_b32 = (qs.get("secret") or [""])[0]
        label = urllib.parse.unquote(parsed.path.lstrip("/")) or None
        issuer = (qs.get("issuer") or [None])[0]
        if qs.get("digits"):
            uri_digits = int(qs["digits"][0])
        if qs.get("period"):
            uri_period = int(qs["period"][0])
        if qs.get("algorithm"):
            uri_algo = qs["algorithm"][0].strip().lower()

    cleaned = "".join(secret_b32.split()).upper()
    if not cleaned:
        print(json.dumps({"ok": False, "error": "empty TOTP secret"}))
        return 2
    key = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    digits = int(args.digits) if args.digits is not None else (uri_digits if uri_digits is not None else 6)
    period = int(args.period) if args.period is not None else (uri_period if uri_period is not None else 30)
    algo = (args.algo.strip().lower() if args.algo else (uri_algo or "sha1"))
    if digits not in (6, 7, 8) or period <= 0 or algo not in _TOTP_ALGOS:
        print(json.dumps({"ok": False, "error": f"invalid params digits={digits} period={period} algo={algo}"}))
        return 2

    offsets = [int(x.strip()) for x in args.offsets.split(",") if x.strip()] if args.offsets else [0]
    now = time.time() if args.ts is None else float(args.ts)
    cur_ctr = int(now // period)
    digest_fn = _TOTP_ALGOS[algo]
    codes = []
    for off in offsets:
        ctr = cur_ctr + off
        if ctr < 0:
            continue
        msg = struct.pack(">Q", ctr & 0xFFFFFFFFFFFFFFFF)
        mac = hmac.new(key, msg, digest_fn).digest()
        idx = mac[-1] & 0x0F
        val = struct.unpack(">I", mac[idx:idx + 4])[0] & 0x7FFFFFFF
        codes.append({
            "offset": off,
            "counter": ctr,
            "code": str(val % (10 ** digits)).zfill(digits),
            "window_start": ctr * period,
        })
    out = {
        "ok": True,
        "label": label,
        "issuer": issuer,
        "algorithm": algo,
        "digits": digits,
        "period": period,
        "epoch": now,
        "current_counter": cur_ctr,
        "codes": codes,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# vnc (pure-Python RFB 3.8 client: DES bit-reversed auth, Raw capture, DSL)
# --------------------------------------------------------------------------- #

_VNC_KEYSYMS = {
    "Return": 0xFF0D, "Enter": 0xFF0D, "BackSpace": 0xFF08, "bsp": 0xFF08,
    "Tab": 0xFF09, "Escape": 0xFF1B, "esc": 0xFF1B, "Delete": 0xFFFF,
    "Left": 0xFF51, "Right": 0xFF53, "Up": 0xFF52, "Down": 0xFF54,
    "Home": 0xFF50, "End": 0xFF57, "Page_Up": 0xFF55, "Page_Down": 0xFF56,
    "Control_L": 0xFFE3, "Control_R": 0xFFE4, "Shift_L": 0xFFE1, "Shift_R": 0xFFE2,
    "Alt_L": 0xFFE9, "Alt_R": 0xFFEA, "Super_L": 0xFFEB, "space": 0x20,
    "F1": 0xFFBE, "F2": 0xFFBF, "F3": 0xFFC0, "F4": 0xFFC1,
}
_VNC_SHIFTED = {
    "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7",
    "*": "8", "(": "9", ")": "0", "_": "minus", "+": "equal", ":": "semicolon",
    '"': "apostrophe", "<": "comma", ">": "period", "?": "slash", "~": "grave",
    "{": "bracketleft", "}": "bracketright", "|": "backslash",
}
_VNC_PUNCT = {
    "-": "minus", "=": "equal", "[": "bracketleft", "]": "bracketright",
    "\\": "backslash", ";": "semicolon", "'": "apostrophe", ",": "comma",
    ".": "period", "/": "slash", "`": "grave",
}
_VNC_NAMED_ASCII = {
    "minus": 0x2D, "equal": 0x3D, "bracketleft": 0x5B, "bracketright": 0x5D,
    "backslash": 0x5C, "semicolon": 0x3B, "apostrophe": 0x27, "comma": 0x2C,
    "period": 0x2E, "slash": 0x2F, "grave": 0x60,
}


def _vnc_des_key(password: bytes) -> bytes:
    """RFB requires DES key capped to 8 bytes with per-byte bit reversal."""
    key = (password + b"\x00" * 8)[:8]
    return bytes(int(f"{b:08b}"[::-1], 2) for b in key)


def _vnc_keysym(tok: str) -> tuple[int, bool]:
    if tok in _VNC_KEYSYMS:
        return _VNC_KEYSYMS[tok], False
    if tok in _VNC_SHIFTED:
        mapped = _VNC_SHIFTED[tok]
        return (_VNC_NAMED_ASCII[mapped] if mapped in _VNC_NAMED_ASCII else ord(mapped)), True
    if tok in _VNC_PUNCT:
        return _VNC_NAMED_ASCII[_VNC_PUNCT[tok]], False
    if len(tok) == 1 and 0x20 <= ord(tok) <= 0x7E:
        return ord(tok), tok.isupper()
    raise ValueError(f"cannot map key token {tok!r} to X11 keysym")


class _RFBClient:
    def __init__(self, host: str, port: int, timeout: float):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.width = 0
        self.height = 0
        self.name = ""
        self.version = ""

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def recv_exact(self, count: int) -> bytes:
        buf = bytearray()
        while len(buf) < count:
            chunk = self.sock.recv(count - len(buf))
            if not chunk:
                raise EOFError(f"connection closed while reading {count} bytes")
            buf.extend(chunk)
        return bytes(buf)

    def probe(self) -> dict:
        self.sock.sendall(b"RFB 003.008\n")
        raw = self.recv_exact(12)
        ver = raw.decode("ascii", "replace").strip()
        if not ver.startswith("RFB "):
            raise RuntimeError(f"not an RFB endpoint: {raw!r}")
        self.version = ver
        cnt = self.recv_exact(1)[0]
        if cnt == 0:
            ln = struct.unpack(">I", self.recv_exact(4))[0]
            return {"version": ver, "security_types": [], "refused": self.recv_exact(ln).decode("utf-8", "replace")}
        stypes = list(self.recv_exact(cnt))
        return {
            "version": ver,
            "security_types": stypes,
            "requires_authentication": 2 in stypes,
            "supports_none": 1 in stypes,
        }

    def negotiate(self, password: bytes | None) -> dict:
        from Crypto.Cipher import DES  # type: ignore

        self.sock.sendall(b"RFB 003.008\n")
        self.version = self.recv_exact(12).decode("ascii", "replace").strip()
        if not self.version.startswith("RFB "):
            raise RuntimeError(f"non-RFB greeting reply: {self.version!r}")
        cnt = self.recv_exact(1)[0]
        if cnt == 0:
            ln = struct.unpack(">I", self.recv_exact(4))[0]
            raise RuntimeError("server refused: " + self.recv_exact(ln).decode("utf-8", "replace"))
        offered = list(self.recv_exact(cnt))
        if 2 in offered and password is not None:
            sec = 2
        elif 1 in offered:
            sec = 1
        elif 2 in offered:
            raise RuntimeError("server requires VNC auth (type 2), pass --password")
        else:
            raise RuntimeError(f"no supported RFB security type in {offered}")
        self.sock.sendall(bytes([sec]))
        if sec == 2:
            assert password is not None
            chal = self.recv_exact(16)
            resp = DES.new(_vnc_des_key(password), DES.MODE_ECB).encrypt(chal)
            self.sock.sendall(resp)
        res = struct.unpack(">I", self.recv_exact(4))[0]
        if res != 0:
            raise RuntimeError("VNC auth failed (wrong password or DES bit-reversal mismatch)")
        self.sock.sendall(b"\x01")  # shared session
        self.width, self.height = struct.unpack(">HH", self.recv_exact(4))
        self.recv_exact(16)  # server pixel format
        name_len = struct.unpack(">I", self.recv_exact(4))[0]
        self.name = self.recv_exact(name_len).decode("utf-8", "replace")
        return {"version": self.version, "width": self.width, "height": self.height, "desktop": self.name, "security": sec}

    def configure(self) -> None:
        # 32bpp, depth 24, little-endian true-colour, shifts R=16 G=8 B=0
        msg = struct.pack(">B3xBBBBHHHBBB3x", 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        self.sock.sendall(msg)
        self.sock.sendall(struct.pack(">BxHi", 2, 1, 0))  # Raw encoding only

    def capture(self) -> bytes:
        self.sock.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, self.width, self.height))
        pixels = bytearray(self.width * self.height * 4)
        while True:
            mtype = self.recv_exact(1)[0]
            if mtype == 0:
                self.recv_exact(1)
                rects = struct.unpack(">H", self.recv_exact(2))[0]
                for _ in range(rects):
                    x, y, w, h = struct.unpack(">HHHH", self.recv_exact(8))
                    enc = struct.unpack(">i", self.recv_exact(4))[0]
                    if enc != 0:
                        raise RuntimeError(f"unsupported RFB encoding {enc} (requested Raw=0)")
                    payload = self.recv_exact(w * h * 4)
                    for row in range(h):
                        src = row * w * 4
                        dst = ((y + row) * self.width + x) * 4
                        pixels[dst:dst + w * 4] = payload[src:src + w * 4]
                return bytes(pixels)
            if mtype == 1:
                self.recv_exact(1)
                _, n_ent = struct.unpack(">HH", self.recv_exact(4))
                self.recv_exact(n_ent * 6)
            elif mtype == 2:
                continue
            elif mtype == 3:
                self.recv_exact(3)
                ln = struct.unpack(">I", self.recv_exact(4))[0]
                self.recv_exact(ln)
            else:
                raise RuntimeError(f"unexpected RFB server message type {mtype}")

    def save_png(self, pixels: bytes, out_path: Path, crop: tuple[int, int, int, int] | None = None) -> None:
        from PIL import Image

        im = Image.frombytes("RGBA", (self.width, self.height), pixels)
        b_ch, g_ch, r_ch, _ = im.split()
        rgb = Image.merge("RGB", (r_ch, g_ch, b_ch))
        if crop:
            lx, ty, cw, ch = crop
            rgb = rgb.crop((lx, ty, lx + cw, ty + ch))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        rgb.save(out_path)

    def pointer(self, mask: int, x: int, y: int) -> None:
        self.sock.sendall(struct.pack(">BBHH", 5, mask, int(x), int(y)))

    def keysym(self, val: int, down: bool) -> None:
        self.sock.sendall(struct.pack(">BBxxI", 4, 1 if down else 0, val))

    def tap(self, val: int) -> None:
        self.keysym(val, True)
        self.keysym(val, False)

    def client_cut_text(self, text: str) -> None:
        data = text.encode("utf-8", "replace")
        self.sock.sendall(struct.pack(">B3xI", 6, len(data)) + data)


def cmd_vnc(args) -> int:
    vcmd = args.vnc_cmd
    host = args.host.strip()
    port = int(args.port)
    timeout = float(args.timeout)
    try:
        if vcmd == "probe":
            cli = _RFBClient(host, port, timeout)
            try:
                res = {"ok": True, "mode": "probe", "protocol": "rfb", **cli.probe()}
            finally:
                cli.close()
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

        pw_bytes = None if args.password in (None, "", "-") else args.password.encode("utf-8")
        if vcmd == "shot":
            crop = None
            if args.crop:
                parts = [int(v.strip()) for v in args.crop.split(",") if v.strip()]
                if len(parts) != 4:
                    raise ValueError("--crop must be x,y,w,h")
                crop = (parts[0], parts[1], parts[2], parts[3])
            cli = _RFBClient(host, port, timeout)
            try:
                info = cli.negotiate(pw_bytes)
                cli.configure()
                px = cli.capture()
                op = Path(args.out)
                cli.save_png(px, op, crop)
                res = {"ok": True, "mode": "shot", "out": str(op.resolve()), **info}
                if crop:
                    res["crop"] = list(crop)
            finally:
                cli.close()
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

        if vcmd == "act":
            cli = _RFBClient(host, port, timeout)
            try:
                info = cli.negotiate(pw_bytes)
                cli.configure()
                steps = []
                for idx, raw_step in enumerate(s.strip() for s in args.actions.split(";") if s.strip()):
                    if ":" not in raw_step:
                        steps.append({"step": idx, "error": f"expected command:arg, got {raw_step!r}"})
                        break
                    cmd, arg = raw_step.split(":", 1)
                    cmd = cmd.strip().lower()
                    if cmd == "click":
                        x, y = (int(v.strip()) for v in arg.split(","))
                        cli.pointer(1, x, y)
                        time.sleep(0.05)
                        cli.pointer(0, x, y)
                    elif cmd == "move":
                        x, y = (int(v.strip()) for v in arg.split(","))
                        cli.pointer(0, x, y)
                    elif cmd == "key":
                        ks, need_shift = _vnc_keysym(arg)
                        if need_shift:
                            cli.keysym(_VNC_KEYSYMS["Shift_L"], True)
                        cli.tap(ks)
                        if need_shift:
                            cli.keysym(_VNC_KEYSYMS["Shift_L"], False)
                    elif cmd == "keydown":
                        cli.keysym(_vnc_keysym(arg)[0], True)
                    elif cmd == "keyup":
                        cli.keysym(_vnc_keysym(arg)[0], False)
                    elif cmd == "type":
                        for ch in arg:
                            ks, need_shift = _vnc_keysym(ch)
                            if need_shift:
                                cli.keysym(_VNC_KEYSYMS["Shift_L"], True)
                            cli.tap(ks)
                            if need_shift:
                                cli.keysym(_VNC_KEYSYMS["Shift_L"], False)
                    elif cmd == "paste":
                        cli.client_cut_text(arg)
                    elif cmd == "wait":
                        time.sleep(float(arg))
                    elif cmd == "shot":
                        px = cli.capture()
                        bits = [v.strip() for v in arg.split(",")]
                        sp = Path(bits[0])
                        crop = (int(bits[1]), int(bits[2]), int(bits[3]), int(bits[4])) if len(bits) == 5 else None
                        cli.save_png(px, sp, crop)
                        steps.append({"step": idx, "command": "shot", "saved": str(sp.resolve())})
                        continue
                    else:
                        steps.append({"step": idx, "command": cmd, "error": "unknown action"})
                        break
                    steps.append({"step": idx, "command": cmd, "ok": True})
                final_out = None
                if args.out:
                    px = cli.capture()
                    fp = Path(args.out)
                    cli.save_png(px, fp)
                    final_out = str(fp.resolve())
                res = {"ok": True, "mode": "act", **info, "steps": steps, "out": final_out}
            finally:
                cli.close()
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
        return 1

    return 2


# --------------------------------------------------------------------------- #
# flag
# --------------------------------------------------------------------------- #

def cmd_flag(args) -> int:
    parts: list[bytes] = []
    fields = []
    if args.text is not None:
        parts.append(args.text.encode("utf-8"))
    if args.hex is not None:
        try:
            parts.append(bytes.fromhex(args.hex))
        except ValueError:
            print("invalid --hex", file=sys.stderr)
            return 2
    if args.file is not None:
        parts.append(Path(args.file).read_bytes())
    for f in args.field or []:
        if "=" not in f:
            print(f"--field must be NAME=VALUE: {f}", file=sys.stderr)
            return 2
        k, v = f.split("=", 1)
        b = v.encode("utf-8")
        fields.append({"name": k, "value": v, "bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()})
        parts.append(b)

    if not parts:
        print("nothing to record: give --text/--hex/--file/--field", file=sys.stderr)
        return 2
    data = args.join.encode("utf-8").join(parts)

    out = {
        "repr": repr(data),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "hex": data.hex(),
        "fields": fields,
        "saved": None,
    }
    if args.out:
        op = Path(args.out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_bytes(data)
        out["saved"] = str(op.resolve())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="ctfkit", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("doctor", help="show local CTF toolchain status")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("sysload", help="real-time local PC RAM/pressure & dynamic worker governor telemetry")
    p.add_argument("--profile", choices=["auto", "eco", "balanced", "turbo"], default=None)
    p.set_defaults(func=cmd_sysload)

    p = sub.add_parser("triage", help="identify a file: magic, hashes, entropy, trailing data")
    p.add_argument("file")
    p.add_argument("--deep", action="store_true")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("unpack", help="safe recursive archive unpacker (ZIP/TAR/GZ/BZ2/XZ/native .7z, GBK names, ZIP pseudo-encryption repair)")
    p.add_argument("file")
    p.add_argument("--out", required=True, help="output directory")
    p.add_argument("--max-depth", type=int, default=4)
    p.add_argument("--password", default=None, help="optional archive password for encrypted ZIP/7z")
    p.set_defaults(func=cmd_unpack)

    p = sub.add_parser("stego", help="quick stego scan: trailing data, metadata, QR codes, LSB planes")
    p.add_argument("file")
    p.add_argument("--deep", action="store_true")
    p.add_argument("--save", help="directory to save high-printable LSB candidates")
    p.set_defaults(func=cmd_stego)

    p = sub.add_parser("bininfo", help="ELF/PE mitigations, high-entropy sections, slack, crypto constants")
    p.add_argument("file")
    p.set_defaults(func=cmd_bininfo)

    p = sub.add_parser("decompile", help="headless IDA Pro 9.2 Hex-Rays F5 / disasm export")
    p.add_argument("file")
    p.add_argument("--out-dir", help="optional directory to write <stem>_ida.json and <stem>_decompiled.c")
    p.add_argument("--funcs", help="comma-separated function names/substrings or hex EAs")
    p.add_argument("--max", type=int, default=25)
    p.add_argument("--timeout", type=int, default=120)
    p.set_defaults(func=cmd_decompile)

    p = sub.add_parser("netprobe", help="reachability triage and active greeting probe for silent TCP ports")
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("--proto", default="auto", help="auto or comma-separated list (rfb,http,smtp,pop3,imap,redis,memcached,ftp,ssh,mysql,telnet)")
    p.add_argument("--timeout", type=float, default=3.0)
    p.set_defaults(func=cmd_netprobe)

    p_scr = sub.add_parser("screen", help="headless screenshot triage: ascii, diff, crop, qr-prep, ocr, info")
    scr_sub = p_scr.add_subparsers(dest="screen_cmd", required=True)
    ps = scr_sub.add_parser("info", help="image dimensions, mode, brightness")
    ps.add_argument("image")
    ps = scr_sub.add_parser("ascii", help="render ASCII brightness layout map")
    ps.add_argument("image")
    ps.add_argument("--cols", type=int, default=100)
    ps.add_argument("--out")
    ps = scr_sub.add_parser("diff", help="noise-filtered pixel diff ratio between two frames")
    ps.add_argument("image")
    ps.add_argument("image2")
    ps.add_argument("--threshold", type=float, default=0.1)
    ps = scr_sub.add_parser("crop", help="crop and optionally upscale image region")
    ps.add_argument("image")
    ps.add_argument("--box", required=True, help="x,y,w,h")
    ps.add_argument("--scale", type=float, default=1.0)
    ps.add_argument("--nearest", action="store_true", help="use NEAREST resampling for QR/pixel art")
    ps.add_argument("--out", required=True)
    ps = scr_sub.add_parser("qr-prep", help="binarize, tight-crop, nearest-upscale, and decode QR")
    ps.add_argument("image")
    ps.add_argument("--scale", type=int, default=4)
    ps.add_argument("--out")
    ps = scr_sub.add_parser("ocr", help="offline OCR via rapidocr_onnxruntime -> ddddocr -> pytesseract")
    ps.add_argument("image")
    ps.add_argument("--conf", type=float, default=0.5)
    ps.add_argument("--engine", choices=["auto", "rapid", "ddddocr", "tesseract"], default="auto")
    ps.add_argument("--out")
    p_scr.set_defaults(func=cmd_screen)

    p = sub.add_parser("totp", help="RFC 6238 TOTP generator from Base32 secret or otpauth:// URI")
    p.add_argument("secret", help="Base32 secret or otpauth://totp/... URI")
    p.add_argument("--offsets", default="0,-1,1,-2,2", help="comma-separated counter offsets")
    p.add_argument("--digits", type=int)
    p.add_argument("--period", type=int)
    p.add_argument("--algo", choices=["sha1", "sha256", "sha512"])
    p.add_argument("--ts", type=float, help="override Unix timestamp (default now)")
    p.set_defaults(func=cmd_totp)

    p_vnc = sub.add_parser("vnc", help="pure-Python RFB 3.8 client: probe, shot, act")
    vnc_sub = p_vnc.add_subparsers(dest="vnc_cmd", required=True)
    pv = vnc_sub.add_parser("probe", help="probe RFB version and security types")
    pv.add_argument("host")
    pv.add_argument("port", type=int)
    pv.add_argument("--timeout", type=float, default=5.0)
    pv = vnc_sub.add_parser("shot", help="capture framebuffer screenshot as PNG")
    pv.add_argument("host")
    pv.add_argument("port", type=int)
    pv.add_argument("--password")
    pv.add_argument("--out", required=True)
    pv.add_argument("--crop", help="x,y,w,h")
    pv.add_argument("--timeout", type=float, default=5.0)
    pv = vnc_sub.add_parser("act", help="execute RFB input DSL (click/move/key/type/paste/wait/shot)")
    pv.add_argument("host")
    pv.add_argument("port", type=int)
    pv.add_argument("--password")
    pv.add_argument("--actions", required=True)
    pv.add_argument("--out", help="optional final screenshot PNG path")
    pv.add_argument("--timeout", type=float, default=5.0)
    p_vnc.set_defaults(func=cmd_vnc)

    p = sub.add_parser("codec", help="try common decodings (incl. Base58) and multi-layer recursive chain unwrap")
    p.add_argument("pos_text", nargs="?", help="encoded text (use --text=... or -- if it starts with '-')")
    p.add_argument("--text", help="encoded text")
    p.add_argument("--file", help="read encoded text from file")
    p.add_argument("--max-depth", type=int, default=3, help="max recursive unwrap depth (1..5)")
    p.add_argument("--no-chain", action="store_true", help="disable recursive multi-layer unwrap")
    p.set_defaults(func=cmd_codec)

    p = sub.add_parser("xor", help="single-byte XOR brute force or keyed XOR")
    p.add_argument("--file")
    p.add_argument("--text")
    p.add_argument("--key", help="XOR key as text")
    p.add_argument("--key-hex", help="XOR key as hex")
    p.add_argument("--brute", action="store_true", help="try all 256 single-byte keys")
    p.add_argument("--out", help="save the keyed XOR result to this file")
    p.set_defaults(func=cmd_xor)

    p = sub.add_parser("tokens", help="decode HuggingFace tokenizer.json token ids")
    p.add_argument("--tok", required=True, help="path to tokenizer.json")
    p.add_argument("--ids", help="comma/space separated token ids")
    p.add_argument("--ids-file", help="file with token ids")
    p.add_argument("--source", help="parse last numeric assistant content from a python file")
    p.add_argument("--manual", action="store_true", help="bypass tokenizers library and use pure JSON fallback")
    p.add_argument("--out", help="save decoded text to this file")
    p.set_defaults(func=cmd_tokens)

    p = sub.add_parser("jwt", help="decode JWT, inspect header/payload risks, test weak HMAC secrets")
    p.add_argument("token", help="JWT string (header.payload[.signature])")
    p.add_argument("--secret", help="test a specific HMAC secret")
    p.add_argument("--wordlist", help="wordlist file for HS256/384/512 secret verification")
    p.set_defaults(func=cmd_jwt)

    p = sub.add_parser("session", help="decode/verify Flask itsdangerous, Django signed cookies, custom b64.b64 HMAC, PHP/Java serialized blobs, JWT")
    p.add_argument("token", help="cookie/session/serialized blob")
    p.add_argument("--secret", help="test a specific secret")
    p.add_argument("--salt", help="custom salt or cookie name for Django signed-cookie verification")
    p.add_argument("--kdf-salt", dest="kdf_salt", help="optional KDF salt for custom_b64_hmac verification")
    p.add_argument("--kdf-hex", dest="kdf_hex", help="optional hex material (e.g. machine_id) for custom_b64_hmac KDF check")
    p.add_argument("--wordlist", help="wordlist file for Flask/Django session secret verification")
    p.set_defaults(func=cmd_session)

    p = sub.add_parser("audit", help="white-box SAST + dependency SCA scan (routes, 18 sink classes, manifests, offline cve.db hints)")
    p.add_argument("path", help="source directory or file")
    p.add_argument("--max-files", type=int, default=200)
    p.add_argument("--no-cve", action="store_true", help="skip read-only offline cve.db cross-check")
    p.add_argument("--cve-db", help="override offline cve.db path")
    p.set_defaults(func=cmd_audit)

    p_case = sub.add_parser("case", help="challenge ledger and duplicate/rejected flag guard")
    case_sub = p_case.add_subparsers(dest="case_cmd", required=True)
    pc = case_sub.add_parser("init", help="initialize ledger.json")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--name", help="contest name")
    pc = case_sub.add_parser("list", help="list tracked challenges")
    pc.add_argument("--dir", default=".")
    pc = case_sub.add_parser("set", help="upsert challenge status/candidate")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--title")
    pc.add_argument("--category")
    pc.add_argument("--status", choices=["new", "triaged", "working", "verified", "accepted", "blocked", "moved_on"])
    pc.add_argument("--owner")
    pc.add_argument("--candidate")
    pc.add_argument("--note")
    pc = case_sub.add_parser("claim", help="atomically acquire lease on a challenge")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--owner", required=True)
    pc.add_argument("--ttl", type=int, default=1800)
    pc.add_argument("--force", action="store_true")
    pc = case_sub.add_parser("finding", help="record a finding with deterministic Guardian auto-demotion gate")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--claim", required=True)
    pc.add_argument("--state", choices=["confirmed", "potential", "rejected"], required=True)
    pc.add_argument("--cmd", dest="cmd_str")
    pc.add_argument("--exit-code", type=int)
    pc.add_argument("--evidence-path")
    pc.add_argument("--quote")
    pc.add_argument("--falsify")
    pc.add_argument("--chain-id")
    pc = case_sub.add_parser("rule-out", help="record negative-intel ruled-out hypothesis")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--hypothesis", required=True)
    pc.add_argument("--evidence", required=True)
    pc.add_argument("--negative-tag", choices=["waf", "patched", "decoy", "unreachable", "other"], default="other")
    pc = case_sub.add_parser("retest", help="record independent retest verdict on a finding")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--finding-idx", type=int, required=True)
    pc.add_argument("--verdict", choices=["reproduced", "fixed", "inconclusive"], required=True)
    pc.add_argument("--evidence", required=True)
    pc = case_sub.add_parser("observe", help="record tool observation and evaluate timebox/repeat governance")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--tool", default="")
    pc.add_argument("--sig", required=True, help="normalized action signature")
    pc.add_argument("--outcome", choices=["ok", "err", "no_change"], required=True)
    pc.add_argument("--elapsed-s", type=float)
    pc.add_argument("--budget-s", type=float, default=900.0)
    pc.add_argument("--note", default="")
    pc = case_sub.add_parser("postmortem", help="record failed-attempt postmortem and merge dead ends into ruled_out")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--reason", required=True)
    pc.add_argument("--tried", default="")
    pc.add_argument("--next-angle", default="")
    pc.add_argument("--dead-end", action="append", default=[])
    pc = case_sub.add_parser("handoff", help="export compact cold-graph-hygienic blackboard snapshot")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc = case_sub.add_parser("brief", help="generate compact subagent brief with confirmed facts, dead ends, and timebox rules")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--target", default="")
    pc.add_argument("--attempt", type=int, default=1)
    pc.add_argument("--budget-min", type=int, default=15)
    pc.add_argument("--mode", choices=["fresh", "retry", "challenger"], default="fresh")
    pc = case_sub.add_parser("reject", help="record a rejected flag hash")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--flag", required=True)
    pc.add_argument("--reason")
    pc = case_sub.add_parser("submit-check", help="verify flag has not been previously rejected")
    pc.add_argument("--dir", default=".")
    pc.add_argument("--id", required=True)
    pc.add_argument("--flag", required=True)
    p_case.set_defaults(func=cmd_case)

    # Register offline intelligence, arsenal, and WAF subcommands (kbkit.py)
    _load_kbkit().register_subparsers(sub)
    # Register 7-module apex MISC & forensics engine (misckit.py)
    _load_misckit().register_subparsers(sub)
    # Register AI model/data forensics engine (aikit.py)
    _load_aikit().register_subparsers(sub)
    # Register read-only service discovery and cloud config auditor (reconkit.py)
    _load_reconkit().register_reconkit_subcommands(sub)
    # Register AES-256-GCM shared SSH/SFTP remote compute engine (remote_exec.py)
    _load_remote_exec().register_remote_subcommands(sub)

    p_ctfd = sub.add_parser("ctfd", help="CTFd challenge listing, attachment auto-pull, and switchable submit (CTF_TOKEN / CTF_COOKIE env)")
    ctfd_sub = p_ctfd.add_subparsers(dest="ctfd_cmd", required=True)
    pl = ctfd_sub.add_parser("list", help="list challenges sorted by fast points")
    pl.add_argument("--url", help="CTFd base URL (or CTF_URL env)")
    pp = ctfd_sub.add_parser("pull", help="download challenge metadata and attachments")
    pp.add_argument("--url", help="CTFd base URL (or CTF_URL env)")
    pp.add_argument("--out", required=True, help="work directory for downloaded challenges")
    pp.add_argument("--id", help="comma-separated challenge ids (default all)")
    pp.add_argument("--no-download", action="store_true", help="skip automatic attachment download")
    ps = ctfd_sub.add_parser("submit", help="submit flag to CTFd (switch OFF by default; requires --auto-submit or CTF_AUTO_SUBMIT=1)")
    ps.add_argument("--url", help="CTFd base URL (or CTF_URL env)")
    ps.add_argument("--challenge-id", required=True, help="CTFd challenge id")
    ps.add_argument("--flag", required=True, help="candidate flag string")
    ps.add_argument("--auto-submit", action="store_true", help="explicitly enable flag submission (default OFF)")
    ps.add_argument("--work", help="optional work dir containing case ledger to block previously rejected flags")
    p_ctfd.set_defaults(func=cmd_ctfd)

    p = sub.add_parser("protobuf", help="schema-less pure-stdlib Protobuf wire-format decoder")
    p.add_argument("target", help="path to binary file or hex string")
    p.add_argument("--hex", action="store_true", help="force interpreting target as hex bytes")
    p.add_argument("--max-depth", type=int, default=6)
    p.set_defaults(func=cmd_protobuf)

    p = sub.add_parser("flag", help="record exact flag candidate bytes: repr/length/sha256")
    p.add_argument("--text")
    p.add_argument("--hex")
    p.add_argument("--file")
    p.add_argument("--field", action="append", metavar="NAME=VALUE")
    p.add_argument("--join", default="", help="separator between fields (default empty)")
    p.add_argument("--out", help="write the exact candidate bytes to this file")
    p.set_defaults(func=cmd_flag)

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "textsteg":
        opts: list[str] = []
        pos: list[str] = []
        val_flags = {"--file", "--password", "--mode", "--alphabet"}
        bool_flags = {"-h", "--help"}
        idx_t = 1
        after_sep = False
        while idx_t < len(raw_argv):
            tok = raw_argv[idx_t]
            if after_sep:
                pos.append(tok)
                idx_t += 1
                continue
            if tok == "--":
                after_sep = True
                idx_t += 1
                continue
            if tok in val_flags and idx_t + 1 < len(raw_argv):
                opts.append(f"{tok}={raw_argv[idx_t + 1]}")
                idx_t += 2
                continue
            if any(tok.startswith(f"{vf}=") for vf in val_flags) or tok in bool_flags:
                opts.append(tok)
                idx_t += 1
                continue
            pos.append(tok)
            idx_t += 1
        norm_argv = ["textsteg", *opts, "--", *pos] if pos else ["textsteg", *opts]
    else:
        norm_argv = []
        i = 0
        while i < len(raw_argv):
            tok = raw_argv[i]
            if tok in ("--text", "--key", "--flag", "--password", "--body", "--quote", "--claim") and i + 1 < len(raw_argv):
                norm_argv.append(f"{tok}={raw_argv[i + 1]}")
                i += 2
                continue
            if (
                tok in ("codec", "session")
                and i == 0
                and i + 1 < len(raw_argv)
                and raw_argv[i + 1] not in ("-h", "--help", "--text", "--file", "--secret", "--salt", "--wordlist", "--")
                and not raw_argv[i + 1].startswith(("--text=", "--file=", "--secret=", "--salt=", "--wordlist="))
                and raw_argv[i + 1].startswith("-")
            ):
                norm_argv.extend([tok, "--", raw_argv[i + 1]])
                i += 2
                continue
            norm_argv.append(tok)
            i += 1

    args = ap.parse_args(norm_argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
