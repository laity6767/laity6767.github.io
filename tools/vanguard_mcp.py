#!/usr/bin/env python3
"""vanguard_mcp - pure-stdlib JSON-RPC 2.0 MCP stdio server for DSH 0.3.0-rc.4.

Exposes 29 eager CTF / MISC / AI / Web / Cloud / WSL / Remote-SSH / Offline-Intel tools wrapping ctfkit.py, lattice_math.py, and pwnprobe.py.
Zero heavy imports at startup (<40 ms). Strictly keeps stdout clean for JSON-RPC frames.
"""
from __future__ import annotations

import atexit
import json
import queue
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
CTFKIT = HERE / "ctfkit.py"
LATTICE = HERE / "lattice_math.py"
WORKER = HERE / "vanguard_worker.py"
PWNPROBE = HERE / "pwnprobe.py"
MAX_TEXT_OUT = 65536
DEFAULT_TIMEOUT = 150

TOOLS: list[dict] = [
    {
        "name": "triage_file",
        "description": "Identify a CTF attachment: magic, SHA-256, entropy, embedded signatures, trailing data, and automatically decoded embedded zlib/gzip/xz/bz2/zstd streams (offset, sizes, SHA-256, readable text excerpt, nested payloads).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "deep": {"type": "boolean"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "unpack_archive",
        "description": "Safely unpack archive recursively (ZIP/TAR/GZ/BZ2/XZ/native .7z via py7zr, optional password), fixing GBK names and ZIP pseudo-encryption, plus QR scan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "out": {"type": "string"},
                "max_depth": {"type": "integer"},
                "password": {"type": "string"},
            },
            "required": ["file", "out"],
        },
    },
    {
        "name": "misc_png_inspect",
        "description": "Inspect PNG chunks, PLTE duplicates, APNG, trailing bytes, IDAT, and auto-repair IHDR CRC32 or valid-CRC truncated height.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "fix_crc": {"type": "boolean"},
                "fix_height_from_idat": {"type": "boolean"},
                "out": {"type": "string"},
                "max_dim": {"type": "integer"},
                "dump_idat": {"type": "string"},
                "extract_apng": {"type": "string"},
                "out_dir": {"type": "string"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "misc_zip_attack",
        "description": "ZIP/RAR4 audit, pseudo-encryption repair (--fix-rar), nested ZIP unpack (--nested-out), hashcat-ready hash extraction (--hashcat), KPA/bkcrack, O(1) 1-6B CRC32 solver, crack.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "crc_brute": {"type": "boolean"},
                "max_len": {"type": "integer"},
                "charset": {"type": "string", "enum": ["printable", "alnum", "digits", "hex"]},
                "crack": {"type": "boolean"},
                "wordlist": {"type": "string"},
                "numeric": {"type": "integer"},
                "fix_rar": {"type": "boolean"},
                "hashcat": {"type": "boolean"},
                "out": {"type": "string"},
                "nested_out": {"type": "string"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "misc_image_deep",
        "description": "Deep image stego: bit-planes/XOR, 2D FFT, BWM, Arnold Cat Map, XY coords, dual-image XOR, Tupper, JPEG SOF height, GIF/QR.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "out_dir": {"type": "string"},
                "planes": {"type": "boolean"},
                "fft": {"type": "boolean"},
                "frames": {"type": "boolean"},
                "jpeg": {"type": "boolean"},
                "bwm": {"type": "boolean"},
                "orig": {"type": "string"},
                "wm_shape": {"type": "string"},
                "wm_len": {"type": "integer"},
                "qr_matrix": {"type": "string"},
                "rgb_pixels": {"type": "string"},
                "dims": {"type": "string"},
                "qr_dir": {"type": "string"},
                "arnold": {"type": "string"},
                "gilbert": {"type": "boolean"},
                "xy_coords": {"type": "string"},
                "xor_with": {"type": "string"},
                "tupper": {"type": "string"},
                "fix_jpg_height": {"type": "integer"},
                "out": {"type": "string"},
            },
        },
    },
    {
        "name": "misc_audio_analyze",
        "description": "Audio analysis: spectrogram PNG, DTMF Goertzel, Morse envelope, WAV LSB, stereo diff, reverse, MP3 header bits, wave binary, cepstrum.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "out_dir": {"type": "string"},
                "spectrogram": {"type": "boolean"},
                "dtmf": {"type": "boolean"},
                "morse": {"type": "boolean"},
                "lsb": {"type": "boolean"},
                "stereo_diff": {"type": "boolean"},
                "reverse": {"type": "boolean"},
                "mp3_bits": {"type": "boolean"},
                "wave_bin": {"type": "boolean"},
                "cepstrum": {"type": "boolean"},
                "enhance": {"type": "boolean"},
                "asr": {"type": "boolean"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "misc_pcap_analyze",
        "description": "PCAP analysis: overview, USB keyboard/mouse plot, ICMP/DNS exfil, VNC Auth DES $vnc$* & CutText (--vnc), SQLi blind reconstruction, TTL stego, TCP/UDP streams, TLS keylog, WebShell decrypt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "out_dir": {"type": "string"},
                "usb_kbd": {"type": "boolean"},
                "usb_mouse": {"type": "boolean"},
                "icmp": {"type": "boolean"},
                "dns": {"type": "boolean"},
                "http": {"type": "boolean"},
                "streams": {"type": "boolean"},
                "frames": {"type": "boolean"},
                "sqli_blind": {"type": "boolean"},
                "ttl": {"type": "boolean"},
                "webshell": {"type": "boolean"},
                "vnc": {"type": "boolean"},
                "fix_pcap": {"type": "string"},
                "key": {"type": "string"},
                "tls_keylog": {"type": "string"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "misc_text_decode",
        "description": "Text stego & esoteric decoder: zero-width, Base64/32 stego, custom Base64 alphabet, SNOW, TTL, Base16..100, XXencode, Unicode escapes, Cloud Shadow, Tap, QWERTY, Affine, ciphers, chain.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "file": {"type": "string"},
                "password": {"type": "string"},
                "alphabet": {"type": "string"},
                "mode": {"type": "string", "enum": ["auto", "zw", "b64steg", "b32steg", "snow", "ttl", "esoteric", "cipher", "chain"]},
            },
        },
    },
    {
        "name": "misc_forensics",
        "description": "Document & DFIR forensics: PDF hidden/embedded, Office/OLE VBA & vanish/white text, Docker whiteout, SQLite/SQLite-WAL, etcd BoltDB, Git dangling, EVTX, Registry, WebLog blind-SQLi, KeePass KDBX4 (incl. group notes), Python marshal/pyc, and 7z archive metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "kind": {"type": "string", "enum": ["auto", "pdf", "office", "docker", "sqlite", "sqlite_wal", "etcd", "git", "evtx", "reg", "weblog", "kdbx", "marshal", "7z", "sysmon_ir"]},
                "password": {"type": "string"},
                "out_dir": {"type": "string"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "kb_lookup",
        "description": "Query local offline intel (cve, poc, nuclei, kb route, kb search, kb rg).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "enum": ["cve", "poc", "nuclei", "route", "search", "rg"]},
                "query": {"type": "string"},
                "source": {"type": "string"},
                "domain": {"type": "string"},
                "show": {"type": "string"},
                "limit": {"type": "integer"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "waf_check",
        "description": "Fingerprint 13 WAF vendors with 200-OK FP guard and output 1-variable bypass matrix.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "integer"},
                "headers": {"type": "array", "items": {"type": "string"}},
                "body": {"type": "string"},
                "block_count": {"type": "integer"},
            },
        },
    },
    {
        "name": "bin_analyze",
        "description": "Analyze ELF/PE binary mitigations, GNU Build-ID, custom sections, Go pclntab, seccomp/libc key symbol offsets, PE .NET CLR/TLS callbacks/overlay/anti-debug hints, crypto constants (bininfo), or headless IDA F5 dump (decompile).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["bininfo", "decompile"]},
                "file": {"type": "string"},
                "out_dir": {"type": "string"},
                "max_funcs": {"type": "integer"},
            },
            "required": ["action", "file"],
        },
    },
    {
        "name": "lattice_solve",
        "description": "Run lattice_math.py (32 subcommands: lll, cvp, wiener, common-mod, hastad, fermat, crt, bsgs, knapsack, coppersmith, known-factor, lcg-crack, gf-solve, berlekamp-welch, ortho-hss, ecc-solve, hnp-solve, bm-lfsr, franklin-reiter, cpa-aes, mt19937, lwe-solve, pollard-p1, pollard-rho, rsa-dp-leak, small-order, rsa-pad-root, ckks-inspect, dlog-ph, stream-xor, batch-gcd, mod-sqrt).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "subcommand": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["subcommand"],
        },
    },
    {
        "name": "case_board",
        "description": "Concurrency-safe CTF blackboard: claim, finding (Guardian gate), rule-out, retest, observe, postmortem, handoff, brief, submit-check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["claim", "finding", "rule-out", "retest", "observe", "postmortem", "handoff", "brief", "submit-check", "list"]},
                "dir": {"type": "string"},
                "id": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["action"],
        },
    },
    {
        "name": "jwt_inspect",
        "description": "Decode JWT, flag alg:none/header risks, and test weak or custom HMAC secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string"},
                "secret": {"type": "string"},
                "wordlist": {"type": "string"},
            },
            "required": ["token"],
        },
    },
    {
        "name": "codec_xor_decode",
        "description": "Run ctfkit codec auto-decoder (incl. Base58 & recursive multi-layer chain unwrap) or single-byte/keyed XOR cracker.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["codec", "xor"]},
                "text": {"type": "string"},
                "file": {"type": "string"},
                "key": {"type": "string"},
                "key_hex": {"type": "string"},
                "brute": {"type": "boolean"},
                "max_depth": {"type": "integer"},
                "no_chain": {"type": "boolean"},
                "out": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "net_gui_probe",
        "description": "Run ctfkit netprobe, vnc, screen (ascii/diff/crop/qr-prep/ocr), or totp.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string", "enum": ["netprobe", "vnc", "screen", "totp"]},
                "args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["tool"],
        },
    },
    {
        "name": "doctor_arsenal",
        "description": "Inspect local CTF toolchain health (doctor), offline arsenal inventory (arsenal), or live host RAM/CPU governor telemetry (sysload).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "view": {"type": "string", "enum": ["arsenal", "doctor", "sysload"]},
            },
        },
    },
    {
        "name": "ai_model_forensics",
        "description": "Safe AI model/data/watermark forensics via aiforensics (inspect safetensors/npz/npy/pkl/pt/onnx/h5/gguf statically, diff models + LoRA SVD, audit dataset leakage/quantiles/overlap, analyze statistical text watermarks, or run linear-audit centered log-prob regression with Fisher active-sampling query suggestions).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["inspect", "diff", "data", "watermark", "linear-audit"]},
                "file": {"type": "string"},
                "suspect_file": {"type": "string"},
                "compare_file": {"type": "string"},
                "label_col": {"type": "string"},
                "test_file": {"type": "string"},
                "out_dir": {"type": "string"},
                "snapshot": {"type": "string"},
                "queries": {"type": "string"},
                "sigma": {"type": "number"},
                "min_prob": {"type": "number"},
                "suggest_k": {"type": "integer"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "web_session_audit",
        "description": "Decode/verify Flask itsdangerous/Django signed_cookies/custom b64(json).b64(sig) HMAC/PHP/Java/JWT sessions or run white-box SAST (18 sink classes) + dependency SCA scan (pom.xml/package.json/requirements.txt/composer.json/go.mod + offline cve.db hints + audit_worklist).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["session", "audit"]},
                "target": {"type": "string"},
                "secret": {"type": "string"},
                "salt": {"type": "string"},
                "kdf_salt": {"type": "string"},
                "kdf_hex": {"type": "string"},
                "wordlist": {"type": "string"},
                "max_files": {"type": "integer"},
                "no_cve": {"type": "boolean"},
            },
            "required": ["action", "target"],
        },
    },
    {
        "name": "web_quick_recon",
        "description": "Batched read-only HTTP service fingerprint, favicon_mmh3, passive 49K-rule finger_matches, js_sourcemaps, proxy/cache headers, infra_health_warnings, robots.txt/sitemap.xml & observed_dirs extraction, catch-all baseline filter, form/JS route inventory, and safe diagnostic path check with local caching.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "deep": {"type": "boolean"},
                "timeout": {"type": "number"},
                "out_dir": {"type": "string"},
                "no_cache": {"type": "boolean"},
                "wait_ready": {"type": "number"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "net_port_scan",
        "description": "Concurrent TCP connectivity check with optional non-destructive banner read across common service ports.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "ports": {"type": "string"},
                "timeout": {"type": "number"},
                "no_banner": {"type": "boolean"},
                "wait_ready": {"type": "number"},
            },
            "required": ["host"],
        },
    },
    {
        "name": "cloud_config_audit",
        "description": "Read-only cloud URL (S3/OSS/Azure SAS/OIDC) or local IaC/K8s/Docker/IAM configuration auditor.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "timeout": {"type": "number"},
                "max_files": {"type": "integer"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "wsl_safe_run",
        "description": "Zero-quote LF-normalized WSL bash runner with probe, /dev/null stdin, timeout, Windows->WSL /tmp staging, pull-back, and env injection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cmd": {"type": "string"},
                "script": {"type": "string"},
                "probe": {"type": "boolean"},
                "stage": {"type": "string"},
                "workdir": {"type": "string"},
                "pull_src": {"type": "string"},
                "pull_dst": {"type": "string"},
                "env": {"type": "array", "items": {"type": "string"}},
                "timeout": {"type": "number"},
                "distro": {"type": "string"},
            },
        },
    },
    {
        "name": "remote_server_ops",
        "description": "AES-256-GCM shared SSH/SFTP & streaming WinRM remote Linux/Windows compute node engine (list, probe incl. Windows drives/python_packages/tool_paths, exec with zipped stage/pull-back & python=true for quote-free Python scripts, upload, download, bg_start/bg_status/bg_list/bg_kill detached async jobs, bench). Ideal for offloading heavy angr/z3/gmpy2/torch, dnSpy.Console, jadx, yafu, tshark, and PE workloads. Respects remoteExecEnabled gate and scrubs secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "probe", "exec", "upload", "download", "bg_start", "bg_status", "bg_list", "bg_kill", "bench"]},
                "node": {"type": "string"},
                "os_type": {"type": "string", "enum": ["linux", "windows", "auto"]},
                "cmd": {"type": "string"},
                "script": {"type": "string"},
                "python": {"type": "boolean"},
                "stage": {"type": "string"},
                "workdir": {"type": "string"},
                "src": {"type": "string"},
                "dst": {"type": "string"},
                "pull_src": {"type": "string"},
                "pull_dst": {"type": "string"},
                "job_id": {"type": "string"},
                "tail_bytes": {"type": "integer"},
                "size_kb": {"type": "integer"},
                "env": {"type": "array", "items": {"type": "string"}},
                "timeout": {"type": "number"},
                "ssh_config": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "web_fingerprint",
        "description": "Passive 49K-rule component & favicon MMH3 fingerprinting (online URL or offline title/headers/body/favicon_hash), with optional read-only FingerDir.yaml check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "title": {"type": "string"},
                "headers": {"type": "array", "items": {"type": "string"}},
                "body": {"type": "string"},
                "favicon_hash": {"type": "string"},
                "deep_dirs": {"type": "boolean"},
                "timeout": {"type": "number"},
                "wait_ready": {"type": "number"},
                "no_finger_db": {"type": "boolean"},
            },
        },
    },
    {
        "name": "web_js_recon",
        "description": "Static JS/SPA chunk discovery, route extraction, sourcemap/config-key inventory, and split-array/base64 string decoder (online URL or offline file/dir).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "max_js": {"type": "integer"},
                "timeout": {"type": "number"},
                "out_dir": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "protobuf_decode",
        "description": "Schema-less pure-stdlib Protobuf wire-format decoder (accepts binary file path or hex string, decodes nested messages, builds schema guess, extracts flags).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "hex": {"type": "boolean"},
                "max_depth": {"type": "integer"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "pwnprobe",
        "description": "Unified remote observation and batch probe framework. Actions: doctor, probe, batch, summary, show, hypothesis_add, hypothesis_list, decision. Handles TLS/plain transport, bounded concurrency, resume, fact-only JSONL logs, artifact hashes, and environment-error circuit breaking. Contains no vulnerability- or challenge-specific logic.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "doctor",
                        "probe",
                        "batch",
                        "summary",
                        "show",
                        "hypothesis_add",
                        "hypothesis_list",
                        "decision",
                    ],
                },
                "host": {"type": "string"},
                "port": {"type": "integer"},
                "sni": {"type": "string"},
                "no_tls": {"type": "boolean"},
                "insecure_tls": {"type": "boolean"},
                "timeout": {"type": "number"},
                "payload_hex": {"type": "string"},
                "payload_file": {"type": "string"},
                "marker_hex": {"type": "string"},
                "plan": {"type": "string"},
                "run_id": {"type": "string"},
                "hypothesis_id": {"type": "string"},
                "variant": {"type": "string"},
                "concurrency": {"type": "integer"},
                "delay_ms": {"type": "integer"},
                "max_duration_s": {"type": "number"},
                "resume": {"type": "boolean"},
                "continue_on_env_error": {"type": "boolean"},
                "summary_out": {"type": "string"},
                "initial_wait_ms": {"type": "integer"},
                "initial_idle_ms": {"type": "integer"},
                "max_wait_ms": {"type": "integer"},
                "baseline_run_id": {"type": "string"},
                "out": {"type": "string"},
                "probe_id": {"type": "integer"},
                "tag": {"type": "string"},
                "limit": {"type": "integer"},
                "id": {"type": "string"},
                "claim": {"type": "string"},
                "status": {"type": "string", "enum": ["active", "paused", "refuted"]},
                "evidence_strength": {"type": "string", "enum": ["observed", "inferred"]},
                "pause_reason": {"type": "string"},
                "resume_trigger": {"type": "string"},
                "budget_type": {"type": "string"},
                "budget_remaining": {"type": "integer"},
                "derived_from": {"type": "string"},
                "decision_action": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["action"],
        },
    },
]


class _WarmWorker:
    """Lazy-started persistent Python worker keeping modules & WinRM sessions hot across MCP calls."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._q: queue.Queue = queue.Queue()
        self._reader: threading.Thread | None = None
        self._seq = 0

    def _start_locked(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-X", "utf8", str(WORKER)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
        q: queue.Queue = queue.Queue()

        def _read_loop() -> None:
            assert proc.stdout is not None
            try:
                for raw_ln in proc.stdout:
                    q.put(raw_ln)
            finally:
                q.put(None)

        t = threading.Thread(target=_read_loop, daemon=True)
        t.start()
        self._proc = proc
        self._q = q
        self._reader = t

    def close(self) -> None:
        with self._lock:
            self._kill_locked()

    def _kill_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=1.5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def call(self, tag: str, cmd_args: list[str], timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str]:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                self._start_locked()
            proc = self._proc
            assert proc is not None and proc.stdin is not None
            self._seq += 1
            rid = self._seq
            # Drain any stale queue items
            while not self._q.empty():
                try:
                    self._q.get_nowait()
                except queue.Empty:
                    break
            req = (json.dumps({"id": rid, "script": tag, "args": cmd_args}, ensure_ascii=False) + "\n").encode("utf-8")
            try:
                proc.stdin.write(req)
                proc.stdin.flush()
                raw = self._q.get(timeout=timeout)
            except queue.Empty:
                self._kill_locked()
                raise subprocess.TimeoutExpired(cmd=f"{tag} {' '.join(cmd_args[:2])}", timeout=timeout)
            except Exception:
                self._kill_locked()
                raise
            if raw is None:
                self._kill_locked()
                raise RuntimeError("warm worker exited unexpectedly")
            resp = json.loads(raw.decode("utf-8", errors="replace"))
            out = str(resp.get("out") or "")
            if len(out) > MAX_TEXT_OUT:
                out = out[:MAX_TEXT_OUT] + "\n...[truncated]"
            rc_val = int(resp.get("rc", 1))
            if resp.get("recycle_hint"):
                self._kill_locked()
            return rc_val, out


_WARM = _WarmWorker()
atexit.register(_WARM.close)


def _run_py(script: Path, cmd_args: list[str], timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str]:
    r = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(script), *cmd_args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    out = r.stdout if r.stdout.strip() else r.stderr
    if len(out) > MAX_TEXT_OUT:
        out = out[:MAX_TEXT_OUT] + "\n...[truncated]"
    return r.returncode, out


def _run_warm(script: Path, cmd_args: list[str], timeout: int = DEFAULT_TIMEOUT) -> tuple[int, str]:
    if not WORKER.is_file():
        return _run_py(script, cmd_args, timeout=timeout)
    tag = "lattice" if script == LATTICE else "ctfkit"
    try:
        return _WARM.call(tag, cmd_args, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise
    except Exception:
        return _run_py(script, cmd_args, timeout=timeout)


def _add_opt(argv: list[str], flag: str, val) -> None:
    if val is not None and val != "":
        argv.extend([flag, str(val)])


def _dispatch_tool(name: str, a: dict) -> tuple[bool, str]:
    try:
        if name == "triage_file":
            cmd = ["triage", str(a["file"])]
            if a.get("deep"):
                cmd.append("--deep")
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "unpack_archive":
            cmd = ["unpack", str(a["file"]), "--out", str(a["out"])]
            _add_opt(cmd, "--max-depth", a.get("max_depth"))
            _add_opt(cmd, "--password", a.get("password"))
            rc, out = _run_py(CTFKIT, cmd)
        elif name == "misc_png_inspect":
            cmd = ["png", str(a["file"])]
            if a.get("fix_crc"):
                cmd.append("--fix-crc")
            if a.get("fix_height_from_idat"):
                cmd.append("--fix-height-from-idat")
            for k, fl in (("out", "--out"), ("out_dir", "--out-dir"), ("max_dim", "--max-dim"), ("dump_idat", "--dump-idat"), ("extract_apng", "--extract-apng")):
                _add_opt(cmd, fl, a.get(k))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "misc_zip_attack":
            cmd = ["zipkit", str(a["file"])]
            for k, fl in (("crc_brute", "--crc-brute"), ("crack", "--crack"), ("fix_rar", "--fix-rar"), ("hashcat", "--hashcat")):
                if a.get(k):
                    cmd.append(fl)
            for k, fl in (("max_len", "--max-len"), ("charset", "--charset"), ("wordlist", "--wordlist"), ("numeric", "--numeric"), ("out", "--out"), ("nested_out", "--nested-out")):
                _add_opt(cmd, fl, a.get(k))
            rc, out = _run_py(CTFKIT, cmd)
        elif name == "misc_image_deep":
            cmd = ["imgdeep"]
            if a.get("file"):
                cmd.append(str(a["file"]))
            for k, fl in (("planes", "--planes"), ("fft", "--fft"), ("frames", "--frames"), ("jpeg", "--jpeg"), ("bwm", "--bwm"), ("gilbert", "--gilbert")):
                if a.get(k):
                    cmd.append(fl)
            for k, fl in (
                ("out_dir", "--out-dir"), ("orig", "--orig"), ("wm_shape", "--wm-shape"), ("wm_len", "--wm-len"),
                ("qr_matrix", "--qr-matrix"), ("rgb_pixels", "--rgb-pixels"), ("dims", "--dims"), ("qr_dir", "--qr-dir"),
                ("arnold", "--arnold"), ("xy_coords", "--xy-coords"), ("xor_with", "--xor-with"),
                ("tupper", "--tupper"), ("fix_jpg_height", "--fix-jpg-height"), ("out", "--out"),
            ):
                _add_opt(cmd, fl, a.get(k))
            rc, out = _run_py(CTFKIT, cmd)
        elif name == "misc_audio_analyze":
            cmd = ["audio", str(a["file"])]
            _add_opt(cmd, "--out-dir", a.get("out_dir"))
            for k, fl in (
                ("spectrogram", "--spectrogram"), ("dtmf", "--dtmf"), ("morse", "--morse"),
                ("lsb", "--lsb"), ("stereo_diff", "--stereo-diff"), ("reverse", "--reverse"),
                ("mp3_bits", "--mp3-bits"), ("wave_bin", "--wave-bin"), ("cepstrum", "--cepstrum"),
                ("enhance", "--enhance"), ("asr", "--asr"),
            ):
                if a.get(k):
                    cmd.append(fl)
            rc, out = _run_py(CTFKIT, cmd)
        elif name == "misc_pcap_analyze":
            cmd = ["pcap", str(a["file"])]
            for k, fl in (
                ("usb_kbd", "--usb-kbd"), ("usb_mouse", "--usb-mouse"), ("icmp", "--icmp"), ("dns", "--dns"),
                ("http", "--http"), ("streams", "--streams"), ("frames", "--frames"), ("sqli_blind", "--sqli-blind"), ("ttl", "--ttl"),
                ("webshell", "--webshell"), ("vnc", "--vnc"),
            ):
                if a.get(k):
                    cmd.append(fl)
            for k, fl in (("out_dir", "--out-dir"), ("fix_pcap", "--fix-pcap"), ("key", "--key"), ("tls_keylog", "--tls-keylog")):
                _add_opt(cmd, fl, a.get(k))
            rc, out = _run_py(CTFKIT, cmd)
        elif name == "misc_text_decode":
            cmd = ["textsteg"]
            if a.get("text"):
                cmd.append(str(a["text"]))
            for k, fl in (("file", "--file"), ("password", "--password"), ("alphabet", "--alphabet"), ("mode", "--mode")):
                _add_opt(cmd, fl, a.get(k))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "misc_forensics":
            cmd = ["forensics", str(a["file"])]
            _add_opt(cmd, "--kind", a.get("kind"))
            _add_opt(cmd, "--password", a.get("password"))
            _add_opt(cmd, "--out-dir", a.get("out_dir"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "kb_lookup":
            tgt = a["target"]
            if tgt in ("cve", "poc", "nuclei"):
                cmd = [tgt]
                if a.get("show"):
                    cmd.extend(["--show", str(a["show"])])
                elif a.get("query"):
                    cmd.append(str(a["query"]))
                _add_opt(cmd, "--limit", a.get("limit"))
            else:
                cmd = ["kb", tgt]
                if a.get("query"):
                    cmd.append(str(a["query"]))
                if tgt == "search":
                    _add_opt(cmd, "--source", a.get("source"))
                    _add_opt(cmd, "--domain", a.get("domain"))
                    _add_opt(cmd, "--limit", a.get("limit"))
                elif tgt == "rg":
                    _add_opt(cmd, "--corpus", a.get("source"))
                    _add_opt(cmd, "--limit", a.get("limit"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "waf_check":
            cmd = ["wafcheck"]
            _add_opt(cmd, "--status", a.get("status"))
            _add_opt(cmd, "--body", a.get("body"))
            _add_opt(cmd, "--block-count", a.get("block_count"))
            for h in a.get("headers") or []:
                cmd.extend(["--header", str(h)])
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "bin_analyze":
            act = a["action"]
            cmd = [act, str(a["file"])]
            if act == "decompile":
                _add_opt(cmd, "--out-dir", a.get("out_dir"))
                _add_opt(cmd, "--max", a.get("max_funcs"))
                rc, out = _run_py(CTFKIT, cmd, timeout=180)
            else:
                rc, out = _run_warm(CTFKIT, cmd, timeout=DEFAULT_TIMEOUT)
        elif name == "lattice_solve":
            cmd = [str(a["subcommand"]), *(str(x) for x in (a.get("args") or []))]
            rc, out = _run_warm(LATTICE, cmd)
        elif name == "case_board":
            cmd = ["case", str(a["action"])]
            _add_opt(cmd, "--dir", a.get("dir"))
            _add_opt(cmd, "--id", a.get("id"))
            cmd.extend(str(x) for x in (a.get("args") or []))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "jwt_inspect":
            cmd = ["jwt", str(a["token"])]
            _add_opt(cmd, "--secret", a.get("secret"))
            _add_opt(cmd, "--wordlist", a.get("wordlist"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "codec_xor_decode":
            act = str(a["action"])
            cmd = [act]
            _add_opt(cmd, "--text", a.get("text"))
            _add_opt(cmd, "--file", a.get("file"))
            if act == "codec":
                _add_opt(cmd, "--max-depth", a.get("max_depth"))
                if a.get("no_chain"):
                    cmd.append("--no-chain")
            elif act == "xor":
                _add_opt(cmd, "--key", a.get("key"))
                _add_opt(cmd, "--key-hex", a.get("key_hex"))
                if a.get("brute"):
                    cmd.append("--brute")
                _add_opt(cmd, "--out", a.get("out"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "net_gui_probe":
            tool_nm = str(a["tool"])
            if tool_nm not in ("netprobe", "vnc", "screen", "totp"):
                return True, f"invalid net_gui_probe tool: {tool_nm}"
            cmd = [tool_nm, *(str(x) for x in (a.get("args") or []))]
            rc, out = _run_py(CTFKIT, cmd)
        elif name == "doctor_arsenal":
            view = str(a.get("view") or "arsenal")
            if view not in ("arsenal", "doctor", "sysload"):
                return True, f"invalid doctor_arsenal view: {view}"
            rc, out = _run_warm(CTFKIT, [view])
        elif name == "ai_model_forensics":
            act = str(a["action"])
            if act not in ("inspect", "diff", "data", "watermark", "linear-audit"):
                return True, f"invalid ai_model_forensics action: {act}"
            if act == "linear-audit":
                if not a.get("snapshot") or not a.get("queries"):
                    return True, "linear-audit requires snapshot and queries"
                cmd = ["aiforensics", "linear-audit", "--snapshot", str(a["snapshot"]), "--queries", str(a["queries"])]
                _add_opt(cmd, "--sigma", a.get("sigma"))
                _add_opt(cmd, "--min-prob", a.get("min_prob"))
                _add_opt(cmd, "--suggest-k", a.get("suggest_k"))
            else:
                if not a.get("file"):
                    return True, f"{act} requires file"
                cmd = ["aiforensics", act, str(a["file"])]
                if act == "inspect":
                    _add_opt(cmd, "--out-dir", a.get("out_dir"))
                elif act == "diff":
                    if not a.get("suspect_file"):
                        return True, "diff requires suspect_file"
                    cmd.append(str(a["suspect_file"]))
                elif act == "data":
                    _add_opt(cmd, "--label-col", a.get("label_col"))
                    _add_opt(cmd, "--test-file", a.get("test_file"))
                elif act == "watermark":
                    _add_opt(cmd, "--compare", a.get("compare_file"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "web_session_audit":
            act = str(a["action"])
            if act not in ("session", "audit"):
                return True, f"invalid web_session_audit action: {act}"
            cmd = [act, str(a["target"])]
            if act == "session":
                _add_opt(cmd, "--secret", a.get("secret"))
                _add_opt(cmd, "--salt", a.get("salt"))
                _add_opt(cmd, "--kdf-salt", a.get("kdf_salt"))
                _add_opt(cmd, "--kdf-hex", a.get("kdf_hex"))
                _add_opt(cmd, "--wordlist", a.get("wordlist"))
            elif act == "audit":
                _add_opt(cmd, "--max-files", a.get("max_files"))
                if a.get("no_cve"):
                    cmd.append("--no-cve")
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "web_quick_recon":
            cmd = ["webrecon", str(a["url"])]
            if a.get("deep"):
                cmd.append("--deep")
            if a.get("no_cache"):
                cmd.append("--no-cache")
            _add_opt(cmd, "--timeout", a.get("timeout"))
            _add_opt(cmd, "--out-dir", a.get("out_dir"))
            _add_opt(cmd, "--wait-ready", a.get("wait_ready"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "net_port_scan":
            cmd = ["portscan", str(a["host"])]
            _add_opt(cmd, "--ports", a.get("ports"))
            _add_opt(cmd, "--timeout", a.get("timeout"))
            _add_opt(cmd, "--wait-ready", a.get("wait_ready"))
            if a.get("no_banner"):
                cmd.append("--no-banner")
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "cloud_config_audit":
            cmd = ["cloudcheck", str(a["target"])]
            _add_opt(cmd, "--timeout", a.get("timeout"))
            _add_opt(cmd, "--max-files", a.get("max_files"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "wsl_safe_run":
            cmd = ["wslrun"]
            if a.get("probe"):
                cmd.append("--probe")
            _add_opt(cmd, "--cmd", a.get("cmd"))
            _add_opt(cmd, "--script", a.get("script"))
            _add_opt(cmd, "--stage", a.get("stage"))
            _add_opt(cmd, "--workdir", a.get("workdir"))
            _add_opt(cmd, "--pull-src", a.get("pull_src"))
            _add_opt(cmd, "--pull-dst", a.get("pull_dst"))
            for ev in a.get("env") or []:
                cmd.extend(["--env", str(ev)])
            _add_opt(cmd, "--timeout", a.get("timeout"))
            _add_opt(cmd, "--distro", a.get("distro"))
            t_wait = int(float(a.get("timeout") or 60)) + 20
            rc, out = _run_py(CTFKIT, cmd, timeout=t_wait)
        elif name == "remote_server_ops":
            act = str(a.get("action") or "list")
            cmd = ["remote", act]
            _add_opt(cmd, "--ssh-config", a.get("ssh_config"))
            if act != "list":
                _add_opt(cmd, "--node", a.get("node"))
                _add_opt(cmd, "--os-type", a.get("os_type"))
                _add_opt(cmd, "--timeout", a.get("timeout"))
            if act in ("exec", "bg_start", "bg-start"):
                _add_opt(cmd, "--cmd", a.get("cmd"))
                _add_opt(cmd, "--script", a.get("script"))
                if a.get("python"):
                    cmd.append("--python")
                _add_opt(cmd, "--stage", a.get("stage"))
                _add_opt(cmd, "--workdir", a.get("workdir"))
                if act == "exec":
                    _add_opt(cmd, "--pull-src", a.get("pull_src"))
                    _add_opt(cmd, "--pull-dst", a.get("pull_dst"))
                for ev in a.get("env") or []:
                    cmd.extend(["--env", str(ev)])
            elif act in ("bg_status", "bg-status", "bg_kill", "bg-kill"):
                _add_opt(cmd, "--job-id", a.get("job_id"))
                if act in ("bg_status", "bg-status"):
                    _add_opt(cmd, "--tail-bytes", a.get("tail_bytes"))
            elif act == "bench":
                _add_opt(cmd, "--size-kb", a.get("size_kb"))
            elif act in ("upload", "download"):
                _add_opt(cmd, "--src", a.get("src"))
                _add_opt(cmd, "--dst", a.get("dst"))
            t_wait = int(float(a.get("timeout") or 60)) + 25
            rc, out = _run_warm(CTFKIT, cmd, timeout=t_wait)
        elif name == "web_fingerprint":
            cmd = ["finger"]
            if a.get("url"):
                cmd.append(str(a["url"]))
            _add_opt(cmd, "--title", a.get("title"))
            _add_opt(cmd, "--body", a.get("body"))
            _add_opt(cmd, "--favicon-hash", a.get("favicon_hash"))
            _add_opt(cmd, "--timeout", a.get("timeout"))
            _add_opt(cmd, "--wait-ready", a.get("wait_ready"))
            for h in a.get("headers") or []:
                cmd.extend(["--header", str(h)])
            if a.get("deep_dirs"):
                cmd.append("--deep-dirs")
            if a.get("no_finger_db"):
                cmd.append("--no-finger-db")
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "web_js_recon":
            cmd = ["jsrecon", str(a["target"])]
            _add_opt(cmd, "--max-js", a.get("max_js"))
            _add_opt(cmd, "--timeout", a.get("timeout"))
            _add_opt(cmd, "--out-dir", a.get("out_dir"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "protobuf_decode":
            cmd = ["protobuf", str(a["target"])]
            if a.get("hex"):
                cmd.append("--hex")
            _add_opt(cmd, "--max-depth", a.get("max_depth"))
            rc, out = _run_warm(CTFKIT, cmd)
        elif name == "pwnprobe":
            act = str(a.get("action") or "")

            def _pwn_target_args(c: list[str]) -> None:
                _add_opt(c, "--sni", a.get("sni"))
                if a.get("no_tls"):
                    c.append("--no-tls")
                if a.get("insecure_tls"):
                    c.append("--insecure-tls")
                for k, fl in (
                    ("timeout", "--timeout"),
                    ("initial_wait_ms", "--initial-wait-ms"),
                    ("initial_idle_ms", "--initial-idle-ms"),
                    ("max_wait_ms", "--max-wait-ms"),
                ):
                    _add_opt(c, fl, a.get(k))

            t_wait = DEFAULT_TIMEOUT
            if act == "doctor":
                cmd = ["doctor"]
            elif act == "probe":
                if not a.get("host") or a.get("port") is None:
                    return True, "pwnprobe probe requires host and port"
                cmd = ["probe", "--host", str(a["host"]), "--port", str(a["port"])]
                _pwn_target_args(cmd)
                for k, fl in (
                    ("payload_hex", "--payload-hex"),
                    ("payload_file", "--payload-file"),
                    ("marker_hex", "--marker-hex"),
                    ("hypothesis_id", "--hypothesis-id"),
                    ("variant", "--variant"),
                    ("run_id", "--run-id"),
                ):
                    _add_opt(cmd, fl, a.get(k))
            elif act == "batch":
                if not a.get("host") or a.get("port") is None or not a.get("plan"):
                    return True, "pwnprobe batch requires host, port, and plan"
                cmd = [
                    "batch",
                    "--host",
                    str(a["host"]),
                    "--port",
                    str(a["port"]),
                    "--plan",
                    str(a["plan"]),
                ]
                _pwn_target_args(cmd)
                for k, fl in (
                    ("run_id", "--run-id"),
                    ("hypothesis_id", "--hypothesis-id"),
                    ("concurrency", "--concurrency"),
                    ("delay_ms", "--delay-ms"),
                    ("max_duration_s", "--max-duration-s"),
                    ("summary_out", "--summary-out"),
                ):
                    _add_opt(cmd, fl, a.get(k))
                for k, fl in (
                    ("resume", "--resume"),
                    ("continue_on_env_error", "--continue-on-env-error"),
                ):
                    if a.get(k):
                        cmd.append(fl)
                duration = float(a.get("max_duration_s") or 140)
                t_wait = int(max(60, min(170, duration + 20)))
            elif act == "summary":
                if not a.get("run_id"):
                    return True, "pwnprobe summary requires run_id"
                cmd = ["summary", "--run-id", str(a["run_id"])]
                _add_opt(cmd, "--baseline-run-id", a.get("baseline_run_id"))
                _add_opt(cmd, "--out", a.get("out"))
            elif act == "show":
                if not a.get("run_id"):
                    return True, "pwnprobe show requires run_id"
                cmd = ["show", "--run-id", str(a["run_id"])]
                for k, fl in (
                    ("probe_id", "--probe-id"),
                    ("tag", "--tag"),
                    ("variant", "--variant"),
                    ("limit", "--limit"),
                ):
                    _add_opt(cmd, fl, a.get(k))
            elif act == "hypothesis_add":
                if not a.get("id") or not a.get("claim"):
                    return True, "pwnprobe hypothesis_add requires id and claim"
                cmd = ["hypothesis", "add", "--id", str(a["id"]), "--claim", str(a["claim"])]
                for k, fl in (
                    ("status", "--status"),
                    ("evidence_strength", "--evidence-strength"),
                    ("pause_reason", "--pause-reason"),
                    ("resume_trigger", "--resume-trigger"),
                    ("budget_type", "--budget-type"),
                    ("budget_remaining", "--budget-remaining"),
                    ("derived_from", "--derived-from"),
                ):
                    _add_opt(cmd, fl, a.get(k))
            elif act == "hypothesis_list":
                cmd = ["hypothesis", "list"]
            elif act == "decision":
                if not a.get("hypothesis_id") or not a.get("decision_action") or not a.get("reason"):
                    return True, "pwnprobe decision requires hypothesis_id, decision_action, and reason"
                cmd = [
                    "decision",
                    "--hypothesis-id",
                    str(a["hypothesis_id"]),
                    "--action",
                    str(a["decision_action"]),
                    "--reason",
                    str(a["reason"]),
                ]
                _add_opt(cmd, "--derived-from", a.get("derived_from"))
            else:
                return True, f"unknown pwnprobe action: {act}"
            rc, out = _run_py(PWNPROBE, cmd, timeout=t_wait)
        else:
            return True, f"unknown tool: {name}"
        return rc != 0 and name != "case_board", out
    except subprocess.TimeoutExpired:
        return True, f"tool timed out: {name}"
    except Exception as exc:
        return True, f"tool error ({name}): {exc}"


def _read_message() -> tuple[dict | None, str]:
    """Read one MCP JSON-RPC message (supports newline-delimited JSON or Content-Length)."""
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            return None, "line"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = sys.stdin.buffer.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = sys.stdin.buffer.read(length)
            return json.loads(body.decode("utf-8")), "cl"
        return json.loads(stripped.decode("utf-8")), "line"


def _write_message(obj: dict, framing: str) -> None:
    payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if framing == "cl":
        sys.stdout.buffer.write(f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload)
    else:
        sys.stdout.buffer.write(payload + b"\n")
    sys.stdout.buffer.flush()


def main() -> int:
    while True:
        try:
            msg, framing = _read_message()
        except Exception as exc:
            sys.stderr.write(f"vanguard_mcp parse error: {exc}\n")
            sys.stderr.flush()
            continue
        if msg is None:
            break
        method = msg.get("method", "")
        mid = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            pv = str(params.get("protocolVersion") or "2024-11-05")
            _write_message({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": pv,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "vanguard-ctf", "version": "2026.27.1"},
                },
            }, framing)
        elif method.startswith("notifications/"):
            continue
        elif method == "ping":
            _write_message({"jsonrpc": "2.0", "id": mid, "result": {}}, framing)
        elif method == "tools/list":
            _write_message({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}, framing)
        elif method == "tools/call":
            tname = str(params.get("name") or "")
            targs = params.get("arguments") or {}
            is_err, txt = _dispatch_tool(tname, targs)
            _write_message({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "content": [{"type": "text", "text": txt}],
                    "isError": is_err,
                },
            }, framing)
        elif method == "resources/list":
            _write_message({"jsonrpc": "2.0", "id": mid, "result": {"resources": []}}, framing)
        elif method == "prompts/list":
            _write_message({"jsonrpc": "2.0", "id": mid, "result": {"prompts": []}}, framing)
        elif mid is not None:
            _write_message({
                "jsonrpc": "2.0",
                "id": mid,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }, framing)
    _WARM.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
