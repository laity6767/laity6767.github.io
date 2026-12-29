#!/usr/bin/env python3
"""remote_exec - AES-256-GCM shared SSH/SFTP remote compute node engine for VANGUARD.

Zero heavy top-level imports: `paramiko` and `cryptography` are imported lazily
so `ctfkit.py` startup remains fast.

Compatible bit-for-bit with Node.js `ctf-mode-plugin/lib/vault.js`:
  - Key file:   <DSH_HOME>/.vanguard-ctf-vault.key (64 hex chars -> 32 bytes)
  - Nodes file: <DSH_HOME>/vanguard-ctf-nodes.enc.json (format: vanguard-aes-256-gcm-v1)
  - Config file:<DSH_HOME>/vanguard-ctf-compute.json
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import posixpath
import re
import shlex
import stat
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path

VAULT_KEY_FILE = ".vanguard-ctf-vault.key"
NODES_FILE = "vanguard-ctf-nodes.enc.json"
COMPUTE_CFG_FILE = "vanguard-ctf-compute.json"
ENC_FORMAT = "vanguard-aes-256-gcm-v1"
DEFAULT_MAX_BYTES = 200 * 1024 * 1024
DEFAULT_MAX_OUT = 32768
_SKIP_NAMES = {".git", "__pycache__", "node_modules"}
_SKIP_GIT_HOSTS = {"github.com", "gitlab.com", "gitee.com", "bitbucket.org", "ssh.github.com"}
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DEFAULT_COMPUTE_CFG = {
    "wslEnabled": True,
    "wslDistro": "Kali-Linux",
    "wslWorkRoot": "/tmp/ctf-work",
    "remoteExecEnabled": True,
    "discoverSshConfig": False,
    "defaultRemoteNodeId": "",
}
_PROBE_TOOLS = [
    "python3", "gcc", "g++", "gdb", "r2", "checksec", "one_gadget", "patchelf",
    "docker", "nmap", "sqlmap", "ffuf", "nuclei", "tshark", "binwalk", "john",
    "hashcat", "tmux", "screen", "curl", "nc", "socat", "rsync",
]
_WIN_PROBE_TOOLS = [
    "python", "py", "powershell", "gcc", "7z", "tshark", "curl", "ssh", "docker",
    "git", "node", "java", "adb", "frida", "hashcat", "nmap", "sqlmap", "binwalk",
    "idat", "jadx", "dnSpy", "dnSpy.Console", "x64dbg", "ffuf", "yafu", "wsl",
]
_WIN_PROBE_PY_PKGS = [
    "numpy", "scipy", "sympy", "z3", "gmpy2", "Crypto", "cryptography", "pwn",
    "angr", "capstone", "keystone", "unicorn", "scapy", "PIL", "cv2", "torch",
    "sklearn", "pykeepass", "py7zr", "xdis", "pefile", "elftools", "lief",
    "onnxruntime", "safetensors", "transformers",
]
_VALID_OS_TYPES = {"linux", "windows", "auto"}


def _normalize_os_type(raw: str | None) -> str:
    s = str(raw or "linux").strip().lower()
    if s in ("win", "win32", "windows"):
        return "windows"
    if s == "auto":
        return "auto"
    return "linux"


def _default_workdir_for_os(os_type: str) -> str:
    return "C:/ctf-work" if _normalize_os_type(os_type) == "windows" else "/tmp/ctf-work"


def _normalize_remote_path(raw: str, os_type: str = "linux") -> str:
    s = str(raw or "").strip().replace("\\", "/")
    if not s:
        return _default_workdir_for_os(os_type)
    if _normalize_os_type(os_type) == "windows":
        # Preserve Windows drive letter syntax: C:/ctf-work/...
        m = re.match(r"^/?([A-Za-z]:)(/.*)?$", s)
        if m:
            drv = m.group(1).upper()
            rest = posixpath.normpath(m.group(2) or "/")
            if not rest.startswith("/"):
                rest = "/" + rest
            return f"{drv}{rest}" if rest != "/" else f"{drv}/"
    return posixpath.normpath(s)


def _join_remote_path(base: str, leaf: str, os_type: str = "linux") -> str:
    b = _normalize_remote_path(base, os_type).rstrip("/")
    l = str(leaf or "").strip().replace("\\", "/").lstrip("/")
    if not l:
        return b or _default_workdir_for_os(os_type)
    return _normalize_remote_path(f"{b}/{l}", os_type)


def _ps_quote(val: str) -> str:
    return "'" + str(val).replace("'", "''") + "'"


def _format_ps_env(env_vars: list[str] | None) -> str:
    if not env_vars:
        return ""
    lines: list[str] = []
    for item in env_vars:
        s = str(item)
        if "=" not in s:
            raise ValueError(f"invalid --env entry (expected KEY=VAL): {s!r}")
        k, v = s.split("=", 1)
        if not _ENV_KEY_RE.match(k):
            raise ValueError(f"invalid env key: {k!r}")
        lines.append(f"$env:{k} = {_ps_quote(v)}")
    return "\n".join(lines) + "\n"


def _build_windows_ps_script(body_text: str, workdir: str, env_vars: list[str] | None = None) -> str:
    wd_win = _normalize_remote_path(workdir, "windows").replace("/", "\\")
    env_block = _format_ps_env(env_vars)
    norm_body = body_text.replace("\r\n", "\n").replace("\r", "\n")
    return (
        "$ErrorActionPreference = 'Continue'\n"
        "$ProgressPreference = 'SilentlyContinue'\n"
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "if (-not $env:OMP_NUM_THREADS) { $env:OMP_NUM_THREADS = '20' }\n"
        "if (-not $env:MKL_NUM_THREADS) { $env:MKL_NUM_THREADS = '20' }\n"
        "if (-not $env:OPENBLAS_NUM_THREADS) { $env:OPENBLAS_NUM_THREADS = '20' }\n"
        "if (-not $env:NUMEXPR_NUM_THREADS) { $env:NUMEXPR_NUM_THREADS = '20' }\n"
        "if (-not $env:PYTHONUNBUFFERED) { $env:PYTHONUNBUFFERED = '1' }\n"
        f"New-Item -ItemType Directory -Force -Path {_ps_quote(wd_win)} | Out-Null\n"
        f"Set-Location -LiteralPath {_ps_quote(wd_win)}\n"
        f"{env_block}"
        f"{norm_body}\n"
    )


def _encode_ps_command(ps_script: str) -> str:
    raw = ps_script.encode("utf-16le")
    if len(raw) >= 5600:
        return ""
    b64 = base64.b64encode(raw).decode("ascii")
    return f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {b64}"


def _build_windows_probe_script() -> str:
    lines = [
        "$ProgressPreference = 'SilentlyContinue'",
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
        "Write-Output '__VANGUARD_PROBE__'",
        "Write-Output 'os_type=windows'",
        "$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue",
        "$ver = if ($os) { \"$($os.Caption) $($os.Version)\" } else { [System.Environment]::OSVersion.VersionString }",
        "Write-Output \"uname=$ver\"",
        "Write-Output \"hostname=$($env:COMPUTERNAME)\"",
        "Write-Output \"user=$($env:USERNAME)\"",
        "Write-Output \"cpu_cores=$([Environment]::ProcessorCount)\"",
        "$mem = if ($os) { [int]($os.FreePhysicalMemory / 1024) } else { 0 }",
        "Write-Output \"mem_avail_mb=$mem\"",
        "$drv = Get-PSDrive -Name C -ErrorAction SilentlyContinue",
        "$tmp = if ($drv) { [int]($drv.Free / 1MB) } else { 0 }",
        "Write-Output \"tmp_avail_mb=$tmp\"",
        "$gpu = (nvidia-smi --query-gpu=name --format=csv,noheader 2>$null | Select-Object -First 1)",
        "if (-not $gpu) { $gpu = (Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Name) }",
        "if (-not $gpu) { $gpu = 'none' }",
        "Write-Output \"gpu=$gpu\"",
        "$ips = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne '127.0.0.1' } | Select-Object -ExpandProperty IPAddress) -join ' '",
        "if (-not $ips) { $ips = 'unknown' }",
        "Write-Output \"local_ips=$ips\"",
        "$drvs = (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.Name):$([math]::Round($_.Free/1GB,1))GB\" }) -join ' '",
        "if ($drvs) { Write-Output \"drives=$drvs\" }",
        "$extraDirs = @(\"$env:USERPROFILE\\.ctf-tools\\bin\", \"$env:USERPROFILE\\ctf\\tools\\wireshark\", \"$env:USERPROFILE\\ctf\\tools\\hashcat_full\\hashcat-8.0.0\")",
        "$tools = @(" + ",".join(_ps_quote(t) for t in _WIN_PROBE_TOOLS) + ")",
        "foreach ($t in $tools) {",
        "  $c = Get-Command $t -ErrorAction SilentlyContinue",
        "  $p = if ($c) { $c.Source } else { '' }",
        "  if (-not $p) { foreach ($d in $extraDirs) { foreach ($e in @('.exe','.cmd','.bat','')) { $cand = Join-Path $d ($t+$e); if (Test-Path -LiteralPath $cand) { $p=$cand; break } }; if ($p) { break } } }",
        "  if ($p) { Write-Output \"tool.$t=1\"; Write-Output \"toolpath.$t=$p\" } else { Write-Output \"tool.$t=0\" }",
        "}",
    ]
    pkg_list_py = ",".join(repr(pk) for pk in _WIN_PROBE_PY_PKGS)
    lines.append(
        "$py = Get-Command python -ErrorAction SilentlyContinue; "
        f"if ($py) {{ $pkgs = & $py.Source -c \"import importlib.util as u; print(','.join(p for p in [{pkg_list_py}] if u.find_spec(p)))\" 2>$null; "
        "if ($pkgs) { Write-Output \"python_packages=$pkgs\" } }"
    )
    return "\n".join(lines) + "\n"


def dsh_home_dir(home: str | Path | None = None) -> Path:
    if home:
        return Path(home)
    env_home = os.environ.get("DSH_HOME")
    if env_home:
        return Path(env_home)
    return Path.home() / ".dsh"


def read_compute_config(home: str | Path | None = None) -> dict:
    cfg = dict(_DEFAULT_COMPUTE_CFG)
    p = dsh_home_dir(home) / COMPUTE_CFG_FILE
    if p.is_file():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k in _DEFAULT_COMPUTE_CFG:
                    if k in raw and raw[k] is not None:
                        cfg[k] = raw[k]
        except Exception:
            pass
    return cfg


def _remote_gate_error(home: str | Path | None = None) -> dict | None:
    if os.environ.get("VANGUARD_REMOTE_DISABLED") == "1":
        return {
            "ok": False,
            "blocked": True,
            "error": "remote execution disabled by VANGUARD_REMOTE_DISABLED=1",
        }
    cfg = read_compute_config(home)
    if cfg.get("remoteExecEnabled") is False:
        return {
            "ok": False,
            "blocked": True,
            "error": "远程服务器联动开关已关闭（vanguard-ctf-compute.json: remoteExecEnabled=false）",
        }
    return None


def _decrypt_envelope(envelope: dict, key_path: Path) -> dict:
    if not isinstance(envelope, dict) or envelope.get("format") != ENC_FORMAT:
        raise ValueError("unsupported encrypted vault format")
    if not key_path.is_file():
        raise FileNotFoundError(f"vault key missing: {key_path}")
    hex_key = key_path.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", hex_key):
        raise ValueError("vault key format invalid")
    key = bytes.fromhex(hex_key)
    iv = base64.b64decode(str(envelope.get("iv") or ""))
    tag = base64.b64decode(str(envelope.get("tag") or ""))
    ct = base64.b64decode(str(envelope.get("ciphertext") or ""))
    if len(iv) != 12 or len(tag) != 16:
        raise ValueError("invalid AES-GCM IV or tag length")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    plain = AESGCM(key).decrypt(iv, ct + tag, None)
    data = json.loads(plain.decode("utf-8"))
    return data if isinstance(data, dict) else {}


def _load_saved_nodes_raw(home: str | Path | None = None) -> list[dict]:
    hd = dsh_home_dir(home)
    nf = hd / NODES_FILE
    if not nf.is_file():
        return []
    envelope = json.loads(nf.read_text(encoding="utf-8"))
    data = _decrypt_envelope(envelope, hd / VAULT_KEY_FILE)
    entries = data.get("entries")
    return entries if isinstance(entries, list) else []


def _mask_node(entry: dict, source: str = "vault") -> dict:
    tags = entry.get("tags")
    if isinstance(tags, str):
        tags_list = [t.strip() for t in tags.split(",") if t.strip()]
    elif isinstance(tags, list):
        tags_list = [str(t).strip() for t in tags if str(t).strip()]
    else:
        tags_list = []
    os_type = _normalize_os_type(entry.get("osType") or entry.get("os_type"))
    default_wd = _default_workdir_for_os(os_type)
    return {
        "id": str(entry.get("id") or ""),
        "name": str(entry.get("name") or entry.get("alias") or entry.get("host") or ""),
        "source": source,
        "osType": os_type,
        "host": str(entry.get("host") or ""),
        "port": int(entry.get("port") or 22),
        "user": str(entry.get("user") or "root"),
        "authType": str(entry.get("authType") or "ssh_key"),
        "alias": str(entry.get("alias") or ""),
        "identityFile": str(entry.get("identityFile") or ""),
        "proxyJump": str(entry.get("proxyJump") or ""),
        "workdir": str(entry.get("workdir") or default_wd),
        "publicHost": str(entry.get("publicHost") or ""),
        "tags": tags_list,
        "notes": str(entry.get("notes") or ""),
        "enabled": entry.get("enabled", True) is not False,
        "hasPassword": bool(entry.get("password")),
        "hasPassphrase": bool(entry.get("passphrase")),
        "createdAt": entry.get("createdAt"),
        "updatedAt": entry.get("updatedAt"),
    }


def discover_ssh_config_hosts(config_path: str | Path | None = None) -> list[dict]:
    """Read-only parser for ~/.ssh/config; skips wildcards and git hosting aliases."""
    cp = Path(config_path) if config_path else (Path.home() / ".ssh" / "config")
    if not cp.is_file():
        return []
    try:
        lines = cp.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    blocks: list[tuple[list[str], dict[str, str]]] = []
    cur_aliases: list[str] = []
    cur_opts: dict[str, str] = {}

    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9]*)\s+(.*)$", line)
        if not m:
            continue
        key = m.group(1).lower()
        val = m.group(2).strip()
        if key == "match":
            if cur_aliases:
                blocks.append((cur_aliases, cur_opts))
            cur_aliases = []
            cur_opts = {}
            continue
        if key == "host":
            if cur_aliases:
                blocks.append((cur_aliases, cur_opts))
            cur_aliases = [tok for tok in val.split() if tok]
            cur_opts = {}
            continue
        if cur_aliases and key not in cur_opts:
            cur_opts[key] = val.strip('"')
    if cur_aliases:
        blocks.append((cur_aliases, cur_opts))

    seen: set[str] = set()
    out: list[dict] = []
    for aliases, opts in blocks:
        for alias in aliases:
            if "*" in alias or "?" in alias or alias.startswith("!"):
                continue
            al_low = alias.lower()
            hostname = opts.get("hostname", alias)
            if al_low in _SKIP_GIT_HOSTS or hostname.lower() in _SKIP_GIT_HOSTS:
                continue
            if alias in seen:
                continue
            seen.add(alias)
            try:
                port = int(opts.get("port", "22"))
            except ValueError:
                port = 22
            out.append({
                "id": f"sshcfg:{alias}",
                "name": alias,
                "source": "ssh_config",
                "osType": "linux",
                "host": hostname,
                "port": port,
                "user": opts.get("user", "root"),
                "authType": "ssh_config",
                "alias": alias,
                "identityFile": opts.get("identityfile", ""),
                "proxyJump": opts.get("proxyjump", ""),
                "workdir": "/tmp/ctf-work",
                "publicHost": "",
                "tags": ["ssh_config"],
                "notes": "",
                "enabled": True,
                "hasPassword": False,
                "hasPassphrase": False,
            })
    return out


def list_nodes(home: str | Path | None = None, ssh_config_path: str | Path | None = None) -> dict:
    hd = dsh_home_dir(home)
    cfg = read_compute_config(hd)
    saved_error = ""
    saved_masked: list[dict] = []
    try:
        saved_masked = [_mask_node(e, source="vault") for e in _load_saved_nodes_raw(hd)]
    except Exception as exc:
        saved_error = f"{type(exc).__name__}: {exc}"
    discover_ssh = bool(cfg.get("discoverSshConfig", False))
    ssh_nodes = discover_ssh_config_hosts(ssh_config_path) if (ssh_config_path is not None or discover_ssh) else []
    merged = list(saved_masked) + list(ssh_nodes)
    res = {
        "ok": True,
        "dsh_home": str(hd),
        "remoteExecEnabled": cfg.get("remoteExecEnabled", True) is not False,
        "discoverSshConfig": discover_ssh,
        "defaultRemoteNodeId": str(cfg.get("defaultRemoteNodeId") or ""),
        "wslEnabled": cfg.get("wslEnabled", True) is not False,
        "wslDistro": str(cfg.get("wslDistro") or "Kali-Linux"),
        "wslWorkRoot": str(cfg.get("wslWorkRoot") or "/tmp/ctf-work"),
        "saved_nodes": saved_masked,
        "ssh_config_nodes": ssh_nodes,
        "nodes": merged,
    }
    if saved_error:
        res["vault_error"] = saved_error
    return res


def resolve_node(
    node_ref: str | None = None,
    *,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
) -> dict:
    hd = dsh_home_dir(home)
    cfg = read_compute_config(hd)
    ref = str(node_ref or cfg.get("defaultRemoteNodeId") or "").strip()

    def _apply_os(entry: dict) -> dict:
        ot = _normalize_os_type(os_type if os_type else (entry.get("osType") or entry.get("os_type")))
        wd = entry.get("workdir") or _default_workdir_for_os(ot)
        return {**entry, "osType": ot, "workdir": wd}

    if host and not ref:
        ot = _normalize_os_type(os_type)
        return {
            "id": f"adhoc:{host}:{port or 22}",
            "name": f"{host}:{port or 22}",
            "source": "adhoc",
            "osType": ot,
            "host": str(host),
            "port": int(port or 22),
            "user": str(user or "root"),
            "authType": "ssh_key",
            "alias": "",
            "identityFile": str(key_path or ""),
            "proxyJump": "",
            "password": "",
            "passphrase": "",
            "workdir": _default_workdir_for_os(ot),
            "enabled": True,
        }

    saved = _load_saved_nodes_raw(hd)
    for entry in saved:
        if ref and ref in (str(entry.get("id") or ""), str(entry.get("name") or ""), str(entry.get("alias") or "")):
            if entry.get("enabled", True) is False:
                raise PermissionError(f"remote node is disabled: {entry.get('name') or ref}")
            return _apply_os({**entry, "source": "vault"})

    discover_ssh = bool(cfg.get("discoverSshConfig", False))
    ssh_hosts = discover_ssh_config_hosts(ssh_config_path) if (ssh_config_path is not None or discover_ssh) else []
    for entry in ssh_hosts:
        if ref and ref in (entry["id"], entry["name"], entry["alias"]):
            return _apply_os({**entry, "password": "", "passphrase": ""})

    if not ref and len(saved) == 1 and saved[0].get("enabled", True) is not False:
        return _apply_os({**saved[0], "source": "vault"})
    if not ref and ssh_hosts:
        return _apply_os({**ssh_hosts[0], "password": "", "passphrase": ""})

    raise ValueError(f"remote node not found: {ref or '(none)'}")


def _scrub(text: str, secrets: list[str]) -> str:
    out = str(text or "")
    for sec in secrets:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "[REDACTED]")
    return out


def _node_secrets(node: dict) -> list[str]:
    return [s for s in (str(node.get("password") or ""), str(node.get("passphrase") or "")) if s]


def _format_env_exports(env_vars: list[str] | None) -> str:
    if not env_vars:
        return ""
    lines: list[str] = []
    for item in env_vars:
        s = str(item)
        if "=" not in s:
            raise ValueError(f"invalid --env entry (expected KEY=VAL): {s!r}")
        k, v = s.split("=", 1)
        if not _ENV_KEY_RE.match(k):
            raise ValueError(f"invalid env key: {k!r}")
        lines.append(f"export {k}={shlex.quote(v)}")
    return "\n".join(lines) + "\n"


def _use_winrm(node: dict) -> bool:
    auth = str(node.get("authType") or "").strip().lower()
    if auth == "winrm":
        return True
    if _normalize_os_type(node.get("osType")) == "windows" and int(node.get("port") or 22) in (5985, 5986):
        return True
    return False


def _decode_winrm_bytes(raw: bytes | str) -> str:
    if isinstance(raw, str):
        return raw
    if not raw:
        return ""
    if len(raw) >= 4 and len(raw) % 2 == 0 and raw.count(0) > len(raw) // 4:
        try:
            txt = raw.decode("utf-16le", errors="replace")
            return txt.lstrip("\ufeff")
        except Exception:
            pass
    return raw.decode("utf-8", errors="replace")


def _clean_winrm_stderr(raw: bytes | str) -> str:
    txt = _decode_winrm_bytes(raw)
    stripped = txt.strip()
    if not stripped:
        return ""
    if stripped.startswith("#< CLIXML"):
        import html as _html
        errs = re.findall(r'<S\s+S="Error">([\s\S]*?)</S>', stripped, flags=re.IGNORECASE)
        if not errs:
            return ""
        cleaned = []
        for e in errs:
            s = _html.unescape(e)
            s = re.sub(r"_x([0-9A-Fa-f]{4})_", lambda m: chr(int(m.group(1), 16)), s)
            s = s.strip()
            if s:
                cleaned.append(s)
        return "\n".join(cleaned)
    return txt


_WINRM_SESSION_CACHE: dict[tuple[str, str, str], tuple[float, object]] = {}
_WINRM_CACHE_LOCK = threading.Lock()
_WINRM_SESSION_TTL = 180.0


def _winrm_cache_key(node: dict) -> tuple[str, str, str]:
    port = int(node.get("port") or 5985)
    scheme = "https" if port == 5986 else "http"
    endpoint = f"{scheme}://{node['host']}:{port}/wsman"
    user = str(node.get("user") or "Administrator")
    pw_h = hashlib.sha256(str(node.get("password") or "").encode("utf-8")).hexdigest()[:16]
    return (endpoint, user, pw_h)


def _evict_winrm_session(node: dict) -> None:
    try:
        key = _winrm_cache_key(node)
    except Exception:
        return
    with _WINRM_CACHE_LOCK:
        _WINRM_SESSION_CACHE.pop(key, None)


def _connect_winrm(node: dict, timeout: float):
    import winrm

    key = _winrm_cache_key(node)
    endpoint, user, _ = key
    now = time.monotonic()
    with _WINRM_CACHE_LOCK:
        cached = _WINRM_SESSION_CACHE.get(key)
        if cached and (now - cached[0]) < _WINRM_SESSION_TTL:
            _WINRM_SESSION_CACHE[key] = (now, cached[1])
            return cached[1]
    # Keep per-WSMan Receive timeout strictly below Windows Server MaxTimeoutms (60000 ms).
    op_to = max(10, min(45, int(round(float(timeout)))))
    read_to = op_to + 15
    sess = winrm.Session(
        endpoint,
        auth=(user, str(node.get("password") or "")),
        transport="ntlm",
        server_cert_validation="ignore",
        operation_timeout_sec=op_to,
        read_timeout_sec=read_to,
    )
    with _WINRM_CACHE_LOCK:
        _WINRM_SESSION_CACHE[key] = (now, sess)
    return sess


def _winrm_wait_existing(proto, shell_id: str, cmd_id: str, deadline: float) -> tuple[int, bool, bytes, bytes]:
    from winrm.exceptions import WinRMOperationTimeoutError

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    command_done = False
    timed_out = False
    rc = -1
    while not command_done:
        if time.monotonic() >= deadline:
            timed_out = True
            rc = 124
            break
        try:
            so, se, rc_cur, command_done = proto.get_command_output_raw(shell_id, cmd_id)
            if so:
                out_chunks.append(so)
            if se:
                err_chunks.append(se)
            if command_done:
                rc = int(rc_cur)
        except WinRMOperationTimeoutError:
            if time.monotonic() >= deadline:
                timed_out = True
                rc = 124
                break
    return rc, timed_out, b"".join(out_chunks), b"".join(err_chunks)


def _winrm_run_command_deadline(session, exe: str, args: list[str], timeout: float = 60.0) -> tuple[int, bool, bytes, bytes]:
    p = session.protocol
    deadline = time.monotonic() + max(1.0, float(timeout))
    shell_id = p.open_shell()
    cmd_id = None
    try:
        cmd_id = p.run_command(shell_id, exe, args)
        return _winrm_wait_existing(p, shell_id, cmd_id, deadline)
    finally:
        if cmd_id is not None:
            try:
                p.cleanup_command(shell_id, cmd_id)
            except Exception:
                pass
        try:
            p.close_shell(shell_id)
        except Exception:
            pass


def _winrm_ps_args(ps_script: str) -> list[str]:
    b64 = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
    return ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", b64]


def _winrm_upload_bytes_stream(session, data: bytes, remote_file_win: str, timeout: float = 120.0) -> None:
    """High-throughput single-shell WinRM stdin base64 stream upload (135 KB raw slices < 500 KB SOAP)."""
    parent_win = remote_file_win.rsplit("\\", 1)[0] if "\\" in remote_file_win else "C:\\ctf-work"
    recv_ps = (
        "$ProgressPreference='SilentlyContinue'\n"
        f"$dir={_ps_quote(parent_win)}\n"
        "if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }\n"
        f"$fs=[System.IO.File]::Create({_ps_quote(remote_file_win)})\n"
        "try {\n"
        "  while (($line=[Console]::In.ReadLine()) -ne $null) {\n"
        "    if ($line.Length -gt 0) { $b=[Convert]::FromBase64String($line); $fs.Write($b,0,$b.Length) }\n"
        "  }\n"
        "  $fs.Flush()\n"
        "} finally { $fs.Dispose() }\n"
    )
    p = session.protocol
    deadline = time.monotonic() + max(15.0, float(timeout))
    shell_id = p.open_shell()
    cmd_id = None
    try:
        cmd_id = p.run_command(shell_id, "powershell.exe", _winrm_ps_args(recv_ps))
        raw_slice = 135 * 1024  # multiple of 3 -> clean base64 lines, ~185 KB SOAP frame
        total_len = len(data)
        off = 0
        while off < total_len:
            if time.monotonic() >= deadline:
                raise TimeoutError("winrm stream upload timed out")
            nxt = min(off + raw_slice, total_len)
            line_b = base64.b64encode(data[off:nxt]) + b"\n"
            is_last = nxt >= total_len
            p.send_command_input(shell_id, cmd_id, line_b, end=is_last)
            off = nxt
        rc, timed_out, _, err_b = _winrm_wait_existing(p, shell_id, cmd_id, deadline)
        if timed_out:
            raise TimeoutError("winrm stream upload finish timed out")
        if rc != 0:
            raise RuntimeError(f"winrm stream upload failed ({rc}): {_clean_winrm_stderr(err_b)[:300]}")
    finally:
        if cmd_id is not None:
            try:
                p.cleanup_command(shell_id, cmd_id)
            except Exception:
                pass
        try:
            p.close_shell(shell_id)
        except Exception:
            pass


def _winrm_upload_bytes(session, data: bytes, remote_file_win: str, timeout: float = 120.0) -> None:
    if data:
        try:
            _winrm_upload_bytes_stream(session, data, remote_file_win, timeout=timeout)
            return
        except Exception:
            pass
    parent_win = remote_file_win.rsplit("\\", 1)[0] if "\\" in remote_file_win else "C:\\ctf-work"
    mk_rc, _, mk_out, mk_err = _winrm_run_command_deadline(
        session,
        "powershell.exe",
        _winrm_ps_args(f"$ProgressPreference='SilentlyContinue'; New-Item -ItemType Directory -Force -Path {_ps_quote(parent_win)} | Out-Null"),
        timeout=min(30.0, timeout),
    )
    if mk_rc != 0:
        raise RuntimeError(f"winrm mkdir failed ({mk_rc}): {_clean_winrm_stderr(mk_err)[:300]}")
    if not data:
        r0_rc, _, _, r0_err = _winrm_run_command_deadline(
            session,
            "powershell.exe",
            _winrm_ps_args(f"$ProgressPreference='SilentlyContinue'; [System.IO.File]::WriteAllBytes({_ps_quote(remote_file_win)}, [byte[]]@())"),
            timeout=min(30.0, timeout),
        )
        if r0_rc != 0:
            raise RuntimeError(f"winrm empty write failed ({r0_rc}): {_clean_winrm_stderr(r0_err)[:300]}")
        return
    # Legacy fallback: append base64 chunks via cmd.exe (< 8191 chars/call)
    tmp_b64 = f"{parent_win}\\.vg_up_{uuid.uuid4().hex[:10]}.b64"
    b64_all = base64.b64encode(data).decode("ascii")
    chunk_len = 5200
    try:
        for i in range(0, len(b64_all), chunk_len):
            chunk = b64_all[i:i + chunk_len]
            redir = ">" if i == 0 else ">>"
            rc_c, _, _, err_c = _winrm_run_command_deadline(session, "cmd", ["/c", f'echo {chunk}{redir}"{tmp_b64}"'], timeout=30.0)
            if rc_c != 0:
                raise RuntimeError(f"winrm chunk upload failed ({rc_c}): {_clean_winrm_stderr(err_c)[:300]}")
        dec_ps = (
            "$ProgressPreference='SilentlyContinue'\n"
            f"$b = (Get-Content -Raw -LiteralPath {_ps_quote(tmp_b64)}) -replace '\\s',''\n"
            f"[System.IO.File]::WriteAllBytes({_ps_quote(remote_file_win)}, [Convert]::FromBase64String($b))\n"
        )
        rd_rc, _, _, rd_err = _winrm_run_command_deadline(session, "powershell.exe", _winrm_ps_args(dec_ps), timeout=timeout)
        if rd_rc != 0:
            raise RuntimeError(f"winrm decode failed ({rd_rc}): {_clean_winrm_stderr(rd_err)[:300]}")
    finally:
        try:
            _winrm_run_command_deadline(session, "cmd", ["/c", f'if exist "{tmp_b64}" del /f /q "{tmp_b64}"'], timeout=15.0)
        except Exception:
            pass


def _winrm_run_ps(session, ps_script: str, workdir: str = "C:/ctf-work", timeout: float = 60.0) -> tuple[int, str, str]:
    body = ps_script if "$ProgressPreference" in ps_script else ("$ProgressPreference = 'SilentlyContinue'\n" + ps_script)
    if len(body.encode("utf-16le")) < 5800:
        rc, timed_out, out_b, err_b = _winrm_run_command_deadline(session, "powershell.exe", _winrm_ps_args(body), timeout=timeout)
        if timed_out:
            return 124, _decode_winrm_bytes(out_b), (_clean_winrm_stderr(err_b) or "winrm command timed out")
        return int(rc), _decode_winrm_bytes(out_b), _clean_winrm_stderr(err_b)
    wd_win = _normalize_remote_path(workdir, "windows").replace("/", "\\").rstrip("\\")
    tmp_ps1 = f"{wd_win}\\.vg_ps_{uuid.uuid4().hex[:10]}.ps1"
    _winrm_upload_bytes(session, body.encode("utf-8-sig"), tmp_ps1, timeout=timeout)
    try:
        rc, timed_out, out_b, err_b = _winrm_run_command_deadline(
            session,
            "powershell.exe",
            _winrm_ps_args(f"$ProgressPreference='SilentlyContinue'; & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {_ps_quote(tmp_ps1)}"),
            timeout=timeout,
        )
        if timed_out:
            return 124, _decode_winrm_bytes(out_b), (_clean_winrm_stderr(err_b) or "winrm command timed out")
        return int(rc), _decode_winrm_bytes(out_b), _clean_winrm_stderr(err_b)
    finally:
        try:
            session.run_cmd("cmd", ["/c", f'if exist "{tmp_ps1}" del /f /q "{tmp_ps1}"'])
        except Exception:
            pass


def _winrm_upload(session, src_local: Path, dst_remote: str, max_bytes: int) -> tuple[list[dict], int]:
    dst_norm = _normalize_remote_path(dst_remote, "windows").rstrip("/")
    dst_win = dst_norm.replace("/", "\\")
    uploaded: list[dict] = []
    total = 0
    if src_local.is_file():
        sz = src_local.stat().st_size
        if sz > max_bytes:
            raise ValueError(f"upload size exceeds limit ({sz} > {max_bytes})")
        rem = _join_remote_path(dst_norm, src_local.name, "windows")
        _winrm_upload_bytes(session, src_local.read_bytes(), rem.replace("/", "\\"))
        uploaded.append({"local": str(src_local), "remote": rem, "bytes": sz})
        return uploaded, sz

    files_to_send: list[tuple[Path, str, int]] = []
    for root, dirs, files in os.walk(src_local):
        dirs[:] = [d for d in sorted(dirs) if d not in _SKIP_NAMES]
        rel_dir = Path(root).relative_to(src_local).as_posix()
        for fname in sorted(files):
            if fname in _SKIP_NAMES:
                continue
            lp = Path(root) / fname
            sz = lp.stat().st_size
            total += sz
            if total > max_bytes:
                raise ValueError(f"upload size exceeds limit ({total} > {max_bytes})")
            rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            files_to_send.append((lp, rel, sz))

    if not files_to_send:
        session.run_ps(f"$ProgressPreference='SilentlyContinue'; New-Item -ItemType Directory -Force -Path {_ps_quote(dst_win)} | Out-Null")
        return uploaded, 0

    if len(files_to_send) >= 2:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
            for lp, rel, _ in files_to_send:
                zf.write(lp, arcname=rel)
        zip_bytes = buf.getvalue()
        tmp_zip = f"{dst_win}\\.vg_stage_{uuid.uuid4().hex[:10]}.zip"
        try:
            _winrm_upload_bytes(session, zip_bytes, tmp_zip)
            ext_ps = (
                "$ProgressPreference='SilentlyContinue'\n"
                "Add-Type -AssemblyName System.IO.Compression.FileSystem\n"
                f"$dst = [System.IO.Path]::GetFullPath({_ps_quote(dst_win)})\n"
                "New-Item -ItemType Directory -Force -Path $dst | Out-Null\n"
                f"$za = [System.IO.Compression.ZipFile]::OpenRead({_ps_quote(tmp_zip)})\n"
                "try {\n"
                "  $prefix = $dst.TrimEnd('\\') + '\\'\n"
                "  foreach ($e in $za.Entries) {\n"
                "    $rel = $e.FullName.Replace('/', '\\')\n"
                "    if (-not $rel) { continue }\n"
                "    $out = [System.IO.Path]::GetFullPath((Join-Path $dst $rel))\n"
                "    if (-not $out.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) { throw \"unsafe zip entry: $rel\" }\n"
                "    if ($rel.EndsWith('\\')) { New-Item -ItemType Directory -Force -Path $out | Out-Null; continue }\n"
                "    $parent = [System.IO.Path]::GetDirectoryName($out)\n"
                "    if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }\n"
                "    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $out, $true)\n"
                "  }\n"
                "} finally { $za.Dispose() }\n"
            )
            rc_e, _, err_e = _winrm_run_ps(session, ext_ps, dst_norm)
            if rc_e != 0:
                raise RuntimeError(f"winrm zip extract failed ({rc_e}): {err_e[:300]}")
            for lp, rel, sz in files_to_send:
                rem = _join_remote_path(dst_norm, rel, "windows")
                uploaded.append({"local": str(lp), "remote": rem, "bytes": sz})
            return uploaded, total
        except Exception:
            uploaded.clear()
            # Graceful fallback to per-file chunked upload
        finally:
            try:
                session.run_cmd("cmd", ["/c", f'if exist "{tmp_zip}" del /f /q "{tmp_zip}"'])
            except Exception:
                pass

    for lp, rel, sz in files_to_send:
        rem = _join_remote_path(dst_norm, rel, "windows")
        _winrm_upload_bytes(session, lp.read_bytes(), rem.replace("/", "\\"))
        uploaded.append({"local": str(lp), "remote": rem, "bytes": sz})
    return uploaded, total


def _winrm_read_remote_file_stream(session, rem_full: str, dst_file: Path, timeout: float = 120.0) -> None:
    """High-throughput single-shell WinRM streaming download (O(1) RAM)."""
    from winrm.exceptions import WinRMOperationTimeoutError

    dst_file.parent.mkdir(parents=True, exist_ok=True)
    send_ps = (
        "$ProgressPreference='SilentlyContinue'\n"
        f"$fs=[System.IO.File]::Open({_ps_quote(rem_full)},[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::ReadWrite)\n"
        "try {\n"
        "  $buf=New-Object byte[] 49152\n"
        "  while (($n=$fs.Read($buf,0,$buf.Length)) -gt 0) {\n"
        "    [Console]::Out.WriteLine([Convert]::ToBase64String($buf,0,$n))\n"
        "  }\n"
        "} finally { $fs.Dispose() }\n"
    )
    p = session.protocol
    deadline = time.monotonic() + max(15.0, float(timeout))
    shell_id = p.open_shell()
    cmd_id = None
    try:
        cmd_id = p.run_command(shell_id, "powershell.exe", _winrm_ps_args(send_ps))
        carry = b""
        err_chunks: list[bytes] = []
        command_done = False
        rc = -1
        with dst_file.open("wb") as fh:
            while not command_done:
                if time.monotonic() >= deadline:
                    raise TimeoutError("winrm stream download timed out")
                try:
                    so, se, rc_cur, command_done = p.get_command_output_raw(shell_id, cmd_id)
                except WinRMOperationTimeoutError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("winrm stream download timed out")
                    continue
                if se:
                    err_chunks.append(se)
                if so:
                    carry += so
                    parts = carry.split(b"\n")
                    carry = parts[-1]
                    for ln in parts[:-1]:
                        s = ln.strip()
                        if s:
                            fh.write(base64.b64decode(s))
                if command_done:
                    rc = int(rc_cur)
            tail = carry.strip()
            if tail:
                fh.write(base64.b64decode(tail))
        if rc != 0:
            raise RuntimeError(f"winrm stream download failed ({rc}): {_clean_winrm_stderr(b''.join(err_chunks))[:300]}")
    finally:
        if cmd_id is not None:
            try:
                p.cleanup_command(shell_id, cmd_id)
            except Exception:
                pass
        try:
            p.close_shell(shell_id)
        except Exception:
            pass


def _winrm_read_remote_file(session, rem_full: str, sz: int, dst_file: Path, chunk_size: int = 256 * 1024, timeout: float = 120.0) -> None:
    if sz > 0:
        try:
            _winrm_read_remote_file_stream(session, rem_full, dst_file, timeout=timeout)
            return
        except Exception:
            pass
    dst_file.parent.mkdir(parents=True, exist_ok=True)
    with dst_file.open("wb") as fh:
        off = 0
        while off < sz:
            want = min(chunk_size, sz - off)
            read_ps = (
                "$ProgressPreference='SilentlyContinue'\n"
                f"$fs=[System.IO.File]::Open({_ps_quote(rem_full)},[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::ReadWrite)\n"
                "try {\n"
                f"  $fs.Seek({off},[System.IO.SeekOrigin]::Begin) | Out-Null\n"
                f"  $buf=New-Object byte[] {want}\n"
                f"  $n=$fs.Read($buf,0,{want})\n"
                "  if ($n -gt 0) { [Convert]::ToBase64String($buf,0,$n) }\n"
                "} finally { $fs.Dispose() }\n"
            )
            rrc, rout, rerr = _winrm_run_ps(session, read_ps, timeout=min(60.0, timeout))
            if rrc != 0:
                raise RuntimeError(f"winrm read failed ({rrc}): {rerr[:300]}")
            b64 = "".join(rout.split())
            if not b64:
                break
            raw = base64.b64decode(b64)
            fh.write(raw)
            off += len(raw)


def _winrm_download(session, src_remote: str, dst_local: Path, max_bytes: int) -> tuple[list[dict], int]:
    src_win = _normalize_remote_path(src_remote, "windows").replace("/", "\\")
    list_ps = (
        "$ProgressPreference='SilentlyContinue'\n"
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n"
        f"$p={_ps_quote(src_win)}\n"
        "if (-not (Test-Path -LiteralPath $p)) { Write-Output '[]'; exit 2 }\n"
        "$item = Get-Item -LiteralPath $p\n"
        "if ($item.PSIsContainer) {\n"
        "  $base = $item.FullName.TrimEnd('\\')\n"
        "  $arr = @(Get-ChildItem -LiteralPath $base -Recurse -File | ForEach-Object { [ordered]@{ full=$_.FullName; rel=$_.FullName.Substring($base.Length+1).Replace('\\','/'); size=[int64]$_.Length } })\n"
        "} else {\n"
        "  $arr = @([ordered]@{ full=$item.FullName; rel=$item.Name; size=[int64]$item.Length })\n"
        "}\n"
        "$meta = [ordered]@{ is_dir=[bool]$item.PSIsContainer; entries=$arr }\n"
        "ConvertTo-Json -InputObject $meta -Depth 4 -Compress\n"
    )
    rc, out_txt, err_txt = _winrm_run_ps(session, list_ps)
    if rc != 0:
        raise FileNotFoundError(f"remote path not found: {src_remote} ({err_txt[:200]})")
    meta = json.loads(out_txt.strip() or "{}")
    is_dir = bool(meta.get("is_dir"))
    entries = meta.get("entries") or []
    if isinstance(entries, dict):
        entries = [entries]
    total = sum(int(e.get("size") or 0) for e in entries)
    if total > max_bytes:
        raise ValueError(f"download size exceeds limit ({total} > {max_bytes})")

    chunk_size = 256 * 1024
    downloaded: list[dict] = []
    dst_root = dst_local.resolve()
    dst_root.mkdir(parents=True, exist_ok=True)

    if is_dir and len(entries) >= 2:
        tmp_zip_name = f".vg_dl_{uuid.uuid4().hex[:10]}.zip"
        zip_ps = (
            "$ProgressPreference='SilentlyContinue'\n"
            "Add-Type -AssemblyName System.IO.Compression.FileSystem\n"
            f"$zp = Join-Path $env:TEMP {_ps_quote(tmp_zip_name)}\n"
            "if (Test-Path -LiteralPath $zp) { Remove-Item -LiteralPath $zp -Force }\n"
            f"[System.IO.Compression.ZipFile]::CreateFromDirectory({_ps_quote(src_win)}, $zp, [System.IO.Compression.CompressionLevel]::Fastest, $false)\n"
            "$fi = Get-Item -LiteralPath $zp\n"
            "Write-Output \"$($fi.FullName)|$($fi.Length)\"\n"
        )
        zrc, zout, zerr = _winrm_run_ps(session, zip_ps)
        if zrc == 0 and "|" in zout.strip():
            rem_zip, zip_sz_s = zout.strip().splitlines()[-1].rsplit("|", 1)
            zip_sz = int(zip_sz_s.strip())
            local_tmp_zip = dst_root / f".vg_dl_{uuid.uuid4().hex[:10]}.zip"
            try:
                _winrm_read_remote_file(session, rem_zip, zip_sz, local_tmp_zip, chunk_size=chunk_size)
                with zipfile.ZipFile(local_tmp_zip, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        rel = info.filename.replace("\\", "/").lstrip("/")
                        parts = [pt for pt in rel.split("/") if pt and pt != "."]
                        if any(pt == ".." for pt in parts):
                            raise ValueError(f"blocked path traversal in zip entry: {rel}")
                        target = dst_root.joinpath(*parts).resolve()
                        if not target.is_relative_to(dst_root):
                            raise ValueError(f"blocked path traversal outside dst_local: {rel}")
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(info, "r") as src_f, target.open("wb") as out_f:
                            out_f.write(src_f.read())
                        downloaded.append({"remote": f"{src_win}/{rel}".replace("\\", "/"), "local": str(target), "bytes": int(info.file_size)})
                return downloaded, total
            finally:
                try:
                    local_tmp_zip.unlink(missing_ok=True)
                except OSError:
                    pass
                try:
                    session.run_cmd("cmd", ["/c", f'if exist "{rem_zip}" del /f /q "{rem_zip}"'])
                except Exception:
                    pass

    for e in entries:
        rem_full = str(e["full"])
        rel = str(e["rel"]).replace("\\", "/").lstrip("/")
        parts = [pt for pt in rel.split("/") if pt and pt != "."]
        if any(pt == ".." for pt in parts):
            raise ValueError(f"blocked path traversal in remote entry: {rel}")
        lp = dst_root.joinpath(*parts).resolve()
        if not lp.is_relative_to(dst_root):
            raise ValueError(f"blocked path traversal outside dst_local: {rel}")
        sz = int(e.get("size") or 0)
        _winrm_read_remote_file(session, rem_full, sz, lp, chunk_size=chunk_size)
        downloaded.append({"remote": rem_full.replace("\\", "/"), "local": str(lp), "bytes": sz})
    return downloaded, total


def _use_openssh(node: dict) -> bool:
    if _use_winrm(node):
        return False
    if node.get("password") or node.get("passphrase"):
        return False
    if node.get("proxyJump"):
        return True
    return str(node.get("authType") or "") == "ssh_config"


def _openssh_target_args(node: dict, timeout: float, ssh_config_path: str | Path | None = None) -> tuple[list[str], str]:
    c_to = max(3, min(15, int(round(float(timeout)))))
    opts = [
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={c_to}",
        "-o", "ServerAliveInterval=15",
        "-o", "StrictHostKeyChecking=accept-new",
    ]
    if ssh_config_path:
        opts.extend(["-F", str(ssh_config_path)])
    if node.get("alias") and node.get("source") == "ssh_config":
        target = str(node["alias"])
    else:
        port = int(node.get("port") or 22)
        if port != 22:
            opts.extend(["-p", str(port)])
        if node.get("identityFile"):
            opts.extend(["-i", os.path.expanduser(str(node["identityFile"]))])
        if node.get("proxyJump"):
            opts.extend(["-J", str(node["proxyJump"])])
        user = str(node.get("user") or "root")
        target = f"{user}@{node['host']}"
    return opts, target


def _connect_paramiko(node: dict, timeout: float):
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict = {
        "hostname": str(node["host"]),
        "port": int(node.get("port") or 22),
        "username": str(node.get("user") or "root"),
        "timeout": max(3.0, min(30.0, float(timeout))),
        "banner_timeout": max(5.0, min(30.0, float(timeout))),
        "auth_timeout": max(5.0, min(30.0, float(timeout))),
        "look_for_keys": not bool(node.get("password")),
        "allow_agent": not bool(node.get("password")),
    }
    if node.get("password"):
        kwargs["password"] = str(node["password"])
    if node.get("identityFile"):
        key_p = os.path.expanduser(str(node["identityFile"]))
        if os.path.isfile(key_p):
            kwargs["key_filename"] = key_p
    if node.get("passphrase"):
        kwargs["passphrase"] = str(node["passphrase"])
    client.connect(**kwargs)
    return client


def _sftp_makedirs(sftp, remote_dir: str, os_type: str = "linux") -> None:
    norm = _normalize_remote_path(remote_dir, os_type)
    parts = [p for p in norm.split("/") if p]
    is_win = _normalize_os_type(os_type) == "windows"
    cur = "" if is_win else ("/" if norm.startswith("/") else "")
    for part in parts:
        if is_win and re.fullmatch(r"[A-Za-z]:", part):
            cur = part
            continue
        if is_win:
            cur = f"{cur}/{part}" if cur else part
        else:
            cur = f"{cur}/{part}" if cur and cur != "/" else (f"/{part}" if norm.startswith("/") else part)
        try:
            sftp.stat(cur)
        except OSError:
            try:
                sftp.mkdir(cur)
            except OSError:
                pass


def _paramiko_upload(sftp, src_local: Path, dst_remote: str, max_bytes: int, os_type: str = "linux") -> tuple[list[dict], int]:
    uploaded: list[dict] = []
    total = 0
    dst_norm = _normalize_remote_path(dst_remote, os_type)
    if src_local.is_file():
        sz = int(src_local.stat().st_size)
        if sz > max_bytes:
            raise ValueError(f"file exceeds max_bytes ({sz} > {max_bytes}): {src_local.name}")
        _sftp_makedirs(sftp, dst_norm, os_type)
        target = _join_remote_path(dst_norm, src_local.name, os_type)
        sftp.put(str(src_local), target)
        uploaded.append({"local": str(src_local), "remote": target, "size": sz})
        total += sz
    elif src_local.is_dir():
        root_target = _join_remote_path(dst_norm, src_local.name, os_type)
        _sftp_makedirs(sftp, root_target, os_type)
        for p in sorted(src_local.rglob("*")):
            rel_parts = p.relative_to(src_local).parts
            if any(part in _SKIP_NAMES for part in rel_parts):
                continue
            rpath = _join_remote_path(root_target, "/".join(rel_parts), os_type)
            if p.is_dir():
                _sftp_makedirs(sftp, rpath, os_type)
            elif p.is_file():
                sz = int(p.stat().st_size)
                if total + sz > max_bytes:
                    raise ValueError(f"upload exceeds max_bytes ({total + sz} > {max_bytes})")
                _sftp_makedirs(sftp, posixpath.dirname(rpath), os_type)
                sftp.put(str(p), rpath)
                uploaded.append({"local": str(p), "remote": rpath, "size": sz})
                total += sz
    else:
        raise FileNotFoundError(f"local source not found: {src_local}")
    return uploaded, total


def _paramiko_download(sftp, src_remote: str, dst_local: Path, max_bytes: int, os_type: str = "linux") -> tuple[list[dict], int]:
    dst_root = dst_local.resolve()
    dst_root.mkdir(parents=True, exist_ok=True)
    src_norm = _normalize_remote_path(src_remote, os_type)
    downloaded: list[dict] = []
    total = 0

    def _safe_local(rel_posix: str) -> Path:
        parts = [p for p in rel_posix.replace("\\", "/").split("/") if p and p != "."]
        if any(p == ".." for p in parts):
            raise ValueError(f"blocked path traversal in remote entry: {rel_posix}")
        target = (dst_root.joinpath(*parts)).resolve()
        if not target.is_relative_to(dst_root):
            raise ValueError(f"blocked path traversal outside dst_local: {rel_posix}")
        return target

    st = sftp.stat(src_norm)
    if stat.S_ISDIR(st.st_mode):
        base_name = posixpath.basename(src_norm.rstrip("/")) or "downloaded"
        def _walk(rdir: str, prefix: str) -> None:
            nonlocal total
            for attr in sftp.listdir_attr(rdir):
                name = attr.filename
                if name in (".", "..") or name in _SKIP_NAMES:
                    continue
                if "/" in name or "\\" in name or name == "..":
                    raise ValueError(f"unsafe remote filename: {name!r}")
                child_r = posixpath.join(rdir, name)
                child_rel = f"{prefix}/{name}" if prefix else name
                local_t = _safe_local(child_rel)
                if stat.S_ISDIR(attr.st_mode):
                    local_t.mkdir(parents=True, exist_ok=True)
                    _walk(child_r, child_rel)
                else:
                    sz = int(attr.st_size or 0)
                    if total + sz > max_bytes:
                        raise ValueError(f"download exceeds max_bytes ({total + sz} > {max_bytes})")
                    local_t.parent.mkdir(parents=True, exist_ok=True)
                    sftp.get(child_r, str(local_t))
                    downloaded.append({"remote": child_r, "local": str(local_t), "size": sz})
                    total += sz
        _walk(src_norm, base_name)
    else:
        fname = posixpath.basename(src_norm)
        local_t = _safe_local(fname)
        sz = int(st.st_size or 0)
        if sz > max_bytes:
            raise ValueError(f"file exceeds max_bytes ({sz} > {max_bytes}): {fname}")
        sftp.get(src_norm, str(local_t))
        downloaded.append({"remote": src_norm, "local": str(local_t), "size": sz})
        total += sz
    return downloaded, total


def _paramiko_run_script(client, bootstrap: str, stdin_bytes: bytes, timeout: float) -> tuple[int, bool, str, str]:
    transport = client.get_transport()
    chan = transport.open_session()
    chan.exec_command(bootstrap)
    if stdin_bytes:
        chan.sendall(stdin_bytes)
    chan.shutdown_write()

    out_buf = bytearray()
    err_buf = bytearray()
    deadline = time.monotonic() + max(1.0, float(timeout)) + 10.0
    timed_out = False
    while True:
        while chan.recv_ready():
            out_buf.extend(chan.recv(16384))
        while chan.recv_stderr_ready():
            err_buf.extend(chan.recv_stderr(16384))
        if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
            break
        if time.monotonic() > deadline:
            timed_out = True
            try:
                chan.close()
            except Exception:
                pass
            break
        time.sleep(0.03)
    while chan.recv_ready():
        out_buf.extend(chan.recv(16384))
    while chan.recv_stderr_ready():
        err_buf.extend(chan.recv_stderr(16384))
    rc = 124 if timed_out else int(chan.recv_exit_status())
    if rc == 124:
        timed_out = True
    try:
        chan.close()
    except Exception:
        pass
    return rc, timed_out, out_buf.decode("utf-8", errors="replace"), err_buf.decode("utf-8", errors="replace")


def _openssh_scp_upload(node: dict, src_local: Path, dst_remote: str, timeout: float, ssh_config_path: str | Path | None) -> tuple[list[dict], int]:
    ssh_opts, target = _openssh_target_args(node, timeout, ssh_config_path)
    dst_norm = posixpath.normpath(dst_remote.replace("\\", "/"))
    subprocess.run(
        ["ssh", *ssh_opts, target, f"mkdir -p {shlex.quote(dst_norm)}"],
        capture_output=True,
        timeout=max(5.0, float(timeout)) + 10.0,
        check=True,
    )
    scp_opts = ["-r", "-p", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]
    if ssh_config_path:
        scp_opts.extend(["-F", str(ssh_config_path)])
    if node.get("source") != "ssh_config":
        port = int(node.get("port") or 22)
        if port != 22:
            scp_opts.extend(["-P", str(port)])
        if node.get("identityFile"):
            scp_opts.extend(["-i", os.path.expanduser(str(node["identityFile"]))])
        if node.get("proxyJump"):
            scp_opts.extend(["-J", str(node["proxyJump"])])
    subprocess.run(
        ["scp", *scp_opts, str(src_local), f"{target}:{dst_norm}/"],
        capture_output=True,
        timeout=max(10.0, float(timeout)) + 30.0,
        check=True,
    )
    uploaded: list[dict] = []
    total = 0
    if src_local.is_file():
        sz = int(src_local.stat().st_size)
        uploaded.append({"local": str(src_local), "remote": posixpath.join(dst_norm, src_local.name), "size": sz})
        total = sz
    else:
        for p in sorted(src_local.rglob("*")):
            if p.is_file():
                sz = int(p.stat().st_size)
                rel = p.relative_to(src_local).as_posix()
                uploaded.append({"local": str(p), "remote": posixpath.join(dst_norm, src_local.name, rel), "size": sz})
                total += sz
    return uploaded, total


def _openssh_scp_download(node: dict, src_remote: str, dst_local: Path, timeout: float, ssh_config_path: str | Path | None) -> tuple[list[dict], int]:
    dst_root = dst_local.resolve()
    dst_root.mkdir(parents=True, exist_ok=True)
    src_norm = posixpath.normpath(src_remote.replace("\\", "/"))
    scp_opts = ["-r", "-p", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]
    if ssh_config_path:
        scp_opts.extend(["-F", str(ssh_config_path)])
    if node.get("source") != "ssh_config":
        port = int(node.get("port") or 22)
        if port != 22:
            scp_opts.extend(["-P", str(port)])
        if node.get("identityFile"):
            scp_opts.extend(["-i", os.path.expanduser(str(node["identityFile"]))])
        if node.get("proxyJump"):
            scp_opts.extend(["-J", str(node["proxyJump"])])
    target = str(node["alias"]) if (node.get("alias") and node.get("source") == "ssh_config") else f"{node.get('user') or 'root'}@{node['host']}"
    subprocess.run(
        ["scp", *scp_opts, f"{target}:{src_norm}", str(dst_root)],
        capture_output=True,
        timeout=max(10.0, float(timeout)) + 30.0,
        check=True,
    )
    base_name = posixpath.basename(src_norm.rstrip("/"))
    pulled = dst_root / base_name
    downloaded: list[dict] = []
    total = 0
    if pulled.is_file():
        sz = int(pulled.stat().st_size)
        downloaded.append({"remote": src_norm, "local": str(pulled), "size": sz})
        total = sz
    elif pulled.is_dir():
        for p in sorted(pulled.rglob("*")):
            if p.is_file():
                sz = int(p.stat().st_size)
                downloaded.append({"remote": posixpath.join(src_norm, p.relative_to(pulled).as_posix()), "local": str(p), "size": sz})
                total += sz
    return downloaded, total


def _parse_probe_output(out_txt: str, node: dict, transport_name: str, elapsed_ms: float, secrets: list[str], default_os: str = "linux") -> dict:
    after = out_txt.split("__VANGUARD_PROBE__", 1)[1]
    info: dict = {
        "ok": True,
        "os_type": default_os,
        "node": _mask_node(node, node.get("source", "vault")),
        "transport": transport_name,
        "uname": "",
        "hostname": "",
        "user": "",
        "cpu_cores": 0,
        "mem_avail_mb": 0,
        "tmp_avail_mb": 0,
        "gpu": "none",
        "local_ips": "",
        "drives": "",
        "python_packages": [],
        "tools": {},
        "tool_paths": {},
        "elapsed_ms": elapsed_ms,
    }
    for raw_ln in after.splitlines():
        ln = raw_ln.strip()
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        if k.startswith("tool."):
            info["tools"][k[5:]] = v == "1"
        elif k.startswith("toolpath."):
            if v:
                info["tool_paths"][k[9:]] = _scrub(v, secrets)
        elif k == "python_packages":
            info["python_packages"] = [x.strip() for x in v.split(",") if x.strip()]
        elif k in ("cpu_cores", "mem_avail_mb", "tmp_avail_mb"):
            try:
                info[k] = int(v)
            except ValueError:
                info[k] = 0
        elif k == "os_type":
            info["os_type"] = _normalize_os_type(v)
        elif k in ("uname", "hostname", "user", "gpu", "local_ips", "drives"):
            info[k] = _scrub(v, secrets)
    return info


def _run_probe_once(node: dict, mode_os: str, timeout: float, ssh_config_path: str | Path | None) -> tuple[int, str, str, str]:
    t_lim = max(3, int(round(float(timeout))))
    if _use_winrm(node):
        session = _connect_winrm(node, timeout)
        rc, out_txt, err_txt = _winrm_run_ps(session, _build_windows_probe_script())
        return rc, out_txt, err_txt, "winrm"
    if mode_os == "windows":
        ps_cmd = _encode_ps_command(_build_windows_probe_script())
        if _use_openssh(node):
            ssh_opts, target = _openssh_target_args(node, timeout, ssh_config_path)
            r = subprocess.run(["ssh", *ssh_opts, target, ps_cmd], capture_output=True, timeout=t_lim + 10)
            return int(r.returncode), r.stdout.decode("utf-8", errors="replace"), r.stderr.decode("utf-8", errors="replace"), "openssh"
        client = _connect_paramiko(node, timeout)
        try:
            rc, _, out_txt, err_txt = _paramiko_run_script(client, ps_cmd, b"", t_lim)
        finally:
            client.close()
        return rc, out_txt, err_txt, "paramiko"

    lines = [
        "echo __VANGUARD_PROBE__",
        'echo "os_type=linux"',
        'echo "uname=$(uname -sr 2>/dev/null || echo unknown)"',
        'echo "hostname=$(hostname 2>/dev/null || echo unknown)"',
        'echo "user=$(whoami 2>/dev/null || echo unknown)"',
        'echo "cpu_cores=$(nproc 2>/dev/null || echo 1)"',
        "echo \"mem_avail_mb=$(awk '/MemAvailable/ {printf \"%d\", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)\"",
        "echo \"tmp_avail_mb=$(df -Pm /tmp 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)\"",
        'echo "gpu=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -n 1 || echo none)"',
        'echo "local_ips=$(hostname -I 2>/dev/null | xargs || echo unknown)"',
    ]
    for tool in _PROBE_TOOLS:
        lines.append(f'if command -v {shlex.quote(tool)} >/dev/null 2>&1; then echo "tool.{tool}=1"; else echo "tool.{tool}=0"; fi')
    script_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    tmp_sh = f"/tmp/.vg_probe_{uuid.uuid4().hex[:10]}.sh"
    q_tmp = shlex.quote(tmp_sh)
    bootstrap = f"trap 'rm -f {q_tmp}' EXIT; cat > {q_tmp}; chmod 700 {q_tmp}; timeout {t_lim} bash {q_tmp} < /dev/null"
    if _use_openssh(node):
        ssh_opts, target = _openssh_target_args(node, timeout, ssh_config_path)
        r = subprocess.run(["ssh", *ssh_opts, target, bootstrap], input=script_bytes, capture_output=True, timeout=t_lim + 10)
        return int(r.returncode), r.stdout.decode("utf-8", errors="replace"), r.stderr.decode("utf-8", errors="replace"), "openssh"
    client = _connect_paramiko(node, timeout)
    try:
        rc, _, out_txt, err_txt = _paramiko_run_script(client, bootstrap, script_bytes, t_lim)
    finally:
        client.close()
    return rc, out_txt, err_txt, "paramiko"


def remote_probe(
    node_ref: str | None = None,
    *,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
    timeout: float = 20.0,
) -> dict:
    gate = _remote_gate_error(home)
    if gate:
        return gate
    t0 = time.perf_counter()
    secrets: list[str] = []
    try:
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        secrets = _node_secrets(node)
    except Exception as exc:
        return {"ok": False, "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1), "error": str(exc)}

    req_os = _normalize_os_type(os_type or node.get("osType"))
    try:
        if req_os == "windows":
            rc, out_txt, err_txt, transport_name = _run_probe_once(node, "windows", timeout, ssh_config_path)
            detected_os = "windows"
        elif req_os == "auto":
            rc, out_txt, err_txt, transport_name = _run_probe_once(node, "linux", timeout, ssh_config_path)
            detected_os = "linux"
            if rc != 0 or "__VANGUARD_PROBE__" not in out_txt:
                rc, out_txt, err_txt, transport_name = _run_probe_once(node, "windows", timeout, ssh_config_path)
                detected_os = "windows"
        else:
            rc, out_txt, err_txt, transport_name = _run_probe_once(node, "linux", timeout, ssh_config_path)
            detected_os = "linux"

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        if rc != 0 or "__VANGUARD_PROBE__" not in out_txt:
            return {
                "ok": False,
                "os_type": detected_os,
                "node": _mask_node(node, node.get("source", "vault")),
                "transport": transport_name,
                "exit_code": rc,
                "elapsed_ms": elapsed_ms,
                "error": _scrub((err_txt or out_txt).strip()[:500] or "remote probe failed", secrets),
            }
        return _parse_probe_output(out_txt, node, transport_name, elapsed_ms, secrets, default_os=detected_os)
    except Exception as exc:
        return {
            "ok": False,
            "node": _mask_node(node, node.get("source", "vault")),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "error": _scrub(f"{type(exc).__name__}: {exc}", secrets),
        }


def remote_upload(
    node_ref: str | None,
    src_local: str,
    dst_remote: str,
    *,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
    timeout: float = 60.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict:
    gate = _remote_gate_error(home)
    if gate:
        return gate
    t0 = time.perf_counter()
    lp = Path(src_local)
    if not lp.exists():
        return {"ok": False, "error": f"local source not found: {src_local}"}
    secrets: list[str] = []
    try:
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        eff_os = _normalize_os_type(os_type or node.get("osType"))
        secrets = _node_secrets(node)
        if _use_winrm(node):
            eff_os = "windows"
            session = _connect_winrm(node, timeout)
            uploaded, total = _winrm_upload(session, lp, dst_remote, max_bytes)
            transport_name = "winrm"
        elif _use_openssh(node):
            uploaded, total = _openssh_scp_upload(node, lp, _normalize_remote_path(dst_remote, eff_os), timeout, ssh_config_path)
            transport_name = "openssh"
        else:
            client = _connect_paramiko(node, timeout)
            try:
                sftp = client.open_sftp()
                try:
                    uploaded, total = _paramiko_upload(sftp, lp, dst_remote, max_bytes, eff_os)
                finally:
                    sftp.close()
            finally:
                client.close()
            transport_name = "paramiko"
        return {
            "ok": True,
            "os_type": eff_os,
            "node": _mask_node(node, node.get("source", "vault")),
            "transport": transport_name,
            "remote_dir": _normalize_remote_path(dst_remote, eff_os),
            "uploaded_files": uploaded,
            "total_bytes": total,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        }
    except Exception as exc:
        return {
            "ok": False,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "error": _scrub(f"{type(exc).__name__}: {exc}", secrets),
        }


def remote_download(
    node_ref: str | None,
    src_remote: str,
    dst_local: str,
    *,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
    timeout: float = 60.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict:
    gate = _remote_gate_error(home)
    if gate:
        return gate
    t0 = time.perf_counter()
    dst_p = Path(dst_local)
    secrets: list[str] = []
    try:
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        eff_os = _normalize_os_type(os_type or node.get("osType"))
        secrets = _node_secrets(node)
        if _use_winrm(node):
            eff_os = "windows"
            session = _connect_winrm(node, timeout)
            downloaded, total = _winrm_download(session, src_remote, dst_p, max_bytes)
            transport_name = "winrm"
        elif _use_openssh(node):
            downloaded, total = _openssh_scp_download(node, _normalize_remote_path(src_remote, eff_os), dst_p, timeout, ssh_config_path)
            transport_name = "openssh"
        else:
            client = _connect_paramiko(node, timeout)
            try:
                sftp = client.open_sftp()
                try:
                    downloaded, total = _paramiko_download(sftp, src_remote, dst_p, max_bytes, eff_os)
                finally:
                    sftp.close()
            finally:
                client.close()
            transport_name = "paramiko"
        return {
            "ok": True,
            "os_type": eff_os,
            "node": _mask_node(node, node.get("source", "vault")),
            "transport": transport_name,
            "local_dir": str(dst_p.resolve()),
            "downloaded_files": downloaded,
            "total_bytes": total,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        }
    except Exception as exc:
        return {
            "ok": False,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "error": _scrub(f"{type(exc).__name__}: {exc}", secrets),
        }


def remote_exec(
    node_ref: str | None = None,
    cmd: str | None = None,
    *,
    script_file: str | None = None,
    use_stdin: bool = False,
    stage: str | None = None,
    workdir: str | None = None,
    pull_src: str | None = None,
    pull_dst: str | None = None,
    env_vars: list[str] | None = None,
    run_python: bool = False,
    timeout: float = 60.0,
    max_out: int = DEFAULT_MAX_OUT,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
) -> dict:
    gate = _remote_gate_error(home)
    if gate:
        return gate
    has_pull = bool(pull_src or pull_dst)
    if has_pull and (not pull_src or not pull_dst):
        return {"ok": False, "exit_code": 1, "timed_out": False, "error": "both --pull-src and --pull-dst are required"}
    try:
        env_prefix = _format_env_exports(env_vars)
    except ValueError as exc:
        return {"ok": False, "exit_code": 1, "timed_out": False, "error": str(exc)}

    if script_file:
        sp = Path(script_file)
        if not sp.is_file():
            return {"ok": False, "exit_code": 1, "timed_out": False, "error": f"script file not found: {script_file}"}
        body_text = sp.read_text(encoding="utf-8", errors="replace")
    elif cmd is not None:
        body_text = str(cmd)
    elif use_stdin:
        body_text = sys.stdin.read()
    else:
        return {"ok": False, "exit_code": 1, "timed_out": False, "error": "provide --cmd, --script, or --stdin"}

    t0 = time.perf_counter()
    secrets: list[str] = []
    try:
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        secrets = _node_secrets(node)
    except Exception as exc:
        return {"ok": False, "exit_code": 1, "timed_out": False, "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1), "error": str(exc)}

    eff_os = "windows" if _use_winrm(node) else _normalize_os_type(os_type or node.get("osType"))
    is_win = eff_os == "windows"
    wd_base = _normalize_remote_path(str(node.get("workdir") or _default_workdir_for_os(eff_os)), eff_os).rstrip("/")
    if workdir:
        wd_remote = _normalize_remote_path(str(workdir), eff_os)
    elif stage:
        short_h = hashlib.sha256(str(Path(stage).resolve()).encode("utf-8")).hexdigest()[:10]
        wd_remote = _join_remote_path(wd_base, f"ctf-{short_h}", eff_os)
    else:
        wd_remote = wd_base

    staged_info: list[dict] = []
    pulled_info: list[dict] = []
    t_lim = max(1, int(round(float(timeout))))
    temp_win_script = ""

    if is_win:
        if run_python:
            py_b64 = base64.b64encode(body_text.replace("\r\n", "\n").encode("utf-8")).decode("ascii")
            tmp_py_name = f".vg_py_{uuid.uuid4().hex[:10]}.py"
            py_body = (
                f"$tmpPy = Join-Path (Get-Location).Path {_ps_quote(tmp_py_name)}\n"
                f"[System.IO.File]::WriteAllBytes($tmpPy, [Convert]::FromBase64String({_ps_quote(py_b64)}))\n"
                "try {\n"
                "  $pyExe = (Get-Command python -ErrorAction SilentlyContinue).Source\n"
                "  if (-not $pyExe) { $pyExe = 'python' }\n"
                "  & $pyExe -X utf8 $tmpPy\n"
                "  $pyRc = $LASTEXITCODE\n"
                "} finally {\n"
                "  if (Test-Path -LiteralPath $tmpPy) { Remove-Item -LiteralPath $tmpPy -Force -ErrorAction SilentlyContinue }\n"
                "}\n"
                "exit $pyRc\n"
            )
            ps_full = _build_windows_ps_script(py_body, wd_remote, env_vars)
        else:
            ps_full = _build_windows_ps_script(body_text, wd_remote, env_vars)
        bootstrap = _encode_ps_command(ps_full)
        lf_bytes = b""
    else:
        if run_python:
            tmp_py = f"/tmp/.vg_py_{uuid.uuid4().hex[:12]}.py"
            q_tmp = shlex.quote(tmp_py)
            q_wd = shlex.quote(wd_remote)
            bootstrap = f"trap 'rm -f {q_tmp}' EXIT; {env_prefix}cat > {q_tmp}; mkdir -p {q_wd}; cd {q_wd}; timeout {t_lim} python3 -X utf8 {q_tmp} < /dev/null"
            lf_bytes = body_text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
        else:
            tmp_sh = f"/tmp/.vg_ssh_{uuid.uuid4().hex[:12]}.sh"
            q_tmp = shlex.quote(tmp_sh)
            q_wd = shlex.quote(wd_remote)
            bootstrap = f"trap 'rm -f {q_tmp}' EXIT; cat > {q_tmp}; chmod 700 {q_tmp}; mkdir -p {q_wd}; cd {q_wd}; timeout {t_lim} bash {q_tmp} < /dev/null"
            lf_bytes = (env_prefix + body_text).replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")

    try:
        if _use_winrm(node):
            transport_name = "winrm"
            try:
                session = _connect_winrm(node, timeout)
                if stage:
                    staged_info, _ = _winrm_upload(session, Path(stage), wd_remote, DEFAULT_MAX_BYTES)
                rc, out_txt, err_txt = _winrm_run_ps(session, ps_full, wd_remote, timeout=timeout)
                timed_out = rc == 124
                if rc == 0 and has_pull:
                    psrc = str(pull_src).replace("\\", "/")
                    if not (psrc.startswith("/") or re.match(r"^[A-Za-z]:/", psrc)):
                        psrc = _join_remote_path(wd_remote, psrc.lstrip("./"), "windows")
                    pulled_info, _ = _winrm_download(session, psrc, Path(str(pull_dst)), DEFAULT_MAX_BYTES)
            except Exception as exc_w:
                _evict_winrm_session(node)
                raise exc_w
        elif _use_openssh(node):
            transport_name = "openssh"
            if stage:
                up = remote_upload(node_ref, stage, wd_remote, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=eff_os, timeout=timeout)
                if not up.get("ok"):
                    return {**up, "exit_code": 1, "timed_out": False, "workdir": wd_remote}
                staged_info = up.get("uploaded_files") or []
            if is_win and not bootstrap:
                import tempfile as _tf
                with _tf.NamedTemporaryFile("w", suffix=".ps1", delete=False, encoding="utf-8-sig") as tf:
                    tf.write(ps_full)
                    temp_local_ps = tf.name
                try:
                    up_ps = remote_upload(node_ref, temp_local_ps, wd_remote, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type="windows", timeout=timeout)
                    temp_win_script = up_ps["uploaded_files"][0]["remote"]
                    win_ps_path = temp_win_script.replace("/", "\\")
                    bootstrap = f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {_ps_quote(win_ps_path)}"
                finally:
                    try:
                        os.unlink(temp_local_ps)
                    except OSError:
                        pass
            ssh_opts, target = _openssh_target_args(node, timeout, ssh_config_path)
            r = subprocess.run(["ssh", *ssh_opts, target, bootstrap], input=lf_bytes, capture_output=True, timeout=t_lim + 15)
            rc = int(r.returncode)
            timed_out = rc == 124
            out_txt = r.stdout.decode("utf-8", errors="replace")
            err_txt = r.stderr.decode("utf-8", errors="replace")
            if rc == 0 and has_pull:
                psrc = str(pull_src).replace("\\", "/")
                if not (psrc.startswith("/") or re.match(r"^[A-Za-z]:/", psrc)):
                    psrc = _join_remote_path(wd_remote, psrc.lstrip("./"), eff_os)
                dl = remote_download(node_ref, psrc, str(pull_dst), home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=eff_os, timeout=timeout)
                if not dl.get("ok"):
                    return {"ok": False, "exit_code": 1, "timed_out": False, "node": _mask_node(node, node.get("source", "vault")), "os_type": eff_os, "workdir": wd_remote, "staged": staged_info, "pulled": [], "error": dl.get("error")}
                pulled_info = dl.get("downloaded_files") or []
        else:
            transport_name = "paramiko"
            client = _connect_paramiko(node, timeout)
            try:
                if stage:
                    sftp = client.open_sftp()
                    try:
                        staged_info, _ = _paramiko_upload(sftp, Path(stage), wd_remote, DEFAULT_MAX_BYTES, eff_os)
                    finally:
                        sftp.close()
                if is_win and not bootstrap:
                    import io as _io
                    temp_win_script = _join_remote_path(wd_remote, f".vg_ps_{uuid.uuid4().hex[:10]}.ps1", "windows")
                    sftp = client.open_sftp()
                    try:
                        _sftp_makedirs(sftp, wd_remote, "windows")
                        sftp.putfo(_io.BytesIO(ps_full.encode("utf-8-sig")), temp_win_script)
                    finally:
                        sftp.close()
                    win_ps_path = temp_win_script.replace("/", "\\")
                    bootstrap = f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {_ps_quote(win_ps_path)}"
                try:
                    rc, timed_out, out_txt, err_txt = _paramiko_run_script(client, bootstrap, lf_bytes, t_lim)
                finally:
                    if temp_win_script:
                        try:
                            sftp = client.open_sftp()
                            sftp.remove(temp_win_script)
                            sftp.close()
                        except Exception:
                            pass
                if rc == 0 and has_pull:
                    psrc = str(pull_src).replace("\\", "/")
                    if not (psrc.startswith("/") or re.match(r"^[A-Za-z]:/", psrc)):
                        psrc = _join_remote_path(wd_remote, psrc.lstrip("./"), eff_os)
                    sftp = client.open_sftp()
                    try:
                        pulled_info, _ = _paramiko_download(sftp, psrc, Path(str(pull_dst)), DEFAULT_MAX_BYTES, eff_os)
                    finally:
                        sftp.close()
            finally:
                client.close()

        out_txt = _scrub(out_txt, secrets)
        err_txt = _scrub(err_txt, secrets)
        if len(out_txt) > max_out:
            out_txt = out_txt[:max_out] + "\n...[truncated]"
        if len(err_txt) > max_out:
            err_txt = err_txt[:max_out] + "\n...[truncated]"
        return {
            "ok": rc == 0,
            "exit_code": rc,
            "timed_out": timed_out,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "os_type": eff_os,
            "node": _mask_node(node, node.get("source", "vault")),
            "transport": transport_name,
            "workdir": wd_remote,
            "staged": staged_info,
            "pulled": pulled_info,
            "stdout": out_txt,
            "stderr": err_txt,
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "exit_code": 124,
            "timed_out": True,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "node": _mask_node(node, node.get("source", "vault")),
            "workdir": wd_remote,
            "staged": staged_info,
            "pulled": pulled_info,
            "stdout": "",
            "stderr": "remote command timed out",
        }
    except Exception as exc:
        ename = type(exc).__name__
        emsg = _scrub(f"{ename}: {exc}", secrets)
        is_timeout = any(tok in ename.lower() for tok in ("timeout",)) or "timed out" in str(exc).lower()
        return {
            "ok": False,
            "exit_code": 124 if is_timeout else 1,
            "timed_out": is_timeout,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "node": _mask_node(node, node.get("source", "vault")),
            "workdir": wd_remote,
            "staged": staged_info,
            "pulled": pulled_info,
            "error": emsg,
        }


def _win_exec_ps(
    node: dict,
    ps_script: str,
    workdir: str,
    timeout: float,
    ssh_config_path: str | Path | None = None,
) -> tuple[int, str, str, str]:
    """Execute a PowerShell script on a Windows node via WinRM, Paramiko SSH, or OpenSSH."""
    t_lim = max(1, int(round(float(timeout))))
    if _use_winrm(node):
        session = _connect_winrm(node, timeout)
        rc, out_txt, err_txt = _winrm_run_ps(session, ps_script, workdir, timeout=timeout)
        return rc, out_txt, err_txt, "winrm"
    bootstrap = _encode_ps_command(ps_script)
    if _use_openssh(node):
        temp_win_script = ""
        if not bootstrap:
            import tempfile as _tf
            with _tf.NamedTemporaryFile("w", suffix=".ps1", delete=False, encoding="utf-8-sig") as tf:
                tf.write(ps_script)
                local_tmp = tf.name
            try:
                up = remote_upload(node.get("id") or node.get("name"), local_tmp, workdir, ssh_config_path=ssh_config_path, os_type="windows", timeout=timeout)
                if not up.get("ok"):
                    raise RuntimeError(str(up.get("error") or "openssh ps1 upload failed"))
                temp_win_script = up["uploaded_files"][0]["remote"]
                bootstrap = f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {_ps_quote(temp_win_script.replace('/', chr(92)))}"
            finally:
                try:
                    os.unlink(local_tmp)
                except OSError:
                    pass
        ssh_opts, target = _openssh_target_args(node, timeout, ssh_config_path)
        try:
            r = subprocess.run(["ssh", *ssh_opts, target, bootstrap], capture_output=True, timeout=t_lim + 15)
            return int(r.returncode), _decode_winrm_bytes(r.stdout), _clean_winrm_stderr(r.stderr), "openssh"
        finally:
            if temp_win_script:
                try:
                    subprocess.run(["ssh", *ssh_opts, target, f'del /f /q "{temp_win_script.replace("/", chr(92))}"'], capture_output=True, timeout=10)
                except Exception:
                    pass
    client = _connect_paramiko(node, timeout)
    temp_win_script = ""
    try:
        if not bootstrap:
            temp_win_script = _join_remote_path(workdir, f".vg_ps_{uuid.uuid4().hex[:10]}.ps1", "windows")
            sftp = client.open_sftp()
            try:
                _sftp_makedirs(sftp, workdir, "windows")
                sftp.putfo(io.BytesIO(ps_script.encode("utf-8-sig")), temp_win_script)
            finally:
                sftp.close()
            bootstrap = f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {_ps_quote(temp_win_script.replace('/', chr(92)))}"
        rc, timed_out, out_txt, err_txt = _paramiko_run_script(client, bootstrap, b"", t_lim)
        if timed_out:
            rc = 124
        return int(rc), _decode_winrm_bytes(out_txt), _clean_winrm_stderr(err_txt), "paramiko"
    finally:
        if temp_win_script:
            try:
                sftp = client.open_sftp()
                sftp.remove(temp_win_script)
                sftp.close()
            except Exception:
                pass
        client.close()


def _win_write_files(
    node: dict,
    files_map: dict[str, bytes],
    workdir: str,
    timeout: float,
    stage: str | None = None,
) -> tuple[list[dict], str]:
    """Write multiple files (and optional staged dir) to a Windows node via WinRM or SFTP."""
    staged_info: list[dict] = []
    if _use_winrm(node):
        session = _connect_winrm(node, timeout)
        if stage:
            staged_info, _ = _winrm_upload(session, Path(stage), workdir, DEFAULT_MAX_BYTES)
        for rem_path, raw in files_map.items():
            _winrm_upload_bytes(session, raw, rem_path.replace("/", "\\"), timeout=min(60.0, timeout))
        return staged_info, "winrm"
    client = _connect_paramiko(node, timeout)
    try:
        sftp = client.open_sftp()
        try:
            if stage:
                staged_info, _ = _paramiko_upload(sftp, Path(stage), workdir, DEFAULT_MAX_BYTES, "windows")
            for rem_path, raw in files_map.items():
                norm_p = _normalize_remote_path(rem_path, "windows")
                parent = posixpath.dirname(norm_p)
                if parent:
                    _sftp_makedirs(sftp, parent, "windows")
                sftp.putfo(io.BytesIO(raw), norm_p)
        finally:
            sftp.close()
    finally:
        client.close()
    return staged_info, "paramiko"


def _job_id_ok(job_id: str) -> str:
    jid = str(job_id or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{3,48}", jid):
        raise ValueError(f"invalid job_id: {jid!r}")
    return jid


def remote_bg_start(
    node_ref: str | None = None,
    cmd: str | None = None,
    *,
    script_file: str | None = None,
    use_stdin: bool = False,
    run_python: bool = False,
    stage: str | None = None,
    workdir: str | None = None,
    env_vars: list[str] | None = None,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
    timeout: float = 60.0,
) -> dict:
    """Launch a detached background compute job on a remote Windows/Linux node."""
    gate = _remote_gate_error(home)
    if gate:
        return gate
    t0 = time.perf_counter()
    secrets: list[str] = []
    if script_file:
        sp = Path(script_file)
        if not sp.is_file():
            return {"ok": False, "error": f"script file not found: {script_file}"}
        body_text = sp.read_text(encoding="utf-8", errors="replace")
    elif cmd is not None:
        body_text = str(cmd)
    elif use_stdin:
        body_text = sys.stdin.read()
    else:
        return {"ok": False, "error": "provide --cmd, --script, or --stdin"}

    try:
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        secrets = _node_secrets(node)
        eff_os = "windows" if _use_winrm(node) else _normalize_os_type(os_type or node.get("osType"))
        is_win = eff_os == "windows"
        wd_base = _normalize_remote_path(str(node.get("workdir") or _default_workdir_for_os(eff_os)), eff_os).rstrip("/")
        if workdir:
            wd_remote = _normalize_remote_path(str(workdir), eff_os)
        elif stage:
            short_h = hashlib.sha256(str(Path(stage).resolve()).encode("utf-8")).hexdigest()[:10]
            wd_remote = _join_remote_path(wd_base, f"ctf-{short_h}", eff_os)
        else:
            wd_remote = wd_base
        job_id = f"job-{time.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        job_dir = _join_remote_path(wd_base, f".vg-jobs/{job_id}", eff_os)
        meta = {
            "job_id": job_id,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "started_epoch": time.time(),
            "workdir": wd_remote,
            "python": bool(run_python),
            "os_type": eff_os,
            "cmd_preview": _scrub(body_text.strip()[:240], secrets),
        }
        staged_info: list[dict] = []

        if is_win:
            jd_win = job_dir.replace("/", "\\")
            wd_win = wd_remote.replace("/", "\\")
            env_block = _format_ps_env(env_vars)
            inner_cmd = ""
            payload_bytes: bytes | None = None
            if run_python:
                payload_bytes = body_text.replace("\r\n", "\n").encode("utf-8")
                inner_cmd = (
                    "$pyExe = (Get-Command python -ErrorAction SilentlyContinue).Source\n"
                    "if (-not $pyExe) { $pyExe = 'python' }\n"
                    f"& $pyExe -X utf8 {_ps_quote(jd_win + '\\payload.py')} 1> {_ps_quote(jd_win + '\\stdout.log')} 2> {_ps_quote(jd_win + '\\stderr.log')}\n"
                    "$rc = if ($LASTEXITCODE -ne $null) { [int]$LASTEXITCODE } else { 0 }\n"
                )
            else:
                payload_bytes = body_text.replace("\r\n", "\n").encode("utf-8-sig")
                inner_cmd = (
                    f"& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {_ps_quote(jd_win + '\\payload.ps1')} 1> {_ps_quote(jd_win + '\\stdout.log')} 2> {_ps_quote(jd_win + '\\stderr.log')}\n"
                    "$rc = if ($LASTEXITCODE -ne $null) { [int]$LASTEXITCODE } elseif ($?) { 0 } else { 1 }\n"
                )
            run_ps = (
                "$ErrorActionPreference = 'Continue'\n"
                "$ProgressPreference = 'SilentlyContinue'\n"
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
                "if (-not $env:OMP_NUM_THREADS) { $env:OMP_NUM_THREADS = '20' }\n"
                "if (-not $env:MKL_NUM_THREADS) { $env:MKL_NUM_THREADS = '20' }\n"
                "if (-not $env:OPENBLAS_NUM_THREADS) { $env:OPENBLAS_NUM_THREADS = '20' }\n"
                "if (-not $env:NUMEXPR_NUM_THREADS) { $env:NUMEXPR_NUM_THREADS = '20' }\n"
                "if (-not $env:PYTHONUNBUFFERED) { $env:PYTHONUNBUFFERED = '1' }\n"
                f"New-Item -ItemType Directory -Force -Path {_ps_quote(wd_win)} | Out-Null\n"
                f"Set-Location -LiteralPath {_ps_quote(wd_win)}\n"
                f"{env_block}"
                "$rc = 1\n"
                "try {\n"
                f"{inner_cmd}"
                "} finally {\n"
                f"  Set-Content -LiteralPath {_ps_quote(jd_win + '\\exit_code.txt')} -Value $rc -NoNewline -Encoding ascii\n"
                "}\n"
            )
            launch_ps = (
                "$ProgressPreference='SilentlyContinue'\n"
                f"New-Item -ItemType Directory -Force -Path {_ps_quote(jd_win)} | Out-Null\n"
                f"New-Item -ItemType Directory -Force -Path {_ps_quote(wd_win)} | Out-Null\n"
                f"$cmdLine = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"' + {_ps_quote(jd_win + '\\run.ps1')} + '\"'\n"
                f"$cim = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{ CommandLine = $cmdLine; CurrentDirectory = {_ps_quote(wd_win)} }}\n"
                "if ($cim -and $cim.ReturnValue -eq 0 -and $cim.ProcessId) {\n"
                "  $pidOut = [int]$cim.ProcessId\n"
                "} else {\n"
                f"  $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',{_ps_quote(jd_win + '\\run.ps1')}) -WorkingDirectory {_ps_quote(wd_win)} -WindowStyle Hidden -PassThru\n"
                "  $pidOut = [int]$proc.Id\n"
                "}\n"
                f"Set-Content -LiteralPath {_ps_quote(jd_win + '\\pid.txt')} -Value $pidOut -NoNewline -Encoding ascii\n"
                "Write-Output $pidOut\n"
            )
            payload_remote = job_dir + ("/payload.py" if run_python else "/payload.ps1")
            staged_info, transport_name = _win_write_files(
                node,
                {
                    job_dir + "/meta.json": json.dumps(meta, ensure_ascii=False).encode("utf-8"),
                    payload_remote: payload_bytes,
                    job_dir + "/run.ps1": run_ps.encode("utf-8-sig"),
                },
                wd_remote,
                timeout=max(30.0, timeout),
                stage=stage,
            )
            rc_l, out_l, err_l, _ = _win_exec_ps(node, launch_ps, wd_remote, timeout=30.0, ssh_config_path=ssh_config_path)
            if rc_l != 0:
                raise RuntimeError(f"bg launch failed ({rc_l}): {err_l[:300]}")
            pid = int((out_l.strip().splitlines() or ["0"])[-1].strip() or "0")
        else:
            env_prefix = _format_env_exports(env_vars)
            payload_name = "payload.py" if run_python else "payload.sh"
            exec_line = f"python3 -X utf8 {shlex.quote(job_dir + '/' + payload_name)}" if run_python else f"bash {shlex.quote(job_dir + '/' + payload_name)}"
            run_sh = (
                "#!/usr/bin/env bash\n"
                f"cd {shlex.quote(wd_remote)} || exit 1\n"
                f"{env_prefix}"
                f"{exec_line} > {shlex.quote(job_dir + '/stdout.log')} 2> {shlex.quote(job_dir + '/stderr.log')}\n"
                "rc=$?\n"
                f"printf '%s' \"$rc\" > {shlex.quote(job_dir + '/exit_code.txt')}\n"
            )
            if stage:
                up = remote_upload(node_ref, stage, wd_remote, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=eff_os, timeout=timeout)
                if not up.get("ok"):
                    return up
                staged_info = up.get("uploaded_files") or []
            b64_meta = base64.b64encode(json.dumps(meta, ensure_ascii=False).encode("utf-8")).decode("ascii")
            b64_pl = base64.b64encode(body_text.replace("\r\n", "\n").encode("utf-8")).decode("ascii")
            b64_run = base64.b64encode(run_sh.encode("utf-8")).decode("ascii")
            start_sh = (
                f"mkdir -p {shlex.quote(job_dir)} {shlex.quote(wd_remote)}\n"
                f"echo {b64_meta} | base64 -d > {shlex.quote(job_dir + '/meta.json')}\n"
                f"echo {b64_pl} | base64 -d > {shlex.quote(job_dir + '/' + payload_name)}\n"
                f"echo {b64_run} | base64 -d > {shlex.quote(job_dir + '/run.sh')}\n"
                f"chmod 700 {shlex.quote(job_dir + '/run.sh')} {shlex.quote(job_dir + '/' + payload_name)}\n"
                f"nohup setsid bash {shlex.quote(job_dir + '/run.sh')} </dev/null >/dev/null 2>&1 & echo $! > {shlex.quote(job_dir + '/pid.txt')}\n"
                f"cat {shlex.quote(job_dir + '/pid.txt')}\n"
            )
            er = remote_exec(node_ref, cmd=start_sh, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type="linux", timeout=30.0)
            if not er.get("ok"):
                return er
            pid = int((str(er.get("stdout") or "").strip().splitlines() or ["0"])[-1] or "0")
            transport_name = str(er.get("transport") or "ssh")

        return {
            "ok": True,
            "job_id": job_id,
            "pid": pid,
            "os_type": eff_os,
            "transport": transport_name,
            "job_dir": job_dir,
            "workdir": wd_remote,
            "staged": staged_info,
            "node": _mask_node(node, node.get("source", "vault")),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        }
    except Exception as exc:
        _evict_winrm_session(node) if "node" in locals() else None
        return {"ok": False, "error": _scrub(f"{type(exc).__name__}: {exc}", secrets), "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1)}


def remote_bg_status(
    node_ref: str | None,
    job_id: str,
    *,
    tail_bytes: int = 8192,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
    timeout: float = 30.0,
) -> dict:
    """Query status, live RAM/CPU metrics, and stdout/stderr tail of a remote background job."""
    gate = _remote_gate_error(home)
    if gate:
        return gate
    secrets: list[str] = []
    try:
        jid = _job_id_ok(job_id)
        tb = max(256, min(65536, int(tail_bytes)))
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        secrets = _node_secrets(node)
        eff_os = "windows" if _use_winrm(node) else _normalize_os_type(os_type or node.get("osType"))
        wd_base = _normalize_remote_path(str(node.get("workdir") or _default_workdir_for_os(eff_os)), eff_os).rstrip("/")
        job_dir = _join_remote_path(wd_base, f".vg-jobs/{jid}", eff_os)

        if eff_os == "windows":
            jd_win = job_dir.replace("/", "\\")
            ps = (
                "$ProgressPreference='SilentlyContinue'\n"
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n"
                f"$jd={_ps_quote(jd_win)}\n"
                "if (-not (Test-Path -LiteralPath $jd)) { Write-Output '{\"state\":\"missing\"}'; exit 0 }\n"
                "function Read-Tail($p,$max) {\n"
                "  if (-not (Test-Path -LiteralPath $p)) { return '' }\n"
                "  $fs=[System.IO.File]::Open($p,[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::ReadWrite)\n"
                "  try {\n"
                "    $len=$fs.Length; if ($len -gt $max) { $fs.Seek(-$max,[System.IO.SeekOrigin]::End) | Out-Null; $buf=New-Object byte[] $max } else { $buf=New-Object byte[] $len }\n"
                "    $n=$fs.Read($buf,0,$buf.Length)\n"
                "    if ($n -le 0) { return '' }\n"
                "    $nulls = 0; for ($i=0; $i -lt $n; $i++) { if ($buf[$i] -eq 0) { $nulls++ } }\n"
                "    if (($n -ge 2 -and $buf[0] -eq 255 -and $buf[1] -eq 254) -or ($n -ge 4 -and ($n % 2 -eq 0) -and $nulls -gt ($n / 4))) {\n"
                "      return ([System.Text.Encoding]::Unicode.GetString($buf,0,$n)).TrimStart([char]0xFEFF)\n"
                "    }\n"
                "    return [System.Text.Encoding]::UTF8.GetString($buf,0,$n)\n"
                "  } finally { $fs.Dispose() }\n"
                "}\n"
                "$meta = if (Test-Path \"$jd\\meta.json\") { Get-Content -Raw -LiteralPath \"$jd\\meta.json\" | ConvertFrom-Json } else { $null }\n"
                "$pidv = if (Test-Path \"$jd\\pid.txt\") { [int]((Get-Content -Raw -LiteralPath \"$jd\\pid.txt\").Trim()) } else { 0 }\n"
                "$ec = if (Test-Path \"$jd\\exit_code.txt\") { (Get-Content -Raw -LiteralPath \"$jd\\exit_code.txt\").Trim() } else { '' }\n"
                "$proc = if ($pidv -gt 0) { Get-Process -Id $pidv -ErrorAction SilentlyContinue } else { $null }\n"
                "$state = if ($ec -ne '') { 'done' } elseif ($proc) { 'running' } else { 'done' }\n"
                "$rss_mb = if ($proc) { [math]::Round($proc.WorkingSet64 / 1MB, 1) } else { 0 }\n"
                "$cpu_s = if ($proc) { [math]::Round($proc.CPU, 2) } else { 0 }\n"
                "$elapsed_s = if ($meta -and $meta.started_epoch) { [math]::Round(([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [double]$meta.started_epoch), 1) } else { 0 }\n"
                "$obj = [ordered]@{\n"
                "  state=$state; pid=$pidv; exit_code=$(if ($ec -ne '') { [int]$ec } else { $null });\n"
                "  rss_mb=$rss_mb; cpu_s=$cpu_s; elapsed_s=$elapsed_s; meta=$meta;\n"
                f"  stdout_tail=(Read-Tail \"$jd\\stdout.log\" {tb}); stderr_tail=(Read-Tail \"$jd\\stderr.log\" {tb})\n"
                "}\n"
                "ConvertTo-Json -InputObject $obj -Depth 5 -Compress\n"
            )
            rc, out_txt, err_txt, _ = _win_exec_ps(node, ps, wd_base, timeout=timeout, ssh_config_path=ssh_config_path)
            if rc != 0:
                raise RuntimeError(f"bg-status failed ({rc}): {err_txt[:300]}")
            info = json.loads(out_txt.strip() or '{"state":"missing"}')
        else:
            sh = (
                f"jd={shlex.quote(job_dir)}\n"
                "if [ ! -d \"$jd\" ]; then echo '{\"state\":\"missing\"}'; exit 0; fi\n"
                "python3 - <<PY\n"
                "import json, os, time\n"
                f"jd = {job_dir!r}; tb = {tb}\n"
                "def rtail(p):\n"
                "    if not os.path.isfile(p): return ''\n"
                "    sz = os.path.getsize(p)\n"
                "    with open(p, 'rb') as f:\n"
                "        if sz > tb: f.seek(-tb, 2)\n"
                "        return f.read().decode('utf-8', 'replace')\n"
                "meta = json.loads(open(jd+'/meta.json').read()) if os.path.isfile(jd+'/meta.json') else None\n"
                "pidv = int(open(jd+'/pid.txt').read().strip() or 0) if os.path.isfile(jd+'/pid.txt') else 0\n"
                "ec_s = open(jd+'/exit_code.txt').read().strip() if os.path.isfile(jd+'/exit_code.txt') else ''\n"
                "alive = False\n"
                "if pidv > 0:\n"
                "    try: os.kill(pidv, 0); alive = True\n"
                "    except OSError: pass\n"
                "state = 'done' if ec_s != '' else ('running' if alive else 'done')\n"
                "elapsed = round(time.time() - float(meta['started_epoch']), 1) if (meta and meta.get('started_epoch')) else 0\n"
                "print(json.dumps({'state': state, 'pid': pidv, 'exit_code': (int(ec_s) if ec_s != '' else None), 'elapsed_s': elapsed, 'meta': meta, 'stdout_tail': rtail(jd+'/stdout.log'), 'stderr_tail': rtail(jd+'/stderr.log')}))\n"
                "PY\n"
            )
            er = remote_exec(node_ref, cmd=sh, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type="linux", timeout=timeout)
            if not er.get("ok"):
                return er
            info = json.loads(str(er.get("stdout") or "").strip().splitlines()[-1] or '{"state":"missing"}')

        if isinstance(info.get("stdout_tail"), str):
            info["stdout_tail"] = _scrub(info["stdout_tail"], secrets)
        if isinstance(info.get("stderr_tail"), str):
            info["stderr_tail"] = _scrub(info["stderr_tail"], secrets)
        return {"ok": True, "job_id": jid, "job_dir": job_dir, **info}
    except Exception as exc:
        _evict_winrm_session(node) if "node" in locals() else None
        return {"ok": False, "error": _scrub(f"{type(exc).__name__}: {exc}", secrets)}


def remote_bg_list(
    node_ref: str | None = None,
    *,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
    timeout: float = 20.0,
) -> dict:
    gate = _remote_gate_error(home)
    if gate:
        return gate
    secrets: list[str] = []
    try:
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        secrets = _node_secrets(node)
        eff_os = "windows" if _use_winrm(node) else _normalize_os_type(os_type or node.get("osType"))
        wd_base = _normalize_remote_path(str(node.get("workdir") or _default_workdir_for_os(eff_os)), eff_os).rstrip("/")
        jobs_root = _join_remote_path(wd_base, ".vg-jobs", eff_os)
        if eff_os == "windows":
            jr_win = jobs_root.replace("/", "\\")
            ps = (
                "$ProgressPreference='SilentlyContinue'\n"
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n"
                f"$root={_ps_quote(jr_win)}\n"
                "if (-not (Test-Path -LiteralPath $root)) { Write-Output '[]'; exit 0 }\n"
                "$items = @(Get-ChildItem -LiteralPath $root -Directory | Sort-Object Name -Descending | Select-Object -First 20 | ForEach-Object {\n"
                "  $jd=$_.FullName\n"
                "  $pidv = if (Test-Path \"$jd\\pid.txt\") { [int]((Get-Content -Raw -LiteralPath \"$jd\\pid.txt\").Trim()) } else { 0 }\n"
                "  $ec = if (Test-Path \"$jd\\exit_code.txt\") { (Get-Content -Raw -LiteralPath \"$jd\\exit_code.txt\").Trim() } else { '' }\n"
                "  $proc = if ($pidv -gt 0 -and $ec -eq '') { Get-Process -Id $pidv -ErrorAction SilentlyContinue } else { $null }\n"
                "  $meta = if (Test-Path \"$jd\\meta.json\") { Get-Content -Raw -LiteralPath \"$jd\\meta.json\" | ConvertFrom-Json } else { $null }\n"
                "  [ordered]@{ job_id=$_.Name; pid=$pidv; state=$(if ($ec -ne '') {'done'} elseif ($proc) {'running'} else {'done'}); exit_code=$(if ($ec -ne '') {[int]$ec} else {$null}); started_at=$(if ($meta) {$meta.started_at} else {''}) }\n"
                "})\n"
                "if ($items.Count -eq 0) { Write-Output '[]' } else { ConvertTo-Json -InputObject $items -Compress }\n"
            )
            rc, out_txt, err_txt, _ = _win_exec_ps(node, ps, wd_base, timeout=timeout, ssh_config_path=ssh_config_path)
            if rc != 0:
                raise RuntimeError(f"bg-list failed ({rc}): {err_txt[:300]}")
            arr = json.loads(out_txt.strip() or "[]")
            if isinstance(arr, dict):
                arr = [arr]
        else:
            sh = (
                "python3 - <<PY\n"
                "import json, os\n"
                f"root = {jobs_root!r}\n"
                "out = []\n"
                "if os.path.isdir(root):\n"
                "    for name in sorted(os.listdir(root), reverse=True)[:20]:\n"
                "        jd = os.path.join(root, name)\n"
                "        if not os.path.isdir(jd): continue\n"
                "        pidv = int(open(jd+'/pid.txt').read().strip() or 0) if os.path.isfile(jd+'/pid.txt') else 0\n"
                "        ec = open(jd+'/exit_code.txt').read().strip() if os.path.isfile(jd+'/exit_code.txt') else ''\n"
                "        meta = json.loads(open(jd+'/meta.json').read()) if os.path.isfile(jd+'/meta.json') else {}\n"
                "        alive = False\n"
                "        if pidv > 0 and ec == '':\n"
                "            try: os.kill(pidv, 0); alive = True\n"
                "            except OSError: pass\n"
                "        out.append({'job_id': name, 'pid': pidv, 'state': ('done' if ec != '' else ('running' if alive else 'done')), 'exit_code': (int(ec) if ec != '' else None), 'started_at': meta.get('started_at', '')})\n"
                "print(json.dumps(out))\n"
                "PY\n"
            )
            er = remote_exec(node_ref, cmd=sh, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type="linux", timeout=timeout)
            if not er.get("ok"):
                return er
            arr = json.loads(str(er.get("stdout") or "[]").strip().splitlines()[-1])
        return {"ok": True, "jobs": arr, "count": len(arr)}
    except Exception as exc:
        _evict_winrm_session(node) if "node" in locals() else None
        return {"ok": False, "error": _scrub(f"{type(exc).__name__}: {exc}", secrets)}


def remote_bg_kill(
    node_ref: str | None,
    job_id: str,
    *,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
    timeout: float = 20.0,
) -> dict:
    gate = _remote_gate_error(home)
    if gate:
        return gate
    secrets: list[str] = []
    try:
        jid = _job_id_ok(job_id)
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        secrets = _node_secrets(node)
        eff_os = "windows" if _use_winrm(node) else _normalize_os_type(os_type or node.get("osType"))
        wd_base = _normalize_remote_path(str(node.get("workdir") or _default_workdir_for_os(eff_os)), eff_os).rstrip("/")
        job_dir = _join_remote_path(wd_base, f".vg-jobs/{jid}", eff_os)
        if eff_os == "windows":
            jd_win = job_dir.replace("/", "\\")
            ps = (
                "$ProgressPreference='SilentlyContinue'\n"
                f"$jd={_ps_quote(jd_win)}\n"
                "if (-not (Test-Path -LiteralPath $jd)) { Write-Output 'missing'; exit 0 }\n"
                "$pidv = if (Test-Path \"$jd\\pid.txt\") { [int]((Get-Content -Raw -LiteralPath \"$jd\\pid.txt\").Trim()) } else { 0 }\n"
                "if ($pidv -gt 0) { taskkill.exe /PID $pidv /T /F 2>&1 | Out-Null }\n"
                "if (-not (Test-Path \"$jd\\exit_code.txt\")) { Set-Content -LiteralPath \"$jd\\exit_code.txt\" -Value '137' -NoNewline -Encoding ascii }\n"
                "Write-Output 'killed'\n"
            )
            rc, out_txt, err_txt, _ = _win_exec_ps(node, ps, wd_base, timeout=timeout, ssh_config_path=ssh_config_path)
            if rc != 0:
                raise RuntimeError(f"bg-kill failed ({rc}): {err_txt[:300]}")
            status = out_txt.strip().splitlines()[-1] if out_txt.strip() else "killed"
        else:
            sh = (
                f"jd={shlex.quote(job_dir)}\n"
                "if [ ! -d \"$jd\" ]; then echo missing; exit 0; fi\n"
                "pidv=$(cat \"$jd/pid.txt\" 2>/dev/null || echo 0)\n"
                "if [ \"$pidv\" -gt 0 ] 2>/dev/null; then kill -TERM \"-$pidv\" \"$pidv\" 2>/dev/null || true; sleep 0.3; kill -KILL \"-$pidv\" \"$pidv\" 2>/dev/null || true; fi\n"
                "if [ ! -f \"$jd/exit_code.txt\" ]; then printf '137' > \"$jd/exit_code.txt\"; fi\n"
                "echo killed\n"
            )
            er = remote_exec(node_ref, cmd=sh, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type="linux", timeout=timeout)
            if not er.get("ok"):
                return er
            status = str(er.get("stdout") or "killed").strip().splitlines()[-1]
        return {"ok": True, "job_id": jid, "status": status}
    except Exception as exc:
        _evict_winrm_session(node) if "node" in locals() else None
        return {"ok": False, "error": _scrub(f"{type(exc).__name__}: {exc}", secrets)}


def remote_bench(
    node_ref: str | None = None,
    *,
    size_kb: int = 512,
    home: str | Path | None = None,
    ssh_config_path: str | Path | None = None,
    host: str | None = None,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    os_type: str | None = None,
    timeout: float = 60.0,
) -> dict:
    """Measure RTT, streaming upload/download throughput (MB/s), SHA-256 integrity, and remote CPU speed."""
    import tempfile as _tf

    gate = _remote_gate_error(home)
    if gate:
        return gate
    secrets: list[str] = []
    sz_bytes = max(32, min(8192, int(size_kb))) * 1024
    payload = os.urandom(sz_bytes)
    want_sha = hashlib.sha256(payload).hexdigest()
    tmp_local = Path(_tf.mkdtemp(prefix="vg_rbench_"))
    dl_file = tmp_local / "back.bin"
    rem_tmp = ""
    try:
        node = resolve_node(node_ref, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=os_type)
        secrets = _node_secrets(node)
        eff_os = "windows" if _use_winrm(node) else _normalize_os_type(os_type or node.get("osType"))
        wd_base = _normalize_remote_path(str(node.get("workdir") or _default_workdir_for_os(eff_os)), eff_os).rstrip("/")
        rem_tmp = _join_remote_path(wd_base, f".vg_bench_{uuid.uuid4().hex[:8]}.bin", eff_os)

        if eff_os == "windows" and _use_winrm(node):
            rem_win = rem_tmp.replace("/", "\\")
            session = _connect_winrm(node, timeout)
            t_r = time.perf_counter()
            rc_r, _, _ = _winrm_run_ps(session, "Write-Output 'ping'", wd_base, timeout=20.0)
            rtt_ms = (time.perf_counter() - t_r) * 1000.0
            if rc_r != 0:
                raise RuntimeError("winrm ping failed")
            t_u = time.perf_counter()
            _winrm_upload_bytes(session, payload, rem_win, timeout=timeout)
            up_s = max(time.perf_counter() - t_u, 1e-6)
            t_d = time.perf_counter()
            _winrm_read_remote_file(session, rem_win, sz_bytes, dl_file, timeout=timeout)
            dl_s = max(time.perf_counter() - t_d, 1e-6)
            got_sha = hashlib.sha256(dl_file.read_bytes()).hexdigest()
            t_c = time.perf_counter()
            rc_c, out_c, _ = _winrm_run_ps(
                session,
                "$py=(Get-Command python -ErrorAction SilentlyContinue).Source; & $py -c \"import hashlib,os,time; t=time.perf_counter(); b=b'x'*4096; [hashlib.sha256(b).digest() for _ in range(50000)]; print(f'{os.cpu_count()}|{(time.perf_counter()-t)*1000:.1f}')\"",
                wd_base,
                timeout=30.0,
            )
            cpu_info = out_c.strip().splitlines()[-1] if (rc_c == 0 and out_c.strip()) else ""
            try:
                _winrm_run_command_deadline(session, "cmd", ["/c", f'if exist "{rem_win}" del /f /q "{rem_win}"'], timeout=15.0)
            except Exception:
                pass
            return {
                "ok": got_sha == want_sha,
                "os_type": "windows",
                "transport": "winrm_stream",
                "size_kb": sz_bytes // 1024,
                "sha256_match": got_sha == want_sha,
                "rtt_ms": round(rtt_ms, 1),
                "upload_ms": round(up_s * 1000, 1),
                "upload_mbps": round((sz_bytes / (1024 * 1024)) / up_s, 3),
                "download_ms": round(dl_s * 1000, 1),
                "download_mbps": round((sz_bytes / (1024 * 1024)) / dl_s, 3),
                "remote_cpu_bench": cpu_info,
                "node": _mask_node(node, node.get("source", "vault")),
            }
        # Single-connection Paramiko SSH/SFTP benchmark (supports Windows OpenSSH & Linux SSH)
        if not _use_openssh(node):
            client = _connect_paramiko(node, timeout)
            try:
                ping_cmd = "echo ping"
                t_r = time.perf_counter()
                rc_r, _, _, _ = _paramiko_run_script(client, ping_cmd, b"", 15.0)
                rtt_ms = (time.perf_counter() - t_r) * 1000.0
                if rc_r != 0:
                    raise RuntimeError("ssh ping failed")
                sftp = client.open_sftp()
                try:
                    _sftp_makedirs(sftp, wd_base, eff_os)
                    t_u = time.perf_counter()
                    sftp.putfo(io.BytesIO(payload), rem_tmp)
                    up_s = max(time.perf_counter() - t_u, 1e-6)
                    buf_back = io.BytesIO()
                    t_d = time.perf_counter()
                    sftp.getfo(rem_tmp, buf_back)
                    dl_s = max(time.perf_counter() - t_d, 1e-6)
                    got_sha = hashlib.sha256(buf_back.getvalue()).hexdigest()
                finally:
                    try:
                        sftp.remove(rem_tmp)
                    except Exception:
                        pass
                    sftp.close()
                if eff_os == "windows":
                    cpu_cmd = _encode_ps_command(
                        "$py=(Get-Command python -ErrorAction SilentlyContinue).Source; & $py -c \"import hashlib,os,time; t=time.perf_counter(); b=b'x'*4096; [hashlib.sha256(b).digest() for _ in range(50000)]; print(f'{os.cpu_count()}|{(time.perf_counter()-t)*1000:.1f}')\""
                    )
                else:
                    cpu_cmd = "python3 -c \"import hashlib,os,time; t=time.perf_counter(); b=b'x'*4096; [hashlib.sha256(b).digest() for _ in range(50000)]; print(f'{os.cpu_count()}|{(time.perf_counter()-t)*1000:.1f}')\""
                rc_c, _, out_c, _ = _paramiko_run_script(client, cpu_cmd, b"", 30.0)
                cpu_info = out_c.strip().splitlines()[-1] if (rc_c == 0 and out_c.strip()) else ""
            finally:
                client.close()
            return {
                "ok": got_sha == want_sha,
                "os_type": eff_os,
                "transport": "paramiko_sftp",
                "size_kb": sz_bytes // 1024,
                "sha256_match": got_sha == want_sha,
                "rtt_ms": round(rtt_ms, 1),
                "upload_ms": round(up_s * 1000, 1),
                "upload_mbps": round((sz_bytes / (1024 * 1024)) / up_s, 3),
                "download_ms": round(dl_s * 1000, 1),
                "download_mbps": round((sz_bytes / (1024 * 1024)) / dl_s, 3),
                "remote_cpu_bench": cpu_info,
                "node": _mask_node(node, node.get("source", "vault")),
            }
        # Generic OpenSSH SCP fallback
        src_f = tmp_local / "up.bin"
        src_f.write_bytes(payload)
        t_u = time.perf_counter()
        up = remote_upload(node_ref, str(src_f), wd_base, home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=eff_os, timeout=timeout)
        up_s = max(time.perf_counter() - t_u, 1e-6)
        if not up.get("ok"):
            return up
        rem_up = up["uploaded_files"][0]["remote"]
        t_d = time.perf_counter()
        dl = remote_download(node_ref, rem_up, str(tmp_local / "dl"), home=home, ssh_config_path=ssh_config_path, host=host, port=port, user=user, key_path=key_path, os_type=eff_os, timeout=timeout)
        dl_s = max(time.perf_counter() - t_d, 1e-6)
        if not dl.get("ok"):
            return dl
        got_sha = hashlib.sha256(Path(dl["downloaded_files"][0]["local"]).read_bytes()).hexdigest()
        return {
            "ok": got_sha == want_sha,
            "os_type": eff_os,
            "transport": up.get("transport"),
            "size_kb": sz_bytes // 1024,
            "sha256_match": got_sha == want_sha,
            "upload_mbps": round((sz_bytes / (1024 * 1024)) / up_s, 3),
            "download_mbps": round((sz_bytes / (1024 * 1024)) / dl_s, 3),
        }
    except Exception as exc:
        _evict_winrm_session(node) if "node" in locals() else None
        return {"ok": False, "error": _scrub(f"{type(exc).__name__}: {exc}", secrets)}
    finally:
        import shutil as _sh
        _sh.rmtree(tmp_local, ignore_errors=True)


def _add_conn_args(p) -> None:
    p.add_argument("--node", help="node id, name, or SSH config alias")
    p.add_argument("--host", help="ad-hoc SSH hostname (key-only)")
    p.add_argument("--port", type=int)
    p.add_argument("--user")
    p.add_argument("--key", dest="key_path")
    p.add_argument("--os-type", dest="os_type", choices=["linux", "windows", "auto"], help="remote OS type override")
    p.add_argument("--ssh-config", dest="ssh_config")
    p.add_argument("--timeout", type=float, default=60.0)


def _cmd_remote(args) -> int:
    act = args.remote_cmd
    if act == "list":
        res = list_nodes(ssh_config_path=args.ssh_config)
    elif act == "probe":
        res = remote_probe(
            args.node,
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=min(float(args.timeout), 30.0),
        )
    elif act == "upload":
        res = remote_upload(
            args.node,
            args.src,
            args.dst,
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=float(args.timeout),
        )
    elif act == "download":
        res = remote_download(
            args.node,
            args.src,
            args.dst,
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=float(args.timeout),
        )
    elif act == "exec":
        res = remote_exec(
            args.node,
            cmd=args.cmd,
            script_file=args.script,
            use_stdin=bool(args.stdin),
            stage=args.stage,
            workdir=args.workdir,
            pull_src=args.pull_src,
            pull_dst=args.pull_dst,
            env_vars=args.env,
            run_python=bool(args.python),
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=float(args.timeout),
        )
    elif act in ("bg-start", "bg_start"):
        res = remote_bg_start(
            args.node,
            cmd=args.cmd,
            script_file=args.script,
            use_stdin=bool(args.stdin),
            run_python=bool(args.python),
            stage=args.stage,
            workdir=args.workdir,
            env_vars=args.env,
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=float(args.timeout),
        )
    elif act in ("bg-status", "bg_status"):
        res = remote_bg_status(
            args.node,
            args.job_id,
            tail_bytes=int(args.tail_bytes),
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=float(args.timeout),
        )
    elif act in ("bg-list", "bg_list"):
        res = remote_bg_list(
            args.node,
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=float(args.timeout),
        )
    elif act in ("bg-kill", "bg_kill"):
        res = remote_bg_kill(
            args.node,
            args.job_id,
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=float(args.timeout),
        )
    elif act == "bench":
        res = remote_bench(
            args.node,
            size_kb=int(args.size_kb),
            ssh_config_path=args.ssh_config,
            host=args.host,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            os_type=args.os_type,
            timeout=float(args.timeout),
        )
    else:
        res = {"ok": False, "error": f"unknown remote action: {act}"}
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def register_remote_subcommands(sub) -> None:
    p_rem = sub.add_parser("remote", help="AES-256-GCM shared SSH/SFTP & streaming WinRM remote compute engine")
    rs = p_rem.add_subparsers(dest="remote_cmd", required=True)

    pl = rs.add_parser("list", help="list saved encrypted remote nodes and discovered ~/.ssh/config hosts (masked)")
    pl.add_argument("--ssh-config", dest="ssh_config")

    pp = rs.add_parser("probe", help="probe remote node OS, CPU/RAM/disk, GPU, IPs, python packages, and CTF tools")
    _add_conn_args(pp)

    pe = rs.add_parser("exec", help="run LF-normalized bash/PowerShell/Python command/script on remote node with optional stage/pull-back")
    _add_conn_args(pe)
    pe.add_argument("--cmd")
    pe.add_argument("--script")
    pe.add_argument("--stdin", action="store_true")
    pe.add_argument("--python", action="store_true", help="execute body as a temporary Python (-X utf8) script inside workdir")
    pe.add_argument("--stage")
    pe.add_argument("--workdir")
    pe.add_argument("--pull-src", dest="pull_src")
    pe.add_argument("--pull-dst", dest="pull_dst")
    pe.add_argument("--env", action="append")

    pu = rs.add_parser("upload", help="upload local file or directory to remote node via SFTP/SCP or streaming WinRM")
    _add_conn_args(pu)
    pu.add_argument("--src", required=True)
    pu.add_argument("--dst", required=True)

    pd = rs.add_parser("download", help="download remote file or directory to local path via SFTP/SCP or streaming WinRM")
    _add_conn_args(pd)
    pd.add_argument("--src", required=True)
    pd.add_argument("--dst", required=True)

    pbg = rs.add_parser("bg-start", aliases=["bg_start"], help="launch detached background compute job on remote node")
    _add_conn_args(pbg)
    pbg.add_argument("--cmd")
    pbg.add_argument("--script")
    pbg.add_argument("--stdin", action="store_true")
    pbg.add_argument("--python", action="store_true")
    pbg.add_argument("--stage")
    pbg.add_argument("--workdir")
    pbg.add_argument("--env", action="append")

    pbs = rs.add_parser("bg-status", aliases=["bg_status"], help="query status, RSS/CPU, and log tail of a background job")
    _add_conn_args(pbs)
    pbs.add_argument("--job-id", dest="job_id", required=True)
    pbs.add_argument("--tail-bytes", dest="tail_bytes", type=int, default=8192)

    pbl = rs.add_parser("bg-list", aliases=["bg_list"], help="list recent remote background jobs")
    _add_conn_args(pbl)

    pbk = rs.add_parser("bg-kill", aliases=["bg_kill"], help="terminate a remote background job tree")
    _add_conn_args(pbk)
    pbk.add_argument("--job-id", dest="job_id", required=True)

    pbn = rs.add_parser("bench", help="benchmark remote RTT, streaming upload/download MB/s, SHA-256, and CPU")
    _add_conn_args(pbn)
    pbn.add_argument("--size-kb", dest="size_kb", type=int, default=512)

    p_rem.set_defaults(func=_cmd_remote)


if __name__ == "__main__":
    import argparse

    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="remote_exec", description="VANGUARD remote SSH/SFTP compute engine")
    sub = ap.add_subparsers(dest="cmd", required=True)
    register_remote_subcommands(sub)
    ns = ap.parse_args()
    raise SystemExit(ns.func(ns))
