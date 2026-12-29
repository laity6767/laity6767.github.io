#!/usr/bin/env python3
"""perf_governor - zero-dependency real-time host resource & dynamic concurrency governor.

Shared between Python CTF tools (`ctfkit.py`, `misckit.py`, `reconkit.py`),
the persistent MCP worker (`vanguard_worker.py`), and Node.js `ctf-mode-plugin`
via `vanguard-ctf-compute.json` in `DSH_HOME`.

Uses ctypes GlobalMemoryStatusEx on Windows (~0.12 ms) and /proc/meminfo on POSIX.
Never spawns subprocesses or imports heavy libraries.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import sys
from pathlib import Path
from typing import Any

VALID_PROFILES = ("auto", "eco", "balanced", "turbo")

DEFAULT_CFG: dict[str, Any] = {
    "perfProfile": "auto",
    "autoOffloadRamGb": 6.0,
    "maxLocalWorkers": 0,
    "maxConcurrentSolvers": 0,
    "defaultRemoteNodeId": "",
    "remoteExecEnabled": True,
}

_CFG_CACHE: dict[str, tuple[str, dict[str, Any]]] = {}


def _dsh_home() -> Path:
    env_home = (os.environ.get("DSH_HOME") or "").strip()
    if env_home:
        return Path(env_home)
    here = Path(__file__).resolve()
    if len(here.parents) >= 4 and here.parents[2].name == "local-bundles":
        return here.parents[3]
    return Path.home() / ".dsh"


def _clamp_float(val: Any, lo: float, hi: float, default: float) -> float:
    try:
        num = float(val)
    except (TypeError, ValueError):
        return default
    if num != num:  # NaN
        return default
    return max(lo, min(hi, num))


def _clamp_int(val: Any, lo: int, hi: int, default: int) -> int:
    try:
        num = int(float(val))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, num))


def read_config() -> dict[str, Any]:
    cfg_path = _dsh_home() / "vanguard-ctf-compute.json"
    key = str(cfg_path)
    try:
        st = cfg_path.stat()
        sig = f"{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        sig = "missing"

    cached = _CFG_CACHE.get(key)
    if cached and cached[0] == sig:
        return cached[1]

    raw: dict[str, Any] = {}
    if sig != "missing":
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw = loaded
        except Exception:
            raw = {}

    prof = str(raw.get("perfProfile") or "auto").strip().lower()
    if prof not in VALID_PROFILES:
        prof = "auto"

    cfg = {
        "perfProfile": prof,
        "autoOffloadRamGb": _clamp_float(raw.get("autoOffloadRamGb"), 1.0, 64.0, 6.0),
        "maxLocalWorkers": _clamp_int(raw.get("maxLocalWorkers"), 0, 32, 0),
        "maxConcurrentSolvers": _clamp_int(raw.get("maxConcurrentSolvers"), 0, 32, 0),
        "defaultRemoteNodeId": str(raw.get("defaultRemoteNodeId") or "").strip(),
        "remoteExecEnabled": raw.get("remoteExecEnabled") is not False,
    }
    _CFG_CACHE[key] = (sig, cfg)
    return cfg


def host_memory_stats() -> dict[str, Any]:
    """Return total_gb, avail_gb, mem_load_pct with zero subprocesses."""
    if os.name == "nt":
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                gb = 1024.0 ** 3
                total_gb = round(stat.ullTotalPhys / gb, 2)
                avail_gb = round(stat.ullAvailPhys / gb, 2)
                load_pct = int(stat.dwMemoryLoad)
                return {
                    "total_gb": total_gb,
                    "avail_gb": avail_gb,
                    "mem_load_pct": max(0, min(100, load_pct)),
                }
        except Exception:
            pass
    else:
        try:
            info: dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="ascii", errors="ignore") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0].rstrip(":") in ("MemTotal", "MemAvailable", "MemFree"):
                        info[parts[0].rstrip(":")] = int(parts[1])  # kB
            total_kb = info.get("MemTotal", 0)
            avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
            if total_kb > 0:
                total_gb = round(total_kb / (1024.0 * 1024.0), 2)
                avail_gb = round(avail_kb / (1024.0 * 1024.0), 2)
                load_pct = int(round((1.0 - (avail_kb / total_kb)) * 100.0))
                return {
                    "total_gb": total_gb,
                    "avail_gb": avail_gb,
                    "mem_load_pct": max(0, min(100, load_pct)),
                }
        except Exception:
            pass
    return {"total_gb": 0.0, "avail_gb": 0.0, "mem_load_pct": 0}


def process_rss_mb() -> float:
    """Return current process resident/working-set memory in MB."""
    if os.name == "nt":
        try:
            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            pmc = PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            hproc = k32.GetCurrentProcess()
            fn = getattr(k32, "K32GetProcessMemoryInfo", None)
            if fn is None:
                fn = ctypes.windll.psapi.GetProcessMemoryInfo
            fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), ctypes.c_ulong]
            fn.restype = ctypes.c_int
            if fn(hproc, ctypes.byref(pmc), pmc.cb):
                return round(pmc.WorkingSetSize / (1024.0 * 1024.0), 1)
        except Exception:
            pass
    else:
        try:
            with open("/proc/self/status", "r", encoding="ascii", errors="ignore") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        kb = int(line.split()[1])
                        return round(kb / 1024.0, 1)
        except Exception:
            pass
    return 0.0


def classify_pressure(
    avail_gb: float,
    mem_load_pct: int,
    offload_ram_gb: float,
    profile: str = "auto",
) -> str:
    if avail_gb <= 0.0 and mem_load_pct <= 0:
        return "normal"
    if avail_gb < 2.0 or mem_load_pct >= 93:
        return "critical"
    if avail_gb < offload_ram_gb or mem_load_pct >= 84:
        return "high"
    if avail_gb < (offload_ram_gb + 3.0) or mem_load_pct >= 74:
        return "elevated"
    return "normal"


def _resolve_profile(profile_override: str | None, cfg: dict[str, Any]) -> str:
    if profile_override:
        p = profile_override.strip().lower()
        if p in VALID_PROFILES:
            return p
    return str(cfg.get("perfProfile") or "auto")


def _compute_workers(
    profile: str,
    pressure: str,
    cpu_threads: int,
    max_local_workers: int,
    kind: str,
    hard_cap: int,
    min_workers: int,
) -> int:
    if max_local_workers > 0:
        return max(min_workers, min(hard_cap, max_local_workers))

    cpu = max(1, cpu_threads)
    if profile == "turbo":
        base = max(2, cpu // 3) if pressure == "critical" else cpu
    elif profile == "balanced":
        if pressure == "critical":
            base = 2
        elif pressure == "high":
            base = max(2, cpu // 3)
        else:
            base = max(2, cpu // 2)
    elif profile == "eco":
        base = 2 if pressure in ("high", "critical") else max(2, min(4, cpu // 4))
    else:  # auto
        if pressure == "critical":
            base = 2
        elif pressure == "high":
            base = max(2, int(cpu * 0.30))
        elif pressure == "elevated":
            base = max(3, int(cpu * 0.45))
        else:
            base = max(4, int(cpu * 0.65))

    if kind == "io":
        base = int(round(base * 1.5))
    return max(min_workers, min(hard_cap, base))


def effective_workers(
    kind: str = "cpu",
    hard_cap: int = 12,
    min_workers: int = 1,
    profile_override: str | None = None,
) -> int:
    cfg = read_config()
    prof = _resolve_profile(profile_override, cfg)
    mem = host_memory_stats()
    pressure = classify_pressure(
        mem["avail_gb"],
        mem["mem_load_pct"],
        cfg["autoOffloadRamGb"],
        prof,
    )
    cpu_threads = os.cpu_count() or 4
    return _compute_workers(
        profile=prof,
        pressure=pressure,
        cpu_threads=cpu_threads,
        max_local_workers=int(cfg["maxLocalWorkers"]),
        kind=kind,
        hard_cap=hard_cap,
        min_workers=min_workers,
    )


def _should_offload(
    profile: str,
    avail_gb: float,
    mem_load_pct: int,
    offload_ram_gb: float,
    remote_available: bool,
) -> tuple[bool, str]:
    if not remote_available:
        return False, "remote execution disabled or no default remote node configured"
    if avail_gb <= 0.0 and mem_load_pct <= 0:
        return False, "host memory telemetry unavailable"
    if profile == "eco":
        hit = avail_gb < (offload_ram_gb + 3.0) or mem_load_pct >= 75
        return (True, f"eco profile active (free={avail_gb:.1f}GB, load={mem_load_pct}%)") if hit else (False, "eco profile within memory headroom")
    if profile == "turbo":
        lim = min(3.0, offload_ram_gb)
        hit = avail_gb < lim or mem_load_pct >= 90
        return (True, f"turbo safety offload (free={avail_gb:.1f}GB < {lim:.1f}GB or load={mem_load_pct}% >= 90%)") if hit else (False, "turbo profile running locally at full speed")
    hit = avail_gb < offload_ram_gb or mem_load_pct >= 84
    if hit:
        return True, f"free RAM {avail_gb:.1f}GB < {offload_ram_gb:.1f}GB or load {mem_load_pct}% >= 84%"
    return False, f"local headroom sufficient (free={avail_gb:.1f}GB, load={mem_load_pct}%)"


def recommended_offload(workload: str = "heavy", profile_override: str | None = None) -> dict[str, Any]:
    cfg = read_config()
    prof = _resolve_profile(profile_override, cfg)
    mem = host_memory_stats()
    remote_available = bool(cfg["remoteExecEnabled"] and cfg["defaultRemoteNodeId"])
    should, reason = _should_offload(
        profile=prof,
        avail_gb=mem["avail_gb"],
        mem_load_pct=mem["mem_load_pct"],
        offload_ram_gb=cfg["autoOffloadRamGb"],
        remote_available=remote_available,
    )
    return {
        "workload": workload,
        "should_offload": should,
        "reason": reason,
        "suggested_tier": "remote_windows" if should else "local",
        "remote_available": remote_available,
    }


def worker_should_recycle(
    rss_mb: float | None = None,
    profile_override: str | None = None,
) -> tuple[bool, float]:
    cur_rss = process_rss_mb() if rss_mb is None else float(rss_mb)
    cfg = read_config()
    prof = _resolve_profile(profile_override, cfg)
    mem = host_memory_stats()
    pressure = classify_pressure(
        mem["avail_gb"],
        mem["mem_load_pct"],
        cfg["autoOffloadRamGb"],
        prof,
    )
    if prof == "eco":
        limit_mb = 350.0
    elif prof == "turbo":
        limit_mb = 1600.0
    else:
        limit_mb = 550.0 if pressure in ("high", "critical") else 1100.0
    return (cur_rss >= limit_mb and cur_rss > 0.0), cur_rss


def snapshot(profile_override: str | None = None) -> dict[str, Any]:
    cfg = read_config()
    prof = _resolve_profile(profile_override, cfg)
    mem = host_memory_stats()
    cpu_threads = os.cpu_count() or 4
    pressure = classify_pressure(
        mem["avail_gb"],
        mem["mem_load_pct"],
        cfg["autoOffloadRamGb"],
        prof,
    )
    remote_available = bool(cfg["remoteExecEnabled"] and cfg["defaultRemoteNodeId"])
    offload_flag, offload_reason = _should_offload(
        profile=prof,
        avail_gb=mem["avail_gb"],
        mem_load_pct=mem["mem_load_pct"],
        offload_ram_gb=cfg["autoOffloadRamGb"],
        remote_available=remote_available,
    )
    eff_cpu = _compute_workers(
        profile=prof,
        pressure=pressure,
        cpu_threads=cpu_threads,
        max_local_workers=int(cfg["maxLocalWorkers"]),
        kind="cpu",
        hard_cap=max(12, cpu_threads),
        min_workers=1,
    )
    eff_io = _compute_workers(
        profile=prof,
        pressure=pressure,
        cpu_threads=cpu_threads,
        max_local_workers=int(cfg["maxLocalWorkers"]),
        kind="io",
        hard_cap=max(24, cpu_threads * 2),
        min_workers=2,
    )
    rss = process_rss_mb()
    return {
        "cpu_threads": cpu_threads,
        "total_ram_gb": mem["total_gb"],
        "avail_ram_gb": mem["avail_gb"],
        "mem_load_pct": mem["mem_load_pct"],
        "pressure": pressure,
        "perf_profile": prof,
        "auto_offload_ram_gb": cfg["autoOffloadRamGb"],
        "max_local_workers": int(cfg["maxLocalWorkers"]),
        "max_concurrent_solvers": int(cfg["maxConcurrentSolvers"]),
        "effective_cpu_workers": eff_cpu,
        "effective_io_workers": eff_io,
        "offload_recommended": offload_flag,
        "offload_reason": offload_reason,
        "process_rss_mb": rss,
        "default_remote_node_id": cfg["defaultRemoteNodeId"],
        "remote_exec_enabled": bool(cfg["remoteExecEnabled"]),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Real-time local PC dynamic resource governor")
    ap.add_argument("--profile", choices=VALID_PROFILES, default=None, help="override perfProfile for simulation")
    args = ap.parse_args(argv)
    print(json.dumps(snapshot(args.profile), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
