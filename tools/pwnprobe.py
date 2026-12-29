#!/usr/bin/env python3
"""Observable black-box pwn probe loop.

The framework owns transport, one-shot and bounded-batch execution, observable
classification, append-only logs, summaries, a hypothesis ledger, and runtime
identity reporting. It intentionally contains no vulnerability- or challenge-
specific logic.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import select
import socket
import ssl
import sys
import threading
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

FRAMEWORK_VERSION = "0.2.0"
SCHEMA_VERSION = 1
CLASSIFIER_VERSION = 1
ALIVE_CHECKPOINTS_MS = (100, 300, 600)
INLINE_RECV_LIMIT = 4096
INLINE_BANNER_LIMIT = 512
DEFAULT_BATCH_CONCURRENCY = 1
MAX_BATCH_CONCURRENCY = 16

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = Path(os.environ.get("PWNPROBE_LOG_DIR", str(BASE_DIR / "runtime_logs"))).resolve()
ARTIFACT_ROOT = LOG_DIR / "artifacts"
STARTUP_LOG = LOG_DIR / "startup.jsonl"
OBSERVATION_LOG = LOG_DIR / "observations.jsonl"
HYPOTHESIS_LOG = LOG_DIR / "hypotheses.jsonl"
DECISION_LOG = LOG_DIR / "policy_decisions.jsonl"
ENVIRONMENT_LOG = LOG_DIR / "environment_events.jsonl"
BATCH_LOG = LOG_DIR / "batch_runs.jsonl"
_WRITE_LOCK = threading.RLock()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def code_sha256() -> str:
    return sha256_bytes(Path(__file__).read_bytes())


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    with _WRITE_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        with path.open("a", encoding="utf-8", buffering=1) as f:
            f.write(line + "\n")
            f.flush()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with _WRITE_LOCK:
        if not path.exists():
            return []
        rows: list[dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        return rows


def startup_record(argv: list[str], command: str, run_id: str | None = None) -> dict[str, Any]:
    digest = code_sha256()
    rec = {
        "schema": SCHEMA_VERSION,
        "record_type": "startup",
        "framework_version": FRAMEWORK_VERSION,
        "code_sha256": digest,
        "run_id": run_id,
        "pid": os.getpid(),
        "started_at": utc_now(),
        "command": command,
        "argv": argv,
        "python_executable": sys.executable,
        "python_version": sys.version,
        "module_path": str(Path(__file__).resolve()),
        "cwd": os.getcwd(),
        "log_paths": {
            "startup": str(STARTUP_LOG),
            "observation": str(OBSERVATION_LOG),
            "hypothesis": str(HYPOTHESIS_LOG),
            "decision": str(DECISION_LOG),
            "environment": str(ENVIRONMENT_LOG),
            "artifacts": str(ARTIFACT_ROOT),
            "batch": str(BATCH_LOG),
        },
    }
    append_jsonl(STARTUP_LOG, rec)
    return rec


def doctor_payload() -> dict[str, Any]:
    return {
        "ok": True,
        "framework_version": FRAMEWORK_VERSION,
        "code_sha256": code_sha256(),
        "module_path": str(Path(__file__).resolve()),
        "python_executable": sys.executable,
        "python_version": sys.version,
        "schema": SCHEMA_VERSION,
        "classifier_version": CLASSIFIER_VERSION,
        "alive_checkpoints_ms": list(ALIVE_CHECKPOINTS_MS),
        "default_batch_concurrency": DEFAULT_BATCH_CONCURRENCY,
        "max_batch_concurrency": MAX_BATCH_CONCURRENCY,
        "log_paths": {
            "startup": str(STARTUP_LOG),
            "observation": str(OBSERVATION_LOG),
            "hypothesis": str(HYPOTHESIS_LOG),
            "decision": str(DECISION_LOG),
            "environment": str(ENVIRONMENT_LOG),
            "artifacts": str(ARTIFACT_ROOT),
            "batch": str(BATCH_LOG),
        },
    }


def strip_ansi(data: bytes) -> bytes:
    # Small deterministic ANSI CSI stripper without third-party dependencies.
    out = bytearray()
    i = 0
    while i < len(data):
        if data[i] == 0x1B and i + 1 < len(data) and data[i + 1] == ord("["):
            i += 2
            while i < len(data):
                c = data[i]
                i += 1
                if 0x40 <= c <= 0x7E:
                    break
            continue
        out.append(data[i])
        i += 1
    return bytes(out)


def detect_environment_error(data: bytes) -> str | None:
    text = strip_ansi(data).decode("utf-8", "replace").upper()
    if "RANGE KEEPER" in text or "TARGET NOT FOUND" in text:
        return "range_keeper_target_not_found"
    if "NO RUNNING TARGET" in text:
        return "no_running_target"
    return None


def recv_nonblocking(s: ssl.SSLSocket | socket.socket) -> tuple[bytes, bool]:
    """Return (data, eof_or_closed). Empty data means no data was ready."""
    try:
        d = s.recv(65536)
    except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
        return b"", False
    except (ssl.SSLZeroReturnError, ssl.SSLEOFError, ConnectionResetError, OSError):
        return b"", True
    if not d:
        return b"", True
    return d, False


def connect_transport(
    host: str,
    port: int,
    use_tls: bool,
    insecure_tls: bool,
    sni: str | None,
    timeout_s: float,
) -> ssl.SSLSocket | socket.socket:
    raw = socket.create_connection((host, port), timeout=timeout_s)
    if not use_tls:
        raw.setblocking(False)
        return raw
    ctx = ssl.create_default_context()
    if insecure_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    s = ctx.wrap_socket(raw, server_hostname=sni or host)
    s.setblocking(False)
    return s


def read_initial_banner(
    s: ssl.SSLSocket | socket.socket,
    max_wait_ms: int,
    idle_ms: int,
) -> tuple[bytes, bool]:
    out = bytearray()
    eof = False
    start = time.monotonic()
    last_data: float | None = None
    saw_data = False
    while True:
        now = time.monotonic()
        elapsed_ms = (now - start) * 1000.0
        if elapsed_ms >= max_wait_ms:
            break
        if saw_data and last_data is not None and (now - last_data) * 1000.0 >= idle_ms:
            break
        wait = min((max_wait_ms - elapsed_ms) / 1000.0, (idle_ms / 1000.0) if saw_data else 0.02)
        r, _, _ = select.select([s], [], [], max(0.0, wait))
        if not r:
            continue
        d, closed = recv_nonblocking(s)
        if closed:
            eof = True
            break
        if d:
            out.extend(d)
            saw_data = True
            last_data = time.monotonic()
    return bytes(out), eof


def probe_transport(
    *,
    host: str,
    port: int,
    use_tls: bool,
    insecure_tls: bool,
    sni: str | None,
    timeout_s: float,
    payload: bytes,
    initial_wait_ms: int,
    initial_idle_ms: int,
    max_wait_ms: int,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "initial_banner": b"",
        "initial_banner_eof": False,
        "post_send_reply": b"",
        "eof": False,
        "sent_len": 0,
        "ttfb_ms": None,
        "tt_eof_ms": None,
        "alive_after_ms": {str(cp): False for cp in ALIVE_CHECKPOINTS_MS},
        "environment_error": None,
        "transport_connected": False,
        "transport_closed_by_probe": False,
    }
    s: ssl.SSLSocket | socket.socket | None = None
    try:
        s = connect_transport(host, port, use_tls, insecure_tls, sni, timeout_s)
        result["transport_connected"] = True
        banner, banner_eof = read_initial_banner(s, initial_wait_ms, initial_idle_ms)
        result["initial_banner"] = banner
        result["initial_banner_eof"] = banner_eof
        env_err = detect_environment_error(banner)
        if env_err:
            result["environment_error"] = "initial_banner:" + env_err
            result["eof"] = banner_eof
            return result

        t0 = time.monotonic()
        try:
            s.sendall(payload)
        except Exception as exc:  # noqa: BLE001
            result["environment_error"] = f"transport:send:{type(exc).__name__}:{exc}"
            return result
        result["sent_len"] = len(payload)

        post = bytearray()
        first_byte_t: float | None = None
        eof_t: float | None = None
        while True:
            now = time.monotonic()
            elapsed_ms = (now - t0) * 1000.0
            if elapsed_ms >= max_wait_ms:
                break
            wait_s = min((max_wait_ms - elapsed_ms) / 1000.0, 0.01)
            r, _, _ = select.select([s], [], [], max(0.0, wait_s))
            if not r:
                continue
            d, closed = recv_nonblocking(s)
            if d:
                if first_byte_t is None:
                    first_byte_t = time.monotonic() - t0
                post.extend(d)
            if closed:
                eof_t = time.monotonic() - t0
                result["eof"] = True
                break

        reply = bytes(post)
        result["post_send_reply"] = reply
        result["ttfb_ms"] = round(first_byte_t * 1000.0, 3) if first_byte_t is not None else None
        result["tt_eof_ms"] = round(eof_t * 1000.0, 3) if eof_t is not None else None

        for cp in ALIVE_CHECKPOINTS_MS:
            if cp > max_wait_ms:
                # Unknown beyond the observation window; do not infer.
                result["alive_after_ms"][str(cp)] = False
            elif eof_t is None:
                result["alive_after_ms"][str(cp)] = True
            else:
                result["alive_after_ms"][str(cp)] = eof_t * 1000.0 > cp
        env_err = detect_environment_error(reply)
        if env_err:
            result["environment_error"] = env_err
        return result
    except Exception as exc:  # noqa: BLE001
        result["environment_error"] = f"transport:connect_or_read:{type(exc).__name__}:{exc}"
        return result
    finally:
        if s is not None:
            try:
                s.close()
                result["transport_closed_by_probe"] = True
            except Exception:
                pass


def classify_observation(obs: dict[str, Any], marker: bytes | None = None) -> list[str]:
    """Return observable feature tags only. Multiple tags are expected.

    This classifier intentionally does not name inferred hypotheses such as
    "control_flow_reentry" or "canary". Those belong in the hypothesis ledger,
    backed by dedicated marker experiments.
    """
    tags: list[str] = []
    reply = bytes.fromhex(obs.get("recv_hex_full_for_classifier", "")) if "recv_hex_full_for_classifier" in obs else b""
    # The caller puts the raw bytes in _raw_recv for classification and removes it before logging.
    reply = obs.pop("_raw_recv", reply) if isinstance(obs.get("_raw_recv"), bytes) else reply
    env_error = obs.get("environment_error")
    if env_error:
        tags.append("environment_error")
    if obs.get("sent_len", 0) > 0 and not env_error:
        if not reply:
            tags.append("no_post_send_output")
        else:
            if reply == b"(null)\n":
                tags.append("output_plain_null")
            if b"Wow!" in reply:
                tags.append("output_wow")
            if b"Do u know what's is it?" in reply:
                tags.append("output_question")
            if b"(null)\n" in reply and reply != b"(null)\n":
                tags.append("output_contains_null")
            if marker and marker in reply:
                tags.append("marker_seen:" + sha256_bytes(marker)[:8])
            # Preserve unexplained output instead of forcing it into a known bucket.
            norm = strip_ansi(reply)
            residual = norm
            for token in (
                b"(null)\n",
                b"Wow!\n",
                b"Do u know what's is it?\n",
                b"\r\n",
                b"\n",
            ):
                residual = residual.replace(token, b"")
            if marker:
                residual = residual.replace(marker, b"")
            if residual.strip():
                tags.append("unknown_cluster:" + sha256_bytes(norm)[:12])
    if obs.get("eof"):
        tags.append("eof")
        tt_eof = obs.get("tt_eof_ms")
        if tt_eof is not None:
            tags.append("eof_fast" if tt_eof < 250 else "eof_slow")
    alive = obs.get("alive_after_ms", {})
    if alive.get("600"):
        tags.append("alive_at_600ms")
    elif alive.get("300"):
        tags.append("alive_at_300ms")
    elif alive.get("100"):
        tags.append("alive_at_100ms")
    if not tags:
        tags.append("unclassified")
    # Deduplicate while preserving order.
    return list(dict.fromkeys(tags))


def next_probe_id(run_id: str) -> int:
    ids = [int(r.get("probe_id", 0)) for r in read_jsonl(OBSERVATION_LOG) if r.get("run_id") == run_id]
    return max(ids, default=0) + 1


def save_artifact(run_id: str, probe_id: int, kind: str, data: bytes) -> tuple[Path, str]:
    out_dir = ARTIFACT_ROOT / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"probe_{probe_id:05d}_{kind}.bin"
    path.write_bytes(data)
    return path, sha256_bytes(data)


def parse_derived_from(s: str | None) -> list[int]:
    if not s:
        return []
    return [int(x.strip()) for x in s.split(",") if x.strip()]


def cmd_doctor(argv: list[str]) -> int:
    startup_record(argv, "doctor")
    payload = doctor_payload()
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def execute_probe_observation(
    *,
    host: str,
    port: int,
    use_tls: bool,
    insecure_tls: bool,
    sni: str | None,
    timeout_s: float,
    payload: bytes,
    marker: bytes | None,
    hypothesis_id: str,
    variant: str,
    run_id: str,
    probe_id: int,
    initial_wait_ms: int,
    initial_idle_ms: int,
    max_wait_ms: int,
    extra_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    tr = probe_transport(
        host=host,
        port=port,
        use_tls=use_tls,
        insecure_tls=insecure_tls,
        sni=sni,
        timeout_s=timeout_s,
        payload=payload,
        initial_wait_ms=initial_wait_ms,
        initial_idle_ms=initial_idle_ms,
        max_wait_ms=max_wait_ms,
    )

    initial_banner = tr.pop("initial_banner")
    post_reply = tr.pop("post_send_reply")
    banner_hash = sha256_bytes(initial_banner)[:16]
    target_fp = f"{host}:{port}:banner_sha256:{banner_hash}"

    payload_path, payload_sha = save_artifact(run_id, probe_id, "payload", payload)
    recv_path, recv_sha = save_artifact(run_id, probe_id, "recv", post_reply)
    banner_path, banner_sha = save_artifact(run_id, probe_id, "banner", initial_banner)

    obs: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "record_type": "observation",
        "framework_version": FRAMEWORK_VERSION,
        "code_sha256": code_sha256(),
        "run_id": run_id,
        "probe_id": probe_id,
        "hypothesis_id": hypothesis_id,
        "variant": variant,
        "target_fingerprint": target_fp,
        "payload_len": len(payload),
        "payload_sha256": payload_sha,
        "sent_len": tr["sent_len"],
        "recv_len": len(post_reply),
        "recv_hex": post_reply[:INLINE_RECV_LIMIT].hex(),
        "recv_truncated": len(post_reply) > INLINE_RECV_LIMIT,
        "initial_banner_len": len(initial_banner),
        "initial_banner_sha256": banner_sha,
        "initial_banner_hex": initial_banner[:INLINE_BANNER_LIMIT].hex(),
        "initial_banner_truncated": len(initial_banner) > INLINE_BANNER_LIMIT,
        "eof": tr["eof"],
        "alive_after_ms": tr["alive_after_ms"],
        "ttfb_ms": tr["ttfb_ms"],
        "tt_eof_ms": tr["tt_eof_ms"],
        "leftover_effect": None,
        "classifier_version": CLASSIFIER_VERSION,
        "observed_tags": [],
        "environment_error": tr["environment_error"],
        "transport_connected": tr["transport_connected"],
        "transport_closed_by_probe": tr["transport_closed_by_probe"],
        "artifacts": {
            "payload": {"path": str(payload_path), "len": len(payload), "sha256": payload_sha},
            "recv": {"path": str(recv_path), "len": len(post_reply), "sha256": recv_sha},
            "banner": {"path": str(banner_path), "len": len(initial_banner), "sha256": banner_sha},
        },
        "_raw_recv": post_reply,
        "observed_at": utc_now(),
    }
    if extra_fields:
        for key, value in extra_fields.items():
            obs.setdefault(key, value)
    obs["observed_tags"] = classify_observation(obs, marker=marker)
    append_jsonl(OBSERVATION_LOG, obs)
    if obs["environment_error"]:
        append_jsonl(
            ENVIRONMENT_LOG,
            {
                "schema": SCHEMA_VERSION,
                "record_type": "environment_event",
                "framework_version": FRAMEWORK_VERSION,
                "code_sha256": obs["code_sha256"],
                "run_id": run_id,
                "probe_id": probe_id,
                "target_fingerprint": target_fp,
                "environment_error": obs["environment_error"],
                "observed_at": obs["observed_at"],
            },
        )
    return obs


def cmd_probe(argv: list[str], ns: argparse.Namespace) -> int:
    payload = bytes.fromhex(ns.payload_hex) if ns.payload_hex is not None else Path(ns.payload_file).read_bytes()
    marker = bytes.fromhex(ns.marker_hex) if ns.marker_hex else None
    run_id = ns.run_id or uuid.uuid4().hex[:16]
    probe_id = next_probe_id(run_id)
    startup_record(argv, "probe", run_id=run_id)
    obs = execute_probe_observation(
        host=ns.host,
        port=ns.port,
        use_tls=not ns.no_tls,
        insecure_tls=ns.insecure_tls,
        sni=ns.sni,
        timeout_s=ns.timeout,
        payload=payload,
        marker=marker,
        hypothesis_id=ns.hypothesis_id,
        variant=ns.variant,
        run_id=run_id,
        probe_id=probe_id,
        initial_wait_ms=ns.initial_wait_ms,
        initial_idle_ms=ns.initial_idle_ms,
        max_wait_ms=ns.max_wait_ms,
    )
    print(json.dumps(obs, ensure_ascii=False, indent=2))
    return 0


class PlanError(ValueError):
    """A batch plan is missing required fields or contains invalid values."""


def _parse_hex(value: Any, field: str) -> bytes | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise PlanError(f"{field} must be a hex string")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise PlanError(f"{field} is not valid hex: {exc}") from exc


def load_batch_plan(plan_path: Path, cli_hypothesis_id: str | None = None) -> tuple[list[dict[str, Any]], str]:
    """Load and expand a JSON batch plan into deterministic probe tasks.

    A plan may be a list of items or an object with optional ``defaults`` and
    required ``items``. Each item has exactly one of ``payload_hex`` or
    ``payload_file``. Relative payload files resolve from the plan directory.
    """
    raw_bytes = plan_path.read_bytes()
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlanError(f"cannot parse plan JSON: {exc}") from exc
    if isinstance(raw, list):
        raw = {"items": raw}
    if not isinstance(raw, dict):
        raise PlanError("plan root must be an object or array")
    defaults = raw.get("defaults", {})
    if not isinstance(defaults, dict):
        raise PlanError("plan defaults must be an object")
    items = raw.get("items")
    if not isinstance(items, list) or not items:
        raise PlanError("plan items must be a non-empty array")

    tasks: list[dict[str, Any]] = []
    for item_index, item_spec in enumerate(items, start=1):
        if not isinstance(item_spec, dict):
            raise PlanError(f"items[{item_index}] must be an object")
        item = {**defaults, **item_spec}
        repeats = item.get("repeats", 1)
        if not isinstance(repeats, int) or isinstance(repeats, bool) or repeats < 1:
            raise PlanError(f"items[{item_index}].repeats must be a positive integer")

        payload_hex = item.get("payload_hex")
        payload_file = item.get("payload_file")
        if (payload_hex is None) == (payload_file is None):
            raise PlanError(f"items[{item_index}] needs exactly one of payload_hex or payload_file")
        if payload_hex is not None:
            payload = _parse_hex(payload_hex, f"items[{item_index}].payload_hex")
            assert payload is not None
        else:
            if not isinstance(payload_file, str) or not payload_file:
                raise PlanError(f"items[{item_index}].payload_file must be a non-empty string")
            candidate = Path(payload_file)
            if not candidate.is_absolute():
                candidate = (plan_path.parent / candidate).resolve()
            try:
                payload = candidate.read_bytes()
            except OSError as exc:
                raise PlanError(f"items[{item_index}] payload_file cannot be read: {exc}") from exc

        marker = _parse_hex(item.get("marker_hex"), f"items[{item_index}].marker_hex")
        variant = str(item.get("variant", "unspecified"))
        hypothesis_id = cli_hypothesis_id if cli_hypothesis_id is not None else str(item.get("hypothesis_id", "unassigned"))
        label = str(item.get("label", f"item-{item_index}"))
        payload_sha = sha256_bytes(payload)
        marker_sha = sha256_bytes(marker) if marker is not None else None
        for repeat_index in range(repeats):
            key_material = {
                "item_index": item_index,
                "repeat_index": repeat_index,
                "hypothesis_id": hypothesis_id,
                "variant": variant,
                "payload_sha256": payload_sha,
                "marker_sha256": marker_sha,
            }
            item_key = sha256_bytes(
                json.dumps(key_material, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
            tasks.append(
                {
                    "item_index": item_index,
                    "repeat_index": repeat_index,
                    "item_label": label,
                    "item_key": item_key,
                    "hypothesis_id": hypothesis_id,
                    "variant": variant,
                    "payload": payload,
                    "marker": marker,
                }
            )
    return tasks, sha256_bytes(raw_bytes)


def _percentile(sorted_values: list[float], fraction: float) -> float | None:
    if not sorted_values:
        return None
    pos = (len(sorted_values) - 1) * fraction
    low = int(math.floor(pos))
    high = int(math.ceil(pos))
    if low == high:
        value = sorted_values[low]
    else:
        value = sorted_values[low] + (sorted_values[high] - sorted_values[low]) * (pos - low)
    return round(value, 3)


def latency_stats(values: list[Any]) -> dict[str, Any]:
    nums = sorted(float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool))
    if not nums:
        return {"count": 0, "min": None, "p50": None, "p90": None, "max": None}
    return {
        "count": len(nums),
        "min": round(nums[0], 3),
        "p50": _percentile(nums, 0.50),
        "p90": _percentile(nums, 0.90),
        "max": round(nums[-1], 3),
    }


def summarize_run(run_id: str, baseline_run_id: str | None = None) -> dict[str, Any]:
    """Aggregate fact-only statistics for one run."""
    all_obs = [r for r in read_jsonl(OBSERVATION_LOG) if r.get("record_type") == "observation"]
    rows = [r for r in all_obs if r.get("run_id") == run_id]
    env_events = [r for r in read_jsonl(ENVIRONMENT_LOG) if r.get("run_id") == run_id]
    tag_counts: Counter[str] = Counter()
    tag_examples: defaultdict[str, list[int]] = defaultdict(list)
    variant_counts: Counter[str] = Counter()
    variant_tags: defaultdict[str, Counter[str]] = defaultdict(Counter)
    env_reasons: Counter[str] = Counter()
    versions: set[str] = set()
    code_hashes: set[str] = set()
    ttfb: list[Any] = []
    tt_eof: list[Any] = []
    payload_hashes: set[str] = set()
    probe_ids: list[int] = []
    eof_count = 0
    alive_600 = 0
    for obs in rows:
        tags = list(obs.get("observed_tags") or [])
        variant = str(obs.get("variant", "unspecified"))
        variant_counts[variant] += 1
        for tag in tags:
            tag_counts[tag] += 1
            variant_tags[variant][tag] += 1
            examples = tag_examples[tag]
            if len(examples) < 3:
                examples.append(int(obs.get("probe_id", 0)))
        if obs.get("environment_error"):
            env_reasons[str(obs["environment_error"])] += 1
        if obs.get("eof"):
            eof_count += 1
        if (obs.get("alive_after_ms") or {}).get("600"):
            alive_600 += 1
        ttfb.append(obs.get("ttfb_ms"))
        tt_eof.append(obs.get("tt_eof_ms"))
        if obs.get("payload_sha256"):
            payload_hashes.add(str(obs["payload_sha256"]))
        if isinstance(obs.get("probe_id"), int):
            probe_ids.append(obs["probe_id"])
        if obs.get("framework_version"):
            versions.add(str(obs["framework_version"]))
        if obs.get("code_sha256"):
            code_hashes.add(str(obs["code_sha256"]))

    count = len(rows)
    summary: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "record_type": "summary",
        "framework_version": FRAMEWORK_VERSION,
        "code_sha256": code_sha256(),
        "generated_at": utc_now(),
        "run_id": run_id,
        "observation_count": count,
        "probe_id_min": min(probe_ids) if probe_ids else None,
        "probe_id_max": max(probe_ids) if probe_ids else None,
        "unique_payload_count": len(payload_hashes),
        "variant_counts": dict(sorted(variant_counts.items())),
        "observed_tag_counts": dict(sorted(tag_counts.items())),
        "observed_tag_rates": {k: round(v / count, 6) for k, v in sorted(tag_counts.items())} if count else {},
        "tag_examples": {k: tag_examples[k] for k in sorted(tag_examples)},
        "environment_error_count": sum(env_reasons.values()),
        "environment_error_reasons": dict(sorted(env_reasons.items())),
        "environment_event_count": len(env_events),
        "eof_count": eof_count,
        "eof_rate": round(eof_count / count, 6) if count else None,
        "alive_at_600ms_count": alive_600,
        "latency_ms": {"ttfb": latency_stats(ttfb), "tt_eof": latency_stats(tt_eof)},
        "framework_versions_seen": sorted(versions),
        "code_sha256s_seen": sorted(code_hashes),
        "by_variant": {
            variant: {
                "observation_count": variant_counts[variant],
                "observed_tag_counts": dict(sorted(variant_tags[variant].items())),
            }
            for variant in sorted(variant_counts)
        },
    }
    if baseline_run_id:
        if baseline_run_id == run_id:
            raise ValueError("baseline_run_id must differ from run_id")
        baseline_rows = [r for r in all_obs if r.get("run_id") == baseline_run_id]
        if not baseline_rows:
            raise ValueError(f"baseline run has no observations: {baseline_run_id}")
        base_tags = set()
        for obs in baseline_rows:
            base_tags.update(obs.get("observed_tags") or [])
        current_tags = set(tag_counts)
        summary["baseline_run_id"] = baseline_run_id
        summary["tags_added_vs_baseline"] = sorted(current_tags - base_tags)
        summary["tags_missing_vs_baseline"] = sorted(base_tags - current_tags)
    return summary


def _run_batch_task(task: dict[str, Any], common: dict[str, Any], delay_ms: int) -> dict[str, Any]:
    try:
        return execute_probe_observation(
            **common,
            payload=task["payload"],
            marker=task["marker"],
            hypothesis_id=task["hypothesis_id"],
            variant=task["variant"],
            run_id=task["run_id"],
            probe_id=task["probe_id"],
            extra_fields=task.get("extra_fields"),
        )
    finally:
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)


def cmd_batch(argv: list[str], ns: argparse.Namespace) -> int:
    plan_path = Path(ns.plan).resolve()
    try:
        tasks, plan_sha = load_batch_plan(plan_path, ns.hypothesis_id)
    except PlanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if ns.concurrency < 1 or ns.concurrency > MAX_BATCH_CONCURRENCY:
        print(
            f"error: --concurrency must be between 1 and {MAX_BATCH_CONCURRENCY}",
            file=sys.stderr,
        )
        return 2
    if ns.delay_ms < 0:
        print("error: --delay-ms must be non-negative", file=sys.stderr)
        return 2
    if ns.max_duration_s is not None and ns.max_duration_s <= 0:
        print("error: --max-duration-s must be positive", file=sys.stderr)
        return 2

    run_id = ns.run_id or uuid.uuid4().hex[:16]
    startup_record(argv, "batch", run_id=run_id)
    existing_rows = [
        r
        for r in read_jsonl(OBSERVATION_LOG)
        if r.get("run_id") == run_id and r.get("record_type") == "observation"
    ]
    existing_keys = {str(r["item_key"]) for r in existing_rows if r.get("item_key")}
    skipped_existing = 0
    if ns.resume:
        selected = []
        for task in tasks:
            if task["item_key"] in existing_keys:
                skipped_existing += 1
            else:
                selected.append(task)
    else:
        selected = list(tasks)

    next_id = max((int(r.get("probe_id", 0)) for r in existing_rows), default=0) + 1
    scheduled: list[dict[str, Any]] = []
    for task in selected:
        scheduled_task = dict(task)
        scheduled_task["run_id"] = run_id
        scheduled_task["probe_id"] = next_id
        scheduled_task["extra_fields"] = {
            "item_key": task["item_key"],
            "item_index": task["item_index"],
            "repeat_index": task["repeat_index"],
            "item_label": task["item_label"],
            "batch_plan_sha256": plan_sha,
        }
        scheduled.append(scheduled_task)
        next_id += 1

    common = {
        "host": ns.host,
        "port": ns.port,
        "use_tls": not ns.no_tls,
        "insecure_tls": ns.insecure_tls,
        "sni": ns.sni,
        "timeout_s": ns.timeout,
        "initial_wait_ms": ns.initial_wait_ms,
        "initial_idle_ms": ns.initial_idle_ms,
        "max_wait_ms": ns.max_wait_ms,
    }
    started = time.monotonic()
    executed: list[dict[str, Any]] = []
    stop_submit = False
    abort_reason: str | None = None
    iterator = iter(scheduled)
    in_flight: dict[concurrent.futures.Future[dict[str, Any]], dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=ns.concurrency) as pool:
        while True:
            while not stop_submit and len(in_flight) < ns.concurrency:
                if ns.max_duration_s is not None and (time.monotonic() - started) >= ns.max_duration_s:
                    stop_submit = True
                    abort_reason = abort_reason or "max_duration_s"
                    break
                try:
                    task = next(iterator)
                except StopIteration:
                    break
                future = pool.submit(_run_batch_task, task, common, ns.delay_ms)
                in_flight[future] = task
            if not in_flight:
                break
            done, _ = concurrent.futures.wait(
                in_flight.keys(), return_when=concurrent.futures.FIRST_COMPLETED
            )
            for future in done:
                in_flight.pop(future, None)
                obs = future.result()
                executed.append(obs)
                if obs.get("environment_error") and not ns.continue_on_env_error:
                    stop_submit = True
                    abort_reason = abort_reason or str(obs["environment_error"])

    elapsed_s = round(time.monotonic() - started, 3)
    summary = summarize_run(run_id)
    batch_meta = {
        "plan_path": str(plan_path),
        "plan_sha256": plan_sha,
        "planned_tasks": len(tasks),
        "skipped_existing": skipped_existing,
        "scheduled": len(scheduled),
        "executed": len(executed),
        "unstarted": len(scheduled) - len(executed),
        "concurrency": ns.concurrency,
        "delay_ms": ns.delay_ms,
        "stop_on_env_error": not ns.continue_on_env_error,
        "aborted": abort_reason is not None,
        "abort_reason": abort_reason,
        "elapsed_s": elapsed_s,
    }
    output = {"batch": batch_meta, "summary": summary}
    batch_record = {
        "schema": SCHEMA_VERSION,
        "record_type": "batch_run",
        "framework_version": FRAMEWORK_VERSION,
        "code_sha256": code_sha256(),
        "run_id": run_id,
        "recorded_at": utc_now(),
        "batch": batch_meta,
        "summary": summary,
    }
    append_jsonl(BATCH_LOG, batch_record)
    if ns.summary_out:
        out_path = Path(ns.summary_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0


def cmd_summary(argv: list[str], ns: argparse.Namespace) -> int:
    startup_record(argv, "summary", run_id=ns.run_id)
    try:
        summary = summarize_run(ns.run_id, ns.baseline_run_id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if ns.out:
        out_path = Path(ns.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_show(argv: list[str], ns: argparse.Namespace) -> int:
    startup_record(argv, "show", run_id=ns.run_id)
    rows = [
        r
        for r in read_jsonl(OBSERVATION_LOG)
        if r.get("record_type") == "observation" and r.get("run_id") == ns.run_id
    ]
    if ns.probe_id is not None:
        rows = [r for r in rows if int(r.get("probe_id", -1)) == ns.probe_id]
    if ns.tag:
        rows = [r for r in rows if ns.tag in (r.get("observed_tags") or [])]
    if ns.variant:
        rows = [r for r in rows if r.get("variant") == ns.variant]
    rows.sort(key=lambda r: int(r.get("probe_id", 0)))
    if not rows:
        print("error: no matching observations", file=sys.stderr)
        return 2
    if ns.probe_id is not None:
        payload: Any = rows[0]
    else:
        limit = max(1, ns.limit)
        payload = rows[:limit]
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def cmd_hypothesis(argv: list[str], ns: argparse.Namespace) -> int:
    startup_record(argv, "hypothesis")
    if ns.hyp_action == "add":
        derived = parse_derived_from(ns.derived_from)
        known_probe_ids = {int(r.get("probe_id", -1)) for r in read_jsonl(OBSERVATION_LOG)}
        missing = [x for x in derived if x not in known_probe_ids]
        if missing:
            print(f"error: derived_from references unknown probe_id(s): {missing}", file=sys.stderr)
            return 2
        rec = {
            "schema": SCHEMA_VERSION,
            "record_type": "hypothesis",
            "framework_version": FRAMEWORK_VERSION,
            "code_sha256": code_sha256(),
            "hypothesis_id": ns.id,
            "status": ns.status,
            "claim": ns.claim,
            "evidence_strength": ns.evidence_strength,
            "pause_reason": ns.pause_reason,
            "resume_trigger": ns.resume_trigger,
            "budget": {
                "type": ns.budget_type,
                "remaining": ns.budget_remaining,
            },
            "derived_from": derived,
            "updated_at": utc_now(),
        }
        append_jsonl(HYPOTHESIS_LOG, rec)
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        return 0
    if ns.hyp_action == "list":
        latest: dict[str, dict[str, Any]] = {}
        for r in read_jsonl(HYPOTHESIS_LOG):
            if r.get("record_type") == "hypothesis":
                latest[r["hypothesis_id"]] = r
        print(json.dumps(list(latest.values()), ensure_ascii=False, indent=2))
        return 0
    return 2


def cmd_decision(argv: list[str], ns: argparse.Namespace) -> int:
    startup_record(argv, "decision")
    derived = parse_derived_from(ns.derived_from)
    rec = {
        "schema": SCHEMA_VERSION,
        "record_type": "policy_decision",
        "framework_version": FRAMEWORK_VERSION,
        "code_sha256": code_sha256(),
        "hypothesis_id": ns.hypothesis_id,
        "action": ns.action,
        "reason": ns.reason,
        "derived_from": derived,
        "decided_at": utc_now(),
    }
    append_jsonl(DECISION_LOG, rec)
    print(json.dumps(rec, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Minimal observable pwn probe framework")
    p.add_argument("--version", action="version", version=FRAMEWORK_VERSION)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="report runtime version, code hash, module and log paths")

    pp = sub.add_parser("probe", help="execute one payload and append one observation record")
    pp.add_argument("--host", required=True)
    pp.add_argument("--port", required=True, type=int)
    pp.add_argument("--sni", default=None)
    pp.add_argument("--no-tls", action="store_true")
    pp.add_argument("--insecure-tls", action="store_true")
    pp.add_argument("--timeout", type=float, default=5.0)
    pp.add_argument("--payload-hex", default=None)
    pp.add_argument("--payload-file", default=None)
    pp.add_argument("--marker-hex", default=None, help="optional marker bytes to recognize in reply")
    pp.add_argument("--hypothesis-id", default="unassigned")
    pp.add_argument("--variant", default="unspecified")
    pp.add_argument("--run-id", default=None)
    pp.add_argument("--initial-wait-ms", type=int, default=900)
    pp.add_argument("--initial-idle-ms", type=int, default=120)
    pp.add_argument("--max-wait-ms", type=int, default=800)

    bp = sub.add_parser("batch", help="execute a bounded batch plan and append observable records")
    bp.add_argument("--host", required=True)
    bp.add_argument("--port", required=True, type=int)
    bp.add_argument("--sni", default=None)
    bp.add_argument("--no-tls", action="store_true")
    bp.add_argument("--insecure-tls", action="store_true")
    bp.add_argument("--timeout", type=float, default=5.0)
    bp.add_argument("--plan", required=True, help="JSON batch plan; see framework documentation")
    bp.add_argument("--run-id", default=None)
    bp.add_argument("--hypothesis-id", default=None, help="override every plan item's hypothesis_id")
    bp.add_argument("--concurrency", type=int, default=DEFAULT_BATCH_CONCURRENCY)
    bp.add_argument("--delay-ms", type=int, default=0, help="per-worker delay after each probe")
    bp.add_argument("--max-duration-s", type=float, default=None)
    bp.add_argument("--resume", action="store_true", help="skip plan items already observed in this run_id")
    bp.add_argument("--continue-on-env-error", action="store_true")
    bp.add_argument("--summary-out", default=None)
    bp.add_argument("--initial-wait-ms", type=int, default=900)
    bp.add_argument("--initial-idle-ms", type=int, default=120)
    bp.add_argument("--max-wait-ms", type=int, default=800)

    sp = sub.add_parser("summary", help="aggregate fact-only statistics for one run")
    sp.add_argument("--run-id", required=True)
    sp.add_argument("--baseline-run-id", default=None)
    sp.add_argument("--out", default=None)

    op = sub.add_parser("show", help="show observations from one run, optionally filtered")
    op.add_argument("--run-id", required=True)
    op.add_argument("--probe-id", type=int, default=None)
    op.add_argument("--tag", default=None)
    op.add_argument("--variant", default=None)
    op.add_argument("--limit", type=int, default=5)

    hp = sub.add_parser("hypothesis", help="append or list hypotheses")
    hsub = hp.add_subparsers(dest="hyp_action", required=True)
    ha = hsub.add_parser("add")
    ha.add_argument("--id", required=True)
    ha.add_argument("--claim", required=True)
    ha.add_argument("--status", choices=["active", "paused", "refuted"], default="active")
    ha.add_argument("--evidence-strength", choices=["observed", "inferred"], default="inferred")
    ha.add_argument("--pause-reason", default=None)
    ha.add_argument("--resume-trigger", default="")
    ha.add_argument("--budget-type", default="unspecified")
    ha.add_argument("--budget-remaining", type=int, default=0)
    ha.add_argument("--derived-from", default=None)
    hsub.add_parser("list")

    dp = sub.add_parser("decision", help="append a policy decision record")
    dp.add_argument("--hypothesis-id", required=True)
    dp.add_argument("--action", required=True)
    dp.add_argument("--reason", required=True)
    dp.add_argument("--derived-from", default=None)
    return p


def main() -> int:
    argv = sys.argv[1:]
    parser = build_parser()
    ns = parser.parse_args(argv)
    if ns.command == "doctor":
        return cmd_doctor(argv)
    if ns.command == "probe":
        if (ns.payload_hex is None) == (ns.payload_file is None):
            parser.error("exactly one of --payload-hex or --payload-file is required")
        return cmd_probe(argv, ns)
    if ns.command == "batch":
        return cmd_batch(argv, ns)
    if ns.command == "summary":
        return cmd_summary(argv, ns)
    if ns.command == "show":
        return cmd_show(argv, ns)
    if ns.command == "hypothesis":
        return cmd_hypothesis(argv, ns)
    if ns.command == "decision":
        return cmd_decision(argv, ns)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
