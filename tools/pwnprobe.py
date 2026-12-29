#!/usr/bin/env python3
"""Minimal observable black-box pwn probe loop (phase 1).

Only transport, one-shot probe observation, observable classification, a
human-maintained hypothesis ledger, and runtime identity reporting are here.
Static analysis, A/B orchestration, and scheduling are deliberately callers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import select
import socket
import ssl
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

FRAMEWORK_VERSION = "0.1.0"
SCHEMA_VERSION = 1
CLASSIFIER_VERSION = 1
ALIVE_CHECKPOINTS_MS = (100, 300, 600)
INLINE_RECV_LIMIT = 4096
INLINE_BANNER_LIMIT = 512

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = Path(os.environ.get("PWNPROBE_LOG_DIR", str(BASE_DIR / "runtime_logs"))).resolve()
ARTIFACT_ROOT = LOG_DIR / "artifacts"
STARTUP_LOG = LOG_DIR / "startup.jsonl"
OBSERVATION_LOG = LOG_DIR / "observations.jsonl"
HYPOTHESIS_LOG = LOG_DIR / "hypotheses.jsonl"
DECISION_LOG = LOG_DIR / "policy_decisions.jsonl"
ENVIRONMENT_LOG = LOG_DIR / "environment_events.jsonl"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def code_sha256() -> str:
    return sha256_bytes(Path(__file__).read_bytes())


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    with path.open("a", encoding="utf-8", buffering=1) as f:
        f.write(line + "\n")
        f.flush()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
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
        "log_paths": {
            "startup": str(STARTUP_LOG),
            "observation": str(OBSERVATION_LOG),
            "hypothesis": str(HYPOTHESIS_LOG),
            "decision": str(DECISION_LOG),
            "environment": str(ENVIRONMENT_LOG),
            "artifacts": str(ARTIFACT_ROOT),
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


def cmd_probe(argv: list[str], ns: argparse.Namespace) -> int:
    payload = bytes.fromhex(ns.payload_hex) if ns.payload_hex is not None else Path(ns.payload_file).read_bytes()
    marker = bytes.fromhex(ns.marker_hex) if ns.marker_hex else None
    run_id = ns.run_id or uuid.uuid4().hex[:16]
    probe_id = next_probe_id(run_id)
    startup_record(argv, "probe", run_id=run_id)

    tr = probe_transport(
        host=ns.host,
        port=ns.port,
        use_tls=not ns.no_tls,
        insecure_tls=ns.insecure_tls,
        sni=ns.sni,
        timeout_s=ns.timeout,
        payload=payload,
        initial_wait_ms=ns.initial_wait_ms,
        initial_idle_ms=ns.initial_idle_ms,
        max_wait_ms=ns.max_wait_ms,
    )

    initial_banner = tr.pop("initial_banner")
    post_reply = tr.pop("post_send_reply")
    banner_hash = sha256_bytes(initial_banner)[:16]
    target_fp = f"{ns.host}:{ns.port}:banner_sha256:{banner_hash}"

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
        "hypothesis_id": ns.hypothesis_id,
        "variant": ns.variant,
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
    print(json.dumps(obs, ensure_ascii=False, indent=2))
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
    if ns.command == "hypothesis":
        return cmd_hypothesis(argv, ns)
    if ns.command == "decision":
        return cmd_decision(argv, ns)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
