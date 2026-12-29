#!/usr/bin/env python3
"""Global stdlib MCP stdio bridge for pwnprobe.py.

Exposes one raw tool, ``pwnprobe``, under the server namespace configured in
DSH (mcp__pwnprobe__pwnprobe). Standard output is reserved for JSON-RPC.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PWNPROBE = HERE / "pwnprobe.py"
SERVER_VERSION = "0.2.0"
MAX_TEXT_OUT = 131072
DEFAULT_TIMEOUT = 150

TOOL = {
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
}


def _add_opt(argv: list[str], flag: str, value) -> None:
    if value is not None and value != "":
        argv.extend([flag, str(value)])


def _command(a: dict) -> tuple[list[str], int] | tuple[None, str]:
    act = str(a.get("action") or "")

    def target_args(c: list[str]) -> None:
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
            return None, "pwnprobe probe requires host and port"
        cmd = ["probe", "--host", str(a["host"]), "--port", str(a["port"])]
        target_args(cmd)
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
            return None, "pwnprobe batch requires host, port, and plan"
        cmd = [
            "batch",
            "--host",
            str(a["host"]),
            "--port",
            str(a["port"]),
            "--plan",
            str(a["plan"]),
        ]
        target_args(cmd)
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
            return None, "pwnprobe summary requires run_id"
        cmd = ["summary", "--run-id", str(a["run_id"])]
        _add_opt(cmd, "--baseline-run-id", a.get("baseline_run_id"))
        _add_opt(cmd, "--out", a.get("out"))
    elif act == "show":
        if not a.get("run_id"):
            return None, "pwnprobe show requires run_id"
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
            return None, "pwnprobe hypothesis_add requires id and claim"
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
            return None, "pwnprobe decision requires hypothesis_id, decision_action, and reason"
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
        return None, f"unknown pwnprobe action: {act}"
    return cmd, t_wait


def _dispatch(a: dict) -> tuple[bool, str]:
    resolved = _command(a)
    if resolved[0] is None:
        return True, str(resolved[1])
    cmd, timeout = resolved
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", str(PWNPROBE), *cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        out = proc.stdout if proc.stdout.strip() else proc.stderr
        if len(out) > MAX_TEXT_OUT:
            out = out[:MAX_TEXT_OUT] + "\n...[truncated]"
        return proc.returncode != 0, out
    except subprocess.TimeoutExpired:
        return True, "tool timed out: pwnprobe"
    except Exception as exc:  # noqa: BLE001
        return True, f"tool error (pwnprobe): {exc}"


def _read_message():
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
            return json.loads(sys.stdin.buffer.read(length).decode("utf-8")), "cl"
        return json.loads(stripped.decode("utf-8")), "line"


def _write_message(obj: dict, framing: str) -> None:
    payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if framing == "cl":
        sys.stdout.buffer.write(
            f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload
        )
    else:
        sys.stdout.buffer.write(payload + b"\n")
    sys.stdout.buffer.flush()


def main() -> int:
    while True:
        try:
            msg, framing = _read_message()
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"pwnprobe_mcp parse error: {exc}\n")
            sys.stderr.flush()
            continue
        if msg is None:
            break
        method = msg.get("method", "")
        mid = msg.get("id")
        params = msg.get("params") or {}
        if method == "initialize":
            pv = str(params.get("protocolVersion") or "2024-11-05")
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "protocolVersion": pv,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "pwnprobe", "version": SERVER_VERSION},
                    },
                },
                framing,
            )
        elif method.startswith("notifications/"):
            continue
        elif method == "ping":
            _write_message({"jsonrpc": "2.0", "id": mid, "result": {}}, framing)
        elif method == "tools/list":
            _write_message(
                {"jsonrpc": "2.0", "id": mid, "result": {"tools": [TOOL]}},
                framing,
            )
        elif method == "tools/call":
            tname = str(params.get("name") or "")
            if tname != "pwnprobe":
                is_err, txt = True, f"unknown tool: {tname}"
            else:
                is_err, txt = _dispatch(params.get("arguments") or {})
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "content": [{"type": "text", "text": txt}],
                        "isError": is_err,
                    },
                },
                framing,
            )
        elif method == "resources/list":
            _write_message(
                {"jsonrpc": "2.0", "id": mid, "result": {"resources": []}}, framing
            )
        elif method == "prompts/list":
            _write_message(
                {"jsonrpc": "2.0", "id": mid, "result": {"prompts": []}}, framing
            )
        elif mid is not None:
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                },
                framing,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
