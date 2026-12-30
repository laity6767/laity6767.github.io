#!/usr/bin/env python3
"""Stateful remote sessions and lightweight task state for the pwnprobe MCP bridge."""
from __future__ import annotations

import json
import re
import select
import socket
import ssl
import sys
import time
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import pwnprobe as pp  # noqa: E402

BRIDGE_VERSION = "0.3.0"
SESSION_LOG = pp.LOG_DIR / "session_events.jsonl"
TASK_LOG = pp.LOG_DIR / "tasks.jsonl"
TASK_DIR = pp.LOG_DIR / "tasks"
TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _session_artifact(session_id: str, seq: int, kind: str, data: bytes) -> dict[str, Any]:
    out_dir = pp.ARTIFACT_ROOT / "sessions" / session_id
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"step_{seq:05d}_{kind}.bin"
    path.write_bytes(data)
    return {"path": str(path), "len": len(data), "sha256": pp.sha256_bytes(data)}


def _recv_some(
    sock: ssl.SSLSocket | socket.socket,
    max_wait_ms: int,
    idle_ms: int,
) -> tuple[bytes, bool, float | None, float | None]:
    out = bytearray()
    eof = False
    start = time.monotonic()
    last_data: float | None = None
    saw_data = False
    ttfb_ms: float | None = None
    tt_eof_ms: float | None = None
    while True:
        now = time.monotonic()
        elapsed_ms = (now - start) * 1000.0
        if elapsed_ms >= max_wait_ms:
            break
        if saw_data and last_data is not None and (now - last_data) * 1000.0 >= idle_ms:
            break
        wait = min(
            (max_wait_ms - elapsed_ms) / 1000.0,
            (idle_ms / 1000.0) if saw_data else 0.02,
        )
        r, _, _ = select.select([sock], [], [], max(0.0, wait))
        if not r:
            continue
        data, closed = pp.recv_nonblocking(sock)
        if data:
            if ttfb_ms is None:
                ttfb_ms = (time.monotonic() - start) * 1000.0
            out.extend(data)
            saw_data = True
            last_data = time.monotonic()
        if closed:
            eof = True
            tt_eof_ms = (time.monotonic() - start) * 1000.0
            break
    return (
        bytes(out),
        eof,
        round(ttfb_ms, 3) if ttfb_ms is not None else None,
        round(tt_eof_ms, 3) if tt_eof_ms is not None else None,
    )


def _tags_for_reply(
    reply: bytes,
    *,
    sent_len: int,
    eof: bool,
    tt_eof_ms: float | None,
    environment_error: str | None,
    marker: bytes | None,
) -> list[str]:
    temp: dict[str, Any] = {
        "sent_len": sent_len,
        "environment_error": environment_error,
        "eof": eof,
        "tt_eof_ms": tt_eof_ms,
        "alive_after_ms": {},
        "_raw_recv": reply,
    }
    tags = pp.classify_observation(temp, marker=marker)
    if b"Wow!" in reply and "output_wow" not in tags:
        tags.insert(0, "output_wow")
    if b"Do u know what's is it?" in reply and "output_question" not in tags:
        tags.append("output_question")
    return list(dict.fromkeys(tags))


def _log_session_event(event: dict[str, Any]) -> None:
    pp.append_jsonl(SESSION_LOG, event)
    if event.get("environment_error"):
        pp.append_jsonl(
            pp.ENVIRONMENT_LOG,
            {
                "schema": pp.SCHEMA_VERSION,
                "record_type": "environment_event",
                "framework_version": pp.FRAMEWORK_VERSION,
                "code_sha256": pp.code_sha256(),
                "run_id": event.get("run_id"),
                "probe_id": None,
                "session_id": event.get("session_id"),
                "target_fingerprint": event.get("target_fingerprint"),
                "environment_error": event["environment_error"],
                "observed_at": event["observed_at"],
            },
        )


class SessionManager:
    """Owns live sockets for the lifetime of one MCP server process."""

    def __init__(self) -> None:
        self._sessions: dict[str, dict[str, Any]] = {}

    def dispatch(self, a: dict[str, Any]) -> tuple[bool, str]:
        action = str(a.get("action") or "")
        try:
            if action == "connect":
                result = self.connect(a)
            elif action == "send":
                result = self.send(a)
            elif action == "recv":
                result = self.recv(a)
            elif action == "close":
                result = self.close(a)
            elif action == "list":
                result = {"ok": True, "sessions": self.list_sessions()}
            else:
                return True, f"unknown pwn_session action: {action}"
            return (not bool(result.get("ok"))) or bool(result.get("environment_error")), json.dumps(
                result, ensure_ascii=False, indent=2
            )
        except Exception as exc:  # noqa: BLE001
            return True, f"pwn_session error: {type(exc).__name__}: {exc}"

    def list_sessions(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        result = []
        for sid, s in self._sessions.items():
            result.append(
                {
                    "session_id": sid,
                    "host": s["host"],
                    "port": s["port"],
                    "run_id": s.get("run_id"),
                    "target_fingerprint": s["target_fingerprint"],
                    "age_s": round(now - s["connected_monotonic"], 3),
                    "event_count": s["seq"],
                }
            )
        return result

    def connect(self, a: dict[str, Any]) -> dict[str, Any]:
        host = a.get("host")
        port = a.get("port")
        if not host or port is None:
            return {"ok": False, "error": "connect requires host and port"}
        port = int(port)
        sid = str(a.get("session_id") or ("s-" + uuid.uuid4().hex[:10]))
        if sid in self._sessions:
            return {"ok": False, "error": f"session already exists: {sid}"}
        use_tls = not bool(a.get("no_tls"))
        timeout_s = float(a.get("timeout") or 5.0)
        run_id = a.get("run_id")
        sock: ssl.SSLSocket | socket.socket | None = None
        try:
            sock = pp.connect_transport(
                host,
                port,
                use_tls,
                bool(a.get("insecure_tls")),
                a.get("sni"),
                timeout_s,
            )
            banner, banner_eof = pp.read_initial_banner(
                sock,
                int(a.get("initial_wait_ms") or 900),
                int(a.get("initial_idle_ms") or 120),
            )
        except Exception as exc:  # noqa: BLE001
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            return {"ok": False, "error": f"connect failed: {type(exc).__name__}: {exc}"}

        banner_hash = pp.sha256_bytes(banner)
        target_fp = f"{host}:{port}:banner_sha256:{banner_hash[:16]}"
        env_err = pp.detect_environment_error(banner)
        env_err_text = ("initial_banner:" + env_err) if env_err else None
        seq = 1
        banner_art = _session_artifact(sid, seq, "banner", banner)
        tags = _tags_for_reply(
            banner,
            sent_len=0,
            eof=banner_eof,
            tt_eof_ms=None,
            environment_error=env_err_text,
            marker=None,
        )
        event = {
            "schema": pp.SCHEMA_VERSION,
            "record_type": "session_event",
            "action": "connect",
            "framework_version": pp.FRAMEWORK_VERSION,
            "bridge_version": BRIDGE_VERSION,
            "code_sha256": pp.code_sha256(),
            "session_id": sid,
            "seq": seq,
            "run_id": run_id,
            "host": host,
            "port": port,
            "target_fingerprint": target_fp,
            "payload_len": 0,
            "sent_len": 0,
            "recv_len": len(banner),
            "recv_hex": banner[: pp.INLINE_RECV_LIMIT].hex(),
            "recv_truncated": len(banner) > pp.INLINE_RECV_LIMIT,
            "eof": banner_eof,
            "ttfb_ms": None,
            "tt_eof_ms": None,
            "observed_tags": tags,
            "environment_error": env_err_text,
            "artifacts": {"banner": banner_art},
            "observed_at": pp.utc_now(),
        }
        _log_session_event(event)
        if env_err_text:
            try:
                sock.close()
            except Exception:
                pass
            return {
                "ok": False,
                "session_id": sid,
                "target_fingerprint": target_fp,
                "initial_banner_len": len(banner),
                "initial_banner_hex": banner[: pp.INLINE_BANNER_LIMIT].hex(),
                "eof": banner_eof,
                "environment_error": env_err_text,
                "observed_tags": tags,
            }

        self._sessions[sid] = {
            "session_id": sid,
            "sock": sock,
            "host": host,
            "port": port,
            "run_id": run_id,
            "target_fingerprint": target_fp,
            "connected_monotonic": time.monotonic(),
            "seq": seq,
        }
        return {
            "ok": True,
            "session_id": sid,
            "run_id": run_id,
            "target_fingerprint": target_fp,
            "initial_banner_len": len(banner),
            "initial_banner_hex": banner[: pp.INLINE_BANNER_LIMIT].hex(),
            "initial_banner_sha256": banner_hash,
            "eof": banner_eof,
            "observed_tags": tags,
        }

    def _session(self, a: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        sid = str(a.get("session_id") or "")
        if not sid or sid not in self._sessions:
            return None, {"ok": False, "error": f"unknown or closed session: {sid}"}
        return self._sessions[sid], None

    def _record_io(
        self,
        session: dict[str, Any],
        *,
        action: str,
        payload: bytes | None,
        reply: bytes,
        sent_len: int,
        eof: bool,
        ttfb_ms: float | None,
        tt_eof_ms: float | None,
        marker: bytes | None,
        environment_error: str | None,
    ) -> dict[str, Any]:
        sid = str(session["session_id"])
        session["seq"] += 1
        seq = session["seq"]
        artifacts: dict[str, Any] = {}
        if payload is not None:
            artifacts["payload"] = _session_artifact(sid, seq, "payload", payload)
        if reply or action in ("send", "recv"):
            artifacts["recv"] = _session_artifact(sid, seq, "recv", reply)
        tags = _tags_for_reply(
            reply,
            sent_len=sent_len,
            eof=eof,
            tt_eof_ms=tt_eof_ms,
            environment_error=environment_error,
            marker=marker,
        )
        event = {
            "schema": pp.SCHEMA_VERSION,
            "record_type": "session_event",
            "action": action,
            "framework_version": pp.FRAMEWORK_VERSION,
            "bridge_version": BRIDGE_VERSION,
            "code_sha256": pp.code_sha256(),
            "session_id": sid,
            "seq": seq,
            "run_id": session.get("run_id"),
            "host": session["host"],
            "port": session["port"],
            "target_fingerprint": session["target_fingerprint"],
            "payload_len": len(payload) if payload is not None else 0,
            "payload_sha256": pp.sha256_bytes(payload) if payload is not None else None,
            "sent_len": sent_len,
            "recv_len": len(reply),
            "recv_hex": reply[: pp.INLINE_RECV_LIMIT].hex(),
            "recv_truncated": len(reply) > pp.INLINE_RECV_LIMIT,
            "eof": eof,
            "ttfb_ms": ttfb_ms,
            "tt_eof_ms": tt_eof_ms,
            "observed_tags": tags,
            "environment_error": environment_error,
            "artifacts": artifacts,
            "observed_at": pp.utc_now(),
        }
        _log_session_event(event)
        return {
            "ok": True,
            "session_id": sid,
            "seq": seq,
            "sent_len": sent_len,
            "recv_len": len(reply),
            "recv_hex": reply[: pp.INLINE_RECV_LIMIT].hex(),
            "recv_truncated": len(reply) > pp.INLINE_RECV_LIMIT,
            "eof": eof,
            "ttfb_ms": ttfb_ms,
            "tt_eof_ms": tt_eof_ms,
            "observed_tags": tags,
            "environment_error": environment_error,
            "artifacts": artifacts,
        }

    def send(self, a: dict[str, Any]) -> dict[str, Any]:
        session, err = self._session(a)
        if err:
            return err
        assert session is not None
        if a.get("payload_hex") is None and a.get("payload_file") is None:
            return {"ok": False, "error": "send requires payload_hex or payload_file"}
        if a.get("payload_hex") is not None and a.get("payload_file") is not None:
            return {"ok": False, "error": "send accepts only one payload source"}
        try:
            payload = (
                bytes.fromhex(str(a["payload_hex"]))
                if a.get("payload_hex") is not None
                else Path(str(a["payload_file"])).read_bytes()
            )
            marker = bytes.fromhex(str(a["marker_hex"])) if a.get("marker_hex") else None
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"invalid payload/marker: {exc}"}
        sock = session["sock"]
        sent_len = 0
        try:
            sock.sendall(payload)
            sent_len = len(payload)
            wait_ms = int(a.get("wait_ms") if a.get("wait_ms") is not None else 300)
            if wait_ms > 0:
                reply, eof, ttfb_ms, tt_eof_ms = _recv_some(
                    sock, wait_ms, int(a.get("idle_ms") or 80)
                )
            else:
                reply, eof, ttfb_ms, tt_eof_ms = b"", False, None, None
        except Exception as exc:  # noqa: BLE001
            env_err = f"transport:send_or_recv:{type(exc).__name__}:{exc}"
            result = self._record_io(
                session,
                action="send",
                payload=payload,
                reply=b"",
                sent_len=sent_len,
                eof=True,
                ttfb_ms=None,
                tt_eof_ms=None,
                marker=marker,
                environment_error=env_err,
            )
            self._drop(str(session["session_id"]))
            return result
        env_err = pp.detect_environment_error(reply) if reply else None
        result = self._record_io(
            session,
            action="send",
            payload=payload,
            reply=reply,
            sent_len=sent_len,
            eof=eof,
            ttfb_ms=ttfb_ms,
            tt_eof_ms=tt_eof_ms,
            marker=marker,
            environment_error=env_err,
        )
        if env_err or eof:
            self._drop(str(session["session_id"]), close_sock=True)
            result["session_closed"] = True
        return result

    def recv(self, a: dict[str, Any]) -> dict[str, Any]:
        session, err = self._session(a)
        if err:
            return err
        assert session is not None
        try:
            marker = bytes.fromhex(str(a["marker_hex"])) if a.get("marker_hex") else None
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"invalid marker: {exc}"}
        sock = session["sock"]
        reply, eof, ttfb_ms, tt_eof_ms = _recv_some(
            sock,
            int(a.get("max_wait_ms") or 600),
            int(a.get("idle_ms") or 80),
        )
        env_err = pp.detect_environment_error(reply) if reply else None
        result = self._record_io(
            session,
            action="recv",
            payload=None,
            reply=reply,
            sent_len=0,
            eof=eof,
            ttfb_ms=ttfb_ms,
            tt_eof_ms=tt_eof_ms,
            marker=marker,
            environment_error=env_err,
        )
        if env_err or eof:
            self._drop(str(session["session_id"]), close_sock=True)
            result["session_closed"] = True
        return result

    def close(self, a: dict[str, Any]) -> dict[str, Any]:
        sid = str(a.get("session_id") or "")
        session = self._sessions.get(sid)
        if session is None:
            return {"ok": True, "session_id": sid, "already_closed": True}
        self._drop(sid, close_sock=True, record=True)
        return {"ok": True, "session_id": sid, "closed": True}

    def _drop(self, sid: str, *, close_sock: bool = True, record: bool = False) -> None:
        session = self._sessions.pop(sid, None)
        if session is None:
            return
        if close_sock:
            try:
                session["sock"].close()
            except Exception:
                pass
        if record:
            session["seq"] += 1
            event = {
                "schema": pp.SCHEMA_VERSION,
                "record_type": "session_event",
                "action": "close",
                "framework_version": pp.FRAMEWORK_VERSION,
                "bridge_version": BRIDGE_VERSION,
                "code_sha256": pp.code_sha256(),
                "session_id": sid,
                "seq": session["seq"],
                "run_id": session.get("run_id"),
                "host": session["host"],
                "port": session["port"],
                "target_fingerprint": session["target_fingerprint"],
                "payload_len": 0,
                "sent_len": 0,
                "recv_len": 0,
                "recv_hex": "",
                "recv_truncated": False,
                "eof": True,
                "ttfb_ms": None,
                "tt_eof_ms": None,
                "observed_tags": ["session_closed"],
                "environment_error": None,
                "artifacts": {},
                "observed_at": pp.utc_now(),
            }
            _log_session_event(event)

    def close_all(self) -> None:
        for sid in list(self._sessions):
            self._drop(sid, close_sock=True, record=False)


def _task_path(task_id: str) -> Path:
    if not TASK_ID_RE.match(task_id):
        raise ValueError("task_id must match [A-Za-z0-9._-]{1,64}")
    return TASK_DIR / f"{task_id}.json"


def _save_task(task: dict[str, Any]) -> None:
    path = _task_path(str(task["task_id"]))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(task, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _task_event(task_id: str, event: str, detail: dict[str, Any] | None = None) -> None:
    pp.append_jsonl(
        TASK_LOG,
        {
            "schema": pp.SCHEMA_VERSION,
            "record_type": "task_event",
            "event": event,
            "task_id": task_id,
            "detail": detail or {},
            "recorded_at": pp.utc_now(),
        },
    )


def load_task(task_id: str) -> dict[str, Any]:
    path = _task_path(task_id)
    if not path.exists():
        raise FileNotFoundError(f"unknown task: {task_id}")
    return json.loads(path.read_text(encoding="utf-8"))


class TaskManager:
    def dispatch(self, a: dict[str, Any]) -> tuple[bool, str]:
        action = str(a.get("action") or "")
        try:
            if action == "begin":
                result = self.begin(a)
            elif action == "status":
                result = self.status(a)
            elif action == "update":
                result = self.update(a)
            elif action == "finish":
                result = self.finish(a)
            elif action == "list":
                result = {"ok": True, "tasks": self.list_tasks()}
            else:
                return True, f"unknown pwn_task action: {action}"
            return (not bool(result.get("ok"))), json.dumps(result, ensure_ascii=False, indent=2)
        except Exception as exc:  # noqa: BLE001
            return True, f"pwn_task error: {type(exc).__name__}: {exc}"

    def begin(self, a: dict[str, Any]) -> dict[str, Any]:
        task_id = str(a.get("task_id") or ("task-" + uuid.uuid4().hex[:10]))
        path = _task_path(task_id)
        if path.exists():
            return {"ok": False, "error": f"task already exists: {task_id}"}
        now = time.time()
        budget = a.get("budget_s")
        budget_s = float(budget) if budget is not None else None
        max_probes = a.get("max_probes")
        task = {
            "schema": 1,
            "task_id": task_id,
            "goal": str(a.get("goal") or ""),
            "run_id": a.get("run_id"),
            "status": "active",
            "phase": str(a.get("phase") or "unspecified"),
            "budget_s": budget_s,
            "max_probes": int(max_probes) if max_probes is not None else None,
            "started_epoch": now,
            "deadline_epoch": now + budget_s if budget_s is not None else None,
            "created_at": pp.utc_now(),
            "updated_at": pp.utc_now(),
            "finished_at": None,
            "outcome": None,
            "notes": [],
            "blockers": [],
        }
        _save_task(task)
        _task_event(task_id, "begin", {"goal": task["goal"], "run_id": task["run_id"]})
        return {"ok": True, "task": task}

    def status(self, a: dict[str, Any]) -> dict[str, Any]:
        task_id = str(a.get("task_id") or "")
        task = load_task(task_id)
        run_id = a.get("run_id") or task.get("run_id")
        obs = [
            r
            for r in pp.read_jsonl(pp.OBSERVATION_LOG)
            if r.get("record_type") == "observation" and (not run_id or r.get("run_id") == run_id)
        ]
        sessions = [
            r
            for r in pp.read_jsonl(SESSION_LOG)
            if r.get("record_type") == "session_event" and (not run_id or r.get("run_id") == run_id)
        ]
        env_errors = sum(1 for r in obs if r.get("environment_error")) + sum(
            1 for r in sessions if r.get("environment_error")
        )
        now = time.time()
        deadline = task.get("deadline_epoch")
        elapsed = round(now - float(task["started_epoch"]), 3)
        metrics = {
            "elapsed_s": elapsed,
            "remaining_s": round(deadline - now, 3) if deadline is not None else None,
            "expired": bool(deadline is not None and now >= deadline),
            "observation_count": len(obs),
            "session_event_count": len(sessions),
            "environment_error_count": env_errors,
            "max_probes": task.get("max_probes"),
            "probe_budget_exceeded": bool(
                task.get("max_probes") is not None and len(obs) > int(task["max_probes"])
            ),
        }
        return {"ok": True, "task": task, "metrics": metrics}

    def update(self, a: dict[str, Any]) -> dict[str, Any]:
        task_id = str(a.get("task_id") or "")
        task = load_task(task_id)
        if a.get("phase") is not None:
            task["phase"] = str(a["phase"])
        if a.get("add_note"):
            task.setdefault("notes", []).append(str(a["add_note"]))
        if a.get("add_blocker"):
            task.setdefault("blockers", []).append(str(a["add_blocker"]))
        if a.get("clear_blockers"):
            task["blockers"] = []
        new_status = a.get("status")
        if new_status is not None:
            if new_status not in ("active", "paused", "completed", "abandoned"):
                return {"ok": False, "error": f"invalid task status: {new_status}"}
            task["status"] = new_status
            if new_status in ("completed", "abandoned") and not task.get("finished_at"):
                task["finished_at"] = pp.utc_now()
        task["updated_at"] = pp.utc_now()
        _save_task(task)
        _task_event(task_id, "update", {k: a.get(k) for k in ("phase", "add_note", "add_blocker", "clear_blockers", "status") if a.get(k) is not None})
        return {"ok": True, "task": task}

    def finish(self, a: dict[str, Any]) -> dict[str, Any]:
        task_id = str(a.get("task_id") or "")
        task = load_task(task_id)
        status = str(a.get("status") or "completed")
        if status not in ("completed", "abandoned"):
            return {"ok": False, "error": "finish status must be completed or abandoned"}
        task["status"] = status
        task["outcome"] = a.get("outcome")
        if a.get("summary"):
            task.setdefault("notes", []).append(str(a["summary"]))
        task["finished_at"] = pp.utc_now()
        task["updated_at"] = task["finished_at"]
        _save_task(task)
        _task_event(task_id, "finish", {"status": status, "outcome": task["outcome"]})
        return {"ok": True, "task": task}

    def list_tasks(self) -> list[dict[str, Any]]:
        if not TASK_DIR.exists():
            return []
        tasks = []
        for path in sorted(TASK_DIR.glob("*.json")):
            try:
                tasks.append(json.loads(path.read_text(encoding="utf-8")))
            except Exception:
                continue
        tasks.sort(key=lambda t: str(t.get("updated_at") or ""), reverse=True)
        return tasks
