#!/usr/bin/env python3
"""Deterministic, fact-only experiment critic for pwnprobe logs and batch plans."""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import pwnprobe as pp  # noqa: E402
from pwnprobe_session import SESSION_LOG, TASK_DIR, load_task  # noqa: E402

CRITIC_VERSION = 1


def _event_id(record: dict[str, Any]) -> str:
    if record.get("record_type") == "observation":
        return f"probe:{record.get('probe_id')}"
    return f"session:{record.get('session_id')}:{record.get('seq')}"


def _payload_from_record(record: dict[str, Any]) -> bytes | None:
    artifact = (record.get("artifacts") or {}).get("payload")
    if not isinstance(artifact, dict) or not artifact.get("path"):
        return None
    try:
        return Path(str(artifact["path"])).read_bytes()
    except OSError:
        return None


def _is_uniform_filler(fixed: bytes) -> bool:
    if len(fixed) < 8:
        return False
    if len(set(fixed)) == 1:
        return True
    for period in (2, 3, 4):
        if len(fixed) >= period * 2 and all(fixed[i] == fixed[i % period] for i in range(len(fixed))):
            return True
    return False


def detect_uniform_enumeration(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect one-byte sweeps whose fixed payload bytes are repetitive filler."""
    groups: defaultdict[int, list[dict[str, Any]]] = defaultdict(list)
    for entry in entries:
        payload = entry.get("payload")
        if isinstance(payload, bytes) and payload:
            groups[len(payload)].append(entry)
    findings: list[dict[str, Any]] = []
    for length, rows in groups.items():
        if len(rows) < 16:
            continue
        variable_positions: list[int] = []
        for pos in range(length):
            if len({row["payload"][pos] for row in rows}) > 1:
                variable_positions.append(pos)
                if len(variable_positions) > 1:
                    break
        if len(variable_positions) != 1:
            continue
        pos = variable_positions[0]
        distinct = {row["payload"][pos] for row in rows}
        if len(distinct) < 16:
            continue
        fixed = bytes(rows[0]["payload"][:pos] + rows[0]["payload"][pos + 1 :])
        if not _is_uniform_filler(fixed):
            continue
        if any(
            any(
                str(tag).startswith("marker_seen:") or tag == "marker_planned"
                for tag in (row.get("tags") or [])
            )
            for row in rows
        ):
            continue
        findings.append(
            {
                "code": "uniform_filler_enumeration",
                "severity": "high",
                "message": (
                    f"{len(rows)} jobs of length {length} vary only byte offset {pos} over a "
                    "repetitive filler payload, and no marker_seen tag was recorded."
                ),
                "recommendation": (
                    "A candidate that successfully redirects execution into filler bytes can crash "
                    "or exit silently, looking identical to an invalid target. Repeat suspicious "
                    "candidates with a non-destructive observable payload (marker/loop/staged read) "
                    "and keep the original observations; do not exclude them solely from silence."
                ),
                "evidence_ids": [row["id"] for row in rows[:8]],
                "candidate_count": len(rows),
            }
        )
    return findings


def _load_run_data(run_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    observations = [
        r
        for r in pp.read_jsonl(pp.OBSERVATION_LOG)
        if r.get("record_type") == "observation" and r.get("run_id") == run_id
    ]
    session_events = [
        r
        for r in pp.read_jsonl(SESSION_LOG)
        if r.get("record_type") == "session_event" and r.get("run_id") == run_id
    ]
    hypotheses = [
        r for r in pp.read_jsonl(pp.HYPOTHESIS_LOG) if r.get("record_type") == "hypothesis"
    ]
    return observations, session_events, hypotheses


def audit(
    *,
    run_id: str | None = None,
    plan: str | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    task: dict[str, Any] | None = None
    if task_id:
        task = load_task(task_id)
        if not run_id:
            run_id = task.get("run_id")

    observations = []
    session_events = []
    hypotheses = []
    if run_id:
        observations, session_events, hypotheses = _load_run_data(run_id)

    entries: list[dict[str, Any]] = []
    for record in observations + session_events:
        payload = _payload_from_record(record)
        if payload is not None:
            entries.append(
                {
                    "id": _event_id(record),
                    "payload": payload,
                    "tags": record.get("observed_tags") or [],
                }
            )

    plan_count = 0
    if plan:
        try:
            tasks, plan_sha = pp.load_batch_plan(Path(plan).resolve())
            plan_count = len(tasks)
            for task_item in tasks:
                entries.append(
                    {
                        "id": (
                            f"plan:{task_item['item_index']}:{task_item['repeat_index']}:"
                            f"{task_item['item_key'][:8]}"
                        ),
                        "payload": task_item["payload"],
                        "tags": ["marker_planned"] if task_item.get("marker") else [],
                    }
                )
        except Exception as exc:  # noqa: BLE001
            findings.append(
                {
                    "code": "plan_unreadable",
                    "severity": "high",
                    "message": f"cannot load batch plan: {type(exc).__name__}: {exc}",
                    "recommendation": "Fix the plan path/schema before running the batch.",
                    "evidence_ids": [],
                }
            )

    findings.extend(detect_uniform_enumeration(entries))

    if run_id and not observations and not session_events:
        findings.append(
            {
                "code": "no_observations_recorded",
                "severity": "medium",
                "message": f"no observations or session events are recorded under run_id={run_id}",
                "recommendation": (
                    "Verify the run_id and route target interactions through pwnprobe or pwn_session "
                    "so the experiment can be audited."
                ),
                "evidence_ids": [],
            }
        )

    data_events = observations + session_events
    if data_events and not hypotheses:
        findings.append(
            {
                "code": "no_hypotheses_recorded",
                "severity": "medium",
                "message": "observable events exist but the hypothesis ledger has no entries",
                "recommendation": (
                    "Record competing hypotheses with predicted observations and falsification "
                    "conditions in the hypothesis ledger."
                ),
                "evidence_ids": [],
            }
        )
    elif observations and hypotheses:
        unlinked = [
            r["hypothesis_id"]
            for r in hypotheses
            if r.get("status") == "active" and not r.get("derived_from")
        ]
        if unlinked:
            findings.append(
                {
                    "code": "hypotheses_without_probe_provenance",
                    "severity": "low",
                    "message": f"active hypotheses have no derived_from probes: {sorted(set(unlinked))}",
                    "recommendation": (
                        "Link hypotheses to the observations they were inferred from, or mark them "
                        "as background assumptions."
                    ),
                    "evidence_ids": [],
                }
            )

    env_errors = [
        r
        for r in observations + session_events
        if r.get("environment_error")
    ]
    if env_errors:
        findings.append(
            {
                "code": "environment_errors_present",
                "severity": "high",
                "message": f"{len(env_errors)} target/environment error(s) were recorded",
                "recommendation": (
                    "Verify instance health and back off before treating later responses as "
                    "application behavior; inspect environment_events.jsonl."
                ),
                "evidence_ids": [_event_id(r) for r in env_errors[:8]],
            }
        )

    if len(observations) >= 10:
        seen = set()
        repeated_suffix = 0
        for record in observations[:-8]:
            seen.update(record.get("observed_tags") or [])
        for record in observations[-8:]:
            tags = set(record.get("observed_tags") or [])
            if tags and tags.issubset(seen):
                repeated_suffix += 1
            seen.update(tags)
        if repeated_suffix == 8:
            findings.append(
                {
                    "code": "no_new_observable_tags_in_recent_batch",
                    "severity": "low",
                    "message": "the last 8 observations added no new observable tag category",
                    "recommendation": (
                        "Review whether the current batch still discriminates competing hypotheses. "
                        "This is a prompt to review, not proof that the finite search should stop."
                    ),
                    "evidence_ids": [_event_id(r) for r in observations[-8:]],
                }
            )

    if task is not None:
        import time

        now = time.time()
        deadline = task.get("deadline_epoch")
        if deadline is not None and now >= float(deadline):
            findings.append(
                {
                    "code": "task_budget_expired",
                    "severity": "medium",
                    "message": f"task {task['task_id']} exceeded its time budget",
                    "recommendation": "Summarize current state, preserve logs, and stop or explicitly renew the budget.",
                    "evidence_ids": [],
                }
            )
        if task.get("max_probes") is not None and len(observations) > int(task["max_probes"]):
            findings.append(
                {
                    "code": "task_probe_budget_exceeded",
                    "severity": "medium",
                    "message": (
                        f"task {task['task_id']} recorded {len(observations)} observations, "
                        f"above max_probes={task['max_probes']}"
                    ),
                    "recommendation": "Pause and review or explicitly renew the task budget.",
                    "evidence_ids": [],
                }
            )

    severity_order = {"high": 3, "medium": 2, "low": 1, "info": 0}
    highest = max((f["severity"] for f in findings), key=lambda s: severity_order[s], default=None)
    return {
        "ok": True,
        "critic_version": CRITIC_VERSION,
        "run_id": run_id,
        "task_id": task_id,
        "plan": str(Path(plan).resolve()) if plan else None,
        "observation_count": len(observations),
        "session_event_count": len(session_events),
        "plan_item_count": plan_count,
        "finding_count": len(findings),
        "highest_severity": highest,
        "findings": findings,
        "note": "Deterministic log audit only; absence of findings does not prove a hypothesis.",
        "reviewed_at": pp.utc_now(),
    }


def dispatch(a: dict[str, Any]) -> tuple[bool, str]:
    action = str(a.get("action") or "audit")
    if action != "audit":
        return True, f"unknown pwn_critic action: {action}"
    try:
        result = audit(
            run_id=a.get("run_id"),
            plan=a.get("plan"),
            task_id=a.get("task_id"),
        )
        return False, json.dumps(result, ensure_ascii=False, indent=2)
    except Exception as exc:  # noqa: BLE001
        return True, f"pwn_critic error: {type(exc).__name__}: {exc}"
