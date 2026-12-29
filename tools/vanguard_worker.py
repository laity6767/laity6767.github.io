#!/usr/bin/env python3
"""vanguard_worker - persistent pure-stdlib in-process worker for vanguard_mcp.py.

Eliminates ~200 ms Python cold-start per MCP tool call and preserves warm module
caches (including WinRM HTTP/NTLM Keep-Alive sessions in remote_exec).
Protocol: newline-delimited JSON on stdin/stdout.
  Request:  {"id": N, "script": "ctfkit"|"lattice", "args": [...]}
  Response: {"id": N, "rc": int, "out": str}
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX_TEXT_OUT = 65536
_LOADED: dict[str, object] = {}


def _load_perf_gov():
    if "perf_gov" in _LOADED:
        return _LOADED["perf_gov"]
    pg_path = HERE / "perf_governor.py"
    if not pg_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("vanguard_warm_perf_gov", pg_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["vanguard_warm_perf_gov"] = mod
    spec.loader.exec_module(mod)
    _LOADED["perf_gov"] = mod
    return mod


def _load_mod(tag: str):
    if tag in _LOADED:
        return _LOADED[tag]
    if tag == "ctfkit":
        name, path = "vanguard_warm_ctfkit", HERE / "ctfkit.py"
    elif tag == "lattice":
        name, path = "vanguard_warm_lattice", HERE / "lattice_math.py"
    else:
        raise ValueError(f"unsupported worker script tag: {tag!r}")
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    _LOADED[tag] = mod
    return mod


def _invoke(tag: str, argv: list[str]) -> tuple[int, str]:
    orig_out = sys.stdout
    orig_err = sys.stderr
    orig_argv = sys.argv
    orig_cwd = os.getcwd()
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    rc = 0
    try:
        sys.stdout = buf_out
        sys.stderr = buf_err
        mod = _load_mod(tag)
        main_fn = getattr(mod, "main", None)
        if main_fn is None:
            raise RuntimeError(f"module {tag!r} has no main()")
        try:
            res = main_fn(argv)
            if isinstance(res, int):
                rc = res
        except TypeError:
            sys.argv = [f"{tag}.py", *argv]
            res = main_fn()
            if isinstance(res, int):
                rc = res
        except SystemExit as se:
            if se.code is None:
                rc = 0
            elif isinstance(se.code, int):
                rc = se.code
            else:
                buf_err.write(str(se.code))
                rc = 1
    except SystemExit as se:
        rc = 0 if se.code is None else (se.code if isinstance(se.code, int) else 1)
    except Exception as exc:
        buf_err.write(f"worker error ({tag}): {type(exc).__name__}: {exc}")
        rc = 1
    finally:
        sys.stdout = orig_out
        sys.stderr = orig_err
        sys.argv = orig_argv
        try:
            if os.getcwd() != orig_cwd:
                os.chdir(orig_cwd)
        except OSError:
            pass
    out_s = buf_out.getvalue()
    err_s = buf_err.getvalue()
    text = out_s if out_s.strip() else err_s
    if len(text) > MAX_TEXT_OUT:
        text = text[:MAX_TEXT_OUT] + "\n...[truncated]"
    return rc, text


def main() -> int:
    proto_in = sys.stdin.buffer
    proto_out = sys.stdout.buffer
    while True:
        raw = proto_in.readline()
        if not raw:
            break
        line = raw.strip()
        if not line:
            continue
        rid = None
        try:
            req = json.loads(line.decode("utf-8"))
            rid = req.get("id")
            tag = str(req.get("script") or "")
            args = [str(x) for x in (req.get("args") or [])]
            rc, out = _invoke(tag, args)
            rss_mb = 0.0
            recycle_hint = False
            try:
                pg = _load_perf_gov()
                if pg is not None:
                    recycle_hint, rss_mb = pg.worker_should_recycle()
            except Exception:
                pass
            resp = {"id": rid, "rc": rc, "out": out, "rss_mb": round(rss_mb, 1), "recycle_hint": bool(recycle_hint)}
        except Exception as exc:
            resp = {"id": rid, "rc": 1, "out": f"worker protocol error: {exc}"}
        payload = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
        proto_out.write(payload)
        proto_out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
