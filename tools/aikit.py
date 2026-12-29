#!/usr/bin/env python3
"""aikit - AI model/data forensics & static safety analyzer for VANGUARD v2026.15.0.

Standalone (`python -I aikit.py ...`) or registered into ctfkit.py as `aiforensics`.
Heavy numerical/ML libraries are lazy-imported inside handlers so startup stays fast.
Never executes pickle.load() or torch.load(): pickle/PyTorch archives are inspected
statically via stdlib `pickletools.genops`.

Subcommands:
  inspect FILE [--out-dir DIR]              Inspect .safetensors/.pkl/.pt/.onnx/.h5/.gguf safely.
  diff BASE SUSPECT                         Layer-by-layer weight diff & low-rank (LoRA) SVD check.
  data FILE [--label-col C] [--test-file F] Dataset stats, leakage, outliers, and train/test overlap.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import math
import pickletools
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any

FLAG_RE = re.compile(
    rb"(?:flag|ctf|ciscn|dasctf|qwb|isctf|ccb|shctf|hbc)\{[^\x00-\x1f\x7f-\xff\}]{1,120}\}",
    re.I,
)
FLAG_STR_RE = re.compile(
    r"(?:flag|ctf|ciscn|dasctf|qwb|isctf|ccb|shctf|hbc)\{[^\x00-\x1f\x7f\}]{1,120}\}",
    re.I,
)

DANGEROUS_PICKLE_MODULES = {
    "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "shutil",
    "socket", "urllib", "requests", "http", "ctypes", "importlib", "runpy",
    "commands", "pty", "signal", "code", "codecs",
}
DANGEROUS_PICKLE_NAMES = {
    "system", "popen", "exec", "eval", "compile", "__import__", "Popen",
    "check_output", "call", "run", "open", "execfile", "getattr",
}

MAX_ST_HEADER_BYTES = 64 * 1024 * 1024
MAX_ST_NEST_DEPTH = 24
MAX_SCAN_BYTES = 8 * 1024 * 1024


def _extract_flags_bytes(data: bytes, limit: int = 20) -> list[str]:
    seen: list[str] = []
    for m in FLAG_RE.findall(data):
        s = m.decode("utf-8", errors="replace")
        if s not in seen:
            seen.append(s)
            if len(seen) >= limit:
                break
    return seen


def _extract_flags_str(text: str, limit: int = 20) -> list[str]:
    seen: list[str] = []
    for s in FLAG_STR_RE.findall(text):
        if s not in seen:
            seen.append(s)
            if len(seen) >= limit:
                break
    return seen


def _printable_runs(data: bytes, min_len: int = 8, limit: int = 20) -> list[str]:
    out: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{" + str(min_len).encode("ascii") + rb",}", data):
        s = m.group(0).decode("ascii", errors="ignore")
        if s not in out:
            out.append(s[:160])
            if len(out) >= limit:
                break
    return out


def _check_json_depth_bounded(raw: bytes, max_depth: int = MAX_ST_NEST_DEPTH) -> tuple[bool, int]:
    """Iterative non-recursive bracket-depth check guarding against JSON nesting bombs."""
    depth = 0
    peak = 0
    in_str = False
    esc = False
    for b in raw:
        if in_str:
            if esc:
                esc = False
            elif b == 0x5C:  # backslash
                esc = True
            elif b == 0x22:  # quote
                in_str = False
            continue
        if b == 0x22:
            in_str = True
        elif b in (0x7B, 0x5B):  # { [
            depth += 1
            if depth > peak:
                peak = depth
            if depth > max_depth:
                return False, peak
        elif b in (0x7D, 0x5D):  # } ]
            depth = max(0, depth - 1)
    return True, peak


def _tensor_stats_and_steg(arr) -> dict[str, Any]:
    import numpy as np

    info: dict[str, Any] = {
        "shape": list(arr.shape),
        "dtype": str(arr.dtype),
        "numel": int(arr.size),
    }
    if arr.size == 0:
        return info

    flat = arr.reshape(-1)
    sample = flat[: min(flat.size, 262_144)]
    if np.issubdtype(arr.dtype, np.floating):
        sf = sample.astype(np.float64, copy=False)
        n_nan = int(np.isnan(sf).sum())
        n_inf = int(np.isinf(sf).sum())
        finite = sf[np.isfinite(sf)]
        info["nan_count"] = n_nan
        info["inf_count"] = n_inf
        if finite.size:
            info["min"] = round(float(finite.min()), 6)
            info["max"] = round(float(finite.max()), 6)
            info["mean"] = round(float(finite.mean()), 6)
            info["std"] = round(float(finite.std()), 6)
    elif np.issubdtype(arr.dtype, np.integer) or arr.dtype == np.bool_:
        si = sample.astype(np.float64, copy=False)
        info["min"] = float(si.min())
        info["max"] = float(si.max())
        info["mean"] = round(float(si.mean()), 6)

    raw_b = arr.tobytes()[:MAX_SCAN_BYTES]
    flags = _extract_flags_bytes(raw_b)
    if flags:
        info["flags_raw"] = flags

    # Check LSB stream on integer/uint8 or raw float32 mantissa LSBs
    if raw_b:
        u8 = np.frombuffer(raw_b[: min(len(raw_b), 65_536)], dtype=np.uint8)
        if arr.dtype == np.uint8:
            pr = float(((u8 >= 32) & (u8 < 127)).mean())
            if pr > 0.75:
                runs = _printable_runs(raw_b[:4096], min_len=6, limit=5)
                if runs:
                    info["ascii_preview"] = runs
        # Bit-0 LSB of bytes (or float32 mantissa LSB every 4 bytes)
        lsb_targets = [("byte_lsb", u8 & 1)]
        if arr.dtype == np.float32 and u8.size >= 32 and (u8.size % 4 == 0):
            lsb_targets.append(("f32_mantissa_lsb", u8[0::4] & 1))
        for label, bits in lsb_targets:
            nb = (bits.size // 8) * 8
            if nb < 32:
                continue
            for bo in ("big", "little"):
                packed = np.packbits(bits[:nb], bitorder=bo).tobytes()
                fl = _extract_flags_bytes(packed)
                if fl:
                    info.setdefault("flags_lsb", []).extend(f"{label}_{bo}:{x}" for x in fl)
                elif label == "f32_mantissa_lsb" and bo == "big":
                    head = packed[:48]
                    if head and sum(1 for c in head if 32 <= c < 127) / len(head) > 0.85:
                        info["lsb_ascii_hint"] = head.decode("ascii", errors="replace")
    return info


def _detect_canceling_pairs(arr) -> list[dict[str, Any]]:
    """Detect output/input weight channel pairs that approximately cancel each other (w_i + w_j ~ 0)."""
    import numpy as np

    if arr.ndim != 2 or min(arr.shape) < 2 or arr.shape[0] > 512:
        return []
    mat = arr.astype(np.float64, copy=False)
    if not np.all(np.isfinite(mat)):
        return []
    norms = np.linalg.norm(mat, axis=1)
    valid = norms > 1e-8
    if int(valid.sum()) < 2:
        return []
    unit = np.zeros_like(mat)
    unit[valid] = mat[valid] / norms[valid, None]
    cos = unit @ unit.T
    pairs: list[dict[str, Any]] = []
    n_rows = mat.shape[0]
    for i in range(n_rows):
        if not valid[i]:
            continue
        for j in range(i + 1, n_rows):
            if not valid[j]:
                continue
            cval = float(cos[i, j])
            sum_norm = float(np.linalg.norm(mat[i] + mat[j]))
            rel_sum = sum_norm / max(float(norms[i] + norms[j]), 1e-12)
            if cval < -0.99 or rel_sum < 0.05:
                pairs.append({
                    "row_a": i,
                    "row_b": j,
                    "cosine": round(cval, 6),
                    "rel_sum_norm": round(rel_sum, 6),
                    "norm_a": round(float(norms[i]), 5),
                    "norm_b": round(float(norms[j]), 5),
                })
                if len(pairs) >= 30:
                    return pairs
    return pairs


def _scan_pickle_bytes(raw: bytes, label: str = "pickle") -> dict[str, Any]:
    """Static opcode inspection via pickletools.genops — never executes code."""
    globals_found: list[str] = []
    dangerous: list[str] = []
    strings_sample: list[str] = []
    flags: list[str] = _extract_flags_bytes(raw)
    stack_strs: list[str] = []
    parse_error = ""
    op_count = 0

    try:
        for op, arg, pos in pickletools.genops(raw):
            op_count += 1
            if op_count > 200_000:
                parse_error = "opcode cap reached (200000)"
                break
            nm = op.name
            if nm in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "SHORT_BINSTRING", "BINSTRING"):
                if isinstance(arg, str):
                    stack_strs.append(arg)
                    if len(stack_strs) > 16:
                        stack_strs.pop(0)
                    fl = _extract_flags_str(arg)
                    for x in fl:
                        if x not in flags:
                            flags.append(x)
                    if len(arg) >= 4 and len(strings_sample) < 40 and arg not in strings_sample:
                        strings_sample.append(arg[:160])
            elif nm in ("GLOBAL", "INST"):
                sym = str(arg)
                if sym not in globals_found:
                    globals_found.append(sym)
                mod = sym.split()[0].split(".")[0]
                attr = sym.split()[-1].split(".")[-1]
                if mod in DANGEROUS_PICKLE_MODULES or attr in DANGEROUS_PICKLE_NAMES:
                    if sym not in dangerous:
                        dangerous.append(sym)
            elif nm == "STACK_GLOBAL":
                if len(stack_strs) >= 2:
                    sym = f"{stack_strs[-2]}.{stack_strs[-1]}"
                    if sym not in globals_found:
                        globals_found.append(sym)
                    mod = stack_strs[-2].split(".")[0]
                    attr = stack_strs[-1].split(".")[-1]
                    if mod in DANGEROUS_PICKLE_MODULES or attr in DANGEROUS_PICKLE_NAMES:
                        if sym not in dangerous:
                            dangerous.append(sym)
            elif nm in ("REDUCE", "NEWOBJ", "NEWOBJ_EX", "BUILD"):
                # Keep note without flagging benign torch rebuild unless paired with dangerous globals
                pass
    except Exception as exc:
        parse_error = str(exc)

    return {
        "member": label,
        "bytes": len(raw),
        "opcodes": op_count,
        "safe_static_only": True,
        "globals_count": len(globals_found),
        "globals": globals_found[:60],
        "dangerous_calls": dangerous[:40],
        "risk_level": "HIGH" if dangerous else "LOW",
        "flags": flags[:20],
        "strings_sample": strings_sample[:25],
        "parse_error": parse_error,
    }


def _read_safetensors_raw(fp: Path) -> tuple[dict[str, Any], bytes]:
    size = fp.stat().st_size
    if size < 8:
        raise ValueError("file too small for safetensors header")
    with fp.open("rb") as f:
        hlen = struct.unpack("<Q", f.read(8))[0]
        if hlen > MAX_ST_HEADER_BYTES or 8 + hlen > size:
            raise ValueError(f"invalid or oversized safetensors header len={hlen}")
        hraw = f.read(hlen)
        ok_depth, peak = _check_json_depth_bounded(hraw, MAX_ST_NEST_DEPTH)
        if not ok_depth:
            raise ValueError(f"safetensors JSON nesting bomb blocked (depth>{MAX_ST_NEST_DEPTH}, peak={peak})")
        header = json.loads(hraw.decode("utf-8"))
        return header, hraw


def _inspect_safetensors(fp: Path) -> dict[str, Any]:
    import numpy as np

    header, hraw = _read_safetensors_raw(fp)
    metadata = header.get("__metadata__") if isinstance(header, dict) else None
    flags = _extract_flags_bytes(hraw)
    tensors_meta = {k: v for k, v in header.items() if k != "__metadata__" and isinstance(v, dict)}

    tensor_reports: list[dict[str, Any]] = []
    canceling_hits: list[dict[str, Any]] = []
    all_flags: list[str] = list(flags)

    try:
        from safetensors import safe_open

        with safe_open(str(fp), framework="numpy", device="cpu") as sf:
            for k in list(sf.keys())[:100]:
                arr = sf.get_tensor(k)
                rep = _tensor_stats_and_steg(arr)
                rep["name"] = k
                for fk in ("flags_raw", "flags_lsb"):
                    for fv in rep.get(fk, []):
                        if fv not in all_flags:
                            all_flags.append(fv)
                pairs = _detect_canceling_pairs(arr)
                if pairs:
                    rep["canceling_channel_pairs"] = pairs
                    canceling_hits.append({"tensor": k, "pair_count": len(pairs), "pairs": pairs[:10]})
                tensor_reports.append(rep)
    except Exception as exc:
        # Fallback to header-only metadata if safetensors reader fails
        for k, v in list(tensors_meta.items())[:100]:
            tensor_reports.append({"name": k, "dtype": v.get("dtype"), "shape": v.get("shape"), "load_error": str(exc)})

    return {
        "format": "safetensors",
        "header_bytes": len(hraw),
        "metadata": metadata,
        "tensor_count": len(tensors_meta),
        "tensors": tensor_reports[:60],
        "canceling_backdoor_hints": canceling_hits[:20],
        "flags": all_flags[:30],
    }


def _inspect_onnx(fp: Path) -> dict[str, Any]:
    import onnx
    from onnx import numpy_helper

    model = onnx.load(str(fp), load_external_data=False)
    meta = {p.key: p.value for p in model.metadata_props}
    std_domains = {"", "ai.onnx", "ai.onnx.ml", "ai.onnx.preview.training"}
    custom_ops = sorted({
        f"{n.domain}:{n.op_type}"
        for n in model.graph.node
        if n.domain not in std_domains
    })
    flags = _extract_flags_str(json.dumps(meta, ensure_ascii=False) + "\n" + (model.doc_string or ""))
    inits: list[dict[str, Any]] = []
    canceling_hits: list[dict[str, Any]] = []
    for init in list(model.graph.initializer)[:80]:
        try:
            arr = numpy_helper.to_array(init)
            rep = _tensor_stats_and_steg(arr)
            rep["name"] = init.name
            for fk in ("flags_raw", "flags_lsb"):
                for fv in rep.get(fk, []):
                    if fv not in flags:
                        flags.append(fv)
            pairs = _detect_canceling_pairs(arr)
            if pairs:
                rep["canceling_channel_pairs"] = pairs
                canceling_hits.append({"tensor": init.name, "pair_count": len(pairs), "pairs": pairs[:10]})
            inits.append(rep)
        except Exception as exc:
            inits.append({"name": init.name, "error": str(exc)})
    return {
        "format": "onnx",
        "ir_version": model.ir_version,
        "opset": [{"domain": o.domain or "ai.onnx", "version": o.version} for o in model.opset_import],
        "producer": f"{model.producer_name} {model.producer_version}".strip(),
        "doc_string": (model.doc_string or "")[:500],
        "metadata_props": meta,
        "inputs": [i.name for i in model.graph.input][:40],
        "outputs": [o.name for o in model.graph.output][:40],
        "node_count": len(model.graph.node),
        "custom_ops": custom_ops[:30],
        "initializer_count": len(model.graph.initializer),
        "initializers": inits[:40],
        "canceling_backdoor_hints": canceling_hits[:20],
        "flags": flags[:30],
    }


def _inspect_hdf5(fp: Path) -> dict[str, Any]:
    import h5py
    import numpy as np

    attrs_all: dict[str, Any] = {}
    datasets: list[dict[str, Any]] = []
    flags: list[str] = []
    canceling_hits: list[dict[str, Any]] = []

    def _fmt_attr(v: Any) -> Any:
        if isinstance(v, bytes):
            s = v.decode("utf-8", errors="replace")
            flags.extend(_extract_flags_str(s))
            return s[:200]
        if isinstance(v, np.ndarray):
            return v.tolist()[:16]
        s = str(v)
        flags.extend(_extract_flags_str(s))
        return s[:200]

    with h5py.File(str(fp), "r") as hf:
        for k, v in hf.attrs.items():
            attrs_all[f"/{k}"] = _fmt_attr(v)

        def _visit(name: str, obj: Any) -> None:
            if len(datasets) >= 80:
                return
            for ak, av in obj.attrs.items():
                attrs_all[f"/{name}@{ak}"] = _fmt_attr(av)
            if isinstance(obj, h5py.Dataset):
                try:
                    arr = obj[()]
                    if isinstance(arr, np.ndarray) and arr.size <= 2_000_000:
                        rep = _tensor_stats_and_steg(arr)
                        rep["name"] = name
                        for fk in ("flags_raw", "flags_lsb"):
                            flags.extend(rep.get(fk, []))
                        pairs = _detect_canceling_pairs(arr)
                        if pairs:
                            rep["canceling_channel_pairs"] = pairs
                            canceling_hits.append({"tensor": name, "pair_count": len(pairs), "pairs": pairs[:10]})
                        datasets.append(rep)
                    else:
                        datasets.append({"name": name, "shape": list(obj.shape), "dtype": str(obj.dtype)})
                except Exception as exc:
                    datasets.append({"name": name, "error": str(exc)})

        hf.visititems(_visit)

    dedup_flags: list[str] = []
    for x in flags:
        if x not in dedup_flags:
            dedup_flags.append(x)
    return {
        "format": "hdf5",
        "attrs": dict(list(attrs_all.items())[:50]),
        "dataset_count": len(datasets),
        "datasets": datasets[:50],
        "canceling_backdoor_hints": canceling_hits[:20],
        "flags": dedup_flags[:30],
    }


def _inspect_gguf(fp: Path) -> dict[str, Any]:
    """Bounded GGUF header & KV metadata reader (never loads large weight blobs)."""
    size = fp.stat().st_size
    kv_type_sizes = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
    kv_fmt = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}
    kvs: dict[str, Any] = {}
    flags: list[str] = []
    with fp.open("rb") as f:
        magic = f.read(4)
        if magic != b"GGUF" or size < 24:
            raise ValueError("not a valid GGUF header")
        version, tensor_count, kv_count = struct.unpack("<IQQ", f.read(20))

        def _read_str() -> str:
            ln = struct.unpack("<Q", f.read(8))[0]
            if ln > 1_048_576:
                raise ValueError(f"GGUF string length too large: {ln}")
            raw_s = f.read(ln)
            return raw_s.decode("utf-8", errors="replace")

        def _read_val(vtype: int, depth: int = 0) -> Any:
            if depth > 8:
                raise ValueError("GGUF nested array depth exceeded")
            if vtype == 8:
                s = _read_str()
                flags.extend(_extract_flags_str(s))
                return s[:200]
            if vtype in kv_fmt:
                return struct.unpack(kv_fmt[vtype], f.read(kv_type_sizes[vtype]))[0]
            if vtype == 9:  # array
                etype, alen = struct.unpack("<IQ", f.read(12))
                if alen > 200_000:
                    raise ValueError(f"GGUF array length capped: {alen}")
                if etype in kv_type_sizes:
                    total = alen * kv_type_sizes[etype]
                    if alen <= 16:
                        return [_read_val(etype, depth + 1) for _ in range(alen)]
                    f.seek(total, io.SEEK_CUR)
                    return f"<array type={etype} len={alen}>"
                items = []
                for idx in range(alen):
                    v = _read_val(etype, depth + 1)
                    if idx < 16:
                        items.append(v)
                return items if alen <= 16 else f"<array type={etype} len={alen} head={items[:4]}>"
            raise ValueError(f"unknown GGUF value type {vtype}")

        parse_err = ""
        for _ in range(min(kv_count, 128)):
            try:
                key = _read_str()
                vt = struct.unpack("<I", f.read(4))[0]
                kvs[key] = _read_val(vt)
            except Exception as exc:
                parse_err = str(exc)
                break
    return {
        "format": "gguf",
        "version": version,
        "tensor_count": tensor_count,
        "kv_count": kv_count,
        "kv_metadata": kvs,
        "parse_error": parse_err,
        "flags": list(dict.fromkeys(flags))[:30],
    }


def _extract_torch_tensors_static(raw: bytes) -> list[dict[str, Any]]:
    """Best-effort static tensor metadata extraction from PyTorch data.pkl via pickletools (never executes code)."""
    entries: list[dict[str, Any]] = []
    if not raw:
        return entries
    recent_strs: list[str] = []
    recent_ints: list[int] = []
    last_dtype = ""
    last_storage_key = ""
    try:
        for op, arg, _pos in pickletools.genops(raw):
            oname = op.name
            if oname in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING"):
                sval = str(arg)
                if sval.endswith("Storage") and sval in (
                    "FloatStorage", "HalfStorage", "BFloat16Storage", "DoubleStorage",
                    "LongStorage", "IntStorage", "ShortStorage", "CharStorage", "ByteStorage", "BoolStorage",
                ):
                    last_dtype = sval
                elif sval == "storage" or sval == "_rebuild_tensor_v2":
                    pass
                else:
                    if sval and len(sval) <= 160:
                        if (
                            last_dtype
                            and not last_storage_key
                            and sval not in ("cpu", "cuda", "cuda:0", "mps")
                            and re.fullmatch(r"[0-9A-Za-z_.-]{1,64}", sval)
                            and "." not in sval
                        ):
                            last_storage_key = sval
                        recent_strs.append(sval)
                        if len(recent_strs) > 12:
                            recent_strs.pop(0)
            elif oname in ("BININT", "BININT1", "BININT2", "INT", "LONG", "LONG1", "LONG4"):
                if isinstance(arg, int) and 0 <= arg <= 10_000_000:
                    recent_ints.append(arg)
                    if len(recent_ints) > 16:
                        recent_ints.pop(0)
            elif oname == "GLOBAL" and isinstance(arg, str) and arg.endswith("Storage"):
                last_dtype = arg.split()[-1].rsplit(".", 1)[-1]
            elif oname == "REDUCE" and last_dtype and recent_ints:
                # Heuristic: _rebuild_tensor_v2(storage, offset, size_tuple, stride_tuple, ...)
                if len(entries) < 80:
                    # Prefer strings before the storage key as the likely state_dict parameter name
                    cand_name = ""
                    for cand in reversed(recent_strs):
                        if cand not in ("cpu", "cuda", "cuda:0", "mps", "storage", last_storage_key, "_rebuild_tensor_v2"):
                            cand_name = cand
                            break
                    # Avoid duplicate entries on repeated REDUCE ops
                    shape_guess = [x for x in recent_ints[-6:] if x > 0][:4]
                    if cand_name or last_storage_key:
                        entries.append({
                            "name_hint": cand_name or last_storage_key,
                            "storage_key": last_storage_key,
                            "dtype_hint": last_dtype,
                            "ints_tail": shape_guess,
                        })
                last_dtype = ""
                last_storage_key = ""
                recent_ints.clear()
    except Exception:
        pass
    return entries


def _inspect_zip_torch(fp: Path) -> dict[str, Any]:
    members_info: list[dict[str, Any]] = []
    pickle_reports: list[dict[str, Any]] = []
    tensors_summary: list[dict[str, Any]] = []
    storage_files: list[str] = []
    flags: list[str] = []
    with zipfile.ZipFile(fp, "r") as zf:
        for zi in zf.infolist()[:120]:
            members_info.append({"name": zi.filename, "size": zi.file_size, "compress_size": zi.compress_size})
            if "/data/" in zi.filename and not zi.filename.endswith("/"):
                storage_files.append(zi.filename)
            if zi.filename.lower().endswith((".pkl", ".pickle")) or zi.filename.endswith("/data.pkl"):
                if zi.file_size <= 16 * 1024 * 1024:
                    p_raw = zf.read(zi.filename)
                    rep = _scan_pickle_bytes(p_raw, label=zi.filename)
                    pickle_reports.append(rep)
                    flags.extend(rep.get("flags", []))
                    tensors_summary.extend(_extract_torch_tensors_static(p_raw))
    any_high = any(r.get("risk_level") == "HIGH" for r in pickle_reports)
    return {
        "format": "pytorch_zip",
        "safe_static_only": True,
        "member_count": len(members_info),
        "members": members_info[:60],
        "storage_file_count": len(storage_files),
        "storage_files": storage_files[:40],
        "tensor_summary_count": len(tensors_summary),
        "tensors_summary": tensors_summary[:40],
        "pickle_scans": pickle_reports,
        "risk_level": "HIGH" if any_high else "LOW",
        "flags": list(dict.fromkeys(flags))[:30],
    }


def _inspect_npz(fp: Path) -> dict[str, Any]:
    import numpy as np

    ext = fp.suffix.lower()
    try:
        loaded = np.load(str(fp), allow_pickle=False)
    except ValueError as exc:
        if "pickle" in str(exc).lower() or "object arrays" in str(exc).lower():
            return {
                "format": "npz" if ext == ".npz" else "npy",
                "requires_pickle": True,
                "risk_level": "HIGH",
                "warning": "contains pickled object arrays; refused unsafe load",
            }
        raise
    arrays_out: list[dict[str, Any]] = []
    if hasattr(loaded, "files"):
        try:
            keys = list(loaded.files)
            truncated = len(keys) > 64
            for k in keys[:64]:
                arr = loaded[k]
                entry: dict[str, Any] = {
                    "key": str(k),
                    "shape": list(arr.shape),
                    "dtype": str(arr.dtype),
                    "elements": int(arr.size),
                }
                if np.issubdtype(arr.dtype, np.number) and arr.size > 0:
                    entry.update(_tensor_stats_and_steg(arr))
                arrays_out.append(entry)
        finally:
            try:
                loaded.close()
            except Exception:
                pass
        return {
            "format": "npz",
            "requires_pickle": False,
            "array_count": len(keys),
            "truncated": truncated,
            "arrays": arrays_out,
            "risk_level": "LOW",
        }
    arr = loaded
    entry = {
        "key": fp.stem,
        "shape": list(arr.shape),
        "dtype": str(arr.dtype),
        "elements": int(arr.size),
    }
    if np.issubdtype(arr.dtype, np.number) and arr.size > 0:
        entry.update(_tensor_stats_and_steg(arr))
    return {
        "format": "npy",
        "requires_pickle": False,
        "array_count": 1,
        "arrays": [entry],
        "risk_level": "LOW",
    }


def cmd_linear_audit(args) -> int:
    """Centered log-probability least-squares audit for pruned/masked MLP snapshots."""
    import numpy as np

    snap_p = Path(args.snapshot)
    q_p = Path(args.queries)
    if not snap_p.is_file() or not q_p.is_file():
        print(json.dumps({"ok": False, "error": "snapshot or queries file not found"}, ensure_ascii=False))
        return 1
    sigma = float(args.sigma)
    min_prob = float(args.min_prob)
    with np.load(str(snap_p), allow_pickle=False) as snap:
        W1 = np.asarray(snap["W1"], dtype=float)
        b1 = np.asarray(snap["b1"], dtype=float)
        W2k = np.asarray(snap["W2_known"], dtype=float)
        b2k = np.asarray(snap["b2_known"], dtype=float)
    if q_p.suffix.lower() == ".npz":
        with np.load(str(q_p), allow_pickle=False) as qd:
            Xall = np.asarray(qd["X"], dtype=float)
            Pall = np.asarray(qd["P"], dtype=float)
    else:
        raw_q = json.loads(q_p.read_text(encoding="utf-8"))
        Xall = np.asarray(raw_q["X"], dtype=float)
        Pall = np.asarray(raw_q["P"], dtype=float)

    keep = np.min(Pall, axis=1) > min_prob
    X = Xall[keep]
    P = Pall[keep]
    if len(X) < 2:
        print(json.dumps({"ok": False, "error": f"too few valid queries after min_prob={min_prob} filter: {len(X)}"}, ensure_ascii=False))
        return 1
    n_q = len(X)
    n_hid = W2k.shape[0]
    n_known = W2k.shape[1]
    L = np.log(P)
    Hfull = np.maximum(X @ W1 + b1, 0.0)

    W2bar = W2k.mean(axis=1)
    b2c = b2k - b2k.mean()
    W2c = W2k - W2bar[:, None]
    V = L[:, :n_known] - L[:, :n_known].mean(axis=1, keepdims=True)
    A = (Hfull[:, :, None] * W2c[None, :, :]).transpose(0, 2, 1).reshape(n_q * n_known, n_hid)
    y = (V - b2c[None, :]).reshape(n_q * n_known)
    m_hat = np.linalg.lstsq(A, y, rcond=None)[0]
    resid = y - A @ m_hat
    ata = A.T @ A
    cov = (sigma ** 2) * np.linalg.pinv(ata)
    m_sd = np.sqrt(np.maximum(np.diag(cov), 0.0))
    m_bin = (m_hat > 0.5).astype(int)
    dist_other = np.where(m_hat > 0.5, m_hat, 1.0 - m_hat)
    margins = np.where(m_sd > 0, dist_other / m_sd, float("inf"))
    weak_idx = int(np.argmin(margins))
    key_int = sum(int(m_bin[j]) << j for j in range(n_hid))
    n_bytes = (n_hid + 7) // 8
    out: dict[str, Any] = {
        "ok": True,
        "queries_total": int(len(Xall)),
        "queries_kept": int(n_q),
        "hidden_units": int(n_hid),
        "known_classes": int(n_known),
        "mask_resid_std": round(float(np.std(resid)), 6),
        "theoretical_resid_std": round(float(sigma * np.sqrt(max(n_known - 1, 1) / max(n_known, 1))), 6),
        "max_rounding_err": round(float(np.max(np.abs(m_hat - m_bin))), 6),
        "min_sigma_margin": round(float(margins[weak_idx]), 3),
        "weakest_unit": weak_idx,
        "active_units": [int(j) for j in range(n_hid) if m_bin[j] == 1],
        "mask_bits": [int(v) for v in m_bin.tolist()],
        "mask_le_hex": key_int.to_bytes(n_bytes, "little").hex(),
        "mask_hat": [round(float(v), 6) for v in m_hat.tolist()],
        "mask_sd": [round(float(v), 6) for v in m_sd.tolist()],
    }
    if P.shape[1] > n_known:
        Hmask = Hfull * m_bin[None, :]
        y_extra = L[:, n_known] - L[:, :n_known].mean(axis=1)
        z = y_extra - Hmask @ (W2k[:, 0] - W2bar)
        cols = np.where(np.any(Hmask != 0, axis=0))[0]
        if len(cols) > 0:
            Ad = np.column_stack([Hmask[:, cols], np.ones(n_q)])
            theta = np.linalg.lstsq(Ad, z, rcond=None)[0]
            d_hat = np.zeros(n_hid, dtype=float)
            d_hat[cols] = theta[:-1]
            d_res = z - Ad @ theta
            ddof = max(n_q - Ad.shape[1], 1)
            d_var = float(np.sum(d_res ** 2) / ddof)
            d_cov = d_var * np.linalg.pinv(Ad.T @ Ad)
            d_sd = np.zeros(n_hid, dtype=float)
            d_sd[cols] = np.sqrt(np.maximum(np.diag(d_cov)[:-1], 0.0))
            out["extra_class_delta"] = {
                "class_index": int(n_known),
                "resid_std": round(float(np.std(d_res)), 6),
                "theoretical_resid_std": round(float(sigma * np.sqrt((n_known + 1.0) / n_known)), 6),
                "beta": round(float(theta[-1]), 6),
                "delta_norm": round(float(np.linalg.norm(d_hat)), 6),
                "w2_delta": [round(float(v), 8) for v in (d_hat * m_bin).tolist()],
                "delta_sd": [round(float(v), 8) for v in d_sd.tolist()],
            }
    suggest_k = max(0, min(32, int(getattr(args, "suggest_k", 0) or 0)))
    if suggest_k > 0 and sigma > 0:
        try:
            F = np.zeros((n_hid, n_hid), dtype=float)
            for i_q in range(n_q):
                Bi = Hfull[i_q][:, None] * W2c
                F += Bi @ Bi.T
            F /= (sigma ** 2)
            Finv = np.linalg.pinv(F)
            init_sd = float(np.sqrt(max(Finv[weak_idx, weak_idx], 0.0)))
            crng = np.random.default_rng(20261226)
            in_dim = W1.shape[0]
            corner = (W1[:, weak_idx] > 0).astype(float)
            C = np.vstack([
                corner[None, :],
                np.clip(corner[None, :] + 0.15 * crng.standard_normal((400, in_dim)), 0.0, 1.0),
                np.clip(0.5 + 0.35 * (2.0 * crng.random((600, in_dim)) - 1.0), 0.0, 1.0),
                crng.random((300, in_dim)),
            ])
            Hc = np.maximum(C @ W1 + b1, 0.0)
            Bs = Hc[:, :, None] * W2c[None, :, :]
            Bst = Bs.transpose(0, 2, 1)
            picked_pts: list[list[float]] = []
            used_mask = np.zeros(len(C), dtype=bool)
            eye_k = (sigma ** 2) * np.eye(n_known)[None, :, :]
            for _ in range(suggest_k):
                a_vec = Finv[:, weak_idx]
                Ba = Bst @ a_vec
                BFB = (Bst @ Finv) @ Bs
                Mk = eye_k + BFB
                sol = np.linalg.solve(Mk, Ba[:, :, None])[..., 0]
                red = np.einsum("nc,nc->n", Ba, sol)
                red[used_mask] = -1.0
                j_best = int(np.argmax(red))
                if red[j_best] <= 0.0:
                    break
                used_mask[j_best] = True
                picked_pts.append([round(float(x), 6) for x in C[j_best].tolist()])
                Bj = Bs[j_best]
                # Sherman-Morrison-Woodbury update on Finv
                M_upd = (sigma ** 2) * np.eye(n_known) + (Bj.T @ Finv @ Bj)
                FB = Finv @ Bj
                Finv = Finv - FB @ np.linalg.solve(M_upd, FB.T)
            proj_sd = float(np.sqrt(max(Finv[weak_idx, weak_idx], 0.0)))
            out["suggested_queries"] = {
                "target_unit": weak_idx,
                "initial_sd": round(init_sd, 6),
                "projected_sd": round(proj_sd, 6),
                "points": picked_pts,
            }
        except Exception as exc:
            out["suggested_queries"] = {"error": str(exc)}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_inspect(args) -> int:
    fp = Path(args.file)
    if not fp.is_file():
        print(json.dumps({"ok": False, "error": f"file not found: {fp}"}, ensure_ascii=False))
        return 1
    ext = fp.suffix.lower()
    head = fp.read_bytes()[:16]
    try:
        if ext == ".safetensors":
            res = _inspect_safetensors(fp)
        elif ext in (".npz", ".npy"):
            res = _inspect_npz(fp)
        elif ext == ".gguf" or head[:4] == b"GGUF":
            res = _inspect_gguf(fp)
        elif ext == ".onnx":
            res = _inspect_onnx(fp)
        elif ext in (".h5", ".hdf5", ".keras") or head[:8] == b"\x89HDF\r\n\x1a\n":
            res = _inspect_hdf5(fp)
        elif zipfile.is_zipfile(fp) and ext in (".pt", ".pth", ".bin", ".zip", ".ckpt"):
            res = _inspect_zip_torch(fp)
        elif ext in (".pkl", ".pickle", ".joblib", ".pt", ".pth") or head[:1] == b"\x80":
            res = {"format": "pickle", **_scan_pickle_bytes(fp.read_bytes()[:16 * 1024 * 1024], label=fp.name)}
        else:
            raw = fp.read_bytes()[:MAX_SCAN_BYTES]
            res = {
                "format": "unknown_model",
                "head_hex": head.hex(),
                "bytes": fp.stat().st_size,
                "flags": _extract_flags_bytes(raw),
                "ascii_runs": _printable_runs(raw, min_len=8, limit=15),
            }
        res.update({"ok": True, "file": str(fp), "bytes": fp.stat().st_size})
        if args.out_dir:
            od = Path(args.out_dir)
            od.mkdir(parents=True, exist_ok=True)
            (od / f"{fp.stem}_inspect.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "file": str(fp), "error": str(exc)}, ensure_ascii=False))
        return 1


def _load_tensors_map(fp: Path) -> dict[str, Any]:
    import numpy as np

    ext = fp.suffix.lower()
    out: dict[str, Any] = {}
    if ext == ".safetensors":
        _read_safetensors_raw(fp)  # enforce bounded header/depth check first
        from safetensors import safe_open

        with safe_open(str(fp), framework="numpy", device="cpu") as sf:
            for k in sf.keys():
                out[k] = sf.get_tensor(k)
        return out
    if ext == ".npz":
        with np.load(str(fp), allow_pickle=False) as nz:
            for k in nz.files:
                out[k] = nz[k]
        return out
    if ext == ".npy":
        return {"array": np.load(str(fp), allow_pickle=False)}
    if ext in (".h5", ".hdf5", ".keras"):
        import h5py

        with h5py.File(str(fp), "r") as hf:
            def _v(name: str, obj: Any) -> None:
                if isinstance(obj, h5py.Dataset):
                    out[name] = obj[()]
            hf.visititems(_v)
        return out
    if ext == ".onnx":
        import onnx
        from onnx import numpy_helper

        model = onnx.load(str(fp), load_external_data=False)
        for init in model.graph.initializer:
            out[init.name] = numpy_helper.to_array(init)
        return out
    raise ValueError(f"unsupported model format for diff: {fp.suffix} (use .safetensors/.npz/.npy/.h5/.onnx)")


def cmd_diff(args) -> int:
    import numpy as np

    p1 = Path(args.base_file)
    p2 = Path(args.suspect_file)
    if not p1.is_file() or not p2.is_file():
        print(json.dumps({"ok": False, "error": f"file missing: {p1} or {p2}"}, ensure_ascii=False))
        return 1
    try:
        t1 = _load_tensors_map(p1)
        t2 = _load_tensors_map(p2)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1

    keys1, keys2 = set(t1), set(t2)
    added = sorted(keys2 - keys1)
    removed = sorted(keys1 - keys2)
    changed: list[dict[str, Any]] = []
    shape_mismatch: list[dict[str, Any]] = []

    for k in sorted(keys1 & keys2):
        a = np.asarray(t1[k])
        b = np.asarray(t2[k])
        if a.shape != b.shape:
            shape_mismatch.append({"name": k, "base_shape": list(a.shape), "suspect_shape": list(b.shape)})
            continue
        af = a.astype(np.float64, copy=False)
        bf = b.astype(np.float64, copy=False)
        diff = bf - af
        l2 = float(np.linalg.norm(diff))
        if l2 == 0.0:
            continue
        max_abs = float(np.max(np.abs(diff)))
        na = float(np.linalg.norm(af))
        nb = float(np.linalg.norm(bf))
        cos = float(np.sum(af * bf) / max(na * nb, 1e-12)) if (na > 0 and nb > 0) else 0.0
        nz_delta = float(np.count_nonzero(bf) - np.count_nonzero(af)) / max(1, af.size)
        flat_d = np.abs(diff).reshape(-1)
        top_idx = np.argsort(flat_d)[-min(10, flat_d.size):][::-1]
        rec: dict[str, Any] = {
            "name": k,
            "shape": list(a.shape),
            "l2_diff": round(l2, 6),
            "max_abs_diff": round(max_abs, 6),
            "cosine_sim": round(cos, 6),
            "nonzero_ratio_delta": round(nz_delta, 6),
            "top_changed_indices": [int(i) for i in top_idx],
        }
        if diff.ndim == 2 and min(diff.shape) <= 256 and max(diff.shape) <= 2048:
            try:
                sv = np.linalg.svd(diff, compute_uv=False)
                if sv.size and sv[0] > 0:
                    eff_rank = int(np.sum(sv > (sv[0] * 1e-3)))
                    rec["svd_effective_rank"] = eff_rank
                    rec["svd_top5_ratio"] = [round(float(x / sv[0]), 5) for x in sv[:5]]
                    rec["low_rank_lora_hint"] = eff_rank <= max(1, min(diff.shape) // 4)
            except Exception:
                pass
        changed.append(rec)

    changed.sort(key=lambda x: x["l2_diff"], reverse=True)
    print(json.dumps({
        "ok": True,
        "base": str(p1),
        "suspect": str(p2),
        "base_tensors": len(keys1),
        "suspect_tensors": len(keys2),
        "added_layers": added[:40],
        "removed_layers": removed[:40],
        "shape_mismatches": shape_mismatch[:20],
        "changed_count": len(changed),
        "top_changed": changed[:20],
    }, ensure_ascii=False, indent=2))
    return 0


def _load_tabular_rows(fp: Path) -> tuple[list[str], list[list[str]]]:
    ext = fp.suffix.lower()
    if ext in (".csv", ".tsv"):
        delim = "\t" if ext == ".tsv" else ","
        with fp.open("r", encoding="utf-8", errors="replace", newline="") as f:
            reader = list(csv.reader(f, delimiter=delim))
        if not reader:
            return [], []
        return reader[0], reader[1:]
    if ext in (".json", ".jsonl"):
        if ext == ".jsonl":
            objs = [json.loads(ln) for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        else:
            raw_j = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
            objs = raw_j if isinstance(raw_j, list) else [raw_j]
        cols: list[str] = []
        for o in objs:
            if isinstance(o, dict):
                for k in o:
                    if k not in cols:
                        cols.append(k)
        rows = [[str(o.get(c, "")) if isinstance(o, dict) else str(o) for c in cols] for o in objs]
        return cols, rows
    raise ValueError(f"unsupported tabular format: {ext}")


def cmd_data(args) -> int:
    import numpy as np

    fp = Path(args.file)
    if not fp.is_file():
        print(json.dumps({"ok": False, "error": f"file not found: {fp}"}, ensure_ascii=False))
        return 1
    ext = fp.suffix.lower()
    if ext in (".npy", ".npz"):
        data_obj = np.load(str(fp), allow_pickle=False)
        arrays = {k: data_obj[k] for k in data_obj.files} if ext == ".npz" else {"array": data_obj}
        summary = {k: _tensor_stats_and_steg(v) for k, v in list(arrays.items())[:20]}
        print(json.dumps({"ok": True, "file": str(fp), "format": ext.lstrip("."), "arrays": summary}, ensure_ascii=False, indent=2))
        return 0

    cols, rows = _load_tabular_rows(fp)
    n_rows = len(rows)
    n_cols = len(cols)
    if n_cols == 0:
        print(json.dumps({"ok": True, "file": str(fp), "rows": 0, "cols": 0}, ensure_ascii=False))
        return 0

    col_vals = [[r[c] if c < len(r) else "" for r in rows] for c in range(n_cols)]
    missing_rates: dict[str, float] = {}
    const_cols: list[str] = []
    col_sigs: dict[tuple[str, ...], str] = {}
    dup_cols: list[list[str]] = []
    numeric_cols: dict[str, np.ndarray] = {}
    numeric_mask: dict[str, np.ndarray] = {}
    outlier_rows: set[int] = set()

    for c_idx, cname in enumerate(cols):
        vals = col_vals[c_idx]
        miss = sum(1 for v in vals if v.strip() == "" or v.strip().lower() in ("nan", "null", "none"))
        missing_rates[cname] = round(miss / max(1, n_rows), 4)
        uniq = set(vals)
        if len(uniq) <= 1:
            const_cols.append(cname)
        sig = tuple(vals[:200])
        if sig in col_sigs and len(vals) <= 200:
            dup_cols.append([col_sigs[sig], cname])
        elif sig in col_sigs and vals == col_vals[cols.index(col_sigs[sig])]:
            dup_cols.append([col_sigs[sig], cname])
        else:
            col_sigs[sig] = cname

        parsed_nums: list[float] = []
        valid_idx: list[bool] = []
        ok_num = 0
        for v in vals:
            s = v.strip()
            try:
                fv = float(s)
                if math.isfinite(fv):
                    parsed_nums.append(fv)
                    valid_idx.append(True)
                    ok_num += 1
                    continue
            except ValueError:
                pass
            parsed_nums.append(0.0)
            valid_idx.append(False)
        if n_rows > 0 and ok_num >= max(1, int(n_rows * 0.8)):
            arr_n = np.array(parsed_nums, dtype=np.float64)
            msk = np.array(valid_idx, dtype=bool)
            numeric_cols[cname] = arr_n
            numeric_mask[cname] = msk
            v_arr = arr_n[msk]
            if v_arr.size >= 4:
                std = float(v_arr.std())
                if std > 1e-12:
                    z = np.abs((arr_n - float(v_arr.mean())) / std)
                    for ri in np.where(msk & (z > 4.0))[0][:20]:
                        outlier_rows.add(int(ri))

    label_summary: dict[str, Any] = {}
    leakage_cols: list[dict[str, Any]] = []
    if args.label_col and args.label_col in cols:
        li = cols.index(args.label_col)
        lvals = col_vals[li]
        counts: dict[str, int] = {}
        for lv in lvals:
            counts[lv] = counts.get(lv, 0) + 1
        cvals = list(counts.values())
        label_summary = {
            "column": args.label_col,
            "unique_classes": len(counts),
            "distribution": dict(sorted(counts.items(), key=lambda x: -x[1])[:20]),
            "imbalance_ratio": round(max(cvals) / max(1, min(cvals)), 3) if cvals else 1.0,
        }
        # Encode label numerically for correlation check
        if args.label_col in numeric_cols:
            y_arr = numeric_cols[args.label_col]
            y_msk = numeric_mask[args.label_col]
        else:
            lbl_map = {k: float(i) for i, k in enumerate(sorted(counts))}
            y_arr = np.array([lbl_map[v] for v in lvals], dtype=np.float64)
            y_msk = np.ones(n_rows, dtype=bool)
        for cname, x_arr in numeric_cols.items():
            if cname == args.label_col:
                continue
            both = y_msk & numeric_mask[cname]
            if int(both.sum()) < 3:
                continue
            xs = x_arr[both]
            ys = y_arr[both]
            if float(xs.std()) < 1e-12 or float(ys.std()) < 1e-12:
                continue
            r = float(np.corrcoef(xs, ys)[0, 1])
            if math.isfinite(r) and abs(r) > 0.95:
                leakage_cols.append({"column": cname, "pearson_r": round(r, 6)})

    overlap_info: dict[str, Any] | None = None
    if args.test_file:
        tfp = Path(args.test_file)
        if tfp.is_file():
            tcols, trows = _load_tabular_rows(tfp)
            common_cols = [c for c in cols if c in tcols and c != (args.label_col or "")]
            ci_tr = [cols.index(c) for c in common_cols]
            ci_te = [tcols.index(c) for c in common_cols]
            tr_set = {tuple(r[i] if i < len(r) else "" for i in ci_tr) for r in rows}
            te_tuples = [tuple(r[i] if i < len(r) else "" for i in ci_te) for r in trows]
            exact_ov = sum(1 for tup in te_tuples if tup in tr_set)
            overlap_info = {
                "test_file": str(tfp),
                "test_rows": len(trows),
                "common_feature_cols": len(common_cols),
                "exact_overlap_rows": exact_ov,
                "overlap_ratio": round(exact_ov / max(1, len(trows)), 4),
            }

    numeric_quantiles: dict[str, dict[str, float]] = {}
    for cname, x_arr in list(numeric_cols.items())[:30]:
        v_arr = x_arr[numeric_mask[cname]]
        if v_arr.size >= 1:
            p05, p50, p95 = np.percentile(v_arr, [5, 50, 95])
            numeric_quantiles[cname] = {
                "mean": round(float(v_arr.mean()), 6),
                "std": round(float(v_arr.std()), 6),
                "p05": round(float(p05), 6),
                "p50": round(float(p50), 6),
                "p95": round(float(p95), 6),
            }

    high_corr_pairs: list[dict[str, Any]] = []
    num_names = list(numeric_cols.keys())[:30]
    for i_idx in range(len(num_names)):
        c1 = num_names[i_idx]
        x1 = numeric_cols[c1]
        m1 = numeric_mask[c1]
        for j_idx in range(i_idx + 1, len(num_names)):
            c2 = num_names[j_idx]
            both = m1 & numeric_mask[c2]
            if int(both.sum()) < 3:
                continue
            a1 = x1[both]
            a2 = numeric_cols[c2][both]
            if float(a1.std()) < 1e-12 or float(a2.std()) < 1e-12:
                continue
            rv = float(np.corrcoef(a1, a2)[0, 1])
            if math.isfinite(rv) and abs(rv) >= 0.85:
                high_corr_pairs.append({"col_a": c1, "col_b": c2, "pearson_r": round(rv, 6)})
                if len(high_corr_pairs) >= 25:
                    break
        if len(high_corr_pairs) >= 25:
            break

    print(json.dumps({
        "ok": True,
        "file": str(fp),
        "rows": n_rows,
        "cols": n_cols,
        "columns": cols[:50],
        "missing_rates": {k: v for k, v in missing_rates.items() if v > 0},
        "constant_columns": const_cols,
        "duplicate_columns": dup_cols,
        "numeric_quantiles": numeric_quantiles,
        "high_corr_pairs": high_corr_pairs,
        "outlier_rows_count": len(outlier_rows),
        "outlier_rows_sample": sorted(outlier_rows)[:20],
        "label_summary": label_summary or None,
        "suspected_leakage_columns": leakage_cols,
        "train_test_overlap": overlap_info,
    }, ensure_ascii=False, indent=2))
    return 0


_ZERO_WIDTH_SET = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u180e"}


def _shannon_entropy_counts(counts: dict[Any, int]) -> float:
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 6)


def _text_wm_stats(text: str) -> dict[str, Any]:
    words = re.findall(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]", text.lower())
    sents = [s.strip() for s in re.split(r"[.!?。！？\n]+", text) if s.strip()]
    char_cnt: dict[str, int] = {}
    zw_count = 0
    for ch in text:
        char_cnt[ch] = char_cnt.get(ch, 0) + 1
        if ch in _ZERO_WIDTH_SET:
            zw_count += 1
    word_cnt: dict[str, int] = {}
    for w in words:
        word_cnt[w] = word_cnt.get(w, 0) + 1
    bigrams: dict[str, int] = {}
    for i in range(len(words) - 1):
        bg = f"{words[i]} {words[i + 1]}"
        bigrams[bg] = bigrams.get(bg, 0) + 1
    top_bg = [{"bigram": k, "count": v} for k, v in sorted(bigrams.items(), key=lambda x: (-x[1], x[0]))[:10]]
    slens = [len(re.findall(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]", s)) for s in sents] or [0]
    sl_mean = sum(slens) / len(slens)
    sl_var = sum((x - sl_mean) ** 2 for x in slens) / len(slens)
    wlens = [len(w) for w in words] or [0]
    wl_mean = sum(wlens) / len(wlens)
    wl_var = sum((x - wl_mean) ** 2 for x in wlens) / len(wlens)
    flags = sorted(set(FLAG_STR_RE.findall(text)))
    return {
        "char_count": len(text),
        "word_count": len(words),
        "sentence_count": len(sents),
        "char_entropy": _shannon_entropy_counts(char_cnt),
        "word_entropy": _shannon_entropy_counts(word_cnt),
        "type_token_ratio": round(len(word_cnt) / max(1, len(words)), 6),
        "zero_width_chars": zw_count,
        "sentence_len_mean": round(sl_mean, 4),
        "sentence_len_std": round(math.sqrt(sl_var), 4),
        "top_bigrams": top_bg,
        "flags": flags,
        "_word_cnt": word_cnt,
        "_wl_mean": wl_mean,
        "_wl_std": math.sqrt(wl_var),
    }


def _js_divergence(c1: dict[str, int], c2: dict[str, int]) -> float:
    t1 = sum(c1.values())
    t2 = sum(c2.values())
    if t1 == 0 or t2 == 0:
        return 0.0
    vocab = set(c1) | set(c2)
    kl1 = 0.0
    kl2 = 0.0
    for k in vocab:
        p = c1.get(k, 0) / t1
        q = c2.get(k, 0) / t2
        m = 0.5 * (p + q)
        if p > 0:
            kl1 += p * math.log2(p / m)
        if q > 0:
            kl2 += q * math.log2(q / m)
    return round(0.5 * (kl1 + kl2), 6)


def cmd_watermark(args) -> int:
    fp = Path(args.file)
    if not fp.is_file():
        print(json.dumps({"ok": False, "error": f"file not found: {fp}"}, ensure_ascii=False))
        return 1
    txt = fp.read_text(encoding="utf-8", errors="replace")
    st1 = _text_wm_stats(txt)
    out: dict[str, Any] = {
        "ok": True,
        "file": str(fp),
        **{k: v for k, v in st1.items() if not k.startswith("_")},
    }
    if args.compare:
        cp = Path(args.compare)
        if not cp.is_file():
            print(json.dumps({"ok": False, "error": f"compare file not found: {cp}"}, ensure_ascii=False))
            return 1
        txt2 = cp.read_text(encoding="utf-8", errors="replace")
        st2 = _text_wm_stats(txt2)
        v1 = set(st1["_word_cnt"])
        v2 = set(st2["_word_cnt"])
        denom = math.sqrt((st1["_wl_std"] ** 2 + st2["_wl_std"] ** 2) / 2.0) or 1e-6
        out["comparison"] = {
            "compare_file": str(cp),
            "js_divergence_words": _js_divergence(st1["_word_cnt"], st2["_word_cnt"]),
            "vocab_jaccard": round(len(v1 & v2) / max(1, len(v1 | v2)), 6),
            "word_entropy_diff": round(st1["word_entropy"] - st2["word_entropy"], 6),
            "mean_word_len_zscore": round((st1["_wl_mean"] - st2["_wl_mean"]) / denom, 4),
        }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def register_subparsers(sub: argparse._SubParsersAction) -> None:
    p_ai = sub.add_parser("aiforensics", help="Safe AI model/pickle/safetensors/ONNX/H5/GGUF forensics, diff, and data audit")
    ai_sub = p_ai.add_subparsers(dest="ai_cmd", required=True)

    pi = ai_sub.add_parser("inspect", help="Safely inspect model weights/metadata without executing pickle")
    pi.add_argument("file")
    pi.add_argument("--out-dir")
    pi.set_defaults(func=cmd_inspect)

    pd = ai_sub.add_parser("diff", help="Layer-by-layer weight diff & low-rank LoRA SVD detection")
    pd.add_argument("base_file")
    pd.add_argument("suspect_file")
    pd.set_defaults(func=cmd_diff)

    pdt = ai_sub.add_parser("data", help="Tabular/NumPy dataset stats, quantiles, correlation, leakage, outliers, and train/test overlap")
    pdt.add_argument("file")
    pdt.add_argument("--label-col")
    pdt.add_argument("--test-file")
    pdt.set_defaults(func=cmd_data)

    pw = ai_sub.add_parser("watermark", help="Statistical text watermark & token-distribution analyzer")
    pw.add_argument("file")
    pw.add_argument("--compare", help="optional second text file for JS divergence / Jaccard / entropy comparison")
    pw.set_defaults(func=cmd_watermark)

    pla = ai_sub.add_parser("linear-audit", help="Centered log-prob least-squares diagnostic for masked MLP snapshots")
    pla.add_argument("--snapshot", required=True, help="audit_snapshot.npz with W1/b1/W2_known/b2_known")
    pla.add_argument("--queries", required=True, help=".npz or .json containing X and P")
    pla.add_argument("--sigma", type=float, default=0.03)
    pla.add_argument("--min-prob", type=float, default=1e-4)
    pla.add_argument("--suggest-k", type=int, default=0, help="suggest up to K Fisher-optimal queries for weakest unit (0..32)")
    pla.set_defaults(func=cmd_linear_audit)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="aikit", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="ai_cmd", required=True)

    pi = sub.add_parser("inspect", help="Safely inspect model weights/metadata without executing pickle")
    pi.add_argument("file")
    pi.add_argument("--out-dir")
    pi.set_defaults(func=cmd_inspect)

    pd = sub.add_parser("diff", help="Layer-by-layer weight diff & low-rank LoRA SVD detection")
    pd.add_argument("base_file")
    pd.add_argument("suspect_file")
    pd.set_defaults(func=cmd_diff)

    pdt = sub.add_parser("data", help="Tabular/NumPy dataset stats, quantiles, correlation, leakage, outliers, and train/test overlap")
    pdt.add_argument("file")
    pdt.add_argument("--label-col")
    pdt.add_argument("--test-file")
    pdt.set_defaults(func=cmd_data)

    pw = sub.add_parser("watermark", help="Statistical text watermark & token-distribution analyzer")
    pw.add_argument("file")
    pw.add_argument("--compare", help="optional second text file for JS divergence / Jaccard / entropy comparison")
    pw.set_defaults(func=cmd_watermark)

    pla = sub.add_parser("linear-audit", help="Centered log-prob least-squares diagnostic for masked MLP snapshots")
    pla.add_argument("--snapshot", required=True, help="audit_snapshot.npz with W1/b1/W2_known/b2_known")
    pla.add_argument("--queries", required=True, help=".npz or .json containing X and P")
    pla.add_argument("--sigma", type=float, default=0.03)
    pla.add_argument("--min-prob", type=float, default=1e-4)
    pla.add_argument("--suggest-k", type=int, default=0, help="suggest up to K Fisher-optimal queries for weakest unit (0..32)")
    pla.set_defaults(func=cmd_linear_audit)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
