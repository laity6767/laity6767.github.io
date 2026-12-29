#!/usr/bin/env python3
"""Headless IDA Pro 9.2 exporter invoked via `idat.exe -A -Sida_dump.py`.

Reads configuration from environment variables to avoid Windows `-S` quoting pitfalls:
  CTFKIT_IDA_OUT   (required) path to JSON output
  CTFKIT_IDA_C_OUT (optional) path to combined C pseudocode / disasm output
  CTFKIT_IDA_FUNCS (optional) comma-separated function names/substrings or hex EAs
  CTFKIT_IDA_MAX   (optional, default 25) max number of functions to decompile
"""
from __future__ import annotations

import json
import os
import traceback

import ida_auto
import ida_funcs
import ida_hexrays
import ida_ida
import ida_nalt
import ida_pro
import ida_segment
import idautils
import idc

PRIORITY_KEYWORDS = (
    "main", "winmain", "wmain", "check", "verify", "flag", "enc", "dec",
    "crypt", "hash", "aes", "tea", "rc4", "sm4", "vm", "dispatch",
    "vuln", "menu", "login", "auth", "validate", "solve", "challenge",
)

CRT_BOILERPLATE = {
    "_start", "__libc_csu_init", "__libc_csu_fini", "_init", "_fini",
    "deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux",
    "frame_dummy", "__do_global_ctors_aux", "__tmainCRTStartup",
    "WinMainCRTStartup", "mainCRTStartup", "__scrt_common_main_seh",
    "__scrt_common_main", "_CRT_INIT", "atexit", "__security_init_cookie",
}


def _arch_info() -> tuple[str, int]:
    try:
        proc = ida_ida.inf_get_procname()
    except Exception:
        proc = "unknown"
    bits = 32
    try:
        if ida_ida.inf_is_64bit():
            bits = 64
        elif ida_ida.inf_is_32bit_exactly():
            bits = 32
        else:
            bits = 16
    except Exception:
        pass
    return str(proc), bits


def _collect_segments(limit: int = 64) -> list[dict]:
    out: list[dict] = []
    try:
        for ea in idautils.Segments():
            if len(out) >= limit:
                break
            seg = ida_segment.getseg(ea)
            if not seg:
                continue
            perm = seg.perm
            perm_s = ("r" if perm & 4 else "-") + ("w" if perm & 2 else "-") + ("x" if perm & 1 else "-")
            out.append({
                "name": ida_segment.get_segm_name(seg) or "",
                "start": f"0x{seg.start_ea:x}",
                "end": f"0x{seg.end_ea:x}",
                "size": int(seg.end_ea - seg.start_ea),
                "perm": perm_s,
            })
    except Exception:
        pass
    return out


def _collect_imports(limit: int = 200) -> list[dict]:
    out: list[dict] = []
    try:
        nimps = ida_nalt.get_import_module_qty()
        for i in range(nimps):
            if len(out) >= limit:
                break
            mod_name = ida_nalt.get_import_module_name(i) or ""

            def _cb(ea, name, ord_val):
                if len(out) >= limit:
                    return False
                out.append({
                    "module": mod_name,
                    "ea": f"0x{ea:x}",
                    "name": name or f"ord_{ord_val}",
                })
                return True

            ida_nalt.enum_import_names(i, _cb)
    except Exception:
        pass
    return out


def _collect_strings(limit: int = 300) -> list[dict]:
    out: list[dict] = []
    try:
        sc = idautils.Strings()
        for s in sc:
            if len(out) >= limit:
                break
            txt = str(s)
            refs: list[str] = []
            seen: set[str] = set()
            for r in idautils.DataRefsTo(s.ea):
                fn = ida_funcs.get_func_name(r) or f"0x{r:x}"
                if fn not in seen:
                    seen.add(fn)
                    refs.append(fn)
            out.append({
                "ea": f"0x{s.ea:x}",
                "text": txt[:200],
                "refs": refs[:8],
            })
    except Exception:
        pass
    return out


def _disasm_fallback(func_ea: int, max_insns: int = 100) -> str:
    lines: list[str] = []
    for idx, item_ea in enumerate(idautils.FuncItems(func_ea)):
        if idx >= max_insns:
            lines.append("; ... <truncated>")
            break
        dis = idc.generate_disasm_line(item_ea, 0) or ""
        lines.append(f"0x{item_ea:x}: {dis}")
    return "\n".join(lines)


def _select_functions(all_funcs: list[dict], filters_raw: str, max_funcs: int) -> list[dict]:
    if filters_raw.strip():
        tokens = [t.strip() for t in filters_raw.split(",") if t.strip()]
        hex_eas: set[int] = set()
        name_toks: list[str] = []
        for t in tokens:
            if t.lower().startswith("0x"):
                try:
                    hex_eas.add(int(t, 16))
                    continue
                except ValueError:
                    pass
            name_toks.append(t.lower())

        selected: list[dict] = []
        for f in all_funcs:
            ea_int = int(f["ea"], 16)
            nl = f["name"].lower()
            if ea_int in hex_eas or any(tok in nl for tok in name_toks):
                selected.append(f)
        return selected[:max_funcs]

    def score(f: dict) -> tuple[int, int, int]:
        nl = f["name"].lower()
        is_crt = f["name"] in CRT_BOILERPLATE or nl.startswith("__scrt_") or nl.startswith("___")
        is_lib = f["is_lib"] or is_crt
        kw_hit = 1 if any(kw in nl for kw in PRIORITY_KEYWORDS) else 0
        non_tiny = 1 if f["size"] >= 16 or kw_hit else 0
        return (0 if is_lib else 1, kw_hit, non_tiny * f["size"])

    ranked = sorted(all_funcs, key=score, reverse=True)
    # Keep non-library / keyword hits first, fall back to top functions if binary is tiny
    non_lib = [f for f in ranked if not f["is_lib"] and f["name"] not in CRT_BOILERPLATE]
    chosen = non_lib[:max_funcs] if non_lib else ranked[:max_funcs]
    return chosen


def main() -> None:
    out_path = os.environ.get("CTFKIT_IDA_OUT", "").strip()
    c_out_path = os.environ.get("CTFKIT_IDA_C_OUT", "").strip()
    funcs_filter = os.environ.get("CTFKIT_IDA_FUNCS", "")
    try:
        max_funcs = max(1, int(os.environ.get("CTFKIT_IDA_MAX", "25")))
    except ValueError:
        max_funcs = 25

    payload: dict = {"ok": False}
    try:
        ida_auto.auto_wait()
        proc, bits = _arch_info()

        all_funcs: list[dict] = []
        for ea in idautils.Functions():
            f = ida_funcs.get_func(ea)
            if not f:
                continue
            name = ida_funcs.get_func_name(ea) or f"sub_{ea:x}"
            all_funcs.append({
                "ea": f"0x{ea:x}",
                "name": name,
                "size": int(f.end_ea - f.start_ea),
                "is_lib": bool(f.flags & ida_funcs.FUNC_LIB),
            })

        strings = _collect_strings(limit=300)
        segments = _collect_segments(limit=64)
        imports = _collect_imports(limit=200)
        try:
            hexrays_ok = bool(ida_hexrays.init_hexrays_plugin())
        except Exception:
            hexrays_ok = False

        chosen = _select_functions(all_funcs, funcs_filter, max_funcs)
        decompiled: list[dict] = []
        c_sections: list[str] = [f"// arch: {proc} ({bits}-bit), hexrays: {hexrays_ok}\n"]

        for f in chosen:
            ea = int(f["ea"], 16)
            mode = "disasm"
            code = ""
            if hexrays_ok:
                try:
                    cfunc = ida_hexrays.decompile(ea)
                    if cfunc is not None:
                        code = str(cfunc)
                        mode = "hexrays"
                except Exception:
                    code = ""
            if not code:
                code = _disasm_fallback(ea)
                mode = "disasm"

            decompiled.append({
                "ea": f["ea"],
                "name": f["name"],
                "size": f["size"],
                "mode": mode,
                "code": code,
            })
            c_sections.append(f"// ===== {f['name']} @ {f['ea']} (size={f['size']}, mode={mode}) =====\n{code}\n")

        payload = {
            "ok": True,
            "arch": proc,
            "bits": bits,
            "hexrays_available": hexrays_ok,
            "total_functions": len(all_funcs),
            "functions": all_funcs[:200],
            "segments": segments,
            "imports": imports,
            "strings_count": len(strings),
            "interesting_strings": [s for s in strings if s["refs"]][:80],
            "strings_sample": strings[:40],
            "decompiled_count": len(decompiled),
            "decompiled_names": [d["name"] for d in decompiled],
            "decompiled": decompiled,
        }

        if c_out_path:
            with open(c_out_path, "w", encoding="utf-8", newline="\n") as cf:
                cf.write("\n".join(c_sections))
    except Exception as exc:
        payload = {
            "ok": False,
            "error": str(exc),
            "traceback": traceback.format_exc(),
        }

    if out_path:
        with open(out_path, "w", encoding="utf-8", newline="\n") as jf:
            json.dump(payload, jf, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    try:
        main()
    finally:
        ida_pro.qexit(0)
