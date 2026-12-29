#!/usr/bin/env python3
"""Portable bundle renderer for @local/dsh-guosai-preset.

Renders persona.md (from persona.template.md) and cordis.patch.yml
(from cordis.patch.template.yml) using the recipient's local paths.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def metrics(text: str) -> dict:
    cjk = len(re.findall(r"[\u4e00-\u9fff]", text))
    return {
        "chars": len(text),
        "lines": text.count("\n") + 1,
        "sections": len(re.findall(r"^##? .+$", text, re.M)),
        "cjk": cjk,
        "est_tokens": round(cjk / 1.5 + (len(text) - cjk) / 4),
    }


def _yaml_single_quote(val: str) -> str:
    return val.replace("'", "''")


def build(
    *,
    dsh_home: str,
    bundle_dir: str,
    python_exe: str,
    check_only: bool = False,
) -> dict:
    persona_tpl_path = HERE / "persona.template.md"
    persona_tpl = persona_tpl_path.read_text(encoding="utf-8").replace("\r\n", "\n").strip("\n")
    persona = (
        persona_tpl
        .replace("{{BUNDLE_DIR}}", bundle_dir)
        .replace("{{PYTHON_EXE}}", python_exe)
        .replace("{{DSH_HOME}}", dsh_home)
    )
    persona_out = HERE / "persona.md"
    if not check_only:
        persona_out.write_text(persona + "\n", encoding="utf-8", newline="\n")

    template = (HERE / "cordis.patch.template.yml").read_text(encoding="utf-8").replace("\r\n", "\n")
    for marker in ("{{PERSONA}}", "{{BUNDLE_DIR}}", "{{PYTHON_EXE}}"):
        if marker not in template:
            raise SystemExit(f"template missing marker: {marker}")

    indented = "\n".join((" " * 16 + line) if line.strip() else "" for line in persona.split("\n"))
    rendered = (
        template
        .replace("{{PERSONA}}", indented)
        .replace("{{BUNDLE_DIR}}", _yaml_single_quote(bundle_dir))
        .replace("{{PYTHON_EXE}}", _yaml_single_quote(python_exe))
        .replace("{{DSH_HOME}}", _yaml_single_quote(dsh_home))
    )
    final = HERE / "cordis.patch.yml"
    if not check_only:
        final.write_text(rendered, encoding="utf-8", newline="\n")
    elif not final.exists():
        raise SystemExit("cordis.patch.yml is missing; run build.py without --check")

    actual = final.read_text(encoding="utf-8").replace("\r\n", "\n")
    if actual != rendered:
        raise SystemExit("cordis.patch.yml is stale; run python build.py")
    if "{{" in actual or "}}" in actual:
        raise SystemExit("cordis.patch.yml still contains unresolved {{...}} placeholders")

    block = []
    inside = False
    for line in rendered.split("\n"):
        if line.strip() == "prefix: |-":
            inside = True
            continue
        if inside:
            if line.startswith(" " * 16) or not line.strip():
                block.append(line[16:] if line.startswith(" " * 16) else "")
            else:
                break
    if "\n".join(block).rstrip() != persona:
        raise SystemExit("prefix round-trip mismatch")

    return {
        "package": json.loads((HERE / "package.json").read_text(encoding="utf-8"))["name"],
        "preset_id": "guosai2026",
        "persona": metrics(persona),
        "persona_sha256": sha256(persona_out),
        "patch_sha256": hashlib.sha256(rendered.encode("utf-8")).hexdigest(),
        "skill_files": sorted(str(p.relative_to(HERE)).replace("\\", "/") for p in (HERE / "skills").rglob("*") if p.is_file()),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsh-home", default=os.environ.get("DSH_HOME") or "<DSH_HOME>")
    ap.add_argument("--bundle-dir", default="<DSH_HOME>/local-bundles/dsh-guosai-preset")
    ap.add_argument("--python", dest="python_exe", default="python")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    print(json.dumps(build(dsh_home=args.dsh_home, bundle_dir=args.bundle_dir, python_exe=args.python_exe, check_only=args.check), ensure_ascii=False, indent=2))
