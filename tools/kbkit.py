#!/usr/bin/env python3
"""Offline intelligence, local arsenal registry, and WAF matrix engine for VANGUARD v2026.14.1.

Zero-dependency (stdlib only). Runnable standalone (`python -I kbkit.py ...`) or imported
by ctfkit.py. Uses zero-copy read-only SQLite FTS5 for ARTEX cve.db/knowledge.db and an
incremental FTS5 metadata index over TGSEC, ARTEX native skills/chains, QQ curated skills,
offline packs, BTFly/DSH skills, and Nuclei templates.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

# --------------------------------------------------------------------------- #
# Configurable roots (env-overridable for portability)
# --------------------------------------------------------------------------- #

DSH_HOME = Path(os.environ.get("DSH_HOME") or (Path.home() / ".dsh"))
BUNDLE_ROOT = Path(__file__).resolve().parents[1]
REFS_ROOT = BUNDLE_ROOT / "skills" / "guosai-2026" / "references"
ARTEX_ROOT = Path(os.environ["VANGUARD_ARTEX_ROOT"]) if os.environ.get("VANGUARD_ARTEX_ROOT") else Path("__unconfigured__")
_NUCLEI_ENV = os.environ.get("VANGUARD_NUCLEI_TEMPLATES")
NUCLEI_PRIMARY = Path(_NUCLEI_ENV) if _NUCLEI_ENV else (Path.home() / "nuclei-templates")
NUCLEI_FALLBACK = ARTEX_ROOT / "nuclei-templates"
QQ_SKILLS_ROOT = Path(os.environ["VANGUARD_QQ_SKILLS_ROOT"]) if os.environ.get("VANGUARD_QQ_SKILLS_ROOT") else Path("__unconfigured__")
CORPUS_ROOT = Path(os.environ.get("VANGUARD_CORPUS_ROOT") or (DSH_HOME / "offline-corpus"))
CACHE_DIR = Path(os.environ.get("VANGUARD_CACHE_DIR") or (DSH_HOME / "cache"))
INDEX_DB = CACHE_DIR / "vanguard-corpus.sqlite"
_RG_ENV = os.environ.get("VANGUARD_RG_EXE") or shutil.which("rg") or ""
DEFAULT_RG_EXE = Path(_RG_ENV) if _RG_ENV else Path("__unconfigured__")
BTFLY_SKILLS_ROOT = Path(os.environ["VANGUARD_EXTRA_SKILLS_ROOT"]) if os.environ.get("VANGUARD_EXTRA_SKILLS_ROOT") else Path("__unconfigured__")
DSH_SKILLS_ROOT = DSH_HOME / "skills"

CVE_DB = ARTEX_ROOT / "redteam" / "cve.db"
KNOWLEDGE_DB = ARTEX_ROOT / "redteam" / "knowledge.db"
TGSEC_ROOT = ARTEX_ROOT / "redteam" / "kb-tgsec"
POCS_ROOT = ARTEX_ROOT / "redteam" / "pocs"
ARTEX_SKILLS_ROOT = ARTEX_ROOT / "app" / "skills"
ARTEX_TOOLS_ROOT = ARTEX_ROOT / "app" / "data" / "tools"
TGSEC_ROUTING_JSON = ARTEX_SKILLS_ROOT / "tgsec-kb" / "routing.json"
OFFLINE_PACKS_ROOT = CORPUS_ROOT / "packs"
OFFLINE_TOOLS_ROOT = CORPUS_ROOT / "tools"

# Noise / stub directories skipped when indexing QQ skills corpus.
QQ_SKIP_EXACT = {
    "autonomous-pentester",
    "web-builder",
    "skill-creator-pro",
    "seo-forensic-incident-response",
    "crypto-bd-agent",
}
QQ_SKIP_PREFIXES = ("pentest-", "web-", "agentic-", "dl-", "ml-", "cyber-")

# Explicit security deny list for `kb read` (never expose secrets or runtime configs).
SENSITIVE_NAME_TOKENS = (
    "jwt.key",
    "config.json",
    "config.yaml",
    "license.lic",
    "webshell.json",
    "redcmd.json",
    "reddown.json",
    "weakpass.yaml",
    "gate.path",
    "traffic.log",
    "miyao",
    "中转站推荐",
    ".env",
)
SENSITIVE_DIR_NAMES = {"pgdata", ".git"}

# Bilingual retry hints & routing synonyms.
ALIASES: dict[str, list[str]] = {
    "sql注入": ["sqli", "sql injection", "sql", "mybatis", "union"],
    "sqli": ["sql injection", "SQL注入", "sqlmap", "mybatis"],
    "xss": ["cross-site scripting", "跨站", "csp", "dom"],
    "跨站": ["xss", "csp", "dom"],
    "ssrf": ["server-side request forgery", "gopher", "metadata", "解析差异"],
    "模板注入": ["ssti", "jinja", "twig", "freemarker", "velocity"],
    "ssti": ["模板注入", "jinja", "twig", "freemarker"],
    "反序列化": ["deserialization", "fastjson", "shiro", "ysoserial", "pickle", "phar", "readobject"],
    "deserialization": ["反序列化", "fastjson", "shiro", "gadget", "ysoserial"],
    "越权": ["idor", "bola", "bfla", "auth-bypass", "unauth"],
    "未授权": ["unauth", "unauthorized", "actuator", "druid", "swagger"],
    "认证绕过": ["auth-bypass", "jwt", "oauth", "shiro", "next.js"],
    "文件上传": ["file-upload", "upload", "webshell", "htaccess"],
    "路径穿越": ["path-traversal", "lfi", "arbitrary-file-read", "nginx alias"],
    "走私": ["smuggling", "cl.te", "te.cl", "hop-by-hop", "h2"],
    "缓存投毒": ["cache-poisoning", "web-cache-deception", "wcd", "vary"],
    "内存马": ["memshell", "filter", "interceptor", "servlet", "express"],
    "大模型": ["llm", "prompt", "injection", "rag", "mcp", "agent"],
    "ai": ["llm", "prompt", "agent", "mcp", "ai-infra", "ollama", "dify", "comfyui"],
    "逆向": ["reverse", "ida", "ghidra", "jsvmp", "vm", "wasm", "anti-debug"],
    "js逆向": ["jsvmp", "ast", "jsdom", "webpack", "wasm", "sandbox-runner"],
    "格密码": ["lattice", "lll", "cvp", "coppersmith", "lwe", "hnp"],
    "若依": ["ruoyi", "shiro", "springboot", "mybatis"],
    "泛微": ["weaver", "ecology", "e-cology", "e-office"],
    "用友": ["yonyou", "nc", "u8", "bip", "grp"],
    "致远": ["seeyon", "oa", "a8"],
    "金蝶": ["kingdee", "k3", "eas", "cloud"],
    "蓝凌": ["landray", "ekp", "eis"],
    "通达": ["tongda", "oa"],
    "禅道": ["zentao"],
    "nacos": ["nacos", "alibaba", "jwt", "derby"],
    "jeecg": ["jeecg", "jeecgboot", "freemarker", "sql"],
    "thinkphp": ["thinkphp", "tp5", "tp6", "invokefunction"],
    "fastjson": ["fastjson", "fastjson2", "jndi", "autoType"],
    "shiro": ["shiro", "rememberme", "cve-2016-4437", "padding oracle"],
    "springboot": ["spring", "actuator", "spel", "heapdump", "env"],
    "nextjs": ["next.js", "cve-2025-29927", "x-middleware-subrequest"],
    "next.js": ["nextjs", "cve-2025-29927", "middleware"],
    "xslt": ["xslt", "xpath", "document()", "exslt", "saxon"],
    "jndi": ["jndi", "ldap", "beanfactory", "elprocessor", "jdbc"],
    "web3": ["solidity", "defi", "reentrancy", "delegatecall", "erc4626"],
    "pwn": ["heap", "stack", "rop", "kernel", "v8", "fsop", "io_uring"],
    "猫脸": ["arnold", "猫脸变换", "cat map", "置乱"],
    "盲注": ["sqli-blind", "blind", "布尔盲注", "时间盲注", "substr"],
    "伪加密": ["pseudo", "rar伪加密", "zip伪加密", "7z 伪加密"],
    "隐写": ["stego", "lsb", "zsteg", "steghide", "snow", "零宽", "盲水印", "频谱"],
    "流量": ["pcap", "wireshark", "tshark", "usb", "icmp", "dns", "webshell", "冰蝎", "哥斯拉"],
    "音频": ["audio", "wav", "mp3", "dtmf", "morse", "sstv", "频谱", "private bit", "cepstrum"],
    "视频": ["video", "ffprobe", "mp4", "avi", "msu stego", "tcstego", "差异帧", "字幕"],
    "压缩包": ["zip", "rar", "7z", "bkcrack", "crc32", "伪加密", "嵌套"],
    "取证": ["forensics", "volatility", "evtx", "registry", "mft", "sqlite", "weblog", "磁盘"],
    "文件包含": ["lfi", "rfi", "php://filter", "path traversal"],
    "命令执行": ["rce", "command injection", "eval", "system"],
    "移动": ["mobile", "apk", "android", "frida", "jadx"],
    "xxe": ["xml external entity", "dtd", "xxe"],
}

# Built-in CTF routing rules merged with TGSEC routing.json.
BUILTIN_CTF_ROUTES: list[dict] = [
    {
        "keywords": ["cve", "组件", "版本", "thinkphp", "ruoyi", "若依", "nacos", "jeecg", "shiro", "fastjson", "weaver", "泛微", "yonyou", "用友", "seeyon", "致远", "springboot", "nextjs", "next.js"],
        "domain": "web-cve",
        "actions": ["ctfkit.py finger <url>", "ctfkit.py cve \"<product>\"", "ctfkit.py poc \"<product>\"", "ctfkit.py nuclei \"<product>\""],
        "refs": [
            str(REFS_ROOT / "code-audit-and-cve-triage.md"),
            str(REFS_ROOT / "offline-kb-and-arsenal.md"),
        ],
    },
    {
        "keywords": ["waf", "403", "拦截", "cloudflare", "aliyun", "safeline", "safedog", "modsecurity", "akamai"],
        "domain": "waf-bypass",
        "actions": ["ctfkit.py wafcheck --status 403 --body-file resp.html --block-count 1"],
        "refs": [str(REFS_ROOT / "web-deep-and-waf.md")],
    },
    {
        "keywords": ["sql", "注入", "sqli", "ssti", "模板", "xslt", "ldap", "xpath", "ssi", "hpp", "走私", "smuggling", "jndi", "jdbc", "类型混淆", "竞争", "race"],
        "domain": "web-injection",
        "actions": ["ctfkit.py kb search \"<vuln>\" --source tgsec", "ctfkit.py poc \"<vuln>\""],
        "refs": [
            str(REFS_ROOT / "web-deep-and-waf.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "tmcs-web-handbook.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-sqli" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-ssti" / "SKILL.md"),
        ],
    },
    {
        "keywords": ["deserialize", "unserialize", "反序列化", "phar", "lfi", "文件包含", "php://filter", "rce", "命令执行", "ssrf", "gopher", "upload", "文件上传", "xss", "xxe", "dtd"],
        "domain": "web-deep-vulns",
        "actions": [
            "ctfkit.py kb search \"<vuln>\" --source offline_packs",
            "ctfkit.py web_quick_recon <url>  # or MCP web_quick_recon",
        ],
        "refs": [
            str(REFS_ROOT / "web-deep-and-waf.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-deserialize" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-lfi" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-rce" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-ssrf" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-upload" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-xss" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-web" / "skills" / "ctf-web-xxe" / "SKILL.md"),
        ],
    },
    {
        "keywords": ["apk", "android", "frida", "smali", "jadx", "dex", "jni", "flutter", "脱壳", "加固", "ios", "mobile"],
        "domain": "mobile-apk",
        "actions": [
            "ctfkit.py unpack <apk> --out out/",
            "ctfkit.py kb search \"<term>\" --source offline_packs",
        ],
        "refs": [
            str(REFS_ROOT / "reverse.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-mobile" / "SKILL.md"),
        ],
    },
    {
        "keywords": ["classical", "古典", "vigenere", "维吉尼亚", "caesar", "atbash", "railfence", "栅栏", "hash", "哈希", "md5", "sha1", "length extension", "长度扩展", "rsa"],
        "domain": "crypto-classic-hash",
        "actions": [
            "ctfkit.py kb search \"<term>\" --source offline_packs",
            "ctfkit.py codec --text=\"<cipher>\" --max-depth 3",
        ],
        "refs": [
            str(REFS_ROOT / "crypto-misc.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-crypto" / "skills" / "ctf-crypto-classical" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-crypto" / "skills" / "ctf-crypto-hash" / "SKILL.md"),
            str(OFFLINE_PACKS_ROOT / "ookini-ctf-skills" / "ctf-crypto" / "skills" / "ctf-crypto-rsa" / "SKILL.md"),
        ],
    },
    {
        "keywords": ["js", "jsvmp", "ast", "webpack", "瑞数", "wasm", "jsdom", "hook", "混淆"],
        "domain": "js-reverse",
        "actions": ["ctfkit.py kb search \"<term>\" --source offline_packs"],
        "refs": [
            str(OFFLINE_PACKS_ROOT / "hello-js-reverse"),
            str(OFFLINE_PACKS_ROOT / "jsr-reverse"),
            str(REFS_ROOT / "reverse.md"),
        ],
    },
    {
        "keywords": ["ai", "llm", "大模型", "agent", "mcp", "rag", "ollama", "dify", "comfyui", "gradio", "mlflow", "ray", "safetensors", "gguf", "jailbreak", "越狱"],
        "domain": "ai-infra-security",
        "actions": ["ctfkit.py kb search \"<term>\" --domain ai-infra-security", "ctfkit.py kb search \"<term>\" --source offline_packs"],
        "refs": [
            str(OFFLINE_PACKS_ROOT / "secknowledge-2026-ai"),
            str(REFS_ROOT / "ai-security.md"),
        ],
    },
    {
        "keywords": ["java", "php", "go", "python", "审计", "白盒", "pom.xml", "gradle", "laravel", "thinkphp", "ghsa"],
        "domain": "code-audit",
        "actions": [
            "ctfkit.py audit <dir>",
            f"python \"{OFFLINE_TOOLS_ROOT / 'java-vuln-scanner' / 'scripts' / 'scan_dependencies.py'}\" <dir>",
            "ctfkit.py kb search \"<framework>\" --source qq_skills",
            "ctfkit.py kb search \"<vuln>\" --source offline_packs",
        ],
        "refs": [
            str(REFS_ROOT / "code-audit-and-cve-triage.md"),
            str(OFFLINE_PACKS_ROOT / "ghsa-go-python-audit"),
        ],
    },
    {
        "keywords": ["defi", "web3", "solidity", "合约", "重入", "reentrancy", "delegatecall", "erc4626", "闪电贷"],
        "domain": "web3-defi",
        "actions": ["ctfkit.py kb search \"<pattern>\" --source offline_packs"],
        "refs": [str(OFFLINE_PACKS_ROOT / "defihacklabs-web3")],
    },
    {
        "keywords": ["pwn", "heap", "堆", "kernel", "内核", "v8", "rop", "fsop", "io_uring", "栈溢出"],
        "domain": "binary-pwn",
        "actions": ["ctfkit.py bininfo <bin>", "ctfkit.py kb search \"<technique>\" --source qq_skills"],
        "refs": [str(REFS_ROOT / "pwn.md")],
    },
    {
        "keywords": ["sqlite", "mft", "lnk", "prefetch", "取证", "forensics", "elf", "容器逃逸", "docker"],
        "domain": "forensics-tools",
        "actions": ["ctfkit.py forensics <file>", "ctfkit.py arsenal --category forensics", "ctfkit.py kb search \"<artifact>\" --source qq_skills"],
        "refs": [
            str(REFS_ROOT / "misc-mastery.md"),
            str(OFFLINE_TOOLS_ROOT),
        ],
    },
    {
        "keywords": ["png", "ihdr", "crc", "apng", "idat", "盲水印", "fft", "gif", "位平面", "qr", "二维码", "arnold", "猫脸", "tupper", "xy", "xor", "jpg"],
        "domain": "misc-image",
        "actions": [
            "ctfkit.py png <file> --fix-crc --out fixed.png",
            "ctfkit.py imgdeep <file> --planes --fft --frames --out-dir out/",
            "ctfkit.py imgdeep <file> --arnold auto --out-dir out/",
            "ctfkit.py imgdeep --xy-coords coords.txt --out-dir out/",
            "ctfkit.py imgdeep a.png --xor-with b.png --out-dir out/",
        ],
        "refs": [
            str(REFS_ROOT / "misc-mastery.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "sanjiu-misc" / "05-image-stego.md"),
        ],
    },
    {
        "keywords": ["zip", "bkcrack", "crc32", "明文攻击", "伪加密", "压缩包", "rockyou", "rar", "嵌套"],
        "domain": "misc-archive",
        "actions": [
            "ctfkit.py zipkit <file> --crc-brute --max-len 6",
            "ctfkit.py zipkit <file> --crack",
            "ctfkit.py zipkit <file> --fix-rar --out fixed.rar",
            "ctfkit.py zipkit <file> --nested-out out/",
        ],
        "refs": [
            str(REFS_ROOT / "misc-mastery.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "sanjiu-misc" / "08-archives.md"),
        ],
    },
    {
        "keywords": ["pcap", "usb", "keyboard", "mouse", "键盘", "鼠标", "icmp", "dns", "behinder", "冰蝎", "godzilla", "哥斯拉", "antsword", "蚁剑", "cobaltstrike", "tls", "盲注", "sqli-blind", "ttl"],
        "domain": "misc-traffic",
        "actions": [
            "ctfkit.py pcap <file> --usb-kbd --usb-mouse --icmp --dns --webshell --out-dir out/",
            "ctfkit.py pcap <file> --sqli-blind --ttl",
        ],
        "refs": [
            str(REFS_ROOT / "misc-mastery.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "sanjiu-misc" / "10-traffic.md"),
        ],
    },
    {
        "keywords": ["audio", "音频", "wav", "mp3", "spectrogram", "频谱", "dtmf", "morse", "莫尔斯", "sstv", "rf", "multimon", "mp3-bits", "wave-bin", "cepstrum", "回声", "波形"],
        "domain": "misc-audio",
        "actions": [
            "ctfkit.py audio <file> --spectrogram --dtmf --morse --lsb --out-dir out/",
            "ctfkit.py audio <file> --mp3-bits --wave-bin --cepstrum",
        ],
        "refs": [
            str(REFS_ROOT / "misc-mastery.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "sanjiu-misc" / "06-audio-stego.md"),
        ],
    },
    {
        "keywords": ["零宽", "zw", "b64steg", "base64隐写", "snow", "空白隐写", "brainfuck", "ook", "社会主义核心价值观", "base100", "bacon", "培根", "xxencode", "云影", "敲击", "仿射", "qwerty", "ttl"],
        "domain": "misc-textsteg",
        "actions": ["ctfkit.py textsteg --file <file> --mode auto", "ctfkit.py textsteg \"<text>\" --mode chain"],
        "refs": [
            str(REFS_ROOT / "misc-mastery.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "sanjiu-misc" / "02-encoding-crypto.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "sanjiu-misc" / "03-text-stego.md"),
        ],
    },
    {
        "keywords": ["pdf", "office", "docx", "xlsx", "vba", "ole", "whiteout", "layer.tar", "weblog", "access.log", "日志", "vanish"],
        "domain": "misc-forensics",
        "actions": [
            "ctfkit.py forensics <file> --out-dir out/",
            "ctfkit.py forensics <file> --kind weblog",
        ],
        "refs": [
            str(REFS_ROOT / "misc-mastery.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "sanjiu-misc" / "04-doc-stego.md"),
            str(OFFLINE_PACKS_ROOT / "user-ctf-handbooks" / "sanjiu-misc" / "11-forensics.md"),
        ],
    },
]

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _nuclei_root() -> Path:
    if NUCLEI_PRIMARY.is_dir():
        return NUCLEI_PRIMARY
    return NUCLEI_FALLBACK


def _rg_exe() -> str | None:
    if DEFAULT_RG_EXE.is_file():
        return str(DEFAULT_RG_EXE)
    return shutil.which("rg")


def _ro_sqlite(db_path: Path) -> sqlite3.Connection:
    uri = db_path.resolve().as_uri() + "?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True, timeout=5.0)
    con.row_factory = sqlite3.Row
    return con


def _tokenize_query(raw: str) -> list[str]:
    # Preserve quoted phrases or split on whitespace/punctuation separators
    tokens: list[str] = []
    for m in re.finditer(r'"([^"]+)"|(\S+)', raw.strip()):
        tok = (m.group(1) or m.group(2) or "").strip()
        if tok:
            tokens.append(tok)
    return tokens


def _quote_fts_token(tok: str) -> str:
    # FTS5 reserves punctuation like -, ., /, :, +, *, ^, (, ), AND/OR/NOT/NEAR.
    escaped = tok.replace('"', '""')
    upper = tok.upper()
    if (
        re.search(r"[-./:+_^()~@#$%&\\=<>!?\[\]{}|,;']", tok)
        or upper in {"AND", "OR", "NOT", "NEAR"}
        or not re.fullmatch(r"[A-Za-z0-9\u4e00-\u9fff]+", tok)
    ):
        return f'"{escaped}"'
    return escaped


def _fts_queries(raw: str) -> tuple[str, str]:
    toks = _tokenize_query(raw)
    if not toks:
        return "", ""
    quoted = [_quote_fts_token(t) for t in toks]
    q_and = " ".join(quoted)
    q_or = " OR ".join(quoted) if len(quoted) > 1 else ""
    return q_and, q_or


def _retry_hints(raw: str) -> list[str]:
    low = raw.lower()
    hints: list[str] = []
    seen: set[str] = set()
    for key, vals in ALIASES.items():
        if key.lower() in low:
            for v in vals:
                if v.lower() not in seen and v.lower() != low:
                    seen.add(v.lower())
                    hints.append(v)
    if not hints:
        toks = _tokenize_query(raw)
        if len(toks) > 1:
            hints.append(f"Try fewer tokens: {toks[0]}")
        hints.append("Try English/short component name or `ctfkit.py kb rg <pattern>` for exact regex match.")
    return hints[:8]


def _snip(text: str | None, limit: int = 240) -> str:
    if not text:
        return ""
    s = re.sub(r"\s+", " ", str(text)).strip()
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _remap_nuclei_path(raw_path: str, root: Path) -> Path:
    p = raw_path.strip().replace("/", "\\")
    direct = Path(p)
    if direct.is_file():
        return direct
    m = re.search(r"nuclei-templates\\(.+)$", p, re.I)
    if m:
        remapped = root / Path(m.group(1))
        if remapped.is_file():
            return remapped
    return direct


def _allowed_read_roots() -> list[Path]:
    roots = [
        TGSEC_ROOT,
        POCS_ROOT,
        ARTEX_SKILLS_ROOT,
        NUCLEI_PRIMARY,
        NUCLEI_FALLBACK,
        QQ_SKILLS_ROOT,
        CORPUS_ROOT,
        BTFLY_SKILLS_ROOT,
        DSH_SKILLS_ROOT,
    ]
    return [r.resolve() for r in roots if r.exists()]


def _is_sensitive_path(p: Path) -> bool:
    low_name = p.name.lower()
    for tok in SENSITIVE_NAME_TOKENS:
        if low_name == tok or tok in low_name:
            return True
    parts_low = {part.lower() for part in p.parts}
    if parts_low & SENSITIVE_DIR_NAMES:
        return True
    return False


# --------------------------------------------------------------------------- #
# cve (read-only FTS5 over ARTEX redteam/cve.db)
# --------------------------------------------------------------------------- #

def _parse_year_filter(spec: str | None) -> tuple[str, int] | None:
    if not spec:
        return None
    m = re.fullmatch(r"\s*(>=|<=|>|<|=)?\s*(\d{4})\s*", spec)
    if not m:
        return None
    op = m.group(1) or "="
    return op, int(m.group(2))


def cmd_cve(args) -> int:
    t0 = time.perf_counter()
    if not CVE_DB.is_file():
        print(json.dumps({"ok": False, "error": f"cve.db missing: {CVE_DB}"}, ensure_ascii=False))
        return 1

    con = _ro_sqlite(CVE_DB)
    try:
        if args.show:
            cid = args.show.strip().upper()
            row = con.execute(
                "SELECT id, year, vendor, products, published, desc, refs FROM cve WHERE id = ?",
                (cid,),
            ).fetchone()
            if not row:
                row = con.execute(
                    "SELECT id, year, vendor, products, published, desc, refs FROM cve WHERE UPPER(id) = ?",
                    (cid,),
                ).fetchone()
            if not row:
                print(json.dumps({"ok": False, "error": f"CVE not found: {cid}", "query_ms": round((time.perf_counter() - t0) * 1000, 2)}, ensure_ascii=False))
                return 1
            refs = []
            try:
                refs = json.loads(row["refs"] or "[]")
            except Exception:
                refs = [row["refs"]] if row["refs"] else []
            print(json.dumps({
                "ok": True,
                "id": row["id"],
                "year": row["year"],
                "vendor": row["vendor"],
                "products": row["products"],
                "published": row["published"],
                "desc": row["desc"],
                "refs": refs[:20],
                "query_ms": round((time.perf_counter() - t0) * 1000, 2),
            }, ensure_ascii=False, indent=2))
            return 0

        query = (args.query or "").strip()
        if not query:
            print(json.dumps({"ok": False, "error": "provide query or --show <CVE-ID>"}, ensure_ascii=False))
            return 2

        limit = max(1, min(30, int(args.limit)))
        q_and, q_or = _fts_queries(query)
        yf = _parse_year_filter(args.year)
        vendor_f = (args.vendor or "").strip().lower()

        def _exec_fts(fq: str) -> list[sqlite3.Row]:
            where = ["cve_fts MATCH ?"]
            params: list = [fq]
            if yf:
                where.append(f"cve.year {yf[0]} ?")
                params.append(yf[1])
            if vendor_f:
                where.append("LOWER(cve.vendor) LIKE ?")
                params.append(f"%{vendor_f}%")
            sql = (
                "SELECT cve.id, cve.year, cve.vendor, cve.products, cve.published, cve.desc, "
                "bm25(cve_fts) AS score "
                "FROM cve_fts JOIN cve ON cve.rowid = cve_fts.rowid "
                f"WHERE {' AND '.join(where)} "
                "ORDER BY cve.year DESC, score ASC LIMIT ?"
            )
            params.append(limit)
            return con.execute(sql, params).fetchall()

        used_query = q_and
        rows = _exec_fts(q_and)
        if not rows and q_or:
            used_query = q_or
            rows = _exec_fts(q_or)

        hits = [
            {
                "id": r["id"],
                "year": r["year"],
                "vendor": r["vendor"],
                "products": _snip(r["products"], 120),
                "published": r["published"],
                "desc": _snip(r["desc"], 260),
            }
            for r in rows
        ]
        out: dict = {
            "ok": True,
            "query": query,
            "fts_query": used_query,
            "total_returned": len(hits),
            "query_ms": round((time.perf_counter() - t0) * 1000, 2),
            "hits": hits,
        }
        if not hits:
            out["retry_hints"] = _retry_hints(query)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    except sqlite3.Error as exc:
        print(json.dumps({"ok": False, "error": f"sqlite error: {exc}"}, ensure_ascii=False))
        return 1
    finally:
        con.close()


# --------------------------------------------------------------------------- #
# poc (read-only FTS5 over ARTEX redteam/knowledge.db)
# --------------------------------------------------------------------------- #

def _poc_polarity(tags: str | None, title: str | None) -> str:
    t_low = (tags or "").lower()
    ti = title or ""
    if "negative" in t_low or any(w in ti for w in ("全阴性", "误报", "假阳性", "不适用", "阴性")):
        return "negative"
    return "positive"


def _resolve_poc_path(rel_path: str | None) -> tuple[str, bool]:
    if not rel_path:
        return "", False
    norm = rel_path.strip().replace("\\", "/").lstrip("/")
    cand = (ARTEX_ROOT / "redteam" / Path(*norm.split("/"))).resolve()
    redteam_root = (ARTEX_ROOT / "redteam").resolve()
    if redteam_root not in cand.parents and cand != redteam_root:
        return "", False
    return str(cand), cand.is_file()


def cmd_poc(args) -> int:
    t0 = time.perf_counter()
    if not KNOWLEDGE_DB.is_file():
        print(json.dumps({"ok": False, "error": f"knowledge.db missing: {KNOWLEDGE_DB}"}, ensure_ascii=False))
        return 1

    con = _ro_sqlite(KNOWLEDGE_DB)
    try:
        if args.show:
            key = args.show.strip()
            if key.isdigit():
                row = con.execute("SELECT * FROM poc WHERE id = ?", (int(key),)).fetchone()
            else:
                row = con.execute("SELECT * FROM poc WHERE code = ?", (key,)).fetchone()
                if not row:
                    row = con.execute("SELECT * FROM poc WHERE cve = ?", (key.upper(),)).fetchone()
                if not row:
                    row = con.execute("SELECT * FROM poc WHERE UPPER(cve) = UPPER(?)", (key,)).fetchone()
            if not row:
                print(json.dumps({"ok": False, "error": f"PoC not found: {key}", "query_ms": round((time.perf_counter() - t0) * 1000, 2)}, ensure_ascii=False))
                return 1
            abs_p, exists = _resolve_poc_path(row["path"])
            content = row["content"] or ""
            truncated = False
            if not args.full and len(content) > 12000:
                content = content[:12000]
                truncated = True
            print(json.dumps({
                "ok": True,
                "id": row["id"],
                "code": row["code"],
                "title": row["title"],
                "kind": row["kind"],
                "category": row["category"],
                "cve": row["cve"],
                "component": row["component"],
                "versions": row["versions"],
                "severity": row["severity"],
                "language": row["language"],
                "verified": bool(row["verified"]),
                "verified_note": row["verified_note"],
                "polarity": _poc_polarity(row["tags"], row["title"]),
                "tags": row["tags"],
                "description": row["description"],
                "usage": row["usage"],
                "content": content,
                "content_truncated": truncated,
                "abs_path": abs_p,
                "file_exists": exists,
                "query_ms": round((time.perf_counter() - t0) * 1000, 2),
            }, ensure_ascii=False, indent=2))
            return 0

        query = (args.query or "").strip()
        if not query:
            print(json.dumps({"ok": False, "error": "provide query or --show <id_or_code>"}, ensure_ascii=False))
            return 2

        limit = max(1, min(30, int(args.limit)))
        q_and, q_or = _fts_queries(query)

        def _exec_poc(fq: str) -> list[sqlite3.Row]:
            where = ["poc_fts MATCH ?"]
            params: list = [fq]
            if args.category:
                where.append("LOWER(poc.category) = ?")
                params.append(args.category.strip().lower())
            if args.component:
                where.append("LOWER(poc.component) LIKE ?")
                params.append(f"%{args.component.strip().lower()}%")
            if args.verified_only:
                where.append("poc.verified = 1")
            fetch_lim = limit * 4 if args.polarity != "all" else limit
            sql = (
                "SELECT poc.id, poc.code, poc.title, poc.kind, poc.category, poc.cve, "
                "poc.component, poc.versions, poc.verified, poc.tags, poc.description, poc.path, "
                "bm25(poc_fts) AS score "
                "FROM poc_fts JOIN poc ON poc.id = poc_fts.poc_id "
                f"WHERE {' AND '.join(where)} "
                "ORDER BY poc.verified DESC, score ASC LIMIT ?"
            )
            params.append(fetch_lim)
            return con.execute(sql, params).fetchall()

        used_query = q_and
        rows = _exec_poc(q_and)
        if not rows and q_or:
            used_query = q_or
            rows = _exec_poc(q_or)

        hits = []
        for r in rows:
            pol = _poc_polarity(r["tags"], r["title"])
            if args.polarity != "all" and pol != args.polarity:
                continue
            abs_p, exists = _resolve_poc_path(r["path"])
            hits.append({
                "id": r["id"],
                "code": r["code"],
                "title": r["title"],
                "kind": r["kind"],
                "category": r["category"],
                "cve": r["cve"],
                "component": r["component"],
                "versions": r["versions"],
                "verified": bool(r["verified"]),
                "polarity": pol,
                "snippet": _snip(r["description"], 240),
                "abs_path": abs_p if exists else "",
            })
            if len(hits) >= limit:
                break

        out: dict = {
            "ok": True,
            "query": query,
            "fts_query": used_query,
            "total_returned": len(hits),
            "query_ms": round((time.perf_counter() - t0) * 1000, 2),
            "hits": hits,
        }
        if not hits:
            out["retry_hints"] = _retry_hints(query)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    except sqlite3.Error as exc:
        print(json.dumps({"ok": False, "error": f"sqlite error: {exc}"}, ensure_ascii=False))
        return 1
    finally:
        con.close()


# --------------------------------------------------------------------------- #
# nuclei (fast local template lookup across 14.5K templates)
# --------------------------------------------------------------------------- #

def _load_nuclei_metadata(root: Path) -> dict[str, dict]:
    meta: dict[str, dict] = {}
    cves_json = root / "cves.json"
    if cves_json.is_file():
        with open(cves_json, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                tid = str(obj.get("ID") or "").strip()
                if not tid:
                    continue
                info = obj.get("Info") or {}
                meta[tid.lower()] = {
                    "name": str(info.get("Name") or ""),
                    "severity": str(info.get("Severity") or "").lower(),
                    "description": _snip(info.get("Description"), 220),
                    "file_path": str(obj.get("file_path") or ""),
                }
    return meta


def _nuclei_suggested_cmd(abs_path: str) -> str:
    exe = ARTEX_TOOLS_ROOT / "nuclei.exe"
    return f'"{exe}" -u <TARGET> -t "{abs_path}" -duc -jsonl'


def _has_nuclei_fts() -> bool:
    if not INDEX_DB.is_file():
        return False
    try:
        con = _ro_sqlite(INDEX_DB)
        row = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nuclei_fts'").fetchone()
        cnt = con.execute("SELECT COUNT(*) FROM nuclei_idx").fetchone()[0] if row else 0
        con.close()
        return bool(row and cnt > 0)
    except Exception:
        return False


def cmd_nuclei(args) -> int:
    t0 = time.perf_counter()
    root = _nuclei_root()
    if not root.is_dir():
        print(json.dumps({"ok": False, "error": f"nuclei templates missing: {root}"}, ensure_ascii=False))
        return 1

    if args.show:
        raw_tid = args.show.strip()
        tid = raw_tid.lower()
        target_path: Path | None = None
        if _has_nuclei_fts():
            con = _ro_sqlite(INDEX_DB)
            row = con.execute("SELECT abs_path FROM nuclei_idx WHERE template_id = ?", (raw_tid,)).fetchone()
            if not row:
                row = con.execute("SELECT abs_path FROM nuclei_idx WHERE LOWER(template_id) = ?", (tid,)).fetchone()
            con.close()
            if row:
                target_path = Path(row["abs_path"])
        if target_path is None:
            idx_file = root / ".templates-index"
            if idx_file.is_file():
                with open(idx_file, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if "," not in line:
                            continue
                        k, vp = line.rstrip("\r\n").split(",", 1)
                        if k.strip().lower() == tid:
                            target_path = _remap_nuclei_path(vp, root)
                            break
        if target_path is None or not target_path.is_file():
            print(json.dumps({"ok": False, "error": f"template not found: {args.show}"}, ensure_ascii=False))
            return 1
        data = target_path.read_text(encoding="utf-8", errors="replace")
        truncated = len(data) > 12000
        print(json.dumps({
            "ok": True,
            "template_id": args.show.strip(),
            "abs_path": str(target_path),
            "suggested_cmd": _nuclei_suggested_cmd(str(target_path)),
            "truncated": truncated,
            "content": data[:12000],
            "query_ms": round((time.perf_counter() - t0) * 1000, 2),
        }, ensure_ascii=False, indent=2))
        return 0

    query = (args.query or "").strip()
    if not query:
        print(json.dumps({"ok": False, "error": "provide query or --show <template_id>"}, ensure_ascii=False))
        return 2

    limit = max(1, min(40, int(args.limit)))
    sev_filter = {s.strip().lower() for s in (args.severity or "").split(",") if s.strip()}

    if _has_nuclei_fts():
        con = _ro_sqlite(INDEX_DB)
        try:
            q_and, q_or = _fts_queries(query)

            def _run_nf(fq: str) -> list[sqlite3.Row]:
                where = ["nuclei_fts MATCH ?"]
                params: list = [fq]
                if sev_filter:
                    ph = ",".join("?" for _ in sev_filter)
                    where.append(f"LOWER(n.severity) IN ({ph})")
                    params.extend(sorted(sev_filter))
                sql = (
                    "SELECT n.template_id, n.name, n.severity, n.tags, n.rel_path, n.abs_path "
                    "FROM nuclei_fts JOIN nuclei_idx n ON n.id = nuclei_fts.rowid "
                    f"WHERE {' AND '.join(where)} "
                    "ORDER BY bm25(nuclei_fts) ASC LIMIT ?"
                )
                params.append(limit)
                return con.execute(sql, params).fetchall()

            rows = _run_nf(q_and)
            engine = "sqlite_fts5"
            if not rows and q_or:
                rows = _run_nf(q_or)
            hits = [
                {
                    "id": r["template_id"],
                    "name": r["name"],
                    "severity": r["severity"],
                    "rel_path": r["rel_path"],
                    "abs_path": r["abs_path"],
                    "suggested_cmd": _nuclei_suggested_cmd(r["abs_path"]),
                }
                for r in rows
            ]
            out: dict = {
                "ok": True,
                "engine": engine,
                "root": str(root),
                "query": query,
                "total_returned": len(hits),
                "query_ms": round((time.perf_counter() - t0) * 1000, 2),
                "hits": hits,
            }
            if not hits:
                out["retry_hints"] = _retry_hints(query)
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0
        finally:
            con.close()

    # Fallback: stream .templates-index + cves.json in memory
    meta = _load_nuclei_metadata(root)
    idx_file = root / ".templates-index"
    if not idx_file.is_file():
        print(json.dumps({"ok": False, "error": f".templates-index missing under {root}"}, ensure_ascii=False))
        return 1
    terms = [t.lower() for t in _tokenize_query(query)]
    hits = []
    with open(idx_file, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if "," not in line:
                continue
            tid, raw_p = line.rstrip("\r\n").split(",", 1)
            tid = tid.strip()
            m = meta.get(tid.lower(), {})
            sev = m.get("severity", "")
            if sev_filter and sev not in sev_filter:
                continue
            hay = f"{tid} {m.get('name', '')} {raw_p}".lower()
            if all(t in hay for t in terms):
                ap = _remap_nuclei_path(raw_p, root)
                rel = str(ap.relative_to(root)).replace("\\", "/") if root in ap.parents else raw_p
                hits.append({
                    "id": tid,
                    "name": m.get("name", ""),
                    "severity": sev,
                    "rel_path": rel,
                    "abs_path": str(ap),
                    "suggested_cmd": _nuclei_suggested_cmd(str(ap)),
                })
                if len(hits) >= limit:
                    break
    out = {
        "ok": True,
        "engine": "stream_index",
        "root": str(root),
        "query": query,
        "total_returned": len(hits),
        "query_ms": round((time.perf_counter() - t0) * 1000, 2),
        "hits": hits,
    }
    if not hits:
        out["retry_hints"] = _retry_hints(query)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# kb (unified FTS5 index + router + ripgrep + bounded safe reader)
# --------------------------------------------------------------------------- #

def _extract_frontmatter_and_preview(path: Path) -> tuple[str, str, str]:
    ext = path.suffix.lower()
    read_cap = 3072 if ext == ".md" else 1024
    try:
        with open(path, "rb") as f:
            raw = f.read(read_cap)
    except OSError:
        return path.stem, "", ""
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")

    title = ""
    tags: list[str] = []
    body = text

    if text.startswith("---\n"):
        end_fm = text.find("\n---\n", 4)
        if end_fm != -1:
            fm = text[4:end_fm]
            body = text[end_fm + 5 :]
            m_name = re.search(r"^(?:name|title|id):\s*(.+)$", fm, re.M | re.I)
            if m_name:
                title = m_name.group(1).strip().strip("\"'")
            m_desc = re.search(r"^description:\s*(.+)$", fm, re.M | re.I)
            if m_desc:
                desc_v = m_desc.group(1).strip().strip("\"'")
                if desc_v not in (">-", "|", ">", "|-"):
                    tags.append(desc_v[:160])
            m_tags = re.search(r"^tags:\s*(.+)$", fm, re.M | re.I)
            if m_tags:
                tags.append(m_tags.group(1).strip().strip("\"'[]"))

    if not title:
        if ext in (".yaml", ".yml"):
            m_id = re.search(r"^\s*(?:name|id):\s*(.+)$", text, re.M)
            if m_id:
                title = m_id.group(1).strip().strip("\"'")
        else:
            m_h1 = re.search(r"^#{1,3}\s+(.+)$", body, re.M)
            if m_h1:
                title = m_h1.group(1).strip()[:120]
    if not title:
        title = path.parent.name if path.name.upper() == "SKILL.MD" else path.stem

    headings = re.findall(r"^#{1,3}\s+(.+)$", body, re.M)
    if headings:
        tags.append(" | ".join(h.strip()[:60] for h in headings[:6]))

    preview = re.sub(r"\s+", " ", body).strip()[:2200]
    tag_str = " ; ".join(t for t in tags if t)[:400]
    return title[:160], tag_str, preview


def _iter_corpus_files() -> list[tuple[str, str, str, Path]]:
    """Yield (source, domain, rel_path, abs_path) tuples across all local corpora."""
    items: list[tuple[str, str, str, Path]] = []

    def _walk_md(root: Path, source: str, domain_fn, skip_fn=None) -> None:
        if not root.is_dir():
            return
        for dirpath, dirnames, filenames in os.walk(root):
            dp = Path(dirpath)
            if skip_fn:
                dirnames[:] = [d for d in dirnames if not skip_fn(dp / d, root)]
            for fn in filenames:
                fp = dp / fn
                ext = fp.suffix.lower()
                if ext == ".md" or (source == "tgsec" and "ai-infra-security" in fp.parts and ext in (".yaml", ".yml")):
                    if skip_fn and skip_fn(fp, root):
                        continue
                    rel = fp.relative_to(root).as_posix()
                    items.append((source, domain_fn(rel, fp), rel, fp))

    # 1. TGSEC KB
    _walk_md(
        TGSEC_ROOT,
        "tgsec",
        lambda rel, _fp: rel.split("/")[1] if rel.startswith("domains/") and len(rel.split("/")) > 2 else rel.split("/")[0],
    )

    # 2. ARTEX flat native skills (skip _domains to avoid 381 duplicates with tgsec)
    if ARTEX_SKILLS_ROOT.is_dir():
        for entry in sorted(ARTEX_SKILLS_ROOT.iterdir()):
            if not entry.is_dir() or entry.name == "_domains":
                continue
            src = "chains" if entry.name.startswith("chains-") else "artex_skills"
            for dirpath, _dn, filenames in os.walk(entry):
                dp = Path(dirpath)
                for fn in filenames:
                    fp = dp / fn
                    if fp.suffix.lower() in (".md", ".json"):
                        if fp.stat().st_size > 2 * 1024 * 1024:
                            continue
                        rel = fp.relative_to(ARTEX_SKILLS_ROOT).as_posix()
                        items.append((src, entry.name, rel, fp))

    # 3. QQ curated skills (exclude noise/stubs & nested duplicate)
    def _qq_skip(p: Path, root: Path) -> bool:
        try:
            rel_parts = p.relative_to(root).parts
        except ValueError:
            return False
        if not rel_parts:
            return False
        top = rel_parts[0].lower()
        if top in QQ_SKIP_EXACT or any(top.startswith(pre) for pre in QQ_SKIP_PREFIXES):
            return True
        if len(rel_parts) >= 2 and rel_parts[0] == "testing-mobile-api-authentication" and rel_parts[1] == "security-auditor-1.0.0":
            return True
        return False

    _walk_md(
        QQ_SKILLS_ROOT,
        "qq_skills",
        lambda rel, _fp: rel.split("/")[0],
        skip_fn=_qq_skip,
    )

    # 4. Newly unpacked offline packs
    _walk_md(
        OFFLINE_PACKS_ROOT,
        "offline_packs",
        lambda rel, _fp: rel.split("/")[0],
    )

    # 5. BTFly + DSH skills
    _walk_md(
        BTFLY_SKILLS_ROOT,
        "btfly_dsh",
        lambda rel, _fp: f"btfly/{rel.split('/')[0]}",
    )
    _walk_md(
        DSH_SKILLS_ROOT,
        "btfly_dsh",
        lambda rel, _fp: f"dsh/{rel.split('/')[0]}",
    )

    return items


def _ensure_index_schema(con: sqlite3.Connection, force: bool = False) -> None:
    if force:
        con.executescript(
            """
            DROP TABLE IF EXISTS docs_fts;
            DROP TABLE IF EXISTS docs;
            DROP TABLE IF EXISTS nuclei_fts;
            DROP TABLE IF EXISTS nuclei_idx;
            """
        )
    con.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS docs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            domain TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            abs_path TEXT UNIQUE NOT NULL,
            mtime_ns INTEGER NOT NULL,
            size INTEGER NOT NULL,
            title TEXT NOT NULL,
            tags TEXT NOT NULL,
            preview TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
            title, domain, tags, rel_path, preview,
            content='docs', content_rowid='id',
            tokenize='unicode61 remove_diacritics 2'
        );
        CREATE TABLE IF NOT EXISTS nuclei_idx (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            template_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            severity TEXT NOT NULL,
            tags TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            abs_path TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS nuclei_fts USING fts5(
            template_id, name, severity, tags, rel_path,
            content='nuclei_idx', content_rowid='id',
            tokenize='unicode61 remove_diacritics 2'
        );
        """
    )


def _kb_build(args) -> int:
    t0 = time.perf_counter()
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(INDEX_DB), timeout=30.0)
    try:
        _ensure_index_schema(con, force=bool(args.force))
        existing = {
            row[0]: (row[1], row[2], row[3])
            for row in con.execute("SELECT abs_path, id, mtime_ns, size FROM docs")
        }
        files = _iter_corpus_files()
        seen_paths: set[str] = set()
        added = updated = unchanged = 0
        to_insert: list[tuple] = []
        to_update: list[tuple] = []

        for source, domain, rel, fp in files:
            ap = str(fp)
            seen_paths.add(ap)
            try:
                st = fp.stat()
            except OSError:
                continue
            prev = existing.get(ap)
            if prev is not None and prev[1] == st.st_mtime_ns and prev[2] == st.st_size:
                unchanged += 1
                continue
            title, tags, preview = _extract_frontmatter_and_preview(fp)
            if prev is None:
                to_insert.append((source, domain, rel, ap, st.st_mtime_ns, st.st_size, title, tags, preview))
                added += 1
            else:
                to_update.append((source, domain, rel, st.st_mtime_ns, st.st_size, title, tags, preview, prev[0]))
                updated += 1

        stale_ids = [(v[0],) for k, v in existing.items() if k not in seen_paths]
        if to_insert:
            con.executemany(
                "INSERT OR IGNORE INTO docs(source, domain, rel_path, abs_path, mtime_ns, size, title, tags, preview) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                to_insert,
            )
        if to_update:
            con.executemany(
                "UPDATE docs SET source=?, domain=?, rel_path=?, mtime_ns=?, size=?, title=?, tags=?, preview=? WHERE id=?",
                to_update,
            )
        if stale_ids:
            con.executemany("DELETE FROM docs WHERE id=?", stale_ids)

        con.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')")

        # Rebuild nuclei_idx directly from .templates-index + cves.json (fast, <0.5s)
        nroot = _nuclei_root()
        nuclei_count = 0
        if nroot.is_dir():
            idx_file = nroot / ".templates-index"
            meta = _load_nuclei_metadata(nroot)
            n_rows: list[tuple] = []
            seen_tids: set[str] = set()
            if idx_file.is_file():
                with open(idx_file, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if "," not in line:
                            continue
                        tid, raw_p = line.rstrip("\r\n").split(",", 1)
                        tid = tid.strip()
                        if not tid or tid.lower() in seen_tids:
                            continue
                        seen_tids.add(tid.lower())
                        ap = _remap_nuclei_path(raw_p, nroot)
                        rel = str(ap.relative_to(nroot)).replace("\\", "/") if nroot in ap.parents else raw_p.replace("\\", "/")
                        m = meta.get(tid.lower(), {})
                        # Extract directory-derived tags (e.g., http/cves/2025 -> http cves 2025)
                        dir_tags = " ".join(Path(rel).parts[:-1])
                        name = m.get("name") or tid.replace("-", " ")
                        sev = m.get("severity") or ""
                        n_rows.append((tid, name, sev, dir_tags, rel, str(ap)))
            con.execute("DELETE FROM nuclei_idx")
            if n_rows:
                con.executemany(
                    "INSERT OR IGNORE INTO nuclei_idx(template_id, name, severity, tags, rel_path, abs_path) VALUES (?, ?, ?, ?, ?, ?)",
                    n_rows,
                )
            con.execute("INSERT INTO nuclei_fts(nuclei_fts) VALUES('rebuild')")
            nuclei_count = len(n_rows)

        con.commit()
        by_source = {
            row[0]: row[1]
            for row in con.execute("SELECT source, COUNT(*) FROM docs GROUP BY source ORDER BY COUNT(*) DESC")
        }
        docs_total = sum(by_source.values())
        print(json.dumps({
            "ok": True,
            "db": str(INDEX_DB),
            "db_bytes": INDEX_DB.stat().st_size,
            "docs_total": docs_total,
            "nuclei_total": nuclei_count,
            "added": added,
            "updated": updated,
            "unchanged": unchanged,
            "removed": len(stale_ids),
            "by_source": by_source,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        }, ensure_ascii=False, indent=2))
        return 0
    finally:
        con.close()


def _kb_stats(_args) -> int:
    stats: dict = {
        "ok": True,
        "index_db": str(INDEX_DB),
        "index_exists": INDEX_DB.is_file(),
        "index_bytes": INDEX_DB.stat().st_size if INDEX_DB.is_file() else 0,
        "by_source": {},
        "docs_total": 0,
        "nuclei_total": 0,
        "cve_db": {"path": str(CVE_DB), "exists": CVE_DB.is_file(), "rows": 0},
        "knowledge_db": {"path": str(KNOWLEDGE_DB), "exists": KNOWLEDGE_DB.is_file(), "rows": 0},
        "rg_exe": _rg_exe() or "",
    }
    if INDEX_DB.is_file():
        con = _ro_sqlite(INDEX_DB)
        try:
            stats["by_source"] = {
                r[0]: r[1] for r in con.execute("SELECT source, COUNT(*) FROM docs GROUP BY source ORDER BY COUNT(*) DESC")
            }
            stats["docs_total"] = sum(stats["by_source"].values())
            stats["nuclei_total"] = con.execute("SELECT COUNT(*) FROM nuclei_idx").fetchone()[0]
        except Exception as exc:
            stats["index_error"] = str(exc)
        finally:
            con.close()
    if CVE_DB.is_file():
        try:
            con = _ro_sqlite(CVE_DB)
            stats["cve_db"]["rows"] = con.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
            con.close()
        except Exception:
            pass
    if KNOWLEDGE_DB.is_file():
        try:
            con = _ro_sqlite(KNOWLEDGE_DB)
            stats["knowledge_db"]["rows"] = con.execute("SELECT COUNT(*) FROM poc").fetchone()[0]
            con.close()
        except Exception:
            pass
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return 0


def _expand_terms(raw: str) -> list[str]:
    low = raw.lower()
    expanded: set[str] = {low}
    for tok in _tokenize_query(low):
        expanded.add(tok)
    for k, vs in ALIASES.items():
        if k.lower() in low or any(v.lower() in low for v in vs[:2]):
            expanded.add(k.lower())
            for v in vs:
                expanded.add(v.lower())
    return [e for e in expanded if len(e) >= 2]


def _kb_route(args) -> int:
    t0 = time.perf_counter()
    query = (args.query or "").strip()
    if not query:
        print(json.dumps({"ok": False, "error": "provide route query"}, ensure_ascii=False))
        return 2
    terms = _expand_terms(query)
    scored: list[tuple[int, dict]] = []

    for br in BUILTIN_CTF_ROUTES:
        kws = [k.lower() for k in br["keywords"]]
        score = sum(3 if kw in query.lower() else 1 for kw in kws if any(kw in t or t in kw for t in terms))
        if score > 0:
            refs = [{"abs_path": rp, "exists": Path(rp).exists()} for rp in br["refs"]]
            scored.append((score + 2, {
                "origin": "vanguard_ctf",
                "domain": br["domain"],
                "actions": br["actions"],
                "refs": refs,
            }))

    if TGSEC_ROUTING_JSON.is_file():
        try:
            rj = json.loads(TGSEC_ROUTING_JSON.read_text(encoding="utf-8"))
            for route in rj.get("routes", []):
                kws = [str(k).lower() for k in route.get("keywords", [])]
                score = sum(2 if kw in query.lower() else 1 for kw in kws if any(kw in t or t in kw for t in terms))
                if score > 0:
                    paths = []
                    for rel in route.get("paths", []):
                        norm = str(rel).strip().replace("\\", "/").lstrip("/")
                        ap = TGSEC_ROOT / Path(*norm.split("/"))
                        paths.append({"rel_path": norm, "abs_path": str(ap), "exists": ap.exists()})
                    scored.append((score, {
                        "origin": "tgsec_routing",
                        "keywords": route.get("keywords", []),
                        "refs": paths,
                        "actions": [f'ctfkit.py kb read "{paths[0]["abs_path"]}" --lines 1-100'] if paths else [],
                    }))
        except Exception:
            pass

    scored.sort(key=lambda x: x[0], reverse=True)
    top = [item for _, item in scored[:6]]
    print(json.dumps({
        "ok": True,
        "query": query,
        "expanded_terms": sorted(terms)[:16],
        "routes": top,
        "query_ms": round((time.perf_counter() - t0) * 1000, 2),
    }, ensure_ascii=False, indent=2))
    return 0


def _kb_search(args) -> int:
    t0 = time.perf_counter()
    if not INDEX_DB.is_file():
        print(json.dumps({
            "ok": False,
            "error": f"index missing: {INDEX_DB}. Run `ctfkit.py kb build` first.",
        }, ensure_ascii=False))
        return 1

    query = (args.query or "").strip()
    if not query:
        print(json.dumps({"ok": False, "error": "provide search query"}, ensure_ascii=False))
        return 2

    limit = max(1, min(30, int(args.limit)))
    src = (args.source or "all").strip().lower()
    domain_f = (args.domain or "").strip().lower()
    q_and, q_or = _fts_queries(query)

    con = _ro_sqlite(INDEX_DB)
    try:
        hits: list[dict] = []
        used_query = q_and

        alias_used = False
        if src == "nuclei":
            def _run_nuc(fq: str) -> list[sqlite3.Row]:
                return con.execute(
                    "SELECT n.template_id, n.name, n.severity, n.rel_path, n.abs_path, bm25(nuclei_fts) AS score "
                    "FROM nuclei_fts JOIN nuclei_idx n ON n.id = nuclei_fts.rowid "
                    "WHERE nuclei_fts MATCH ? ORDER BY score ASC LIMIT ?",
                    (fq, limit),
                ).fetchall()

            rows = _run_nuc(q_and)
            if not rows and q_or:
                used_query = q_or
                rows = _run_nuc(q_or)
            if not rows:
                alias_terms = _retry_hints(query)
                if alias_terms:
                    alias_parts = [f'"{t.replace(chr(34), "")}"' for t in alias_terms[:6] if t.strip()]
                    if alias_parts:
                        q_alias = " OR ".join(alias_parts)
                        rows = _run_nuc(q_alias)
                        if rows:
                            used_query = q_alias
                            alias_used = True
            hits = [
                {
                    "source": "nuclei",
                    "domain": r["severity"] or "template",
                    "title": f"{r['template_id']}: {r['name']}",
                    "abs_path": r["abs_path"],
                    "snippet": _snip(r["rel_path"], 220),
                    "score": round(float(r["score"]), 3),
                }
                for r in rows
            ]
        else:
            def _run_docs(fq: str) -> list[sqlite3.Row]:
                where = ["docs_fts MATCH ?"]
                params: list = [fq]
                if src != "all":
                    where.append("d.source = ?")
                    params.append(src)
                if domain_f:
                    where.append("LOWER(d.domain) LIKE ?")
                    params.append(f"%{domain_f}%")
                sql = (
                    "SELECT d.source, d.domain, d.title, d.rel_path, d.abs_path, d.preview, bm25(docs_fts) AS score "
                    "FROM docs_fts JOIN docs d ON d.id = docs_fts.rowid "
                    f"WHERE {' AND '.join(where)} "
                    "ORDER BY score ASC LIMIT ?"
                )
                params.append(limit)
                return con.execute(sql, params).fetchall()

            merged: dict[str, dict] = {}

            def _upsert_hit(item: dict) -> bool:
                ap = item["abs_path"]
                old = merged.get(ap)
                if old is None:
                    merged[ap] = item
                    return True
                if item["score"] < old["score"]:
                    merged[ap] = item
                return False

            rows = _run_docs(q_and)
            if not rows and q_or:
                used_query = q_or
                rows = _run_docs(q_or)
            for r in rows:
                _upsert_hit({
                    "source": r["source"],
                    "domain": r["domain"],
                    "title": r["title"],
                    "abs_path": r["abs_path"],
                    "snippet": _snip(r["preview"], 220),
                    "score": round(float(r["score"]), 3),
                })

            has_cjk = bool(re.search(r"[\u4e00-\u9fff]", query))
            if has_cjk:
                like_pat = f"%{query}%"
                q_low = query.lower()
                like_where = ["(d.title LIKE ? OR d.tags LIKE ? OR d.preview LIKE ?)"] if src != "all" else ["(d.title LIKE ? OR d.tags LIKE ?)"]
                like_params: list = [like_pat, like_pat, like_pat] if src != "all" else [like_pat, like_pat]
                if src != "all":
                    like_where.append("d.source = ?")
                    like_params.append(src)
                if domain_f:
                    like_where.append("LOWER(d.domain) LIKE ?")
                    like_params.append(f"%{domain_f}%")
                like_sql = (
                    "SELECT d.source, d.domain, d.title, d.tags, d.rel_path, d.abs_path, d.preview "
                    f"FROM docs d WHERE {' AND '.join(like_where)} LIMIT ?"
                )
                like_params.append(max(limit * 3, 20))
                for r in con.execute(like_sql, like_params).fetchall():
                    t_low = (r["title"] or "").lower()
                    tg_low = (r["tags"] or "").lower()
                    if q_low in t_low:
                        sc = -25.0
                    elif q_low in tg_low:
                        sc = -14.0
                    else:
                        sc = -8.0
                    _upsert_hit({
                        "source": r["source"],
                        "domain": r["domain"],
                        "title": r["title"],
                        "abs_path": r["abs_path"],
                        "snippet": _snip(r["preview"], 220),
                        "score": sc,
                    })

            if not rows or len(merged) < limit:
                alias_terms = _retry_hints(query)
                if alias_terms:
                    alias_parts = [f'"{t.replace(chr(34), "")}"' for t in alias_terms[:6] if t.strip()]
                    if alias_parts:
                        q_alias = " OR ".join(alias_parts)
                        a_rows = _run_docs(q_alias)
                        added_alias = False
                        for r in a_rows:
                            if _upsert_hit({
                                "source": r["source"],
                                "domain": r["domain"],
                                "title": r["title"],
                                "abs_path": r["abs_path"],
                                "snippet": _snip(r["preview"], 220),
                                "score": round(float(r["score"]) + 5.0, 3),
                            }):
                                added_alias = True
                        if added_alias:
                            alias_used = True
                            if not rows:
                                used_query = q_alias

            hits = sorted(merged.values(), key=lambda x: x["score"])[:limit]

            if src == "all" and len(hits) < limit:
                rem = min(3, limit - len(hits))
                nrows = con.execute(
                    "SELECT n.template_id, n.name, n.severity, n.rel_path, n.abs_path, bm25(nuclei_fts) AS score "
                    "FROM nuclei_fts JOIN nuclei_idx n ON n.id = nuclei_fts.rowid "
                    "WHERE nuclei_fts MATCH ? ORDER BY score ASC LIMIT ?",
                    (used_query, rem),
                ).fetchall()
                for r in nrows:
                    hits.append({
                        "source": "nuclei",
                        "domain": r["severity"] or "template",
                        "title": f"{r['template_id']}: {r['name']}",
                        "abs_path": r["abs_path"],
                        "snippet": _snip(r["rel_path"], 220),
                        "score": round(float(r["score"]), 3),
                    })

        out: dict = {
            "ok": True,
            "query": query,
            "fts_query": used_query,
            "source": src,
            "total_returned": len(hits),
            "query_ms": round((time.perf_counter() - t0) * 1000, 2),
            "hits": hits,
        }
        if alias_used:
            out["alias_expanded"] = True
        if not hits:
            out["retry_hints"] = _retry_hints(query)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    except sqlite3.Error as exc:
        print(json.dumps({"ok": False, "error": f"sqlite error: {exc}"}, ensure_ascii=False))
        return 1
    finally:
        con.close()


def _corpus_roots_for_rg(corpus: str) -> list[Path]:
    c = corpus.strip().lower()
    mapping = {
        "tgsec": [TGSEC_ROOT],
        "artex_skills": [ARTEX_SKILLS_ROOT],
        "chains": sorted(ARTEX_SKILLS_ROOT.glob("chains-*")) if ARTEX_SKILLS_ROOT.is_dir() else [],
        "qq_skills": [QQ_SKILLS_ROOT],
        "offline_packs": [OFFLINE_PACKS_ROOT],
        "nuclei": [_nuclei_root()],
        "btfly_dsh": [BTFLY_SKILLS_ROOT, DSH_SKILLS_ROOT],
    }
    if c == "all":
        roots = [TGSEC_ROOT, OFFLINE_PACKS_ROOT, _nuclei_root(), BTFLY_SKILLS_ROOT, DSH_SKILLS_ROOT]
        return [p for p in roots if p.exists()]
    return [p for p in mapping.get(c, []) if p.exists()]


def _kb_rg(args) -> int:
    t0 = time.perf_counter()
    pattern = args.pattern
    if not pattern:
        print(json.dumps({"ok": False, "error": "provide regex/fixed pattern"}, ensure_ascii=False))
        return 2
    roots = _corpus_roots_for_rg(args.corpus)
    if not roots:
        print(json.dumps({"ok": False, "error": f"no roots found for corpus={args.corpus}"}, ensure_ascii=False))
        return 1
    limit = max(1, min(50, int(args.limit)))
    rg = _rg_exe()
    hits: list[dict] = []
    truncated = False

    if rg:
        cmd = [
            rg, "--no-heading", "--line-number", "--color", "never",
            "--smart-case", "--max-count", "3", "--max-columns", "220", "--max-columns-preview",
        ]
        if args.fixed:
            cmd.append("--fixed-strings")
        if args.glob:
            cmd.extend(["--glob", args.glob])
        if args.corpus == "artex_skills":
            cmd.extend(["--glob", "!_domains/**"])
        cmd.extend(["--", pattern, *[str(r) for r in roots]])
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        for line in proc.stdout.splitlines():
            # Windows path starts with drive letter C:\...
            m = re.match(r"^([A-Za-z]:\\[^:]+|[^:]+):(\d+):(.*)$", line)
            if not m:
                continue
            hits.append({"abs_path": m.group(1), "line": int(m.group(2)), "text": m.group(3)[:240]})
            if len(hits) >= limit:
                truncated = True
                break
        engine = "ripgrep"
    else:
        rx = re.compile(re.escape(pattern) if args.fixed else pattern, re.I)
        glob_pat = args.glob or "*.md"
        for root in roots:
            for dirpath, _dn, filenames in os.walk(root):
                for fn in filenames:
                    if not fnmatch.fnmatch(fn, glob_pat):
                        continue
                    fp = Path(dirpath) / fn
                    try:
                        with open(fp, "r", encoding="utf-8", errors="replace") as f:
                            per_file = 0
                            for ln_no, ln in enumerate(f, 1):
                                if rx.search(ln):
                                    hits.append({"abs_path": str(fp), "line": ln_no, "text": ln.strip()[:240]})
                                    per_file += 1
                                    if len(hits) >= limit:
                                        truncated = True
                                        break
                                    if per_file >= 3:
                                        break
                    except OSError:
                        continue
                    if truncated:
                        break
                if truncated:
                    break
            if truncated:
                break
        engine = "python_fallback"

    print(json.dumps({
        "ok": True,
        "engine": engine,
        "rg_path": rg or "",
        "corpus": args.corpus,
        "pattern": pattern,
        "total_returned": len(hits),
        "truncated": truncated,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        "hits": hits,
    }, ensure_ascii=False, indent=2))
    return 0


def _kb_read(args) -> int:
    raw = args.path.strip()
    p = Path(raw)
    if not p.is_absolute():
        p = (TGSEC_ROOT / raw).resolve()
    else:
        p = p.resolve()

    if _is_sensitive_path(p):
        print(json.dumps({"ok": False, "error": "DENIED_SENSITIVE_PATH", "path": str(p)}, ensure_ascii=False))
        return 1

    allowed = _allowed_read_roots()
    if not any(r in p.parents or p == r for r in allowed):
        print(json.dumps({"ok": False, "error": "DENIED_OUTSIDE_CORPUS_ROOTS", "path": str(p)}, ensure_ascii=False))
        return 1

    if not p.is_file():
        print(json.dumps({"ok": False, "error": "FILE_NOT_FOUND", "path": str(p)}, ensure_ascii=False))
        return 1

    start_ln, end_ln = 1, 120
    if args.lines:
        m = re.fullmatch(r"\s*(\d+)\s*-\s*(\d+)\s*", args.lines)
        if m:
            start_ln = max(1, int(m.group(1)))
            end_ln = max(start_ln, int(m.group(2)))
    if end_ln - start_ln + 1 > 200:
        end_ln = start_ln + 199

    selected: list[str] = []
    total_lines = 0
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        for idx, line in enumerate(f, 1):
            total_lines = idx
            if start_ln <= idx <= end_ln:
                selected.append(line.rstrip("\r\n"))

    body = "\n".join(selected)
    byte_truncated = False
    enc = body.encode("utf-8")
    if len(enc) > 16384:
        body = enc[:16384].decode("utf-8", errors="ignore")
        byte_truncated = True

    print(json.dumps({
        "ok": True,
        "abs_path": str(p),
        "lines": f"{start_ln}-{min(end_ln, total_lines)}",
        "total_lines": total_lines,
        "truncated": byte_truncated or end_ln < total_lines,
        "content": body,
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_kb(args) -> int:
    sub = args.kb_cmd
    if sub == "build":
        return _kb_build(args)
    if sub == "stats":
        return _kb_stats(args)
    if sub == "route":
        return _kb_route(args)
    if sub == "search":
        return _kb_search(args)
    if sub == "rg":
        return _kb_rg(args)
    if sub == "read":
        return _kb_read(args)
    return 2


# --------------------------------------------------------------------------- #
# arsenal (local ARTEX Windows PE tools, wordlists, DBs, standalone scripts)
# --------------------------------------------------------------------------- #

def _arsenal_entries() -> list[dict]:
    entries: list[dict] = []

    def add(name: str, category: str, path: Path, extensionless_pe: bool = False, note: str = "") -> None:
        exists = path.exists()
        size = path.stat().st_size if path.is_file() else 0
        item: dict = {
            "name": name,
            "category": category,
            "abs_path": str(path),
            "exists": exists,
            "size_bytes": size,
        }
        if extensionless_pe:
            item["extensionless_pe"] = True
            item["exec_note"] = note or "Invoke via subprocess.Popen([abs_path, ...]) or PowerShell &, not bare cmd.exe."
        elif note:
            item["exec_note"] = note
        entries.append(item)

    # 20 ARTEX native Windows PE executables
    pe_specs = [
        ("nuclei", "web", "nuclei.exe", False, "Use -t <local_templates_dir> -duc"),
        ("ffuf", "web", "ffuf.exe", False, ""),
        ("httpx", "recon", "httpx", True, ""),
        ("katana", "recon", "katana", True, ""),
        ("subfinder", "recon", "subfinder.exe", False, ""),
        ("naabu", "recon", "naabu.exe", False, ""),
        ("dnsx", "recon", "dnsx.exe", False, ""),
        ("gospider", "recon", "gospider.exe", False, ""),
        ("fscan", "recon", "fscan.exe", False, "Intranet/service scanner"),
        ("gogo", "recon", "gogo.exe", False, "ChainReactors gogo fingerprinter"),
        ("chisel", "tunnel", "chisel.exe", False, ""),
        ("frpc", "tunnel", "frpc.exe", False, ""),
        ("frps", "tunnel", "frps.exe", False, ""),
        ("ligolo-agent", "tunnel", "ligolo-agent.exe", False, ""),
        ("ligolo-proxy", "tunnel", "ligolo-proxy", True, ""),
        ("suo5", "tunnel", "suo5", True, "HTTP-to-SOCKS5 tunnel; payloads in suo5-payloads/"),
        ("laZagne", "ad", "laZagne.exe", False, ""),
        ("mimikatz", "ad", "mimikatz.exe", False, ""),
        ("7zr", "reverse", "7zr.exe", False, ""),
        ("mihomo", "tunnel", r"mihomo\mihomo-windows-amd64.exe", False, "Proxy pool engine"),
    ]
    for name, cat, rel, extless, note in pe_specs:
        add(name, cat, ARTEX_TOOLS_ROOT / rel, extless, note)

    # ARTEX Python 3.13 + suites
    py313 = ARTEX_TOOLS_ROOT / "python313" / "python.exe"
    add("artex-python313", "scripts", py313, False, "Portable Python 3.13 (impacket/UnityPy/ddddocr/nxc/sqlmap)")
    add("sqlmap.cmd", "web", ARTEX_TOOLS_ROOT / "sqlmap.cmd", False, "sqlmap 1.10.10 wrapper")
    add("nxc.cmd", "ad", ARTEX_TOOLS_ROOT / "nxc.cmd", False, "NetExec 1.5.1 wrapper")
    add("pypykatz.cmd", "ad", ARTEX_TOOLS_ROOT / "pypykatz.cmd", False, "pypykatz 0.6.13 wrapper")
    add("ddddocr.exe", "reverse", ARTEX_TOOLS_ROOT / "python313" / "Scripts" / "ddddocr.exe", False, "Offline CAPTCHA OCR")
    add("UnityPy.exe", "reverse", ARTEX_TOOLS_ROOT / "python313" / "Scripts" / "UnityPy.exe", False, "Unity asset extractor")
    add("impacket-scripts", "ad", ARTEX_TOOLS_ROOT / "python313" / "Scripts", False, f"Invoke via {py313} <script.py>")
    add("dirsearch", "web", ARTEX_TOOLS_ROOT / "dirsearch" / "dirsearch.py", False, "")
    add("oneforall", "recon", ARTEX_TOOLS_ROOT / "oneforall" / "oneforall.py", False, "")
    add("penelope", "tunnel", ARTEX_TOOLS_ROOT / "penelope.py", False, "Reverse shell handler")
    add("linpeas.sh", "ad", ARTEX_TOOLS_ROOT / "peass" / "linpeas.sh", False, "")
    add("winPEASx64.exe", "ad", ARTEX_TOOLS_ROOT / "peass" / "winPEASx64.exe", False, "")
    add("suo5-payloads", "tunnel", ARTEX_TOOLS_ROOT / "suo5-payloads", False, "suo5.{php,jsp,aspx}")

    # DSH unpacked ripgrep
    rg = _rg_exe()
    add("ripgrep (DSH unpacked)", "scripts", Path(rg) if rg else DEFAULT_RG_EXE, False, "Fast regex search across corpora")

    # 7 Local wordlists
    wl_specs = [
        ("dir-common-10769.txt", ARTEX_TOOLS_ROOT / "wordlists" / "dir-common-10769.txt"),
        ("subdomain-20024.txt", ARTEX_TOOLS_ROOT / "wordlists" / "subdomain-20024.txt"),
        ("top_100.txt", ARTEX_TOOLS_ROOT / "wordlists" / "top_100.txt"),
        ("dicc.txt", ARTEX_TOOLS_ROOT / "dirsearch" / "db" / "dicc.txt"),
        ("common.txt", ARTEX_TOOLS_ROOT / "dirsearch" / "db" / "categories" / "common.txt"),
        ("subnames.txt", ARTEX_TOOLS_ROOT / "oneforall" / "data" / "subnames.txt"),
        ("subnames_medium.txt", ARTEX_TOOLS_ROOT / "oneforall" / "data" / "subnames_medium.txt"),
    ]
    for name, path in wl_specs:
        add(name, "wordlists", path)

    # Extracted standalone scripts in <DSH_HOME>/offline-corpus\tools
    script_specs = [
        ("java-vuln-scanner", "web", OFFLINE_TOOLS_ROOT / "java-vuln-scanner" / "scripts" / "scan_dependencies.py", "Offline pom.xml/gradle/JAR CVE scanner"),
        ("security_scan.py", "web", OFFLINE_TOOLS_ROOT / "security_scan.py", "Generic web/code scanner"),
        ("smuggling_probe.py", "web", OFFLINE_TOOLS_ROOT / "smuggling_probe.py", "Raw socket/TLS CL.TE/TE.CL timing probe"),
        ("sqlite_forensics.py", "forensics", OFFLINE_TOOLS_ROOT / "sqlite_forensics.py", "SQLite freelist/deleted record parser"),
        ("mft_forensics.py", "forensics", OFFLINE_TOOLS_ROOT / "mft_forensics.py", "NTFS $MFT deleted file parser"),
        ("lnk_forensics.py", "forensics", OFFLINE_TOOLS_ROOT / "lnk_forensics.py", "Windows LNK/JumpList parser"),
        ("prefetch_forensics.py", "forensics", OFFLINE_TOOLS_ROOT / "prefetch_forensics.py", "Windows Prefetch parser"),
        ("elf_analyzer.py", "reverse", OFFLINE_TOOLS_ROOT / "elf_analyzer.py", "ELF pyelftools + entropy analyzer"),
        ("container_escape_check.py", "ad", OFFLINE_TOOLS_ROOT / "container_escape_check.py", "Container escape auditor"),
        ("webshell_obfuscation.py", "web", OFFLINE_TOOLS_ROOT / "webshell_obfuscation.py", "Webshell transform/test helper"),
        ("bash_obfuscation.py", "web", OFFLINE_TOOLS_ROOT / "bash_obfuscation.py", "Bash transform/filter-bypass helper"),
    ]
    for name, cat, path, note in script_specs:
        add(name, cat, path, False, note)

    # Optional VANGUARD_MISC_ROOT native tools & wordlists
    yl_ctf = (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"渊龙Sec安全团队CTF&AWD工具包V4.0\渊龙Sec安全团队CTF&AWD工具包V4.0\渊龙Sec安全团队CTF&AWD工具包V4.0\2#CTF工具大全")
    misc_specs = [
        ("dnSpy.Console.exe", "reverse", yl_ctf / r"5.PWN二进制漏洞\dnSpy-net-win64\dnSpy.Console.exe", "Headless .NET CLI decompiler"),
        ("pcapfix.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"CTF-NetA-V2.9.3\plugins\pcapfix\pcapfix.exe"), "Corrupted PCAP/PCAPNG repair"),
        ("etl2pcapng.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"CTF-NetA-V2.9.3\plugins\etl2pcapng\etl2pcapng.exe"), "Windows ETL to PCAPNG converter"),
        ("USBFlow_Soer.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"CTF-NetA-V2.9.3\plugins\USBFlow_Soer\USBFlow_Soer.exe"), "USB HID traffic analyzer"),
        ("cshttpdecrypt.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"CTF-NetA-V2.9.3\plugins\cs\cshttpdecrypt.exe"), "Cobalt Strike HTTP C2 decryptor"),
        ("SerializationDumper (s.jar)", "web", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"CTF-NetA-V2.9.3\plugins\SerializationDumper\s.jar"), "Java serialization stream dumper"),
        ("cfr-0.152.jar", "reverse", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"CTF-NetA-V2.9.3\plugins\cfr\cfr-0.152.jar"), "Java CLI decompiler"),
        ("aircrack-ng.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"CTF-NetA-V2.9.3\plugins\aircrack-ng\aircrack-ng.exe"), "Wi-Fi WPA/WEP cracker"),
        ("airdecap-ng.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"CTF-NetA-V2.9.3\plugins\aircrack-ng\airdecap-ng.exe"), "Wi-Fi PCAP decryptor"),
        ("sox.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"SOX\sox-14-4-2\sox.exe"), "Windows native SoX audio analyzer"),
        ("DeepSound.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"音频工具\DeepSound.exe"), "Audio steganography tool"),
        ("flac.exe", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"音频工具\flac.exe"), "FLAC encoder/decoder"),
        ("snow.exe", "forensics", Path(r"<DSH_HOME>/offline-corpus\bin\snow.exe"), "Compiled SNOW trailing-whitespace stego CLI"),
        ("crc32.py", "forensics", (Path(os.environ.get("VANGUARD_MISC_ROOT") or "__unconfigured__") / r"crc32-main\crc32-main\crc32.py"), "CRC32 collision/reversal helper"),
        ("pdf-parser.py", "forensics", yl_ctf / r"2.Misc杂项\文件隐写\PDF隐写\pdf-parser_V0_6_5.py", "PDF raw object parser"),
        ("ZipCenOp.jar", "forensics", yl_ctf / r"2.Misc杂项\文件隐写\压缩包相关\ZipCenOp.jar", "ZIP pseudo-encryption toggle"),
        ("400W常用密码(整理).txt", "wordlists", yl_ctf / r"2.Misc杂项\暴力破解\字典大全\400W常用密码(整理).txt", "4M Chinese password wordlist"),
        ("6000常用密码字典.txt", "wordlists", yl_ctf / r"2.Misc杂项\暴力破解\字典大全\6000常用密码字典.txt", "6K common password wordlist"),
        ("敏感文件字典.txt", "wordlists", yl_ctf / r"2.Misc杂项\暴力破解\字典大全\敏感文件字典.txt", "Sensitive web path wordlist"),
    ]
    for name, cat, path, note in misc_specs:
        add(name, cat, path, False, note)

    # Offline DBs & corpora
    add("cve.db", "dbs", CVE_DB, False, "213K CVEs FTS5 (read-only)")
    add("knowledge.db", "dbs", KNOWLEDGE_DB, False, "9.5K PoCs & negative intel FTS5 (read-only)")
    add("vanguard-corpus.sqlite", "dbs", INDEX_DB, False, "Unified FTS5 metadata index")
    add("nuclei-templates", "dbs", _nuclei_root(), False, "14.5K local YAML templates")
    add("kb-tgsec", "dbs", TGSEC_ROOT, False, "27.5K TGSEC KB + AI-Infra-Guard rules")
    add("offline-packs", "dbs", OFFLINE_PACKS_ROOT, False, "5 curated JS/AI/GHSA/Web3 packs")

    return entries


def cmd_arsenal(args) -> int:
    cat = (args.category or "all").strip().lower()
    all_entries = _arsenal_entries()
    filtered = all_entries if cat == "all" else [e for e in all_entries if e["category"] == cat]
    available = sum(1 for e in filtered if e["exists"])
    print(json.dumps({
        "ok": True,
        "category": cat,
        "available": available,
        "total": len(filtered),
        "items": filtered,
    }, ensure_ascii=False, indent=2))
    return 0


def doctor_summary() -> dict:
    entries = _arsenal_entries()
    by_name = {e["name"]: e["exists"] for e in entries}
    artex_tools = [e for e in entries if e["category"] in ("web", "recon", "tunnel", "ad", "reverse") and str(ARTEX_TOOLS_ROOT) in e["abs_path"]]
    scripts = [e for e in entries if str(OFFLINE_TOOLS_ROOT) in e["abs_path"]]
    packs = [p.name for p in sorted(OFFLINE_PACKS_ROOT.iterdir()) if p.is_dir()] if OFFLINE_PACKS_ROOT.is_dir() else []
    return {
        "cve_db": by_name.get("cve.db", False),
        "knowledge_db": by_name.get("knowledge.db", False),
        "nuclei_templates": by_name.get("nuclei-templates", False),
        "nuclei_root": str(_nuclei_root()),
        "corpus_index": INDEX_DB.is_file(),
        "corpus_index_bytes": INDEX_DB.stat().st_size if INDEX_DB.is_file() else 0,
        "rg_exe": _rg_exe() or "",
        "artex_tools_available": f"{sum(1 for e in artex_tools if e['exists'])}/{len(artex_tools)}",
        "standalone_scripts_available": f"{sum(1 for e in scripts if e['exists'])}/{len(scripts)}",
        "offline_packs_available": packs,
    }


# --------------------------------------------------------------------------- #
# wafcheck (clean original 13-vendor WAF fingerprinter & 1-variable matrix)
# --------------------------------------------------------------------------- #

WAF_SIGNATURES: list[tuple[str, list[tuple[str, str]], list[str]]] = [
    ("cloudflare", [("server", "cloudflare"), ("cf-ray", ""), ("cf-mitigated", "")], ["cf-chl-", "challenge-platform", "__cf_chl_", "attention required! | cloudflare"]),
    ("akamai", [("server", "akamaighost"), ("x-akamai-", ""), ("akamai-grn", "")], ["edgesuite.net", "reference #18."]),
    ("imperva", [("x-iinfo", ""), ("x-cdn", "imperva"), ("x-cdn", "incapsula")], ["_incapsula_resource", "incapsula incident id"]),
    ("f5_bigip", [("server", "bigip"), ("x-wa-info", ""), ("set-cookie", "bigipserver")], ["the requested url was rejected", "support id:"]),
    ("aws_waf", [("x-amzn-waf-", ""), ("x-amz-cf-id", "")], ["awselb/2.0", "x-amzn-errortype"]),
    ("aliyun", [("server", "tengine"), ("eagleid", ""), ("set-cookie", "acw_tc")], ["acw_sc__v2", "aliyundun", "errors.aliyun.com"]),
    ("tencent_waf", [("set-cookie", "eo_bot_s"), ("x-nws-log-uuid", "")], ["cloud.tencent.com/waf", "waf.tencent"]),
    ("safedog", [("server", "safedog"), ("set-cookie", "safedog")], ["safedog", "404.safedog.cn"]),
    ("safeline", [("server", "safeline"), ("set-cookie", "sl-session")], ["safeline", "雷池", "sl-challenge"]),
    ("qax_360", [("x-safe-firewall", ""), ("wzws-ray", "")], ["wzws_sid", "360wzb", "qianxin"]),
    ("modsecurity", [("server", "mod_security"), ("server", "modsecurity")], ["mod_security", "not acceptable!", "modsecurity action"]),
    ("wallarm", [("server", "nginx-wallarm"), ("x-wallarm-", "")], ["wallarm"]),
    ("sucuri", [("server", "sucuri"), ("x-sucuri-id", ""), ("x-sucuri-block", "")], ["sucuri website firewall", "cloudproxy"]),
]

BYPASS_MATRIX: dict[str, list[str]] = {
    "cloudflare": [
        "1. Match browser TLS/JA3 fingerprint (curl_cffi / Playwright) rather than bare requests/curl",
        "2. Switch protocol HTTP/1.1 <-> HTTP/2 and normalize header casing/order",
        "3. Check for exposed origin IP via DNS/cert history and send explicit Host header",
        "4. Move payload between query, JSON body, form-urlencoded, and multipart boundaries",
        "5. Test URL double-encoding, Unicode normalization, or chunked Transfer-Encoding",
    ],
    "aliyun": [
        "1. Pad POST body > 8192 bytes with benign junk parameters before the probe payload (body inspection limit)",
        "2. Test HTTP Parameter Pollution (duplicate keys: ?id=1&id=<probe>)",
        "3. Switch Content-Type (application/json <-> multipart/form-data <-> text/plain) or chunked encoding",
        "4. Move probe across query -> body -> header -> cookie",
        "5. Throttle >= 3s/req and test case/comment/whitespace variants",
    ],
    "modsecurity": [
        "1. Double URL-encode reserved characters or test alternate charsets (e.g., charset=ibm037)",
        "2. Switch HTTP verb (GET -> POST -> PUT -> PATCH) with X-HTTP-Method-Override",
        "3. Use chunked Transfer-Encoding or multipart boundary quirks",
        "4. Split keywords using SQL inline comments (/*!50000...*/) or JSON Unicode escapes (\\u00xx)",
        "5. Test JSON duplicate keys and HPP across frontend/backend parser mismatch",
    ],
    "safeline": [
        "1. Test HPP duplicate parameter keys and JSON Unicode escapes (\\u00xx)",
        "2. Pad multipart/JSON body and vary Content-Type charset",
        "3. Check alternate endpoints / API versions sharing the same backend handler",
        "4. Throttle >= 3s/req to avoid behavioral scoring/rate-limit escalation",
        "5. Try encoding transformations matched to backend sink (hex/char/inline comment)",
    ],
    "safedog": [
        "1. Use MySQL conditional inline comments (/*!50000select*/) and alternate whitespace (%09/%0a/%0c)",
        "2. Test HPP duplicate parameters and parameter location shift (query -> body -> cookie)",
        "3. Vary Content-Type / multipart filename quoting",
        "4. Switch HTTP verb and check chunked encoding",
        "5. Throttle >= 3s/req and probe sibling endpoints",
    ],
    "default": [
        "1. Change exactly one variable per probe: encoding (URL/double/Unicode/hex)",
        "2. Shift parameter carrier (query -> form body -> JSON -> multipart -> header/cookie)",
        "3. Test HTTP Parameter Pollution (duplicate keys) and HTTP verb switching",
        "4. Test Transfer-Encoding: chunked / Content-Type / charset variants",
        "5. Check origin IP / sibling API version / internal route bypass",
    ],
}

LAYER_ESCALATION_PATH = [
    "1.entry (alternate path/API version/method)",
    "2.protocol (HTTP/1.1 <-> HTTP/2, chunked, header casing)",
    "3.origin/IP (direct origin + Host header, staging/subdomain)",
    "4.carrier (query -> form -> JSON -> multipart -> cookie/header)",
    "5.timing (throttle >= 3s/req, single-packet burst only for race)",
    "6.sibling-asset (pivot to adjacent unshielded microservice/endpoint)",
]

GENERIC_BLOCK_WORDS = ("access denied", "blocked", "forbidden", "request rejected", "waf", "security violation", "拦截", "禁止访问")
STRONG_200_CHALLENGE_WORDS = ("cf-chl-", "challenge-platform", "__cf_chl_", "acw_sc__v2", "_incapsula_resource", "safeline", "sl-challenge", "safedog")


def cmd_wafcheck(args) -> int:
    status = int(args.status)
    block_count = max(0, int(args.block_count))

    headers_kv: list[tuple[str, str]] = []
    for h in args.header or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers_kv.append((k.strip().lower(), v.strip().lower()))
    if args.headers_file:
        hf = Path(args.headers_file)
        if hf.is_file():
            for ln in hf.read_text(encoding="utf-8", errors="replace").splitlines():
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers_kv.append((k.strip().lower(), v.strip().lower()))

    body = args.body or ""
    if args.body_file:
        bf = Path(args.body_file)
        if bf.is_file():
            body += "\n" + bf.read_text(encoding="utf-8", errors="replace")[:65536]
    body_low = body.lower()

    evidence: list[str] = []
    matched_vendor = "unknown"

    for vendor, h_sigs, b_sigs in WAF_SIGNATURES:
        hits: list[str] = []
        for hk, hv in h_sigs:
            for rk, rv in headers_kv:
                if (rk == hk or (hk.endswith("-") and rk.startswith(hk))) and (not hv or hv in rv):
                    hits.append(f"header:{rk}={rv[:60]}")
        for bs in b_sigs:
            if bs in body_low:
                # Guard against false positives on 200 OK pages unless strong challenge marker
                if status == 200 and bs not in STRONG_200_CHALLENGE_WORDS:
                    continue
                hits.append(f"body:{bs}")
        if hits:
            matched_vendor = vendor
            evidence.extend(hits[:6])
            break

    # Interception class with strict 200-OK false-positive guard
    interception_class = "none"
    if any(w in body_low for w in ("cf-chl-", "challenge-platform", "acw_sc__v2", "_incapsula_resource", "sl-challenge")):
        interception_class = "cdn-challenge"
        if not evidence:
            evidence.append("body:challenge-signature")
    elif status == 429:
        interception_class = "rate-limit"
        evidence.append("status:429")
    elif any(w in body_low for w in ("captcha", "recaptcha", "hcaptcha", "turnstile", "验证码")) and status >= 300:
        interception_class = "captcha"
        evidence.append(f"status:{status}+captcha")
    elif status >= 300:
        generic_hits = [w for w in GENERIC_BLOCK_WORDS if w in body_low]
        if matched_vendor != "unknown":
            interception_class = "waf-rule"
        elif generic_hits:
            interception_class = "block-page"
            evidence.extend(f"body:{w}" for w in generic_hits[:4])
        elif status == 403 and block_count >= 2:
            interception_class = "ip-ban"
            evidence.append("status:403+repeated")
    elif matched_vendor != "unknown" and any(e.startswith("body:") for e in evidence):
        interception_class = "waf-rule"

    detected = interception_class != "none"
    escalation_required = detected and block_count >= 3
    matrix = BYPASS_MATRIX.get(matched_vendor, BYPASS_MATRIX["default"])

    print(json.dumps({
        "ok": True,
        "status": status,
        "block_count": block_count,
        "detected": detected,
        "vendor": matched_vendor if detected else "none",
        "interception_class": interception_class,
        "evidence": evidence,
        "throttle_seconds": 3 if detected else 0,
        "bypass_matrix": matrix if detected else [],
        "escalation_required": escalation_required,
        "layer_escalation_path": LAYER_ESCALATION_PATH if escalation_required else [],
    }, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# CLI registration (shared by standalone kbkit.py and ctfkit.py)
# --------------------------------------------------------------------------- #

def register_subparsers(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("cve", help="offline read-only FTS5 lookup over 213K CVEs (cve.db)")
    p.add_argument("query", nargs="?", default="", help="search query (product/keyword/CVE)")
    p.add_argument("--show", help="show full details for an exact CVE ID")
    p.add_argument("--year", help="filter year (e.g. 2025 or >=2024)")
    p.add_argument("--vendor", help="substring filter on vendor")
    p.add_argument("--limit", type=int, default=8)
    p.set_defaults(func=cmd_cve)

    p = sub.add_parser("poc", help="offline read-only FTS5 lookup over 9.5K PoCs & negative intel (knowledge.db)")
    p.add_argument("query", nargs="?", default="", help="search query (component/CVE/technique)")
    p.add_argument("--show", help="show full PoC by numeric id or slug code")
    p.add_argument("--full", action="store_true", help="do not truncate content at 12 KB")
    p.add_argument("--category", help="filter category (rce/sqli/auth-bypass/waf/ssrf/...)")
    p.add_argument("--component", help="substring filter on component")
    p.add_argument("--polarity", choices=["all", "positive", "negative"], default="all")
    p.add_argument("--verified-only", action="store_true")
    p.add_argument("--limit", type=int, default=8)
    p.set_defaults(func=cmd_poc)

    p = sub.add_parser("nuclei", help="offline lookup across 14.5K local Nuclei YAML templates")
    p.add_argument("query", nargs="?", default="", help="search query (CVE/tag/product)")
    p.add_argument("--show", help="display local YAML content for template ID")
    p.add_argument("--severity", help="comma-separated severities (critical,high,medium)")
    p.add_argument("--limit", type=int, default=10)
    p.set_defaults(func=cmd_nuclei)

    p_kb = sub.add_parser("kb", help="unified offline corpus FTS5 + ripgrep engine")
    kb_sub = p_kb.add_subparsers(dest="kb_cmd", required=True)
    pb = kb_sub.add_parser("build", help="build or incrementally refresh vanguard-corpus.sqlite")
    pb.add_argument("--force", action="store_true")
    kb_sub.add_parser("stats", help="show corpus index and offline DB counts")
    pr = kb_sub.add_parser("route", help="route a problem symptom to offline corpora and refs")
    pr.add_argument("query")
    ps = kb_sub.add_parser("search", help="FTS5 search across unified offline corpus")
    ps.add_argument("query")
    ps.add_argument(
        "--source",
        choices=["all", "tgsec", "chains", "artex_skills", "qq_skills", "offline_packs", "btfly_dsh", "nuclei"],
        default="all",
    )
    ps.add_argument("--domain", help="substring filter on domain")
    ps.add_argument("--limit", type=int, default=8)
    prg = kb_sub.add_parser("rg", help="exact regex/literal search via DSH unpacked rg.exe")
    prg.add_argument("pattern")
    prg.add_argument(
        "--corpus",
        choices=["all", "tgsec", "artex_skills", "chains", "qq_skills", "offline_packs", "nuclei", "btfly_dsh"],
        default="all",
    )
    prg.add_argument("--glob", help="file glob filter (e.g. *.md, *.yaml)")
    prg.add_argument("--limit", type=int, default=15)
    prg.add_argument("--fixed", action="store_true", help="literal fixed-string match")
    prd = kb_sub.add_parser("read", help="safely read bounded lines from an allowed corpus file")
    prd.add_argument("path")
    prd.add_argument("--lines", default="1-120", help="line range A-B (max 200 lines)")
    p_kb.set_defaults(func=cmd_kb)

    p = sub.add_parser("arsenal", help="list local ARTEX PE tools, Python 3.13, wordlists, DBs, and extracted scripts")
    p.add_argument(
        "--category",
        choices=["all", "web", "recon", "tunnel", "ad", "forensics", "reverse", "wordlists", "scripts", "dbs"],
        default="all",
    )
    p.set_defaults(func=cmd_arsenal)

    p = sub.add_parser("wafcheck", help="fingerprint 13 WAF vendors with 200-OK FP guard and bypass matrix")
    p.add_argument("--status", type=int, default=403)
    p.add_argument("--header", action="append", help="HTTP header 'Name: Value' (repeatable)")
    p.add_argument("--headers-file", help="file containing HTTP headers")
    p.add_argument("--body", help="response body text")
    p.add_argument("--body-file", help="file containing response body")
    p.add_argument("--block-count", type=int, default=1)
    p.set_defaults(func=cmd_wafcheck)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="kbkit", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    register_subparsers(sub)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
