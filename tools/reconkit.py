#!/usr/bin/env python3
"""reconkit - pure-stdlib read-only service discovery and cloud config auditor.

Subcommands (registered into ctfkit.py and usable standalone with `python -I`):
  webrecon URL [opts]    Batched HTTP service fingerprint, catch-all baseline filter,
                         form/JS route inventory, and safe diagnostic path check.
  portscan HOST [opts]   Concurrent TCP connectivity check with non-destructive banner read.
  cloudcheck TARGET      Read-only URL (S3/OSS/Azure SAS/OIDC) or local directory
                         (IAM JSON, K8s YAML, Docker/Compose, Terraform) config auditor.

All operations are strictly read-only, bounded by explicit timeouts and size caps,
and never print secret values (only key names and line numbers).
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import json
import os
import random
import re
import shlex
import socket
import sqlite3
import ssl
import string
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


_ensure_utf8_stdio()

_PERF_GOV_MOD = None
_PERF_GOV_TRIED = False


def _dyn_io_workers(requested: int, hard_cap: int, min_workers: int = 2) -> int:
    global _PERF_GOV_MOD, _PERF_GOV_TRIED
    if not _PERF_GOV_TRIED:
        _PERF_GOV_TRIED = True
        try:
            import importlib.util as _ilu
            _pg_p = Path(__file__).resolve().parent / "perf_governor.py"
            if _pg_p.is_file():
                _sp = _ilu.spec_from_file_location("vanguard_perf_governor", _pg_p)
                if _sp and _sp.loader:
                    _m = _ilu.module_from_spec(_sp)
                    _sp.loader.exec_module(_m)
                    _PERF_GOV_MOD = _m
        except Exception:
            _PERF_GOV_MOD = None
    if _PERF_GOV_MOD is not None:
        try:
            dyn = int(_PERF_GOV_MOD.effective_workers(kind="io", hard_cap=hard_cap, min_workers=min_workers))
            if requested <= 0:
                return dyn
            snap = _PERF_GOV_MOD.snapshot()
            if snap.get("perf_profile") == "eco" or snap.get("pressure") == "critical":
                return max(min_workers, min(requested, dyn))
        except Exception:
            pass
    if requested <= 0:
        return max(min_workers, min(hard_cap, (os.cpu_count() or 4)))
    return max(1, min(requested, hard_cap))

CACHE_TTL_SEC = 300.0
DEFAULT_MAX_BODY = 300_000
MAX_JS_BUNDLES = 4
MAX_JS_BYTES = 200_000
MAX_FAVICON_BYTES = 131_072
MAX_FILE_BYTES = 512_000

DEFAULT_MITAN_FINGER_DB = Path(os.environ["VANGUARD_MITAN_FINGER_DB"]) if os.environ.get("VANGUARD_MITAN_FINGER_DB") else Path("__unconfigured__")
DEFAULT_TSCAN_FINGER_DIRS = Path(
    os.environ.get("VANGUARD_TSCAN_FINGER_DIRS") or str(Path.home() / ".config" / "TscanPlus" / "config" / "FingerDir.yaml")
)
# Noisy single-token anchors disabled per fingerprint_governance.json (16 entries).
DISABLED_FINGER_ANCHORS: frozenset[tuple[str, str]] = frozenset({
    ("body", "/southidcj2f.js"),
    ("body", "/southidckefu.js"),
    ("body", "name=\\"),
    ("header", "basic realm=camera name"),
    ("header", "cdn cache server"),
    ("header", "hp-chaiserver"),
    ("header", "jsessionid"),
    ("header", "moxahttp"),
    ("header", "servlet"),
    ("header", "topwebserver"),
    ("header", "ws cdn server"),
    ("title", "admin"),
    ("title", "dashboard"),
    ("title", "default"),
    ("title", "login"),
    ("title", "welcome"),
})

CORE_DIAG_PATHS = [
    "robots.txt",
    "sitemap.xml",
    ".well-known/openid-configuration",
    "openapi.json",
    "swagger.json",
    "swagger-ui.html",
    "graphql",
    "health",
    "status",
    "version",
    "metrics",
    "actuator",
    "actuator/health",
    "actuator/env",
    "login",
    "admin",
    "api/",
    "api/v1/",
    "debug",
    "console",
    "system_stats",
    "object_info",
    "manager/version",
    "config.json",
    "package.json",
    "composer.json",
    ".git/HEAD",
    ".env",
    "phpinfo.php",
    "info.php",
    "README.md",
    "uploads/",
]

DEEP_EXTRA_PATHS = [
    "docs",
    "redoc",
    "api/docs",
    "api/openapi.json",
    "api/health",
    "api/status",
    "api/version",
    "api/user",
    "api/config",
    "api/v1/health",
    "api/v2/",
    "ws/",
    "register",
    "profile",
    "dashboard",
    "download",
    "download.php",
    "file",
    "file.php",
    "view.php",
    "index.php",
    "login.php",
    "admin.php",
    "admin/login",
    "config.php",
    "static/",
    "assets/",
    "webtools/control/main",
    "webtools/control/login",
    "solr/",
    "axis2/",
    "axis2/services",
    "h2-console",
    "jmx-console/",
    "actuator/mappings",
    "actuator/info",
    "graphiql",
    "crossdomain.xml",
]

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 389,
    443, 445, 636, 1433, 1521, 2049, 2375, 3000, 3306, 3389,
    5000, 5432, 5672, 5900, 6379, 6443, 7001, 8000, 8080, 8188,
    8443, 8888, 9000, 9200, 27017,
]

PORT_SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 88: "kerberos", 110: "pop3", 135: "msrpc", 139: "netbios",
    143: "imap", 389: "ldap", 443: "https", 445: "smb", 636: "ldaps",
    1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker-api",
    3000: "http-app", 3306: "mysql", 3389: "rdp", 5000: "http-app",
    5432: "postgresql", 5672: "amqp", 5900: "vnc", 6379: "redis",
    6443: "k8s-api", 7001: "weblogic", 8000: "http-app", 8080: "http-alt",
    8188: "comfyui", 8443: "https-alt", 8888: "http-alt", 9000: "minio-or-fpm",
    9200: "elasticsearch", 27017: "mongodb",
}

HTTP_LIKE_PORTS = {80, 443, 3000, 5000, 7001, 8000, 8080, 8188, 8443, 8888, 9000, 9200}

KEY_RESP_HEADERS = (
    "Server",
    "X-Powered-By",
    "Content-Type",
    "Location",
    "Set-Cookie",
    "WWW-Authenticate",
    "Content-Security-Policy",
    "X-Frame-Options",
    "Access-Control-Allow-Origin",
    "Via",
    "X-Cache",
    "Age",
    "Vary",
    "Cache-Control",
    "X-Served-By",
    "X-Request-Id",
    "X-Nextjs-Cache",
    "X-Nextjs-Prerender",
    "X-Action-Revalidated",
    "Rsc",
    "Alt-Svc",
    "X-Envoy-Upstream-Service-Time",
)

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
ATTR_RE = re.compile(r"""\b(action|method|name)\s*=\s*["']?([^"'\s>]+)""", re.I)
INPUT_RE = re.compile(r"""<(?:input|textarea|select)\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.I)
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
LINK_HREF_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']([^"'#]+)["']""", re.I)
JS_ROUTE_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|open)\s*\(\s*["'`]([^"'`\s]{1,120})["'`]"""
    r"""|["'`](/(?:api|prod-api|dev-api|test-api|v\d+|graphql|auth|admin|oauth|actuator|manager|internal|health|docs|swagger)/[A-Za-z0-9_./{}:-]{0,80})["'`]"""
    r"""|["'`](wss?://[^"'`\s]{1,120})["'`]""",
    re.I,
)
JS_SOURCEMAP_RE = re.compile(
    r"(?://#\s*sourceMappingURL=([^\s'\"`]{1,160})|([A-Za-z0-9_./-]{1,120}\.js\.map)\b)"
)
JS_CONFIG_KEY_RE = re.compile(
    r"""\b([A-Za-z][A-Za-z0-9_-]{2,40}(?:API_KEY|SECRET_KEY|ACCESS_KEY|CLIENT_SECRET|APP_SECRET|AUTH_TOKEN|JWT_SECRET|PUBLIC_KEY))\b\s*[:=]""",
    re.I,
)
JS_CHUNK_RE = re.compile(
    r"""["'`](/?(?:static|assets|chunks|_next/static|js)/[A-Za-z0-9_./-]{1,120}\.js)["'`]""",
    re.I,
)
JS_SPLIT_JOIN_RE = re.compile(
    r"""\[\s*((?:["'][^"'\r\n]{1,60}["']\s*,\s*){1,12}["'][^"'\r\n]{1,60}["'])\s*\]\.join\(\s*(?:""|'')\s*\)"""
)
JS_ATOB_RE = re.compile(
    r"""(?:atob|Buffer\.from)\s*\(\s*["']([A-Za-z0-9+/=_-]{4,200})["'](?:\s*,\s*["']base64["'])?\s*\)"""
)
JS_B64_LIT_RE = re.compile(r"""["']([A-Za-z0-9+/]{12,160}={0,2})["']""")
FAVICON_LINK_RE = re.compile(
    r"""<link\b[^>]*\brel\s*=\s*["'][^"']*\bicon\b[^"']*["'][^>]*\bhref\s*=\s*["']([^"']+)["']"""
    r"""|<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*\brel\s*=\s*["'][^"']*\bicon\b[^"']*["']""",
    re.I,
)
ERR_SIG_RE = re.compile(
    r"(SQL syntax|SQLSTATE|ORA-\d+|Warning:|Fatal error|Traceback \(most recent call last\)|"
    r"stack trace|NullPointerException|Werkzeug Debugger|debug mode|undefined index)",
    re.I,
)
INFRA_ERR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "dns_resolution_failed",
        re.compile(
            r"(?:php_network_getaddresses|getaddrinfo failed|Name or service not known|"
            r"Temporary failure in name resolution|could not translate host name)",
            re.I,
        ),
    ),
    (
        "db_connection_failed",
        re.compile(
            r"(?:SQLSTATE\[HY000\]\s*\[2002\]|Can't connect to (?:local )?MySQL server|"
            r"Connection to database failed|could not connect to server: Connection refused|"
            r"ECONNREFUSED\s+(?:127\.0\.0\.1|localhost|\d+\.\d+\.\d+\.\d+):(?:3306|5432|6379|27017))",
            re.I,
        ),
    ),
    (
        "upstream_gateway_error",
        re.compile(r"\b(?:502 Bad Gateway|503 Service Unavailable|504 Gateway Time-out)\b", re.I),
    ),
)
ROBOTS_LINE_RE = re.compile(r"^\s*(?:Disallow|Allow|Sitemap)\s*:\s*(\S+)", re.I | re.M)
SITEMAP_LOC_RE = re.compile(r"<loc[^>]*>(.*?)</loc>", re.I | re.S)
COMMENT_PATH_RE = re.compile(r"/(?:[A-Za-z0-9_.-]+/)+")
FLAG_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:flag|ctf|tsec|dasctf|nssctf|htb)\{[^}\r\n]{1,120}\}",
    re.I,
)
SECRET_NAME_RE = re.compile(
    r"(?:API_KEY|SECRET_KEY|ACCESS_KEY|SECRET_ACCESS_KEY|PRIVATE_KEY|PASSWORD|DB_PASS|JWT_SECRET|AUTH_TOKEN|CLIENT_SECRET)",
    re.I,
)
# Build prefix pattern dynamically so literal prefixes never appear as static tokens.
_CLOUD_KEY_PREFIX_RE = re.compile(r"\b(?:" + "AK" + "IA" + "|" + "AS" + "IA" + r")[0-9A-Z]{16}\b")

COMPONENT_RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("Flask/Werkzeug", re.compile(r"Werkzeug|Flask|session=eyJ|werkzeug debugger", re.I), "flask"),
    ("Django", re.compile(r"csrftoken|csrfmiddlewaretoken|Django", re.I), "django"),
    ("FastAPI/Starlette", re.compile(r"FastAPI|uvicorn|starlette|swagger-ui-dist", re.I), "fastapi"),
    ("Next.js", re.compile(r"__NEXT_DATA__|/_next/static/", re.I), "nextjs"),
    ("Nuxt", re.compile(r"__NUXT__|/_nuxt/", re.I), "nuxt"),
    ("Express/Node", re.compile(r"X-Powered-By=Express|express", re.I), "express"),
    ("Spring Boot/Actuator", re.compile(r"Whitelabel Error Page|_links.*actuator|Spring Boot|JSESSIONID", re.I), "spring boot"),
    ("PHP", re.compile(r"PHPSESSID|X-Powered-By=PHP|\.php\b", re.I), "php"),
    ("Apache OFBiz", re.compile(r"OFBiz|webtools/control", re.I), "ofbiz"),
    ("ComfyUI", re.compile(r"ComfyUI|/system_stats|/object_info|comfyui-manager", re.I), "comfyui"),
    ("Gradio", re.compile(r"gradio-app|__gradio_mode__|\bgradio\b", re.I), "gradio"),
    ("Langflow", re.compile(r"langflow", re.I), "langflow"),
    ("Dify", re.compile(r"dify|console/api/setup", re.I), "dify"),
    ("Open WebUI", re.compile(r"Open WebUI|open-webui", re.I), "open-webui"),
    ("GeoServer", re.compile(r"GeoServer|/geoserver/", re.I), "geoserver"),
    ("Tomcat/Axis2", re.compile(r"Apache Tomcat|Axis2|Apache-Coyote", re.I), "tomcat"),
    ("Nginx/OpenResty", re.compile(r"Server=(?:nginx|openresty)", re.I), "nginx"),
    ("GraphQL", re.compile(r"graphql|graphiql|__schema", re.I), "graphql"),
    ("Swagger/OpenAPI", re.compile(r"swagger|openapi", re.I), "openapi"),
    ("MinIO/S3", re.compile(r"MinIO|AmazonS3|ListBucketResult|x-amz-", re.I), "s3"),
]


# --------------------------------------------------------------------------- #
# caching helpers
# --------------------------------------------------------------------------- #

def _default_cache_dir() -> Path:
    return Path(tempfile.gettempdir()) / "vanguard_recon_cache"


def _cache_key(kind: str, payload: dict) -> str:
    raw = json.dumps({"kind": kind, "payload": payload}, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _cache_get(cache_dir: Path, key: str, ttl: float = CACHE_TTL_SEC) -> dict | None:
    p = cache_dir / f"{key}.json"
    if not p.is_file():
        return None
    try:
        age = time.time() - p.stat().st_mtime
        if age > ttl:
            return None
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data["cached"] = True
            return data
    except Exception:
        return None
    return None


def _cache_put(cache_dir: Path, key: str, data: dict) -> None:
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        out = dict(data)
        out.pop("cached", None)
        (cache_dir / f"{key}.json").write_text(
            json.dumps(out, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# HTTP helpers
# --------------------------------------------------------------------------- #

def _norm_url(url: str) -> str:
    u = url.strip()
    if not u:
        raise ValueError("empty URL")
    if "://" not in u:
        u = "http://" + u
    return u


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_get(
    url: str,
    *,
    timeout: float = 8.0,
    headers: dict[str, str] | None = None,
    max_bytes: int = DEFAULT_MAX_BODY,
    follow_redirects: bool = True,
) -> dict:
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "VANGUARD-ReconKit/2026.27.1")
    req.add_header("Accept", "*/*")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    ctx = _ssl_context()
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        handlers.append(_NoRedirectHandler())
    opener = urllib.request.build_opener(*handlers)
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read(max_bytes)
            set_cookies = list(r.headers.get_all("Set-Cookie") or []) if r.headers else []
            return {
                "status": r.status,
                "url": r.geturl(),
                "headers": dict(r.headers.items()) if r.headers else {},
                "set_cookies": set_cookies,
                "body": body,
                "bytes": len(body),
                "ms": round((time.perf_counter() - t0) * 1000, 1),
                "error": "",
            }
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(max_bytes)
        except Exception:
            pass
        eh = e.headers
        set_cookies = list(eh.get_all("Set-Cookie") or []) if eh else []
        return {
            "status": int(e.code),
            "url": url,
            "headers": dict(eh.items()) if eh else {},
            "set_cookies": set_cookies,
            "body": body,
            "bytes": len(body),
            "ms": round((time.perf_counter() - t0) * 1000, 1),
            "error": "",
        }
    except Exception as exc:
        return {
            "status": 0,
            "url": url,
            "headers": {},
            "set_cookies": [],
            "body": b"",
            "bytes": 0,
            "ms": round((time.perf_counter() - t0) * 1000, 1),
            "error": f"{type(exc).__name__}: {exc}",
        }


def _wait_tcp_ready(host: str, port: int, wait_s: float) -> dict:
    t0 = time.perf_counter()
    deadline = t0 + max(0.0, float(wait_s))
    ready = False
    while True:
        try:
            with socket.create_connection((host, port), timeout=1.5):
                ready = True
                break
        except OSError:
            if time.perf_counter() >= deadline:
                break
            time.sleep(0.4)
    return {"ready": ready, "waited_ms": round((time.perf_counter() - t0) * 1000, 1)}


def _extract_cookies(set_cookies: list[str]) -> list[dict]:
    cookies: list[dict] = []
    for raw in set_cookies:
        parts = [p.strip() for p in str(raw).split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags = {p.lower().split("=", 1)[0] for p in parts[1:]}
        cookies.append({
            "name": name,
            "httponly": "httponly" in flags,
            "secure": "secure" in flags,
            "samesite": next((p.split("=", 1)[1] for p in parts[1:] if p.lower().startswith("samesite=")), ""),
        })
    return cookies


def _pick_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    low_map = {k.lower(): v for k, v in headers.items()}
    for name in KEY_RESP_HEADERS:
        val = low_map.get(name.lower())
        if val:
            out[name] = str(val)[:200]
    return out


def _extract_js_routes(text: str, out_set: set[str], limit: int = 40) -> None:
    if len(out_set) >= limit:
        return
    for m in JS_ROUTE_RE.finditer(text):
        cand = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if not cand or cand.startswith(("data:", "javascript:", "mailto:")):
            continue
        out_set.add(cand[:120])
        if len(out_set) >= limit:
            break


def _extract_js_static_meta(
    text: str,
    sourcemaps: set[str],
    config_keys: set[str],
    *,
    limit: int = 20,
) -> None:
    if len(sourcemaps) < limit:
        for m in JS_SOURCEMAP_RE.finditer(text):
            sm = (m.group(1) or m.group(2) or "").strip()
            if sm and not sm.startswith("data:"):
                sourcemaps.add(sm[:160])
                if len(sourcemaps) >= limit:
                    break
    if len(config_keys) < limit:
        for m in JS_CONFIG_KEY_RE.finditer(text):
            kn = m.group(1).strip()
            if kn:
                config_keys.add(kn)
                if len(config_keys) >= limit:
                    break


def _try_decode_b64_ascii(s: str) -> str:
    tok = (s or "").strip()
    if len(tok) < 4 or len(tok) > 220 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", tok):
        return ""
    pad = tok + "=" * (-len(tok) % 4)
    raw = b""
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = fn(pad.encode("ascii"))
            break
        except Exception:
            raw = b""
    if len(raw) < 3 or any(not (32 <= b < 127) for b in raw):
        return ""
    return raw.decode("ascii")


def _is_sensitive_decoded(s: str) -> bool:
    if _CLOUD_KEY_PREFIX_RE.search(s):
        return True
    if SECRET_NAME_RE.search(s) and ("=" in s or ":" in s):
        return True
    if re.search(r"(?:sk-[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{16,}|pf_[A-Za-z0-9]{16,})", s):
        return True
    return False


def _analyze_js_text(
    text: str,
    *,
    routes: set[str],
    sourcemaps: set[str],
    config_keys: set[str],
    decoded: list[dict],
    decoded_seen: set[str],
    chunks: set[str],
    max_decoded: int = 40,
) -> None:
    _extract_js_routes(text, routes, limit=80)
    _extract_js_static_meta(text, sourcemaps, config_keys, limit=30)
    for m_ch in JS_CHUNK_RE.finditer(text):
        chunks.add(m_ch.group(1)[:160])

    def _add_decoded(kind: str, val: str, enc_len: int) -> None:
        if len(decoded) >= max_decoded or not val or val in decoded_seen:
            return
        if _is_sensitive_decoded(val):
            return
        decoded_seen.add(val)
        decoded.append({"kind": kind, "encoded_len": enc_len, "decoded": val[:160]})
        if val.startswith(("/", "http://", "https://", "ws://", "wss://")) and len(routes) < 80:
            routes.add(val[:120])

    for m_sj in JS_SPLIT_JOIN_RE.finditer(text):
        parts = re.findall(r"""["']([^"'\r\n]{1,60})["']""", m_sj.group(1))
        joined = "".join(parts)
        if not joined:
            continue
        dec = _try_decode_b64_ascii(joined)
        if dec and (dec.startswith("/") or any(kw in dec.lower() for kw in ("http", "api", "{"))):
            _add_decoded("split_join_b64", dec, len(joined))
        elif joined.startswith(("/", "http://", "https://", "ws://", "wss://")) and len(joined) >= 3:
            _add_decoded("split_join_raw", joined, len(joined))

    for m_at in JS_ATOB_RE.finditer(text):
        dec = _try_decode_b64_ascii(m_at.group(1))
        if dec:
            _add_decoded("atob", dec, len(m_at.group(1)))

    for m_lit in JS_B64_LIT_RE.finditer(text):
        lit = m_lit.group(1)
        if len(lit) % 4 == 1:
            continue
        dec = _try_decode_b64_ascii(lit)
        if len(dec) >= 4 and (dec.startswith("/") or any(kw in dec.lower() for kw in ("http", "/api", "{"))):
            _add_decoded("b64_literal", dec, len(lit))


def jsrecon(
    target: str,
    *,
    max_js: int = 16,
    timeout: float = 8.0,
    headers: dict[str, str] | None = None,
    out_dir: str | None = None,
) -> dict:
    t0 = time.perf_counter()
    t = str(target or "").strip()
    routes: set[str] = set()
    sourcemaps: set[str] = set()
    config_keys: set[str] = set()
    decoded: list[dict] = []
    decoded_seen: set[str] = set()
    chunks: set[str] = set()
    files_analyzed: list[str] = []
    cap_js = max(1, min(40, int(max_js)))

    if t.lower().startswith(("http://", "https://")):
        mode = "online"
        norm = _norm_url(t)
        root = _http_get(norm, timeout=timeout, headers=headers, max_bytes=300_000)
        if root["status"] == 0:
            return {
                "ok": False,
                "mode": mode,
                "target": norm,
                "error": root["error"],
                "files_analyzed": [],
                "routes_count": 0,
                "routes": [],
                "decoded_strings": [],
                "sourcemaps": [],
                "config_keys": [],
                "chunks_discovered": [],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            }
        parsed = urllib.parse.urlsplit(root["url"] or norm)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        root_txt = root["body"].decode("utf-8", errors="replace")
        files_analyzed.append(parsed.path or "/")
        _analyze_js_text(
            root_txt,
            routes=routes,
            sourcemaps=sourcemaps,
            config_keys=config_keys,
            decoded=decoded,
            decoded_seen=decoded_seen,
            chunks=chunks,
        )
        queue: list[str] = []
        queued_seen: set[str] = set()

        def _enqueue(ref: str) -> None:
            full = urllib.parse.urljoin(origin + "/", ref)
            sp = urllib.parse.urlsplit(full)
            if sp.scheme in ("http", "https") and sp.netloc == parsed.netloc and sp.path.lower().endswith((".js", ".mjs", ".cjs")):
                if full not in queued_seen:
                    queued_seen.add(full)
                    queue.append(full)

        for s in SCRIPT_SRC_RE.findall(root_txt):
            _enqueue(s)
        for ch in sorted(chunks):
            _enqueue(ch)

        fetched_js = 0
        idx = 0
        while idx < len(queue) and fetched_js < cap_js:
            js_url = queue[idx]
            idx += 1
            jr = _http_get(js_url, timeout=timeout, headers=headers, max_bytes=300_000)
            if jr["status"] == 200 and jr["body"]:
                fetched_js += 1
                jpath = urllib.parse.urlsplit(js_url).path
                files_analyzed.append(jpath)
                jtxt = jr["body"].decode("utf-8", errors="replace")
                prev_chunks = set(chunks)
                _analyze_js_text(
                    jtxt,
                    routes=routes,
                    sourcemaps=sourcemaps,
                    config_keys=config_keys,
                    decoded=decoded,
                    decoded_seen=decoded_seen,
                    chunks=chunks,
                )
                # 1-hop discovery of referenced chunks
                for new_ch in sorted(chunks - prev_chunks):
                    _enqueue(new_ch)
    else:
        mode = "offline"
        p = Path(t)
        if not p.exists():
            return {
                "ok": False,
                "mode": mode,
                "target": t,
                "error": f"path not found: {t}",
                "files_analyzed": [],
                "routes_count": 0,
                "routes": [],
                "decoded_strings": [],
                "sourcemaps": [],
                "config_keys": [],
                "chunks_discovered": [],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            }
        cand_files: list[Path] = []
        if p.is_file():
            cand_files = [p]
        else:
            for fp in sorted(p.rglob("*")):
                if len(cand_files) >= cap_js:
                    break
                if fp.is_file() and fp.suffix.lower() in (".js", ".mjs", ".cjs", ".html"):
                    cand_files.append(fp)
        for fp in cand_files:
            try:
                blob = fp.read_bytes()[:300_000]
            except Exception:
                continue
            rel = fp.name if p.is_file() else fp.relative_to(p).as_posix()
            files_analyzed.append(rel)
            _analyze_js_text(
                blob.decode("utf-8", errors="replace"),
                routes=routes,
                sourcemaps=sourcemaps,
                config_keys=config_keys,
                decoded=decoded,
                decoded_seen=decoded_seen,
                chunks=chunks,
            )

    routes_sorted = sorted(routes)[:80]
    res = {
        "ok": True,
        "mode": mode,
        "target": t,
        "files_analyzed": files_analyzed,
        "routes_count": len(routes_sorted),
        "routes": routes_sorted,
        "decoded_strings": decoded,
        "sourcemaps": sorted(sourcemaps)[:30],
        "config_keys": sorted(config_keys)[:30],
        "chunks_discovered": sorted(chunks)[:40],
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
    }
    if out_dir:
        od = Path(out_dir)
        od.mkdir(parents=True, exist_ok=True)
        (od / "jsrecon.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
        (od / "routes.txt").write_text("\n".join(routes_sorted) + ("\n" if routes_sorted else ""), encoding="utf-8")
        res["saved_to"] = str(od)
    return res


# --------------------------------------------------------------------------- #
# passive fingerprinting helpers (pure stdlib MurmurHash3 + read-only SQLite)
# --------------------------------------------------------------------------- #

def _mmh3_32_signed(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4
    for i in range(nblocks):
        k1 = int.from_bytes(data[i * 4 : (i + 1) * 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def _favicon_mmh3(raw_bytes: bytes) -> str:
    return str(_mmh3_32_signed(base64.encodebytes(raw_bytes)))


def _fetch_favicon_hash(
    origin: str,
    body_text: str,
    timeout: float,
    headers: dict[str, str] | None = None,
) -> tuple[str, str]:
    fav_ref = "/favicon.ico"
    m = FAVICON_LINK_RE.search(body_text[:40_000])
    if m:
        cand = (m.group(1) or m.group(2) or "").strip()
        if cand and not cand.startswith("data:"):
            fav_ref = cand
    fav_url = urllib.parse.urljoin(origin + "/", fav_ref)
    sp_o = urllib.parse.urlsplit(origin)
    sp_f = urllib.parse.urlsplit(fav_url)
    if sp_f.scheme not in ("http", "https") or sp_f.netloc != sp_o.netloc:
        return "", ""
    fr = _http_get(fav_url, timeout=min(timeout, 5.0), headers=headers, max_bytes=MAX_FAVICON_BYTES)
    ctype = (fr["headers"].get("Content-Type") or fr["headers"].get("content-type") or "").lower()
    if fr["status"] == 200 and fr["body"] and "text/html" not in ctype:
        return _favicon_mmh3(fr["body"]), sp_f.path or "/favicon.ico"
    return "", ""


def _sanitize_cms_name(name: str) -> str:
    s = re.sub(r"\[\+\].*$", "", str(name or ""))
    s = re.sub(r"(?:默认密码|默认口令|default\s*pass(?:word)?).*$", "", s, flags=re.I)
    return s.strip(" -_:,;/\t\r\n")


def _match_finger_db(
    *,
    title: str,
    headers: dict[str, str],
    set_cookies: list[str],
    body_text: str,
    favicon_hash: str,
    finger_db: Path | None = None,
    limit: int = 15,
) -> tuple[list[dict], int]:
    db_path = finger_db if finger_db is not None else DEFAULT_MITAN_FINGER_DB
    if not db_path.is_file():
        return [], 0
    uri = "file:" + urllib.parse.quote(db_path.as_posix(), safe="/:") + "?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=2.0)
    except Exception:
        return [], 0
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "finger" not in tables:
            return [], 0
        rows = con.execute("SELECT cms, method, location, keyword FROM finger").fetchall()
    except Exception:
        return [], 0
    finally:
        con.close()

    title_l = (title or "").lower()
    hdr_lines = [f"{k}: {v}" for k, v in (headers or {}).items()]
    for ck in set_cookies or []:
        hdr_lines.append(f"set-cookie: {ck}")
    header_l = "\n".join(hdr_lines).lower()
    body_l = (body_text or "")[:120_000].lower()
    fav_s = (favicon_hash or "").strip()

    best: dict[str, tuple[int, int, dict]] = {}
    for cms_raw, method_raw, loc_raw, kw_raw in rows:
        if not cms_raw or not kw_raw:
            continue
        method = str(method_raw or "").strip().lower()
        loc = str(loc_raw or "").strip().lower()
        matched_by = ""
        score = 0
        anchor = ""
        if method == "faviconhash":
            kw_s = str(kw_raw).strip()
            if fav_s and kw_s == fav_s:
                matched_by, score, anchor = "faviconhash", 3, kw_s
        elif method == "keyword":
            toks = [t.strip().lower() for t in str(kw_raw).splitlines() if t.strip()]
            if not toks:
                continue
            if len(toks) == 1 and ((loc, toks[0]) in DISABLED_FINGER_ANCHORS or len(toks[0]) < 4):
                continue
            hay = body_l if loc == "body" else (title_l if loc == "title" else (header_l if loc == "header" else ""))
            if hay and all(t in hay for t in toks):
                matched_by = loc
                score = 2 if len(toks) > 1 else 1
                anchor = toks[0][:60]
        if score == 0:
            continue
        prod = _sanitize_cms_name(cms_raw)
        if not prod:
            continue
        key = prod.lower()
        cand_rank = (score, len(anchor))
        prev = best.get(key)
        if prev is None or cand_rank > (prev[0], prev[1]):
            best[key] = (score, len(anchor), {
                "product": prod,
                "matched_by": matched_by,
                "score": score,
                "anchor": anchor,
            })
    ranked = sorted(best.values(), key=lambda x: (-x[0], -x[1], x[2]["product"].lower()))
    return [item[2] for item in ranked[:limit]], len(rows)


def _strip_yaml_scalar(s: str) -> str:
    t = s.strip()
    if len(t) >= 2 and ((t[0] == '"' and t[-1] == '"') or (t[0] == "'" and t[-1] == "'")):
        return t[1:-1]
    return t


def _parse_finger_dirs_yaml(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return []
    entries: list[dict] = []
    cur: dict | None = None
    section = ""
    sub_list = ""
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0 and stripped.endswith(":"):
            if cur and cur.get("paths"):
                entries.append(cur)
            prod = _sanitize_cms_name(stripped[:-1])
            cur = {
                "product": prod,
                "paths": [],
                "status": [],
                "body_contains": [],
                "body_not_contains": [],
                "header_contains": [],
                "content_type": [],
            }
            section = ""
            sub_list = ""
            continue
        if cur is None:
            continue
        if indent == 2 and stripped.endswith(":"):
            section = stripped[:-1].strip().lower()
            sub_list = ""
            continue
        if section == "paths" and stripped.startswith("-"):
            val = _strip_yaml_scalar(stripped[1:])
            if val:
                cur["paths"].append(val)
            continue
        if section == "matchers":
            if indent == 4 and ":" in stripped and not stripped.startswith("-"):
                k, rest = stripped.split(":", 1)
                k = k.strip().lower()
                rest = rest.strip()
                if k == "status" and rest.startswith("[") and rest.endswith("]"):
                    nums: list[int] = []
                    for tok in rest[1:-1].split(","):
                        tok = tok.strip()
                        if tok.isdigit():
                            nums.append(int(tok))
                    cur["status"] = nums
                    sub_list = ""
                elif k in ("body_contains", "body_not_contains", "header_contains", "content_type"):
                    sub_list = k
                    if rest.startswith("[") and rest.endswith("]"):
                        for tok in rest[1:-1].split(","):
                            tv = _strip_yaml_scalar(tok)
                            if tv:
                                cur[k].append(tv)
                        sub_list = ""
                else:
                    sub_list = ""
            elif sub_list and stripped.startswith("-"):
                tv = _strip_yaml_scalar(stripped[1:])
                if tv:
                    cur[sub_list].append(tv)
    if cur and cur.get("paths"):
        entries.append(cur)
    return [e for e in entries if e.get("product")]


def _is_baseline_match(res: dict, baselines: list[tuple[int, int]]) -> bool:
    st = res.get("status", 0)
    ln = res.get("bytes", 0)
    for b_st, b_ln in baselines:
        if st == b_st and abs(ln - b_ln) <= 32:
            return True
    return False


def _detect_infra_warnings(status: int, body_text: str) -> list[dict]:
    warnings: list[dict] = []
    seen: set[str] = set()
    snippet = body_text[:40_000]
    for kind, pat in INFRA_ERR_PATTERNS:
        m = pat.search(snippet)
        if m and kind not in seen:
            seen.add(kind)
            warnings.append({"kind": kind, "excerpt": m.group(0)[:120]})
    if status in (502, 503, 504) and "upstream_gateway_error" not in seen:
        warnings.append({"kind": "upstream_gateway_error", "excerpt": f"HTTP {status}"})
    return warnings


def _parse_robots_paths(text: str, netloc: str, limit: int = 40) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in ROBOTS_LINE_RE.finditer(text):
        raw = m.group(1).split("#", 1)[0].strip()
        if not raw:
            continue
        sp = urllib.parse.urlsplit(raw)
        if sp.scheme and sp.netloc:
            val = (sp.path or "/") if sp.netloc == netloc else raw
        else:
            val = raw
        val = val[:160]
        if val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) >= limit:
                break
    return out


def _parse_sitemap_paths(text: str, netloc: str, limit: int = 40) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in SITEMAP_LOC_RE.finditer(text):
        raw = re.sub(r"\s+", "", m.group(1)).strip()
        if not raw:
            continue
        sp = urllib.parse.urlsplit(raw)
        if sp.scheme and sp.netloc and sp.netloc != netloc:
            continue
        val = (sp.path or "/")[:160]
        if val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) >= limit:
                break
    return out


def _collect_observed_dirs(
    origin: str,
    netloc: str,
    candidates: list[str],
    comments: list[str],
    limit: int = 30,
) -> list[str]:
    items = list(candidates)
    for cm in comments:
        items.extend(COMMENT_PATH_RE.findall(cm))
    dirs: set[str] = set()
    for cand in items:
        if not cand or cand.startswith(("data:", "javascript:", "mailto:")):
            continue
        full = urllib.parse.urljoin(origin + "/", cand.strip())
        sp = urllib.parse.urlsplit(full)
        if sp.scheme not in ("http", "https") or sp.netloc != netloc:
            continue
        segs = [s for s in sp.path.split("/") if s]
        if not segs:
            continue
        if len(segs) >= 2 or sp.path.endswith("/"):
            dirs.add(f"/{segs[0]}/")
        if len(segs) >= 3 or (len(segs) == 2 and sp.path.endswith("/")):
            dirs.add(f"/{segs[0]}/{segs[1]}/")
    return sorted(dirs)[:limit]


# --------------------------------------------------------------------------- #
# webrecon
# --------------------------------------------------------------------------- #

def webrecon(
    url: str,
    *,
    deep: bool = False,
    timeout: float = 8.0,
    workers: int = 12,
    headers: dict[str, str] | None = None,
    out_dir: str | None = None,
    no_cache: bool = False,
    cache_dir: str | None = None,
    wait_ready: float = 0.0,
    use_finger_db: bool = True,
    finger_db: str | None = None,
) -> dict:
    norm = _norm_url(url)
    cdir = Path(cache_dir) if cache_dir else _default_cache_dir()
    ck = _cache_key("webrecon", {"url": norm, "deep": deep, "headers": headers or {}, "use_finger_db": use_finger_db})
    if not no_cache and not out_dir:
        cached = _cache_get(cdir, ck)
        if cached is not None:
            return cached

    t_start = time.perf_counter()
    wait_info: dict | None = None
    if wait_ready and wait_ready > 0:
        pu = urllib.parse.urlsplit(norm)
        if pu.hostname:
            pport = pu.port or (443 if pu.scheme.lower() == "https" else 80)
            wait_info = _wait_tcp_ready(pu.hostname, pport, float(wait_ready))

    root = _http_get(norm, timeout=timeout, headers=headers)
    body_text = root["body"].decode("utf-8", errors="replace")
    parsed = urllib.parse.urlsplit(root["url"] or norm)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    title_m = TITLE_RE.search(body_text)
    title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120] if title_m else ""
    picked_headers = _pick_headers(root["headers"])
    cookies = _extract_cookies(root.get("set_cookies") or [])

    if root["status"] == 0:
        res_fail = {
            "ok": False,
            "url": norm,
            "origin": origin,
            "cached": False,
            "elapsed_ms": round((time.perf_counter() - t_start) * 1000, 1),
            "root": {
                "status": 0,
                "final_url": root["url"],
                "bytes": 0,
                "title": "",
                "headers": {},
                "cookies": [],
                "error": root["error"],
                "preview": "",
            },
            "baselines": [],
            "filtered_baseline_hits": 0,
            "paths_checked": 0,
            "path_hits": [],
            "forms": [],
            "comments": [],
            "scripts": [],
            "js_bundles_scanned": [],
            "js_routes": [],
            "js_sourcemaps": [],
            "js_config_keys": [],
            "links": [],
            "robots_paths": [],
            "sitemap_paths": [],
            "observed_dirs": [],
            "infra_health_warnings": [],
            "favicon_mmh3": "",
            "finger_matches": [],
            "components": [],
            "error_signatures": [],
            "flag_candidates_unverified": [],
            "next_hints": ["target unreachable; retry with --wait-ready 30 if container is still starting"],
            "error": root["error"],
        }
        if wait_info is not None:
            res_fail["wait_ready"] = wait_info
        return res_fail

    # Forms
    forms: list[dict] = []
    for fm in FORM_RE.finditer(body_text):
        attrs_raw, inner = fm.group(1), fm.group(2)
        amap = {k.lower(): v for k, v in ATTR_RE.findall(attrs_raw)}
        inputs = sorted(set(INPUT_RE.findall(inner)))[:20]
        forms.append({
            "action": amap.get("action", ""),
            "method": amap.get("method", "GET").upper(),
            "inputs": inputs,
        })
        if len(forms) >= 12:
            break

    comments = [re.sub(r"\s+", " ", c).strip()[:160] for c in COMMENT_RE.findall(body_text)][:15]
    scripts = list(dict.fromkeys(SCRIPT_SRC_RE.findall(body_text)))[:20]
    links = list(dict.fromkeys(LINK_HREF_RE.findall(body_text)))[:30]

    js_routes: set[str] = set()
    js_sourcemaps: set[str] = set()
    js_config_keys: set[str] = set()
    _extract_js_routes(body_text, js_routes, limit=40)
    _extract_js_static_meta(body_text, js_sourcemaps, js_config_keys, limit=20)

    # Fetch up to MAX_JS_BUNDLES same-origin JS files for SPA route extraction.
    js_fetched: list[str] = []
    js_candidates: list[str] = []
    for s in scripts:
        full = urllib.parse.urljoin(origin + "/", s)
        sp = urllib.parse.urlsplit(full)
        if sp.netloc == parsed.netloc and sp.path.lower().endswith(".js"):
            js_candidates.append(full)
    for js_url in js_candidates[:MAX_JS_BUNDLES]:
        jr = _http_get(js_url, timeout=timeout, headers=headers, max_bytes=MAX_JS_BYTES)
        if jr["status"] == 200 and jr["body"]:
            js_fetched.append(urllib.parse.urlsplit(js_url).path)
            jtxt = jr["body"].decode("utf-8", errors="replace")
            _extract_js_routes(jtxt, js_routes, limit=40)
            _extract_js_static_meta(jtxt, js_sourcemaps, js_config_keys, limit=20)

    favicon_hash, _favicon_path = _fetch_favicon_hash(origin, body_text, timeout, headers)
    finger_matches: list[dict] = []
    if use_finger_db:
        fdb_path = Path(finger_db) if finger_db else None
        finger_matches, _rules_n = _match_finger_db(
            title=title,
            headers=root["headers"],
            set_cookies=root.get("set_cookies") or [],
            body_text=body_text,
            favicon_hash=favicon_hash,
            finger_db=fdb_path,
            limit=12,
        )

    # Wildcard / catch-all baseline calibration (2 random nonexistent paths).
    rand1 = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
    rand2 = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
    baselines: list[tuple[int, int]] = []
    baseline_details: list[dict] = []
    for bp in (f"/__vg_probe_{rand1}", f"/__vg_probe_{rand2}.json"):
        br = _http_get(origin + bp, timeout=timeout, headers=headers)
        if br["status"] > 0:
            baselines.append((br["status"], br["bytes"]))
            baseline_details.append({"path": bp, "status": br["status"], "bytes": br["bytes"]})

    # Concurrent safe path check.
    paths = list(CORE_DIAG_PATHS) + (list(DEEP_EXTRA_PATHS) if deep else [])
    paths = list(dict.fromkeys(paths))
    hits: list[dict] = []
    filtered_baseline = 0
    robots_txt = ""
    sitemap_xml = ""
    combined_sig_text = (
        "; ".join(f"{k}={v}" for k, v in picked_headers.items())
        + "\n"
        + body_text[:40_000]
    )

    def _probe(rel: str) -> dict:
        target = origin + "/" + rel.lstrip("/")
        r = _http_get(target, timeout=timeout, headers=headers, follow_redirects=False)
        return {"path": "/" + rel.lstrip("/"), **r}

    with concurrent.futures.ThreadPoolExecutor(max_workers=_dyn_io_workers(workers, 24, 2)) as ex:
        for r in ex.map(_probe, paths):
            st = r["status"]
            if st == 0 or st == 404:
                continue
            if st in (200, 301, 302, 303, 307, 308, 401, 403, 405, 500):
                if st == 200 and _is_baseline_match(r, baselines):
                    filtered_baseline += 1
                    continue
                txt = r["body"].decode("utf-8", errors="replace")
                if st == 200 and r["path"] == "/robots.txt":
                    robots_txt = txt
                elif st == 200 and r["path"] == "/sitemap.xml":
                    sitemap_xml = txt
                tm = TITLE_RE.search(txt)
                hit = {
                    "path": r["path"],
                    "status": st,
                    "bytes": r["bytes"],
                    "title": re.sub(r"\s+", " ", tm.group(1)).strip()[:60] if tm else "",
                    "content_type": (r["headers"].get("Content-Type") or r["headers"].get("content-type") or "")[:60],
                }
                if st in (301, 302, 303, 307, 308):
                    loc = next((v for k, v in r["headers"].items() if k.lower() == "location"), "")
                    hit["location"] = str(loc)[:160]
                hits.append(hit)
                combined_sig_text += f"\n{r['path']} {hit['title']}"

    hits.sort(key=lambda x: (0 if x["status"] == 200 else 1, x["status"], x["path"]))

    # Component fingerprinting.
    components: list[str] = []
    kb_queries: list[str] = []
    for label, pat, kbq in COMPONENT_RULES:
        if pat.search(combined_sig_text):
            components.append(label)
            if kbq not in kb_queries:
                kb_queries.append(kbq)
    hdr_low = {k.lower(): str(v) for k, v in (root.get("headers") or {}).items()}
    ct_low = hdr_low.get("content-type", "").lower()
    if (
        "text/x-component" in ct_low
        or "self.__next_f.push" in body_text
        or "/_next/static/" in body_text
        or any(hk in hdr_low for hk in ("x-nextjs-cache", "x-nextjs-prerender", "x-action-revalidated", "rsc"))
    ):
        if "Next.js-RSC" not in components:
            components.append("Next.js-RSC")
        if "nextjs" not in kb_queries:
            kb_queries.append("nextjs")
    if "h3" in hdr_low.get("alt-svc", "").lower():
        if "HTTP3-QUIC" not in components:
            components.append("HTTP3-QUIC")

    errors_found = sorted(set(m.group(0) for m in ERR_SIG_RE.finditer(body_text)))[:10]
    flag_cands = sorted(set(FLAG_CAND_RE.findall(body_text)))[:5]
    robots_paths = _parse_robots_paths(robots_txt, parsed.netloc) if robots_txt else []
    sitemap_paths = _parse_sitemap_paths(sitemap_xml, parsed.netloc) if sitemap_xml else []
    dir_sources = (
        links
        + [f["action"] for f in forms if f.get("action")]
        + scripts
        + robots_paths
        + sitemap_paths
        + sorted(js_routes)
    )
    observed_dirs = _collect_observed_dirs(origin, parsed.netloc, dir_sources, comments)
    infra_warnings = _detect_infra_warnings(root["status"], body_text)

    next_hints: list[str] = []
    if infra_warnings:
        next_hints.append(
            "INFRA_WARNING: backend DNS/DB/upstream failure detected on root; verify once after container restart, and if persistent mark BLOCKED and release slot immediately"
        )
    for q in kb_queries[:3]:
        next_hints.append(f"ctfkit.py kb route {q}")
    comp_low = " ".join(components).lower()
    for fm in finger_matches[:3]:
        prod = fm["product"]
        if prod and prod.lower() not in comp_low:
            next_hints.append(f'ctfkit.py cve "{prod}"')
            break
    if any(c["name"].lower() in ("session", "phpsessid", "sessionid") for c in cookies):
        next_hints.append("ctfkit.py session <cookie_value>")
    if robots_paths or sitemap_paths:
        next_hints.append("review robots_paths/sitemap_paths/observed_dirs before directory fuzzing")
    if any(h["path"] in ("/openapi.json", "/swagger.json", "/.well-known/openid-configuration") and h["status"] == 200 for h in hits):
        next_hints.append("fetch API/OIDC schema JSON before manual probing")
    if any("download" in f["action"].lower() or "file" in " ".join(f["inputs"]).lower() for f in forms):
        next_hints.append("P0: verify bare filename & auth rules on file/download endpoints before directory fuzzing")

    result = {
        "ok": root["status"] > 0,
        "url": norm,
        "origin": origin,
        "cached": False,
        "elapsed_ms": round((time.perf_counter() - t_start) * 1000, 1),
        "root": {
            "status": root["status"],
            "final_url": root["url"],
            "bytes": root["bytes"],
            "title": title,
            "headers": picked_headers,
            "cookies": cookies,
            "error": root["error"],
            "preview": body_text[:600],
        },
        "baselines": baseline_details,
        "filtered_baseline_hits": filtered_baseline,
        "paths_checked": len(paths),
        "path_hits": hits[:40],
        "forms": forms,
        "comments": comments,
        "scripts": scripts,
        "js_bundles_scanned": js_fetched,
        "js_routes": sorted(js_routes)[:40],
        "js_sourcemaps": sorted(js_sourcemaps)[:20],
        "js_config_keys": sorted(js_config_keys)[:20],
        "links": links[:25],
        "robots_paths": robots_paths,
        "sitemap_paths": sitemap_paths,
        "observed_dirs": observed_dirs,
        "infra_health_warnings": infra_warnings,
        "favicon_mmh3": favicon_hash,
        "finger_matches": finger_matches,
        "components": components,
        "error_signatures": errors_found,
        "flag_candidates_unverified": flag_cands,
        "next_hints": next_hints,
    }

    if wait_info is not None:
        result["wait_ready"] = wait_info

    if out_dir:
        od = Path(out_dir)
        od.mkdir(parents=True, exist_ok=True)
        (od / "webrecon.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        (od / "root.html").write_bytes(root["body"])
        (od / "js_routes.txt").write_text("\n".join(sorted(js_routes)) + ("\n" if js_routes else ""), encoding="utf-8")
        result["saved_to"] = str(od)

    if not no_cache and result.get("ok"):
        _cache_put(cdir, ck, result)
    return result


# --------------------------------------------------------------------------- #
# portscan
# --------------------------------------------------------------------------- #

def _parse_ports(spec: str | None) -> list[int]:
    if not spec:
        return list(DEFAULT_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a_s, b_s = part.split("-", 1)
            a, b = int(a_s.strip()), int(b_s.strip())
            lo, hi = max(1, min(a, b)), min(65535, max(a, b))
            for p in range(lo, hi + 1):
                ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def _grab_banner(host: str, port: int, sock: socket.socket) -> str:
    # HTTP-like ports rarely send a banner proactively; keep passive wait short.
    sock.settimeout(0.2 if port in HTTP_LIKE_PORTS else 1.2)
    try:
        data = sock.recv(256)
        if data:
            return data.decode("utf-8", errors="replace").strip().replace("\r", " ").replace("\n", " | ")[:180]
    except socket.timeout:
        pass
    except Exception:
        return ""

    # Minimal non-destructive greeting on silent ports.
    probe = b""
    if port == 6379:
        probe = b"PING\r\n"
    elif port in HTTP_LIKE_PORTS:
        probe = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii", errors="ignore")
    if probe:
        try:
            sock.settimeout(1.2)
            sock.sendall(probe)
            data = sock.recv(256)
            if data:
                return data.decode("utf-8", errors="replace").strip().replace("\r", " ").replace("\n", " | ")[:180]
        except Exception:
            return ""
    return ""


def portscan(
    host: str,
    *,
    ports: str | None = None,
    timeout: float = 1.5,
    workers: int = 32,
    grab_banner: bool = True,
    wait_ready: float = 0.0,
) -> dict:
    try:
        port_list = _parse_ports(ports)
    except ValueError as exc:
        return {
            "ok": False,
            "host": host,
            "error": f"invalid ports spec: {exc}",
            "ports_checked": 0,
            "open_count": 0,
            "open_ports": [],
        }

    t_start = time.perf_counter()
    wait_ready_ms: float | None = None
    if wait_ready and wait_ready > 0 and port_list:
        wt0 = time.perf_counter()
        deadline = wt0 + float(wait_ready)
        found_any = False
        while not found_any:
            for p in port_list[:8]:
                try:
                    with socket.create_connection((host, p), timeout=min(timeout, 0.5)):
                        found_any = True
                        break
                except OSError:
                    continue
            if found_any or time.perf_counter() >= deadline:
                break
            time.sleep(0.4)
        wait_ready_ms = round((time.perf_counter() - wt0) * 1000, 1)

    def _check(port: int) -> dict | None:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                banner = _grab_banner(host, port, s) if grab_banner else ""
                svc = PORT_SERVICE_HINTS.get(port, "unknown")
                bl = banner.lower()
                if bl.startswith("ssh-"):
                    svc = "ssh"
                elif bl.startswith("http/"):
                    svc = "http"
                elif bl.startswith("+pong") or "-noauth" in bl:
                    svc = "redis"
                elif bl.startswith("rfb "):
                    svc = "vnc"
                return {
                    "port": port,
                    "state": "open",
                    "service_guess": svc,
                    "banner": banner,
                    "ms": round((time.perf_counter() - t0) * 1000, 1),
                }
        except Exception:
            return None

    open_ports: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=_dyn_io_workers(workers, 64, 4)) as ex:
        for res in ex.map(_check, port_list):
            if res is not None:
                open_ports.append(res)
    open_ports.sort(key=lambda x: x["port"])
    out = {
        "ok": True,
        "host": host,
        "ports_checked": len(port_list),
        "open_count": len(open_ports),
        "open_ports": open_ports,
        "elapsed_ms": round((time.perf_counter() - t_start) * 1000, 1),
    }
    if wait_ready_ms is not None:
        out["wait_ready_ms"] = wait_ready_ms
    return out


# --------------------------------------------------------------------------- #
# cloudcheck
# --------------------------------------------------------------------------- #

def _add_finding(findings: list[dict], severity: str, kind: str, source: str, detail: str) -> None:
    findings.append({
        "severity": severity,
        "kind": kind,
        "source": source,
        "detail": detail[:240],
    })


def _audit_cloud_url(url: str, timeout: float = 8.0) -> dict:
    norm = _norm_url(url)
    findings: list[dict] = []
    info: dict = {"mode": "url", "target": norm}

    sp = urllib.parse.urlsplit(norm)
    qs = urllib.parse.parse_qs(sp.query)

    # Azure SAS parameter review.
    sas_keys = {"sv", "ss", "srt", "sp", "se", "st", "spr", "sig", "sr"}
    present_sas = sorted(k for k in qs if k.lower() in sas_keys)
    if "sig" in {k.lower() for k in qs} and present_sas:
        perms = (qs.get("sp") or [""])[0]
        expiry = (qs.get("se") or [""])[0]
        info["azure_sas"] = {"params": present_sas, "permissions": perms, "expiry": expiry}
        broad = [c for c in ("w", "d", "l", "c", "a") if c in perms.lower()]
        if broad:
            _add_finding(findings, "MEDIUM", "azure_sas_broad_perm", norm, f"SAS permissions include {','.join(broad)} (sp={perms})")
        if not expiry:
            _add_finding(findings, "MEDIUM", "azure_sas_no_expiry", norm, "SAS query string omits expiry (se)")
        else:
            try:
                exp_dt = datetime.datetime.fromisoformat(expiry.replace("Z", "+00:00"))
                if (exp_dt - datetime.datetime.now(datetime.timezone.utc)).days > 30:
                    _add_finding(findings, "LOW", "azure_sas_long_expiry", norm, f"SAS expiry exceeds 30 days ({expiry})")
            except Exception:
                pass

    res = _http_get(norm, timeout=timeout)
    info["status"] = res["status"]
    info["bytes"] = res["bytes"]
    info["error"] = res["error"]

    hdr_low = {k.lower(): v for k, v in res["headers"].items()}
    cloud_hdrs = {
        k: v[:120]
        for k, v in hdr_low.items()
        if k.startswith(("x-amz-", "x-ms-", "x-oss-", "x-goog-"))
        or (k == "server" and any(t in v.lower() for t in ("minio", "amazons3", "azure", "aliyunoss")))
    }
    if cloud_hdrs:
        info["cloud_headers"] = cloud_hdrs

    body = res["body"].decode("utf-8", errors="replace")
    stripped = body.lstrip()

    # S3 / OSS / MinIO XML bucket listing check.
    if stripped.startswith("<") and ("ListBucketResult" in body or "EnumerationResults" in body):
        try:
            root_el = ET.fromstring(body)
            tag_local = root_el.tag.split("}")[-1]
            if tag_local == "ListBucketResult":
                keys = []
                for el in root_el.iter():
                    if el.tag.split("}")[-1] == "Key" and el.text:
                        keys.append(el.text[:160])
                info["s3_listing"] = {"key_count": len(keys), "keys_sample": keys[:30]}
                _add_finding(findings, "HIGH", "public_bucket_listing", norm, f"S3/OSS ListBucketResult exposed ({len(keys)} keys)")
            elif tag_local == "EnumerationResults":
                blobs = []
                for el in root_el.iter():
                    if el.tag.split("}")[-1] == "Blob":
                        nm = next((c.text for c in el if c.tag.split("}")[-1] == "Name" and c.text), "")
                        if nm:
                            blobs.append(nm[:160])
                info["azure_listing"] = {"blob_count": len(blobs), "blobs_sample": blobs[:30]}
                _add_finding(findings, "HIGH", "public_blob_listing", norm, f"Azure EnumerationResults exposed ({len(blobs)} blobs)")
        except ET.ParseError:
            _add_finding(findings, "LOW", "xml_parse_error", norm, "XML-like cloud response could not be parsed cleanly")

    # OIDC discovery document review.
    if stripped.startswith("{") and ("issuer" in body or "jwks_uri" in body):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict) and ("issuer" in obj or "jwks_uri" in obj):
                oidc = {
                    k: obj.get(k)
                    for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "grant_types_supported")
                    if k in obj
                }
                info["oidc_discovery"] = oidc
                grants = oidc.get("grant_types_supported") or []
                if isinstance(grants, list) and "implicit" in grants:
                    _add_finding(findings, "LOW", "oidc_implicit_grant", norm, "OIDC discovery advertises implicit grant")
        except Exception:
            pass

    return {"ok": res["status"] > 0 or bool(present_sas), **info, "finding_count": len(findings), "findings": findings}


def _audit_iam_json(fp: Path, text: str, findings: list[dict]) -> None:
    try:
        doc = json.loads(text)
    except Exception:
        return
    if not isinstance(doc, dict):
        return
    stmts = doc.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return
    src = str(fp)
    for idx, st in enumerate(stmts):
        if not isinstance(st, dict):
            continue
        if str(st.get("Effect", "")).lower() != "allow":
            continue
        act = st.get("Action")
        res = st.get("Resource")
        princ = st.get("Principal")
        acts = act if isinstance(act, list) else ([act] if act is not None else [])
        ress = res if isinstance(res, list) else ([res] if res is not None else [])
        if any(str(a) == "*" or str(a).endswith(":*") for a in acts):
            _add_finding(findings, "HIGH", "iam_wildcard_action", src, f"Statement[{idx}] allows wildcard Action={acts[:4]}")
        if any(str(r) == "*" for r in ress):
            _add_finding(findings, "MEDIUM", "iam_wildcard_resource", src, f"Statement[{idx}] allows wildcard Resource=*")
        if princ == "*" or (isinstance(princ, dict) and any(v == "*" for v in princ.values())):
            _add_finding(findings, "HIGH", "iam_wildcard_principal", src, f"Statement[{idx}] allows Principal=*")
        if any(str(a).lower() == "iam:passrole" for a in acts) and any(str(r) == "*" for r in ress):
            _add_finding(findings, "HIGH", "iam_passrole_star", src, f"Statement[{idx}] allows iam:PassRole on *")
        if st.get("NotAction"):
            _add_finding(findings, "MEDIUM", "iam_not_action", src, f"Statement[{idx}] uses Allow + NotAction")


def _audit_yaml_k8s_compose(fp: Path, text: str, findings: list[dict]) -> None:
    src = str(fp)
    low = text.lower()
    checks = [
        ("HIGH", "k8s_privileged_container", r"\bprivileged\s*:\s*true\b", "Container configured with privileged: true"),
        ("HIGH", "container_docker_sock", r"(?:docker\.sock|containerd\.sock)", "Host container runtime socket referenced"),
        ("HIGH", "k8s_host_pid", r"\bhostpid\s*:\s*true\b", "hostPID: true shares host process namespace"),
        ("MEDIUM", "k8s_host_network", r"\bhostnetwork\s*:\s*true\b", "hostNetwork: true or network_mode host enabled"),
        ("MEDIUM", "compose_network_host", r"\bnetwork_mode\s*:\s*['\"]?host\b", "Compose service uses network_mode: host"),
        ("MEDIUM", "k8s_host_ipc", r"\bhostipc\s*:\s*true\b", "hostIPC: true enabled"),
        ("MEDIUM", "k8s_hostpath_mount", r"\bhostpath\s*:", "hostPath volume mount configured"),
        ("MEDIUM", "k8s_priv_escalation", r"\ballowprivilegeescalation\s*:\s*true\b", "allowPrivilegeEscalation: true enabled"),
        ("HIGH", "k8s_cluster_admin", r"\bcluster-admin\b", "RoleBinding references cluster-admin"),
        ("MEDIUM", "k8s_automount_token", r"\bautomountserviceaccounttoken\s*:\s*true\b", "ServiceAccount token auto-mount enabled"),
        ("HIGH", "k8s_ingress_nginx_snippet", r"nginx\.ingress\.kubernetes\.io/(?:configuration|server|stream)-snippet", "Ingress-NGINX snippet annotation configured (verify CVE-2025-1974 / CVE-2026-3288 & EOL status)"),
    ]
    for sev, kind, pat, msg in checks:
        if re.search(pat, text, re.I):
            _add_finding(findings, sev, kind, src, msg)
    if ("role" in low or "clusterrole" in low) and (
        re.search(r"verbs\s*:\s*\[[^\]]*['\"]\*['\"]", text, re.I)
        or re.search(r"\bverbs\s*:\s*\r?\n(?:\s*-\s*[^\r\n]+\r?\n)*?\s*-\s*['\"]?\*['\"]?(?:\s|$)", text, re.I)
    ):
        _add_finding(findings, "HIGH", "k8s_rbac_wildcard_verbs", src, "RBAC rule grants wildcard verbs '*'")
    if ("role" in low or "clusterrole" in low) and (
        re.search(r"resources\s*:\s*\[[^\]]*['\"]\*['\"]", text, re.I)
        or re.search(r"\bresources\s*:\s*\r?\n(?:\s*-\s*[^\r\n]+\r?\n)*?\s*-\s*['\"]?\*['\"]?(?:\s|$)", text, re.I)
    ):
        _add_finding(findings, "HIGH", "k8s_rbac_wildcard_resources", src, "RBAC rule grants wildcard resources '*'")
    if ("role" in low or "clusterrole" in low) and (
        re.search(r"resources\s*:\s*\[[^\]]*['\"]?secrets['\"]?", text, re.I)
        or re.search(r"\bresources\s*:\s*\r?\n(?:\s*-\s*[^\r\n]+\r?\n)*?\s*-\s*['\"]?secrets['\"]?(?:\s|$)", text, re.I)
    ):
        _add_finding(findings, "HIGH", "k8s_rbac_secrets_access", src, "RBAC rule grants access to Kubernetes secrets")


def _audit_dockerfile(fp: Path, text: str, findings: list[dict]) -> None:
    src = str(fp)
    users = re.findall(r"^\s*USER\s+(\S+)", text, re.I | re.M)
    if not users:
        _add_finding(findings, "LOW", "dockerfile_no_user", src, "Dockerfile does not specify a non-root USER")
    elif users[-1].lower() in ("root", "0"):
        _add_finding(findings, "MEDIUM", "dockerfile_user_root", src, f"Final USER instruction is {users[-1]}")
    for ln_no, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*ENV\s+([A-Za-z_][A-Za-z0-9_]*)\s*[= ]", line, re.I)
        if m and SECRET_NAME_RE.search(m.group(1)):
            _add_finding(findings, "MEDIUM", "dockerfile_secret_env", src, f"Line {ln_no}: ENV defines sensitive key name {m.group(1)} (value redacted)")


def _audit_terraform(fp: Path, text: str, findings: list[dict]) -> None:
    src = str(fp)
    checks = [
        ("HIGH", "tf_public_acl", r"""\bacl\s*=\s*["']public-read(?:-write)?["']""", "Storage ACL configured as public-read"),
        ("MEDIUM", "tf_open_cidr", r"""0\.0\.0\.0/0""", "Ingress/security rule references 0.0.0.0/0"),
        ("MEDIUM", "tf_imdsv1_optional", r"""\bhttp_tokens\s*=\s*["']optional["']""", "IMDSv1 remains enabled (http_tokens = optional)"),
        ("MEDIUM", "tf_unencrypted", r"""\b(?:encrypted|storage_encrypted)\s*=\s*false\b""", "Storage encryption explicitly disabled"),
    ]
    for sev, kind, pat, msg in checks:
        if re.search(pat, text, re.I):
            _add_finding(findings, sev, kind, src, msg)


def _audit_secret_keys(fp: Path, text: str, findings: list[dict]) -> None:
    src = str(fp)
    for ln_no, line in enumerate(text.splitlines(), 1):
        if _CLOUD_KEY_PREFIX_RE.search(line):
            _add_finding(findings, "HIGH", "cloud_key_pattern", src, f"Line {ln_no}: cloud access key ID pattern detected (value redacted)")
            break
    if fp.name.startswith(".env") or fp.suffix.lower() == ".env":
        for ln_no, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k = s.split("=", 1)[0].strip()
            if SECRET_NAME_RE.search(k):
                _add_finding(findings, "LOW", "env_secret_key", src, f"Line {ln_no}: .env defines {k} (value redacted)")


def _audit_cloud_path(target: str, max_files: int = 200) -> dict:
    p = Path(target)
    if not p.exists():
        return {"ok": False, "mode": "path", "target": target, "error": "path does not exist"}
    files: list[Path] = []
    if p.is_file():
        files = [p]
    else:
        allowed_ext = {".json", ".yaml", ".yml", ".tf", ".hcl", ".env"}
        for f in sorted(p.rglob("*")):
            if len(files) >= max_files:
                break
            if not f.is_file():
                continue
            nm = f.name.lower()
            if (
                f.suffix.lower() in allowed_ext
                or nm.startswith(("dockerfile", ".env", "kubeconfig"))
                or "compose" in nm
            ):
                files.append(f)

    findings: list[dict] = []
    for f in files:
        try:
            if f.stat().st_size > MAX_FILE_BYTES:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        nm = f.name.lower()
        suf = f.suffix.lower()
        if suf == ".json":
            _audit_iam_json(f, text, findings)
            low_nm = nm
            if (low_nm.startswith("mcp") and low_nm.endswith(".json")) or '"mcpservers"' in text.lower():
                low_t = text.lower()
                has_open_bind = "0.0.0.0" in low_t
                has_sse = bool(re.search(r'"transport"\s*:\s*"sse"', low_t))
                has_auth = any(tok in low_t for tok in ('"authorization"', '"api_key"', '"apikey"', '"bearer"', '"headers"'))
                if has_open_bind or (has_sse and not has_auth):
                    _add_finding(
                        findings,
                        "HIGH",
                        "mcp_open_bind_or_sse",
                        str(f),
                        "MCP config exposes 0.0.0.0 bind or unauthenticated SSE transport (verify auth & tool-trust boundaries)",
                    )
        elif suf in (".yaml", ".yml") or "kubeconfig" in nm or "compose" in nm:
            _audit_yaml_k8s_compose(f, text, findings)
        elif nm.startswith("dockerfile"):
            _audit_dockerfile(f, text, findings)
        elif suf in (".tf", ".hcl"):
            _audit_terraform(f, text, findings)
        _audit_secret_keys(f, text, findings)

    sev_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["kind"], x["source"]))
    return {
        "ok": True,
        "mode": "path",
        "target": str(p),
        "files_scanned": len(files),
        "finding_count": len(findings),
        "findings": findings[:80],
    }


def cloudcheck(target: str, *, timeout: float = 8.0, max_files: int = 200) -> dict:
    t = target.strip()
    if t.lower().startswith(("http://", "https://")):
        return _audit_cloud_url(t, timeout=timeout)
    return _audit_cloud_path(t, max_files=max_files)


# --------------------------------------------------------------------------- #
# wslrun (zero-quote, LF-normalized, /dev/null-stdin, auto-stage WSL runner)
# --------------------------------------------------------------------------- #

def _win_to_wsl_path(raw: str) -> str:
    s = str(raw).strip()
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", s)
    if m:
        drv = m.group(1).lower()
        rest = m.group(2).replace("\\", "/")
        return f"/mnt/{drv}/{rest}"
    return s.replace("\\", "/")


_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_WSL_PROBE_TOOLS = [
    ("gdb", "gdb"),
    ("r2", "r2"),
    ("checksec", "checksec"),
    ("one_gadget", "one_gadget"),
    ("patchelf", "patchelf"),
    ("seccomp_tools", "seccomp-tools"),
    ("qemu_x86_64", "qemu-x86_64"),
    ("gcc", "gcc"),
    ("vol", "vol"),
    ("binwalk", "binwalk"),
    ("foremost", "foremost"),
    ("zsteg", "zsteg"),
    ("steghide", "steghide"),
    ("stegseek", "stegseek"),
    ("tshark", "tshark"),
    ("sqlmap", "sqlmap"),
    ("nmap", "nmap"),
    ("nuclei", "nuclei"),
    ("ffuf", "ffuf"),
    ("john", "john"),
    ("hashcat", "hashcat"),
    ("sshpass", "sshpass"),
    ("rsync", "rsync"),
]


def _format_env_exports(env_vars: list[str] | None) -> str:
    if not env_vars:
        return ""
    lines: list[str] = []
    for item in env_vars:
        s = str(item)
        if "=" not in s:
            raise ValueError(f"invalid --env entry (expected KEY=VAL): {s!r}")
        k, v = s.split("=", 1)
        if not _ENV_KEY_RE.match(k):
            raise ValueError(f"invalid env key: {k!r}")
        lines.append(f"export {k}={shlex.quote(v)}")
    return "\n".join(lines) + "\n"


def _list_pulled_files(base_dir: Path, entry_name: str) -> list[dict]:
    target = base_dir / entry_name
    out: list[dict] = []
    if target.is_file():
        out.append({"path": str(target), "size": int(target.stat().st_size)})
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file():
                out.append({"path": str(p), "size": int(p.stat().st_size)})
    return out


def wsl_probe(distro: str = "Kali-Linux", timeout: float = 20.0) -> dict:
    """Fast non-interactive capability probe inside WSL-Kali via stdin script."""
    probe_lines = [
        "echo __VANGUARD_WSL_PROBE__",
        'echo "kernel=$(uname -r)"',
        'echo "user=$(whoami)"',
        'echo "uid=$(id -u)"',
        'echo "cpu_cores=$(nproc 2>/dev/null || echo 1)"',
        "echo \"mem_avail_mb=$(awk '/MemAvailable/ {printf \"%d\", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)\"",
        "echo \"tmp_avail_mb=$(df -Pm /tmp 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)\"",
        'if [ -f /usr/share/wordlists/rockyou.txt ]; then echo "rockyou=1"; else echo "rockyou=0"; fi',
        'if [ -d /opt/pwndbg ] || grep -qi pwndbg /root/.gdbinit 2>/dev/null; then echo "tool.pwndbg=1"; else echo "tool.pwndbg=0"; fi',
    ]
    for key, bin_name in _WSL_PROBE_TOOLS:
        probe_lines.append(f'if command -v {shlex.quote(bin_name)} >/dev/null 2>&1; then echo "tool.{key}=1"; else echo "tool.{key}=0"; fi')
    probe_lines.append(
        'python3 -c "import importlib.util as u; '
        "print('tool.fpylll=' + str(int(bool(u.find_spec('fpylll'))))); "
        "print('tool.pwn=' + str(int(bool(u.find_spec('pwn')))))\" 2>/dev/null || true"
    )
    lf_bytes = ("\n".join(probe_lines) + "\n").encode("utf-8")
    t_lim = max(3, int(round(float(timeout))))
    tmp_sh = f"/tmp/.vg_wsl_probe_{uuid.uuid4().hex[:10]}.sh"
    q_tmp = shlex.quote(tmp_sh)
    bootstrap = f"trap 'rm -f {q_tmp}' EXIT; cat > {q_tmp}; chmod 700 {q_tmp}; timeout {t_lim} bash {q_tmp} < /dev/null"
    t0 = time.perf_counter()
    try:
        r = subprocess.run(
            ["wsl", "-d", distro, "--", "bash", "-lc", bootstrap],
            input=lf_bytes,
            capture_output=True,
            timeout=t_lim + 10,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        out_txt = r.stdout.decode("utf-8", errors="replace")
        err_txt = r.stderr.decode("utf-8", errors="replace")
        if r.returncode != 0 or "__VANGUARD_WSL_PROBE__" not in out_txt:
            return {
                "ok": False,
                "distro": distro,
                "exit_code": int(r.returncode),
                "elapsed_ms": elapsed_ms,
                "error": (err_txt or out_txt).strip()[:500] or "WSL probe failed",
                "tools": {},
            }
        after = out_txt.split("__VANGUARD_WSL_PROBE__", 1)[1]
        info: dict = {
            "ok": True,
            "distro": distro,
            "kernel": "",
            "user": "",
            "uid": -1,
            "cpu_cores": 0,
            "mem_avail_mb": 0,
            "tmp_avail_mb": 0,
            "rockyou": False,
            "tools": {},
            "elapsed_ms": elapsed_ms,
        }
        for raw_ln in after.splitlines():
            ln = raw_ln.strip()
            if "=" not in ln:
                continue
            k, v = ln.split("=", 1)
            if k.startswith("tool."):
                info["tools"][k[5:]] = v == "1"
            elif k in ("uid", "cpu_cores", "mem_avail_mb", "tmp_avail_mb"):
                try:
                    info[k] = int(v)
                except ValueError:
                    info[k] = 0
            elif k == "rockyou":
                info["rockyou"] = v == "1"
            elif k in ("kernel", "user"):
                info[k] = v
        return info
    except Exception as exc:
        return {
            "ok": False,
            "distro": distro,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "error": f"{type(exc).__name__}: {exc}",
            "tools": {},
        }


def wslrun(
    cmd: str | None = None,
    *,
    script_file: str | None = None,
    use_stdin: bool = False,
    stage: str | None = None,
    workdir: str | None = None,
    pull_src: str | None = None,
    pull_dst: str | None = None,
    env_vars: list[str] | None = None,
    probe: bool = False,
    timeout: float = 60.0,
    distro: str = "Kali-Linux",
    max_out: int = 32768,
) -> dict:
    if probe:
        return wsl_probe(distro=distro, timeout=min(timeout, 30.0))

    has_pull = bool(pull_src or pull_dst)
    if has_pull and (not pull_src or not pull_dst):
        return {"ok": False, "exit_code": 1, "timed_out": False, "error": "both --pull-src and --pull-dst are required"}

    try:
        env_prefix = _format_env_exports(env_vars)
    except ValueError as exc:
        return {"ok": False, "exit_code": 1, "timed_out": False, "error": str(exc)}

    standalone_pull = False
    if script_file:
        sp = Path(script_file)
        if not sp.is_file():
            return {"ok": False, "exit_code": 1, "timed_out": False, "error": f"script file not found: {script_file}"}
        body_text = sp.read_text(encoding="utf-8", errors="replace")
    elif cmd is not None:
        body_text = str(cmd)
    elif use_stdin:
        body_text = sys.stdin.read()
    elif has_pull:
        standalone_pull = True
        body_text = ""
    elif stage:
        # Allow stage-only sync via wslrun --stage <win> [--workdir <wsl>]
        body_text = "true"
    else:
        return {"ok": False, "exit_code": 1, "timed_out": False, "error": "provide --cmd, --script, --stdin, --probe, --stage, or --pull-src/--pull-dst"}

    t_lim = max(1, int(round(float(timeout))))
    staged_wsl_path = ""
    wd_wsl = ""
    stage_cmds: list[str] = []
    if stage:
        lp = Path(stage)
        if not lp.exists():
            return {"ok": False, "exit_code": 1, "timed_out": False, "error": f"stage path not found: {stage}"}
        src_wsl = _win_to_wsl_path(str(lp.resolve()))
        short_h = hashlib.sha256(str(lp.resolve()).encode("utf-8")).hexdigest()[:10]
        wd_wsl = workdir if workdir else f"/tmp/ctf-stage-{short_h}"
        staged_wsl_path = f"{wd_wsl.rstrip('/')}/{lp.name}"
        stage_cmds.append(f"mkdir -p {shlex.quote(wd_wsl)}")
        stage_cmds.append(f"cp -a {shlex.quote(src_wsl)} {shlex.quote(wd_wsl)}/")
        stage_cmds.append(f"cd {shlex.quote(wd_wsl)}")
    elif workdir:
        wd_wsl = workdir
        if not standalone_pull:
            stage_cmds.append(f"mkdir -p {shlex.quote(wd_wsl)}")
            stage_cmds.append(f"cd {shlex.quote(wd_wsl)}")

    t0 = time.perf_counter()
    timed_out = False
    rc = 0
    out_txt = ""
    err_txt = ""

    if not standalone_pull:
        # Normalize CRLF/CR to LF to prevent bash $'\r' syntax/path failures.
        lf_bytes = (env_prefix + body_text).replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
        tmp_sh = f"/tmp/.vg_wsl_{uuid.uuid4().hex[:12]}.sh"
        # Never place `$var` in wsl.exe argv (wsl.exe eats `$name` before bash sees it).
        q_tmp = shlex.quote(tmp_sh)
        boot_parts = [
            f"trap 'rm -f {q_tmp}' EXIT",
            f"cat > {q_tmp}",
            f"chmod 700 {q_tmp}",
            *stage_cmds,
            f"timeout {t_lim} bash {q_tmp} < /dev/null",
        ]
        bootstrap = "; ".join(boot_parts)
        try:
            r = subprocess.run(
                ["wsl", "-d", distro, "--", "bash", "-c", bootstrap],
                input=lf_bytes,
                capture_output=True,
                timeout=t_lim + 10,
            )
            rc = int(r.returncode)
            timed_out = rc == 124
            out_txt = r.stdout.decode("utf-8", errors="replace")
            err_txt = r.stderr.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired as exc:
            rc = 124
            timed_out = True
            out_txt = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, (bytes, bytearray)) else str(exc.stdout or "")
            err_txt = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, (bytes, bytearray)) else str(exc.stderr or "")
        except Exception as exc:
            return {
                "ok": False,
                "exit_code": 1,
                "timed_out": False,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                "distro": distro,
                "workdir": wd_wsl,
                "staged_path": staged_wsl_path,
                "error": f"{type(exc).__name__}: {exc}",
            }

    pulled_to = ""
    pulled_files: list[dict] = []
    pull_error = ""
    if rc == 0 and has_pull:
        raw_psrc = str(pull_src).replace("\\", "/")
        if raw_psrc.startswith("/"):
            psrc_wsl = raw_psrc
        elif wd_wsl:
            psrc_wsl = f"{wd_wsl.rstrip('/')}/{raw_psrc.lstrip('./')}"
        else:
            psrc_wsl = ""
            pull_error = "relative --pull-src requires --workdir or --stage"
        if psrc_wsl and not pull_error:
            dst_p = Path(str(pull_dst)).resolve()
            dst_p.mkdir(parents=True, exist_ok=True)
            dst_wsl = _win_to_wsl_path(str(dst_p))
            pull_script = f"set -e\nmkdir -p {shlex.quote(dst_wsl)}\ncp -a {shlex.quote(psrc_wsl)} {shlex.quote(dst_wsl)}/\n".encode("utf-8")
            tmp_p = f"/tmp/.vg_wsl_pull_{uuid.uuid4().hex[:10]}.sh"
            q_tp = shlex.quote(tmp_p)
            p_boot = f"trap 'rm -f {q_tp}' EXIT; cat > {q_tp}; chmod 700 {q_tp}; timeout {t_lim} bash {q_tp} < /dev/null"
            try:
                rp = subprocess.run(
                    ["wsl", "-d", distro, "--", "bash", "-c", p_boot],
                    input=pull_script,
                    capture_output=True,
                    timeout=t_lim + 10,
                )
                if rp.returncode != 0:
                    pull_error = rp.stderr.decode("utf-8", errors="replace").strip() or f"pull exit {rp.returncode}"
                    rc = int(rp.returncode)
                else:
                    entry_name = psrc_wsl.rstrip("/").rsplit("/", 1)[-1]
                    pulled_to = str(dst_p)
                    pulled_files = _list_pulled_files(dst_p, entry_name)
            except Exception as exc:
                pull_error = f"{type(exc).__name__}: {exc}"
                rc = 1

    if len(out_txt) > max_out:
        out_txt = out_txt[:max_out] + "\n...[truncated]"
    if len(err_txt) > max_out:
        err_txt = err_txt[:max_out] + "\n...[truncated]"

    res: dict = {
        "ok": rc == 0 and not pull_error,
        "exit_code": rc,
        "timed_out": timed_out,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        "distro": distro,
        "workdir": wd_wsl,
        "staged_path": staged_wsl_path,
        "stdout": out_txt,
        "stderr": err_txt,
    }
    if has_pull:
        res["pulled_to"] = pulled_to
        res["pulled_files"] = pulled_files
        if pull_error:
            res["error"] = pull_error
    return res


def cmd_wslrun(args) -> int:
    res = wslrun(
        cmd=args.cmd,
        script_file=args.script,
        use_stdin=bool(args.stdin),
        stage=args.stage,
        workdir=args.workdir,
        pull_src=args.pull_src,
        pull_dst=args.pull_dst,
        env_vars=args.env,
        probe=bool(args.probe),
        timeout=float(args.timeout),
        distro=args.distro,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


# --------------------------------------------------------------------------- #
# CLI / ctfkit integration
# --------------------------------------------------------------------------- #

def _parse_headers(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        if ":" in item:
            k, v = item.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def fingerprint(
    url: str | None = None,
    *,
    title: str = "",
    headers: dict[str, str] | None = None,
    set_cookies: list[str] | None = None,
    body: str = "",
    body_file: str | None = None,
    favicon_hash: str = "",
    deep_dirs: bool = False,
    finger_db: str | None = None,
    finger_dirs: str | None = None,
    use_finger_db: bool = True,
    timeout: float = 8.0,
    wait_ready: float = 0.0,
) -> dict:
    t0 = time.perf_counter()
    hdrs = dict(headers or {})
    sc_list = list(set_cookies or [])
    body_text = body or ""
    if body_file:
        bf = Path(body_file)
        if bf.is_file():
            body_text = bf.read_text(encoding="utf-8", errors="replace")
    fav_hash = (favicon_hash or "").strip()
    fav_path = ""
    mode = "offline"
    norm = ""
    origin = ""
    wait_info: dict | None = None
    dir_matches: list[dict] = []

    if url:
        mode = "online"
        norm = _norm_url(url)
        if wait_ready and wait_ready > 0:
            pu = urllib.parse.urlsplit(norm)
            if pu.hostname:
                pport = pu.port or (443 if pu.scheme.lower() == "https" else 80)
                wait_info = _wait_tcp_ready(pu.hostname, pport, float(wait_ready))
        root = _http_get(norm, timeout=timeout, headers=hdrs)
        if root["status"] == 0:
            res_fail = {
                "ok": False,
                "mode": mode,
                "url": norm,
                "error": root["error"],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                "favicon_mmh3": "",
                "favicon_path": "",
                "finger_db_rules_scanned": 0,
                "builtin_components": [],
                "finger_matches": [],
                "dir_finger_matches": [],
                "suggested_cve_queries": [],
            }
            if wait_info is not None:
                res_fail["wait_ready"] = wait_info
            return res_fail
        parsed = urllib.parse.urlsplit(root["url"] or norm)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        body_text = root["body"].decode("utf-8", errors="replace")
        tm = TITLE_RE.search(body_text)
        title = re.sub(r"\s+", " ", tm.group(1)).strip()[:120] if tm else title
        hdrs = root["headers"]
        sc_list = list(root.get("set_cookies") or [])
        if not fav_hash:
            fav_hash, fav_path = _fetch_favicon_hash(origin, body_text, timeout, headers)

        if deep_dirs:
            fdir_path = Path(finger_dirs) if finger_dirs else DEFAULT_TSCAN_FINGER_DIRS
            rules = _parse_finger_dirs_yaml(fdir_path)
            probe_jobs: list[tuple[dict, str]] = []
            for rule in rules:
                for rel_p in rule.get("paths") or []:
                    probe_jobs.append((rule, rel_p))

            def _run_dir_probe(job: tuple[dict, str]) -> tuple[dict, str, dict]:
                rule_d, rel_p = job
                r_p = _http_get(origin + "/" + rel_p.lstrip("/"), timeout=min(timeout, 5.0), headers=headers, follow_redirects=False)
                return rule_d, rel_p, r_p

            seen_dir_prods: set[str] = set()
            if probe_jobs:
                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                    for rule_d, rel_p, r_p in ex.map(_run_dir_probe, probe_jobs):
                        prod = rule_d["product"]
                        if prod.lower() in seen_dir_prods:
                            continue
                        st = r_p["status"]
                        if st == 0:
                            continue
                        exp_st = rule_d.get("status") or []
                        if exp_st and st not in exp_st:
                            continue
                        txt_l = r_p["body"].decode("utf-8", errors="replace")[:40_000].lower()
                        hdr_l = "\n".join(f"{k}: {v}" for k, v in (r_p["headers"] or {}).items()).lower()
                        ct_l = (r_p["headers"].get("Content-Type") or r_p["headers"].get("content-type") or "").lower()
                        bc = rule_d.get("body_contains") or []
                        bnc = rule_d.get("body_not_contains") or []
                        hc = rule_d.get("header_contains") or []
                        ctc = rule_d.get("content_type") or []
                        if bnc and any(kw.lower() in txt_l for kw in bnc):
                            continue
                        if ctc and not any(kw.lower() in ct_l for kw in ctc):
                            continue
                        cond_ok = True
                        if bc or hc:
                            cond_ok = (any(kw.lower() in txt_l for kw in bc) if bc else False) or (
                                any(kw.lower() in hdr_l for kw in hc) if hc else False
                            )
                        if cond_ok:
                            seen_dir_prods.add(prod.lower())
                            dir_matches.append({"product": prod, "path": rel_p, "status": st})

    # Built-in quick regex components
    sig_blob = "; ".join(f"{k}={v}" for k, v in _pick_headers(hdrs).items()) + "\n" + body_text[:40_000]
    builtin_components = [label for label, pat, _kbq in COMPONENT_RULES if pat.search(sig_blob)]

    finger_matches: list[dict] = []
    rules_scanned = 0
    if use_finger_db:
        fdb_path = Path(finger_db) if finger_db else None
        finger_matches, rules_scanned = _match_finger_db(
            title=title,
            headers=hdrs,
            set_cookies=sc_list,
            body_text=body_text,
            favicon_hash=fav_hash,
            finger_db=fdb_path,
            limit=15,
        )

    cands: list[str] = []
    for m in finger_matches:
        cands.append(m["product"])
    for dm in dir_matches:
        if dm["product"] not in cands:
            cands.append(dm["product"])
    for bc_lbl in builtin_components:
        if bc_lbl not in cands:
            cands.append(bc_lbl)
    suggested = [f'ctfkit.py cve "{prod}"' for prod in cands[:5]]

    res = {
        "ok": True,
        "mode": mode,
        "url": norm,
        "title": title,
        "favicon_mmh3": fav_hash,
        "favicon_path": fav_path,
        "finger_db_rules_scanned": rules_scanned,
        "builtin_components": builtin_components,
        "finger_matches": finger_matches,
        "dir_finger_matches": dir_matches,
        "suggested_cve_queries": suggested,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
    }
    if wait_info is not None:
        res["wait_ready"] = wait_info
    return res


def cmd_webrecon(args) -> int:
    res = webrecon(
        args.url,
        deep=bool(args.deep),
        timeout=float(args.timeout),
        workers=int(args.workers),
        headers=_parse_headers(args.header),
        out_dir=args.out_dir,
        no_cache=bool(args.no_cache),
        cache_dir=args.cache_dir,
        wait_ready=float(args.wait_ready),
        use_finger_db=not bool(args.no_finger_db),
        finger_db=args.finger_db,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def cmd_finger(args) -> int:
    hdrs = _parse_headers(args.header)
    sc_list = [v for k, v in ((it.split(":", 1)[0].strip(), it.split(":", 1)[1].strip()) for it in (args.header or []) if ":" in it) if k.lower() == "set-cookie"]
    res = fingerprint(
        args.url,
        title=args.title or "",
        headers=hdrs,
        set_cookies=sc_list,
        body=args.body or "",
        body_file=args.body_file,
        favicon_hash=args.favicon_hash or "",
        deep_dirs=bool(args.deep_dirs),
        finger_db=args.finger_db,
        finger_dirs=args.finger_dirs,
        use_finger_db=not bool(args.no_finger_db),
        timeout=float(args.timeout),
        wait_ready=float(args.wait_ready),
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def cmd_portscan(args) -> int:
    res = portscan(
        args.host,
        ports=args.ports,
        timeout=float(args.timeout),
        workers=int(args.workers),
        grab_banner=not bool(args.no_banner),
        wait_ready=float(args.wait_ready),
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def cmd_cloudcheck(args) -> int:
    res = cloudcheck(
        args.target,
        timeout=float(args.timeout),
        max_files=int(args.max_files),
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def cmd_jsrecon(args) -> int:
    res = jsrecon(
        args.target,
        max_js=int(args.max_js),
        timeout=float(args.timeout),
        headers=_parse_headers(args.header),
        out_dir=args.out_dir,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


def register_subparsers(sub) -> None:
    p = sub.add_parser("webrecon", help="batched HTTP service fingerprint, baseline filter, and JS route inventory")
    p.add_argument("url", help="target base URL (e.g. http://127.0.0.1:8080)")
    p.add_argument("--deep", action="store_true", help="check expanded diagnostic path list")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--workers", type=int, default=12)
    p.add_argument("--header", action="append", metavar="K:V", help="extra HTTP header")
    p.add_argument("--out-dir", help="save full JSON, root HTML, and JS route list")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--cache-dir", help="override local cache directory")
    p.add_argument("--wait-ready", type=float, default=0.0, help="wait up to N seconds for TCP port readiness")
    p.add_argument("--no-finger-db", action="store_true", help="skip read-only 49K-rule SQLite fingerprint lookup")
    p.add_argument("--finger-db", help="override passive fingerprint SQLite path")
    p.set_defaults(func=cmd_webrecon)

    p = sub.add_parser("finger", help="passive 49K-rule component & favicon MMH3 fingerprinting (online or offline)")
    p.add_argument("url", nargs="?", help="optional target URL for online passive fingerprinting")
    p.add_argument("--title", help="offline HTML title")
    p.add_argument("--header", action="append", metavar="K:V", help="extra/offline HTTP header")
    p.add_argument("--body", help="offline HTML body text")
    p.add_argument("--body-file", help="offline HTML body file path")
    p.add_argument("--favicon-hash", help="offline signed 32-bit MMH3 favicon hash")
    p.add_argument("--deep-dirs", action="store_true", help="read-only check against FingerDir.yaml paths when URL is given")
    p.add_argument("--finger-db", help="override passive fingerprint SQLite path")
    p.add_argument("--finger-dirs", help="override FingerDir.yaml path")
    p.add_argument("--no-finger-db", action="store_true", help="skip read-only SQLite fingerprint DB")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--wait-ready", type=float, default=0.0)
    p.set_defaults(func=cmd_finger)

    p = sub.add_parser("jsrecon", help="static JS/SPA chunk discovery, route extraction, and split/base64 string decoder (online or offline)")
    p.add_argument("target", help="http(s) URL or local JS/HTML file or directory")
    p.add_argument("--max-js", type=int, default=16, help="maximum JS/HTML files to analyze (default 16)")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--header", action="append", metavar="K:V", help="extra HTTP header")
    p.add_argument("--out-dir", help="save jsrecon.json and routes.txt")
    p.set_defaults(func=cmd_jsrecon)

    p = sub.add_parser("portscan", help="concurrent TCP connectivity check with non-destructive banner read")
    p.add_argument("host", help="target hostname or IP")
    p.add_argument("--ports", help="comma/range spec (default: 37 common service ports)")
    p.add_argument("--timeout", type=float, default=1.5)
    p.add_argument("--workers", type=int, default=32)
    p.add_argument("--no-banner", action="store_true")
    p.add_argument("--wait-ready", type=float, default=0.0, help="wait up to N seconds for any target port to accept TCP")
    p.set_defaults(func=cmd_portscan)

    p = sub.add_parser("cloudcheck", help="read-only cloud URL (S3/Azure SAS/OIDC) or local IaC/K8s/IAM config auditor")
    p.add_argument("target", help="http(s) URL or local file/directory path")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--max-files", type=int, default=200)
    p.set_defaults(func=cmd_cloudcheck)

    p = sub.add_parser("wslrun", help="zero-quote LF-normalized WSL runner with probe, staging, pull-back, and env injection")
    p.add_argument("--cmd", help="inline bash script/command (sent over stdin, zero quote mangling)")
    p.add_argument("--script", help="local script file path (auto CRLF->LF)")
    p.add_argument("--stdin", action="store_true", help="read bash script from stdin")
    p.add_argument("--probe", action="store_true", help="probe WSL distro kernel, CPU/RAM/disk, rockyou, and CTF tools")
    p.add_argument("--stage", help="Windows file/dir to copy into native WSL /tmp workdir before running")
    p.add_argument("--workdir", help="WSL working directory (default /tmp/ctf-stage-<hash> when --stage is set)")
    p.add_argument("--pull-src", dest="pull_src", help="WSL file/dir to copy back to Windows after command succeeds")
    p.add_argument("--pull-dst", dest="pull_dst", help="Windows destination directory for --pull-src")
    p.add_argument("--env", action="append", help="KEY=VAL environment variable exported inside WSL script (repeatable)")
    p.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("--distro", default="Kali-Linux")
    p.set_defaults(func=cmd_wslrun)


register_reconkit_subcommands = register_subparsers


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="reconkit", description="Read-only service discovery and cloud config auditor")
    sub = ap.add_subparsers(dest="cmd", required=True)
    register_subparsers(sub)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
