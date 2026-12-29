#!/usr/bin/env node
/**
 * DSH host hook: after a shell tool writes or modifies files, automatically
 * inspect the newest files in that tool's working directory for embedded
 * compressed evidence and append readable findings to the tool result.
 *
 * The hook is additive: it never changes the original command, exit status,
 * stdout, files, permissions, or tool visibility. Scan errors are logged and
 * never replace the original result.
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const name = 'auto-evidence-hook';
export const AUTO_EVIDENCE_VERSION = '0.1.0';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SCANNER = path.join(HERE, 'evidence_scan.py');
const SKIP_DIRS = new Set([
  '.git', 'node_modules', '.venv', 'venv', '__pycache__', '.pytest_cache',
  '.cache', '.dsh', '.idea', '.vscode',
]);
const MAX_FILES_PER_CALL = 128;
const MAX_FILE_BYTES = 32 * 1024 * 1024;
const MAX_DEPTH = 10;
const SCAN_TIMEOUT_MS = 12000;
const MAX_REPORT_BYTES = 24000;

function appendLog(logFile, record) {
  if (!logFile) return;
  try {
    fs.mkdirSync(path.dirname(logFile), { recursive: true });
    fs.appendFileSync(logFile, JSON.stringify(record) + '\n', 'utf8');
  } catch {
    // Logging is best-effort and must never disturb the tool call.
  }
}

async function collectRecentFiles(root, sinceMs, scannedKeys, maxFiles = MAX_FILES_PER_CALL) {
  if (typeof root !== 'string' || root.length === 0) return [];
  const start = path.resolve(root);
  const queue = [{ dir: start, depth: 0 }];
  const found = [];
  while (queue.length > 0) {
    const { dir, depth } = queue.shift();
    let entries;
    try {
      entries = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (depth < MAX_DEPTH && !SKIP_DIRS.has(entry.name)) {
          queue.push({ dir: full, depth: depth + 1 });
        }
        continue;
      }
      if (!entry.isFile()) continue;
      let st;
      try {
        st = await fsp.stat(full);
      } catch {
        continue;
      }
      if (!st.isFile() || st.size <= 0 || st.size > MAX_FILE_BYTES) continue;
      const key = `${full}|${st.size}|${st.mtimeMs}`;
      // New paths are interesting even when a copy preserved an older mtime.
      if (st.mtimeMs + 2000 < sinceMs && scannedKeys.has(key)) continue;
      found.push({ path: full, size: st.size, mtimeMs: st.mtimeMs });
    }
  }
  found.sort((a, b) => b.mtimeMs - a.mtimeMs);
  return found.slice(0, maxFiles);
}

function runScanner(python, scanner, file) {
  const executable = python || (process.platform === 'win32' ? 'python' : 'python3');
  const result = spawnSync(
    executable,
    ['-I', '-X', 'utf8', scanner, file, '--json'],
    {
      encoding: 'utf8',
      timeout: SCAN_TIMEOUT_MS,
      maxBuffer: 4 * 1024 * 1024,
      windowsHide: true,
    },
  );
  if (result.error || result.status !== 0) {
    return { error: result.error?.message || result.stderr?.slice(0, 300) || `exit ${result.status}` };
  }
  try {
    const parsed = JSON.parse(result.stdout || '[]');
    return { hits: Array.isArray(parsed) ? parsed : [] };
  } catch (error) {
    return { error: `invalid scanner output: ${String(error)}` };
  }
}

function renderText(excerpt) {
  // evidence_scan previews use visible \n escapes; restore real line breaks for the model.
  return String(excerpt).replaceAll('\\r', '\r').replaceAll('\\n', '\n');
}

function renderHits(file, hits, depth = 0) {
  const lines = [];
  const pad = '  '.repeat(depth);
  for (const hit of hits) {
    lines.push(
      `${pad}- ${hit.kind} at offset ${hit.offset}: packed=${hit.compressed_len} B, `
      + `expanded=${hit.decompressed_len} B, sha256=${hit.decompressed_sha256}`,
    );
    if (hit.text_excerpt) {
      const text = renderText(hit.text_excerpt);
      lines.push(`${pad}  decoded text:`, `${pad}  <<<EVIDENCE`, text, `${pad}  EVIDENCE>>>`);
    } else if (hit.preview) {
      lines.push(`${pad}  preview: ${renderText(hit.preview)}`);
    }
    if (Array.isArray(hit.nested) && hit.nested.length > 0) {
      lines.push(...renderHits(file, hit.nested, depth + 1));
    }
  }
  return lines;
}

export function apply(ctx, rawConfig = {}) {
  const config = rawConfig && typeof rawConfig === 'object' ? rawConfig : {};
  const python = typeof config.python === 'string' && config.python ? config.python : undefined;
  const scanner = typeof config.scanner === 'string' && config.scanner ? config.scanner : DEFAULT_SCANNER;
  const logFile = typeof config.logFile === 'string' && config.logFile ? config.logFile : undefined;
  const pending = new Map();
  const scanned = new Set();

  appendLog(logFile, {
    event: 'startup',
    version: AUTO_EVIDENCE_VERSION,
    pid: process.pid,
    time: new Date().toISOString(),
    module: fileURLToPath(import.meta.url),
    scanner,
  });
  ctx.logger?.info?.(
    `auto-evidence-hook ${AUTO_EVIDENCE_VERSION} loaded; scanner=${scanner}`,
  );

  ctx.effect?.(() => () => {
    pending.clear();
    scanned.clear();
  });

  // Around-dispatch wrapper only remembers when a shell-targeted call began.
  ctx.on('tools/execute', async (exec, next) => {
    const startedAt = Date.now();
    const result = await next();
    try {
      const value = result && !result.isError ? result.value : undefined;
      if (value && typeof value === 'object' && typeof value.cwd === 'string') {
        pending.set(exec.token, { cwd: value.cwd, startedAt });
      }
    } catch {
      // An observation failure never affects wrapper chaining.
    }
    return result;
  });

  // Policy waterfall: append readable decoded evidence to the unchanged tool result.
  ctx.on('tools/post-execute', async (exec, result, next) => {
    const base = await next();
    const info = pending.get(exec.token);
    pending.delete(exec.token);
    if (!info || !base || base.kind !== 'accept' || !result || result.isError) return base;
    let report = '';
    try {
      const candidates = await collectRecentFiles(info.cwd, info.startedAt, scanned);
      const fresh = [];
      for (const file of candidates) {
        const key = `${file.path}|${file.size}|${file.mtimeMs}`;
        if (scanned.has(key)) continue;
        scanned.add(key);
        fresh.push(file);
      }
      if (scanned.size > 5000) scanned.clear();
      for (const file of fresh) {
        if (!fs.existsSync(scanner)) {
          appendLog(logFile, { event: 'error', time: new Date().toISOString(), error: 'scanner missing', scanner });
          break;
        }
        const outcome = runScanner(python, scanner, file.path);
        if (outcome.error) {
          appendLog(logFile, { event: 'scan_error', time: new Date().toISOString(), file: file.path, error: outcome.error });
          continue;
        }
        if (!outcome.hits || outcome.hits.length === 0) continue;
        report += `\n\n[AUTO-EVIDENCE] New/modified evidence file was decoded automatically at the tool boundary.\n`;
        report += `file: ${file.path}\n`;
        report += renderHits(file.path, outcome.hits).join('\n') + '\n';
        report += `[END AUTO-EVIDENCE] Original tool result above is unchanged. Inspect decoded payloads in full when relevant.`;
        appendLog(logFile, {
          event: 'hit',
          time: new Date().toISOString(),
          tool: exec.name,
          file: file.path,
          kinds: outcome.hits.map((x) => x.kind),
          offsets: outcome.hits.map((x) => x.offset),
        });
      }
      if (report) appendLog(logFile, {
        event: 'enriched', time: new Date().toISOString(), tool: exec.name, cwd: info.cwd, bytes: Buffer.byteLength(report),
      });
    } catch (error) {
      appendLog(logFile, { event: 'error', time: new Date().toISOString(), tool: exec.name, error: String(error) });
      return base;
    }
    if (!report) return base;
    if (report.length > MAX_REPORT_BYTES) report = report.slice(0, MAX_REPORT_BYTES) + '\n[auto-evidence report truncated]';
    // A downstream decision that replaced the canonical value cannot also carry content.
    if (Object.prototype.hasOwnProperty.call(base, 'value') && base.value !== undefined) return base;
    const prior = Array.isArray(base.content) ? base.content : result.content;
    const content = Array.isArray(prior) ? prior : [];
    return { ...base, kind: 'accept', content: [...content, { type: 'text', text: report }] };
  });
}
