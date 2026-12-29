import assert from 'node:assert/strict';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { pathToFileURL } from 'node:url';

const plugin = await import(pathToFileURL(path.resolve('tools/auto_evidence_hook.mjs')).href);
const root = await fsp.mkdtemp(path.join(os.tmpdir(), 'dsh-auto-evidence-'));
const handlers = new Map();
const disposers = [];
const logs = [];
const ctx = {
  logger: { info: (line) => logs.push(line), warn: (line) => logs.push(`WARN ${line}`) },
  on: (name, fn) => {
    if (!handlers.has(name)) handlers.set(name, []);
    handlers.get(name).push(fn);
    return () => {};
  },
  effect: (fn) => {
    const dispose = fn();
    if (typeof dispose === 'function') disposers.push(dispose);
  },
};

try {
  const logFile = path.join(root, 'hook.jsonl');
  plugin.apply(ctx, {
    python: process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3'),
    logFile,
  });
  assert.equal(plugin.AUTO_EVIDENCE_VERSION, '0.1.0');
  assert.equal(handlers.get('tools/execute')?.length, 1);
  assert.equal(handlers.get('tools/post-execute')?.length, 1);

  const execute = handlers.get('tools/execute')[0];
  const post = handlers.get('tools/post-execute')[0];
  const token = Symbol('mock-exec');
  const note = 'key schedule: PBKDF2-HMAC-SHA256 derived test note\n';
  // Keep the simulated mtime older to verify new-path detection does not rely only on mtime.
  const oldTime = new Date(Date.now() - 3600_000);
  const target = path.join(root, 'downloaded_payload.bin');
  await fsp.writeFile(target, Buffer.concat([Buffer.from('opaque-prefix'), zlib.deflateSync(Buffer.from(note))]));
  await fsp.utimes(target, oldTime, oldTime);

  const original = [{ type: 'text', text: 'original-tool-output' }];
  const result = await execute({ token, name: 'pwsh' }, async () => ({
    isError: false,
    value: { cwd: root, exitCode: 0, stdout: { text: 'saved' } },
    content: original,
  }));
  assert.deepEqual(result.content, original);
  assert.equal(result.value.stdout.text, 'saved');

  const decision = await post({ token, name: 'pwsh' }, result, async () => ({ kind: 'accept' }));
  assert.equal(decision.kind, 'accept');
  assert.equal(decision.content.length, 2);
  assert.equal(decision.content[0].text, 'original-tool-output');
  const report = decision.content[1].text;
  assert.match(report, /\[AUTO-EVIDENCE\]/);
  assert.match(report, /zlib at offset 13/);
  assert.match(report, /PBKDF2-HMAC-SHA256/);
  assert.match(report, /Original tool result above is unchanged/);

  const events = fs.readFileSync(logFile, 'utf8').trim().split('\n').map((line) => JSON.parse(line).event);
  assert.ok(events.includes('startup'));
  assert.ok(events.includes('hit'));
  assert.ok(events.includes('enriched'));

  const token2 = Symbol('mock-exec-2');
  const result2 = await execute({ token: token2, name: 'pwsh' }, async () => ({
    isError: false,
    value: { cwd: root },
    content: [{ type: 'text', text: 'second-output' }],
  }));
  const decision2 = await post({ token: token2, name: 'pwsh' }, result2, async () => ({ kind: 'accept' }));
  assert.equal(decision2.kind, 'accept');
  assert.equal(decision2.content, undefined);
  console.log('auto-evidence hook tests passed');
} finally {
  for (const dispose of disposers) dispose();
  await fsp.rm(root, { recursive: true, force: true });
}
