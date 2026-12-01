/**
 * Luraph v14.1–v14.3 static payload decoder & prototype disassembler (`vendor/luraph143/`).
 * Pure Python 3 fallback when dynamic execution fails on v14.1–v14.3 builds.
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { VENDOR_ROOT, findPython } from './py-vendor.js';
import { spawnHardened } from './security.js';

const CLI = path.join(VENDOR_ROOT, 'luraph143', 'daily_cli.py');

export function hasLuraph143() {
  return Boolean(findPython() && fs.existsSync(CLI));
}

export async function deobfuscateLuraph143(source, { timeoutMs = 60_000 } = {}) {
  const py = findPython();
  if (!py || !fs.existsSync(CLI)) return null;
  const src = String(source || '');
  if (!src.trim()) return null;

  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'bx-l143-'));
  const inFile = path.join(dir, 'input.lua');
  const outFile = path.join(dir, 'report.txt');
  try {
    await fsp.writeFile(inFile, src, { encoding: 'utf8', mode: 0o600 });
    const r = await spawnHardened(py, [CLI, inFile, '-o', outFile], {
      cwd: path.join(VENDOR_ROOT, 'luraph143'),
      timeoutMs,
      label: 'luraph143',
      maxBuffer: 8 * 1024 * 1024,
    });
    if (r.code !== 0 || !fs.existsSync(outFile)) return null;
    let text = await fsp.readFile(outFile, 'utf8');
    if (!text.trim()) return null;
    // Strip foreign branding line; our finalize() adds the Lucid Deobf heading.
    text = text.replace(/^DAILY DEOBF · [^\n]*\r?\n/, '').trimStart();
    // Only consider useful if it actually decoded payload bytes (>0) and produced content.
    const bytesMatch = /Decoded payload bytes:\s*(\d+)/.exec(text);
    if (!bytesMatch || Number(bytesMatch[1]) <= 0 || !text.includes('CONSTANT POOL')) return null;
    return {
      ok: true,
      code: text.split('\n').map((l) => (l.startsWith('--') || l.startsWith('local ') || l.startsWith('function ') ? l : `-- ${l}`)).join('\n'),
      decodedBytes: Number(bytesMatch[1]),
      how: `Luraph v14.3 static payload decoder (${bytesMatch[1]} decoded bytecode bytes)`,
    };
  } catch {
    return null;
  } finally {
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}
