/**
 * Luraph v14.6 / v14.7 / v14.8 / v14.9 devirtualizer bridge (`vendor/luraph14x/`).
 * Reuses `vendor/luraph-v15/bin/{luau,luau-ast}` via PATH on x86_64 Linux.
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { VENDOR_ROOT, LUAU_BIN_DIR, findPython, hasRunnableLuauPair } from './py-vendor.js';
import { spawnHardened } from './security.js';
import { verifyCode } from './validate.js';

const CLI = path.join(VENDOR_ROOT, 'luraph14x', 'deob.py');

export function hasLuraph14x() {
  return Boolean(findPython() && hasRunnableLuauPair() && fs.existsSync(CLI));
}

function selectPlugin(versionStr) {
  const v = String(versionStr || '').replace(/^v/i, '');
  if (v.startsWith('14.9')) return 'luraph_v14_9';
  if (v.startsWith('14.8')) return 'luraph_v14_8';
  if (v.startsWith('14.7') || v.startsWith('14.6')) return 'luraph_v14_7';
  return null;
}

export async function deobfuscateLuraph14x(source, { version = '', filename = 'input.lua', timeoutMs = 120_000 } = {}) {
  const py = findPython();
  if (!py || !hasRunnableLuauPair() || !fs.existsSync(CLI)) return null;
  const plugin = selectPlugin(version);
  if (!plugin) return null;
  const src = String(source || '');
  if (!src.trim()) return null;

  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'bx-l14x-'));
  const inFile = path.join(dir, 'input.luau');
  const outFile = path.join(dir, 'output.luau');
  try {
    await fsp.writeFile(inFile, src, { encoding: 'utf8', mode: 0o600 });
    const envPath = `${LUAU_BIN_DIR}${path.delimiter}${process.env.PATH || ''}`;
    const r = await spawnHardened(py, [CLI, inFile, '-o', outFile, '--obfuscator', plugin, '--no-pypy', '--timeout', String(Math.min(60, Math.floor(timeoutMs / 1000)))], {
      cwd: path.join(VENDOR_ROOT, 'luraph14x'),
      env: { PATH: envPath },
      timeoutMs,
      label: plugin,
      maxBuffer: 16 * 1024 * 1024,
    });
    if (r.code !== 0 || !fs.existsSync(outFile)) return null;
    const code = (await fsp.readFile(outFile, 'utf8')).replace(/\0/g, '').trim();
    if (!code || code.length < 40 || code === src.trim()) return null;
    return {
      ok: true,
      code,
      verification: verifyCode(code, { lang: 'lua', filename }),
      how: `Luraph ${version || plugin} hybrid CFG+trace devirtualizer`,
    };
  } catch {
    return null;
  } finally {
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}
