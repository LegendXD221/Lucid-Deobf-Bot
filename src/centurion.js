/**
 * Centurion v6 static AST extractor bridge (`vendor/centurion/`).
 * Uses python3 + vendor/luraph-v15/bin/luau-ast (`CENT_LUAU_AST`).
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { VENDOR_ROOT, LUAU_BIN_DIR, findPython, hasRunnableLuauPair } from './py-vendor.js';
import { spawnHardened } from './security.js';
import { verifyCode } from './validate.js';

const CLI = path.join(VENDOR_ROOT, 'centurion', 'centurion.py');

export function hasCenturion() {
  return Boolean(findPython() && hasRunnableLuauPair() && fs.existsSync(CLI));
}

export async function deobfuscateCenturion(source, { filename = 'input.lua', timeoutMs = 90_000 } = {}) {
  const py = findPython();
  if (!py || !hasRunnableLuauPair() || !fs.existsSync(CLI)) return null;
  const src = String(source || '');
  if (!src.trim()) return null;

  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'bx-cent-'));
  const inFile = path.join(dir, 'input.lua');
  const outDir = path.join(dir, 'out');
  try {
    await fsp.writeFile(inFile, src, { encoding: 'utf8', mode: 0o600 });
    const r = await spawnHardened(py, [CLI, 'deobfuscate', inFile, '--out-dir', outDir], {
      cwd: path.join(VENDOR_ROOT, 'centurion'),
      env: { CENT_LUAU_AST: path.join(LUAU_BIN_DIR, 'luau-ast') },
      timeoutMs,
      label: 'centurion',
      maxBuffer: 8 * 1024 * 1024,
    });
    if (r.code !== 0) return null;
    const meta = JSON.parse(String(r.stdout || '{}'));
    const outPath = (meta.files || []).find((f) => f && fs.existsSync(f) && !f.endsWith('.json'));
    if (!outPath) return null;
    let code = await fsp.readFile(outPath, 'utf8');
    code = code.replace(/^--\s*deobf by daily deobf\s*\r?\n/i, '').trimStart();
    if (!code || code === src.trimStart()) return null;
    return {
      ok: true,
      code,
      verification: verifyCode(code, { lang: 'lua', filename }),
      how: `Centurion ${meta.fingerprint?.route || 'v6'} AST extraction (${meta.factories || 0} factories)`,
    };
  } catch {
    return null;
  } finally {
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}
