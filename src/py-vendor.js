/**
 * Shared probe & runner helpers for vendored Python (+ optional x86_64 Luau) engines.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, '$1'));
export const VENDOR_ROOT = path.join(ROOT, 'vendor');
export const LUAU_BIN_DIR = path.join(VENDOR_ROOT, 'luraph-v15', 'bin');

let _python = undefined;
export function findPython() {
  if (_python !== undefined) return _python;
  for (const bin of ['python3', 'python']) {
    try {
      const r = spawnSync(bin, ['-V'], { encoding: 'utf8', timeout: 3000 });
      if (r.status === 0) { _python = bin; return _python; }
    } catch { /* next */ }
  }
  _python = null;
  return _python;
}

let _luauPair = undefined;
export function hasRunnableLuauPair() {
  if (_luauPair !== undefined) return _luauPair;
  const luau = path.join(LUAU_BIN_DIR, 'luau');
  const ast = path.join(LUAU_BIN_DIR, 'luau-ast');
  try {
    if (!fs.existsSync(luau) || !fs.existsSync(ast)) { _luauPair = false; return false; }
    const r1 = spawnSync(luau, ['-h'], { encoding: 'utf8', timeout: 3000 });
    const r2 = spawnSync(ast, ['-h'], { encoding: 'utf8', timeout: 3000 });
    _luauPair = !r1.error && !r2.error;
  } catch {
    _luauPair = false;
  }
  return _luauPair;
}
