/**
 * Fulcrum (polsec.net) static deobfuscator bridge (`vendor/fulcrum/`).
 * Pure Python 3 (zero third-party dependencies): removes CFF, decrypts LCG strings
 * in sandboxed minilua, lifts to SSA, and structures control flow.
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { VENDOR_ROOT, findPython } from './py-vendor.js';
import { spawnHardened } from './security.js';
import { verifyCode } from './validate.js';

const CLI = path.join(VENDOR_ROOT, 'fulcrum', 'fulcrum_deobf.py');

export function hasFulcrum() {
  return Boolean(findPython() && fs.existsSync(CLI));
}

export async function deobfuscateFulcrum(source, { filename = 'input.lua', timeoutMs = 90_000 } = {}) {
  const py = findPython();
  if (!py || !fs.existsSync(CLI)) return null;
  const src = String(source || '');
  if (!src.trim()) return null;

  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'bx-fulcrum-'));
  const inFile = path.join(dir, 'input.lua');
  const outDir = path.join(dir, 'out');
  try {
    await fsp.writeFile(inFile, src, { encoding: 'utf8', mode: 0o600 });
    const r = await spawnHardened(py, [CLI, inFile, '-o', outDir], {
      cwd: path.join(VENDOR_ROOT, 'fulcrum'),
      timeoutMs,
      label: 'fulcrum',
      maxBuffer: 8 * 1024 * 1024,
    });
    const recPath = path.join(outDir, 'recovered.lua');
    if (!fs.existsSync(recPath)) return null;
    const rawOut = await fsp.readFile(recPath, 'utf8');
    if (!rawOut.trim()) return null;
    // Strip Fulcrum's banner header so finalize() emits only the clean Lucid header.
    const code = rawOut
      .replace(/^--\s*Recovered from a Fulcrum[\s\S]*?-- See REPORT\.md[^\n]*\r?\n\s*/i, '')
      .trimStart();
    if (!code || code === src.trimStart()) return null;
    const reportPath = path.join(outDir, 'REPORT.md');
    const rawSummary = (String(r.stdout || '').trim().split('\n').pop() || '').trim();
    const summaryLine = rawSummary.replace(/\s*->\s*\S+\s*$/, '').trim();
    const verification = verifyCode(code, { lang: 'lua', filename });
    return {
      ok: true,
      code,
      verification,
      how: summaryLine || 'Fulcrum static CFF + SSA deobfuscation',
      hasReport: fs.existsSync(reportPath),
    };
  } catch {
    return null;
  } finally {
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}
