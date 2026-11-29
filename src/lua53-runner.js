/**
 * Lucid Deobf Bot — jailed 64-bit Lua 5.3 runner (when `lua5.3` is installed).
 *
 * Fengari (our in-process JS Lua 5.3 VM) uses 32-bit JS bitwise ops
 * (math.maxinteger == 2^31-1), which overflows on 64-bit Lua 5.3 builds such
 * as Luraph v13.8.1 (`x << 6 >> 29`, `math.tointeger`, `string.unpack('>i8')`).
 * When `lua5.3` is available on the host, this runner executes the sample
 * inside the exact same PRELUDE jail (with static anti-tamper neutralization
 * and automatic executor-identity escalation) under a strict instruction hook
 * and wall timeout, returning { ok, ran, runError, strings, chunks, log, envlog }.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { spawnHardened } from './security.js';
import { PRELUDE } from './jail-prelude.js';
import { neutralize, isExecutorGated } from './antitamper/neutralize.js';
import { executorLadder } from './antitamper/env-hardening.js';

let _hasLua53 = null;
export function hasLua53() {
  if (_hasLua53 !== null) return _hasLua53;
  try {
    execFileSync('lua5.3', ['-v'], { stdio: 'ignore', timeout: 2000 });
    _hasLua53 = true;
  } catch {
    _hasLua53 = false;
  }
  return _hasLua53;
}

const LUA53_HARNESS_TAIL = `
local __fn, __lerr = __bx_raw_load(__BX_SRC, 'bypassx')
local __ran = false
local __rerr = nil
if not __fn then
  __rerr = tostring(__lerr)
else
  local __steps = 0
  debug.sethook(function()
    __steps = __steps + 1
    if __steps > 3000 then error('BX_BUDGET') end
  end, '', 10000)
  local __ok, __res = pcall(__fn)
  debug.sethook()
  if __ok then
    __ran = true
    if type(__res) == 'function' then
      local __steps2 = 0
      debug.sethook(function()
        __steps2 = __steps2 + 1
        if __steps2 > 2000 then error('BX_BUDGET') end
      end, '', 10000)
      pcall(__res)
      debug.sethook()
    end
  else
    __rerr = tostring(__res)
  end
end

rawset(_G, '_BX_MUTE', true)
local function __hex(s)
  return (tostring(s):gsub('.', function(c)
    return string.format('%02x', __bx_raw_byte(c))
  end))
end

__BX_OUT('OK:' .. (__ran and '1' or '0') .. ':' .. __hex(__rerr or '') .. '\\n')
for _, s in ipairs(_BX_SINK or {}) do
  __BX_OUT('S:' .. __hex(s) .. '\\n')
end
for _, c in ipairs(_BX_CHUNKS or {}) do
  __BX_OUT('C:' .. __hex(c) .. '\\n')
end
for _, l in ipairs(_BX_LOG or {}) do
  __BX_OUT('L:' .. __hex(l) .. '\\n')
end
local function __dump_env(tbl, tag)
  local list = {}
  for k, v in pairs(tbl or {}) do
    if type(k) == 'string' and type(v) == 'number' and not k:match('^_+[Bb][Xx]') then
      list[#list + 1] = { n = k, c = v }
    end
  end
  table.sort(list, function(a, b) return a.c > b.c end)
  for i = 1, math.min(64, #list) do
    __BX_OUT(tag .. ':' .. __hex(list[i].n) .. ':' .. tostring(list[i].c) .. '\\n')
  end
end
if type(_BX_ENVLOG) == 'table' then
  __dump_env(_BX_ENVLOG.r, 'ENVR')
  __dump_env(_BX_ENVLOG.w, 'ENVW')
end
`;

function unhex(h) {
  return Buffer.from(h, 'hex').toString('utf8');
}

async function execOnce(sourceText, extraLua = '', timeoutMs = 20_000) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bx-l53-'));
  const srcPath = path.join(dir, 'target.lua');
  const runnerPath = path.join(dir, 'run.lua');
  try {
    fs.writeFileSync(srcPath, sourceText, 'utf8');
    const prologue = `
local __bx_io_open = io.open
local __bx_raw_load = load
local __bx_raw_byte = string.byte
local __bx_stdout = io.stdout
local __bx_stdout_write = function(s) __bx_stdout:write(s) end
local __f = assert(__bx_io_open(${JSON.stringify(srcPath)}, 'rb'))
local __BX_SRC = __f:read('*a')
__f:close()
local __BX_OUT = __bx_stdout_write
`;
    fs.writeFileSync(runnerPath, `${prologue}\n${PRELUDE}\n${extraLua}\n${LUA53_HARNESS_TAIL}`, 'utf8');
    const r = await spawnHardened('lua5.3', [runnerPath], {
      timeoutMs: Math.min(timeoutMs, 25_000),
      label: 'lua53-jail',
      maxBuffer: 16 * 1024 * 1024,
    });
    const lines = String(r.stdout || '').split('\n').filter(Boolean);
    let ran = false;
    let runError = null;
    const strings = [];
    const chunks = [];
    const log = [];
    const reads = [];
    const writes = [];
    for (const line of lines) {
      if (line.startsWith('OK:')) {
        const parts = line.split(':');
        ran = parts[1] === '1';
        runError = parts[2] ? unhex(parts[2]) : null;
      } else if (line.startsWith('S:')) {
        strings.push(unhex(line.slice(2)));
      } else if (line.startsWith('C:')) {
        chunks.push(unhex(line.slice(2)));
      } else if (line.startsWith('L:')) {
        log.push(unhex(line.slice(2)));
      } else if (line.startsWith('ENVR:')) {
        const parts = line.split(':');
        reads.push({ n: unhex(parts[1]), c: Number(parts[2]) || 1 });
      } else if (line.startsWith('ENVW:')) {
        const parts = line.split(':');
        writes.push({ n: unhex(parts[1]), c: Number(parts[2]) || 1 });
      }
    }
    if (!lines.some((l) => l.startsWith('OK:'))) {
      return { ok: false, error: `lua5.3 exit ${r.code}${r.killed ? ' (timeout)' : ''}` };
    }
    return {
      ok: true,
      ran,
      runError,
      strings,
      chunks,
      log,
      envlog: { reads, writes },
    };
  } catch (e) {
    return { ok: false, error: String(e.message || e).slice(0, 200) };
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

export async function runLua53Jailed(inputPath, { timeoutMs = 30_000 } = {}) {
  if (!hasLua53()) return { ok: false, error: 'lua5.3 not installed' };
  const raw = fs.readFileSync(inputPath, 'utf8');
  let target = raw;
  try {
    const neu = neutralize(raw);
    if (neu.changed && neu.code) target = neu.code;
  } catch { /* keep raw */ }

  let best = await execOnce(target, '', Math.min(timeoutMs, 20_000));
  if (best.ok && best.chunks.length === 0 && best.strings.length < 3 && isExecutorGated(raw)) {
    for (const layer of executorLadder(['synapse', 'wave', 'delta', 'solara'])) {
      const esc = await execOnce(target, layer.lua, 12_000);
      if (esc.ok && (esc.chunks.length > 0 || esc.strings.length > best.strings.length)) {
        esc.escalated = layer.key;
        best = esc;
        if (esc.chunks.length > 0 || esc.strings.length >= 10) break;
      }
    }
  }
  return best;
}
