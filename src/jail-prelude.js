/**
 * Lucid Deobf Bot — shared jailed-sandbox Lua prelude.
 *
 * Installed in EVERY fengari worker before the sample runs. One source of
 * truth so the harvester and the VM lifter run in byte-identical jails:
 *   • io/os/require/loadfile/dofile/package removed; os = {clock,time,date}
 *   • bit32/bit implemented over Lua 5.3 native int ops
 *   • getfenv/setfenv/unpack/loadstring 5.1 compat shims
 *   • LOAD-CHUNK CAPTURE: every chunk passed to load()/loadstring() is
 *     recorded into _BX_CHUNKS. Decrypt-then-load builds (Luraph LPH_ENCSTR
 *     wrappers, PSU, MoonSec V2 load-stage variants, IronBrew lines,
 *     WeAreDevs, slua) hand their FULL DECRYPTED SOURCE to load() at init.
 *   • production-shaped Roblox env (v1.8.0): game.PlaceId/JobId/CreatorId are
 *     real numbers, RunService-style Is* probes return production booleans
 *     (IsStudio/IsEdit/IsRunMode → false, IsClient → true), executor-only
 *     service methods (HttpGet/HttpPost/…) read nil. Anti-dump checks that
 *     "see" an executor or a Studio env previously fed garbage keys.
 *   • string sinks: char/sub/rep/reverse/upper/lower/format/gsub/table.concat
 *     record every produced string into _BX_SINK
 *
 * The string is installed verbatim by both workers — edit with care and run
 * test/harvest-chunks.js after any change.
 */

export const MAX_STR = 8192;
export const MAX_SINK = 24_000;
export const MAX_CHUNKS = 64;
export const MAX_CHUNK_BYTES = 2 * 1024 * 1024;
export const MAX_CHUNKS_TOTAL = 3 * 1024 * 1024;
// v2.25.0 env logger V2: global-env access recorder caps (reads/writes)
export const MAX_ENVLOG_NAMES = 256;
export const MAX_ENVLOG_HITS = 999;
export const ENVLOG_DUMP_NAMES = 64;

// v2.15.0 AntiTamper V2: the prelude string now COMPOSES the production-shape
// hardening layer (src/antitamper/env-hardening.js — game metatable lock +
// hidden internals __pairs). Both workers keep installing one byte-identical
// string; the layer is generated, not hand-maintained here.
import { PRODUCTION_LUA } from './antitamper/env-hardening.js';
export const PRELUDE = `
-- sink
_BX_SINK = {}
_BX_LOG = {}
_BX_CHUNKS = {}
-- v2.25.0 env logger V2: global-env access recorder — the guest's READS and
-- WRITES of named globals are counted here (deduped, capped). Replies show
-- WHAT the script touches (game, HttpService, webhook globals, token stores)
-- — the fastest signal for "what does this obfuscated thing actually do".
-- String keys only (VM numeric registries live in locals) and NEVER jail
-- instrumentation names (_BX_*/__bx/_bx_). _BX_MUTE-guarded so the lifter's
-- own serialization never pollutes the record.
_BX_ENVLOG = { r = {}, w = {} }
local __raw_sub = string.sub
local __N = 0
local __C = 0
local __B = 0
local __ENVN_R = 0
local __ENVN_W = 0
function __bx_envrec(side, k)
  -- _BX_MUTE the WHOLE body: string.sub here is sink-wrapped (__wrap1) and
  -- would otherwise feed jail chatter ('_BX_', 'iden', '__bx' fragments of
  -- instrumentation names) into the recovered pool — that chatter pushed
  -- run-1 string counts over the escalation gate in the E2E suite.
  local wasMuted = rawget(_G, '_BX_MUTE')
  if wasMuted then return end
  rawset(_G, '_BX_MUTE', true)
  if type(k) ~= 'string' then
    rawset(_G, '_BX_MUTE', wasMuted)
    return
  end
  local p = k:sub(1, 4)
  if p == '_BX_' or p == '__bx' or p == '_bx_' then
    rawset(_G, '_BX_MUTE', wasMuted)
    return
  end
  local t = _BX_ENVLOG[side]
  local c = t[k]
  if c then
    if c < ${MAX_ENVLOG_HITS} then t[k] = c + 1 end
    rawset(_G, '_BX_MUTE', wasMuted)
    return
  end
  local n = (side == 'r') and __ENVN_R or __ENVN_W
  if n >= ${MAX_ENVLOG_NAMES} then
    rawset(_G, '_BX_MUTE', wasMuted)
    return
  end
  if side == 'r' then __ENVN_R = __ENVN_R + 1 else __ENVN_W = __ENVN_W + 1 end
  t[k] = 1
  rawset(_G, '_BX_MUTE', wasMuted)
end
function __bx_rec(v)
  -- _BX_MUTE: instrumentation (lift worker serialization/probing) sets this
  -- while building its own strings so jail chatter never pollutes the pool.
  -- rawget — a plain read would hit the polyglot __index and return a
  -- truthy object for this (normally unset) global, muting everything.
  if rawget(_G, '_BX_MUTE') then return end
  if type(v) == 'string' then
    local n = #v
    -- v2.10.0 byte budget: retained sink bytes are capped so decryptors that
    -- synthesize megabytes of string data cannot balloon the VM heap (the
    -- 2GB-abort class of failure). The best strings arrive early; late noise
    -- is dropped, not retained.
    if n >= 3 and n <= ${MAX_STR} and __N < ${MAX_SINK} and __B + n <= 2097152 then
      __N = __N + 1
      __B = __B + n
      _BX_SINK[__N] = v
    end
  end
end

-- _BXCAP: passthrough capturer for source-transform instrumentation
-- (v2.10.0). The harvester's 25ms-style concat-injection tier rewrites
-- pool-table concat expressions into _BXCAP(<expr>) before the run; strings
-- the VM builds by raw '..' concatenation — invisible to the function sinks
-- above — are recorded the moment they are joined. Passthrough keeps
-- expression semantics identical.
function _BXCAP(v)
  __bx_rec(v)
  return v
end

-- string/table sinks
local function __wrap1(mod, name)
  local orig = mod[name]
  if type(orig) ~= 'function' then return end
  mod[name] = function(...)
    local r = orig(...)
    __bx_rec(r)
    return r
  end
end
__wrap1(string, 'char')
__wrap1(string, 'sub')
__wrap1(string, 'rep')
__wrap1(string, 'reverse')
__wrap1(string, 'upper')
__wrap1(string, 'lower')
__wrap1(string, 'format')
__wrap1(table, 'concat')
local __gsub = string.gsub
string.gsub = function(s, pat, rep, ...)
  local a, b = __gsub(s, pat, rep, ...)
  __bx_rec(a)
  return a, b
end
if utf8 and type(utf8.char) == 'function' then __wrap1(utf8, 'char') end
-- SafeStringUnpack (kvms): zero-pad short buffers to packsize(fmt) so
-- anti-tamper short-buffer probes do not abort, and record unpacked strings.
if type(string.unpack) == 'function' then
  local __orig_unpack = string.unpack
  local __packsize = string.packsize
  string.unpack = function(fmt, s, pos)
    if type(fmt) == 'string' and type(s) == 'string' and type(__packsize) == 'function' then
      local okSz, need = pcall(__packsize, fmt)
      if okSz and type(need) == 'number' and need > #s and need <= 4096 then
        s = s .. string.rep('\\0', need - #s)
      end
    end
    local r1, r2, r3, r4 = __orig_unpack(fmt, s, pos)
    if type(r1) == 'string' then __bx_rec(r1) end
    if type(r2) == 'string' then __bx_rec(r2) end
    return r1, r2, r3, r4
  end
end

-- remove host-reaching libraries
-- v2.11.0: clocks ADVANCE (leaked-corpus exploit). A frozen os.clock()/tick()
-- deadlocks any init loop shaped like 'while os.clock() - t < X do end' (MoonSec
-- V3 escrow init does exactly this) — the loop burns the whole instruction
-- budget on one wait gate and the pool stays empty. Each call now steps ~10ms so
-- such gates terminate after a bounded number of polls while the count hook
-- still bounds total work.
local __bx_clock = 0
io = nil
package = nil
require = nil
dofile = nil
loadfile = nil
os = { clock = function() __bx_clock = __bx_clock + 0.01; return __bx_clock end, time = function() return 1762500000 + math.floor(__bx_clock * 100) end,
      date = function() return 'Thu Jan  1 00:00:00 2026' end }

-- 5.1 compat — REAL setfenv + stub getfenv (v2.11.0, leaked-corpus exploit).
-- The old stubs ignored their arguments. Fengari is 5.3: every loaded
-- function carries its environment in an _ENV upvalue, so setfenv is
-- implementable exactly:
--   setfenv(fn, env) → swap fn's _ENV upvalue (real)
--   setfenv(n, env)  → swap the level-n caller's _ENV (real, via getinfo)
--   setfenv(C-fn, _) → 5.1 error (MoonSec's C-closure detector needs this)
-- getfenv stays a _G stub DELIBERATELY: even the no-arg call's frame residue
-- perturbs debug.getlocal slot indices that the run-2 lift probe scanner
-- depends on (probes install at a shifted base → the dispatcher reads nil and
-- breaks before executing a single probe record; verified empirically —
-- replacing the probe fixture's getfenv() with _G restores 10/10 probes).
-- The devirtualization scanner covers more builds than a numeric-getfenv
-- nicety; MoonSec's constant-pool reads go through setfenv'd tables and the
-- pool capture, both of which work with this pairing.
-- All probes are pcall-guarded: the jail never throws on a sample.
local function __bx_env_of(fn)
  if type(fn) ~= 'function' then return nil, nil end
  local i = 1
  while true do
    local ok, name, v = pcall(debug.getupvalue, fn, i)
    if not ok or not name then return nil, nil end
    if name == '_ENV' then return v, i end
    i = i + 1
  end
end
local function __bx_level_func(lvl)
  local ok, info = pcall(debug.getinfo, lvl, 'f')
  if ok and info then return info.func end
  return nil
end
getfenv = function() return _G end
-- v2.15.0 (AntiTamper V2): SHARED-_ENV POISON GUARD (swap → canary → rollback).
-- fengari binds prelude-chunk closures (bit32 members, sink wrappers, INERT
-- handlers, …) to the SAME _ENV upvalue object as several stdlib closures
-- (print shares it). Swapping that upvalue rewires the environment of every
-- prelude-internal function at once: __bx_rec reads nil, string sinks die,
-- decrypt pools go silent — a jail self-poison no capture could recover from.
-- So setfenv performs the swap, then checks a canary that reads globals
-- through the prelude's own _ENV (bit32.bxor → ipairs). If the canary dies
-- the swap hit the shared upvalue and is ROLLED BACK; runtime load()-ed
-- closures (MoonSec dispatchers, second-stage chunks) have their own _ENV
-- upvalue, pass the canary, and keep full real-swap semantics — the
-- A/B-verified v2.11.0 MoonSec behavior is preserved exactly where it matters.
-- The canary ERRORS when poisoned: reading bit32 (a prelude-internal global
-- via the shared _ENV) yields nil under the swap → indexing nil raises.
-- CRITICAL: every reference setfenv touches AFTER the swap must be a LOCAL
-- (upvalue), because a poisoned _ENV makes global reads (pcall, debug) nil —
-- the rollback itself would die before restoring. Captured below as locals.
local __bx_pcall = pcall
local __bx_setupvalue = debug.setupvalue
local __bx_getupvalue = debug.getupvalue
local __bx_sentinel = function() return bit32.bxor(1.5, 2) end
setfenv = function(f, env)
  if env == nil then return f end
  if type(f) == 'function' then
    local _, i = __bx_env_of(f)
    if i then
      -- v2.15.0: swap, canary, rollback (see the guard comment above). The
      -- canary reads globals through the prelude's _ENV — if the swap hit the
      -- shared persistent upvalue the canary dies and the original value is
      -- restored via the LOCAL-captured debug refs.
      local _, oldv = __bx_getupvalue(f, i)
      __bx_pcall(__bx_setupvalue, f, i, env)
      local canok = __bx_pcall(__bx_sentinel)
      if not canok then
        __bx_pcall(__bx_setupvalue, f, i, oldv)
      end
      return f
    end
    -- no _ENV upvalue = C function in 5.3 terms: 5.1 setfenv ERRORS here.
    -- MoonSec fingerprints exactly this ("skid" detector does
    -- pcall(setfenv, suspect, {}); a silent no-op exposes the jail).
    error('cannot change environment of given object', 2)
  end
  -- numeric levels (setfenv(1, fenv) — IronBrew2's env setup, MoonSec V1's
  -- self-sandbox) stay a no-op: actually swapping the caller's _ENV here
  -- redirects VM global reads away from the instrumented _G and degraded the
  -- IronBrew2 engine route (corpus sample regressed to an input echo in the
  -- Biggest Scan A/B). Function-arg swaps above carry the MoonSec semantics.
  return f
end
unpack = unpack or table.unpack

-- LOAD-CHUNK CAPTURE (v1.8.0): record every chunk the sample hands to
-- load()/loadstring(). Decrypt-then-load obfuscators pass their FULL
-- decrypted source (or bytecode) here — capture is complete recovery.
-- Function chunks are drained (capped); strings are taken as-is.
local __bx_orig_load = load
local __bx_chunk_bytes = 0
load = function(chunk, chunkname, mode, env)
  local tc = type(chunk)
  if tc ~= 'string' and tc ~= 'function' then
    -- Authentic Luau contract (novalogger/davix): never invoke tostring() on trap tables.
    return nil, "bad argument #1 to 'loadstring' (string expected, got " .. tc .. ")"
  end
  if tc == 'string' then
    local n = #chunk
    if n >= 8 and n <= ${MAX_CHUNK_BYTES} and __C < ${MAX_CHUNKS} and __bx_chunk_bytes < ${MAX_CHUNKS_TOTAL} then
      __C = __C + 1
      _BX_CHUNKS[__C] = chunk
      __bx_chunk_bytes = __bx_chunk_bytes + n
    end
  elseif type(chunk) == 'function' then
    local parts = {}
    local total = 0
    for _ = 1, 100000 do
      local s = chunk()
      if type(s) ~= 'string' or s == '' then break end
      parts[#parts + 1] = s
      total = total + #s
      if total >= ${MAX_CHUNK_BYTES} or __bx_chunk_bytes + total >= ${MAX_CHUNKS_TOTAL} then break end
    end
    local src = table.concat(parts)
    local n = #src
    if n >= 8 and __C < ${MAX_CHUNKS} and __bx_chunk_bytes < ${MAX_CHUNKS_TOTAL} then
      __C = __C + 1
      _BX_CHUNKS[__C] = src
      __bx_chunk_bytes = __bx_chunk_bytes + n
    end
  end
  -- env=nil explicitly would bind _ENV=nil in fengari (loaded chunk loses
  -- globals); omitting the arg gives the real global env — production shape.
  if env == nil then return __bx_orig_load(chunk, chunkname, mode) end
  return __bx_orig_load(chunk, chunkname, mode, env)
end
loadstring = load

-- production Luau disables string.dump entirely — its presence is an
-- executor tell and some anti-dump checks look for exactly that.
string.dump = nil

-- Lua 5.3 APIs fengari does not implement (MoonSec V2 binds math.ldexp at
-- dispatcher init — its absence was the "attempt to call nil upvalue" wall)
math.ldexp = function(m, e) return m * 2.0 ^ e end
math.frexp = function(x)
  if x == 0 or x ~= x then return x, 0 end
  local e = 0; local m = math.abs(x)
  while m >= 1 do m = m / 2; e = e + 1 end
  while m < 0.5 do m = m * 2; e = e - 1 end
  return x < 0 and -m or m, e
end

-- Luau tolerates fractional numbers where Lua 5.3 demands integers
-- (string.char/string.rep) — Luraph v15.1 loaders hit this immediately.
local __uchar = string.char
string.char = function(...)
  local n = select('#', ...)
  local t = {}
  for i = 1, n do
    local v = select(i, ...)
    if type(v) == 'number' then v = math.tointeger(v - v % 1) or 0 end
    t[i] = v
  end
  return __uchar(table.unpack(t, 1, n))
end
local __urep = string.rep
string.rep = function(s, n, sep)
  if type(n) == 'number' then n = math.tointeger(n - n % 1) or 0 end
  return __urep(s, n, sep)
end

-- Luau-only stdlib extensions VM obfuscators bind (math/table/string/bit32)
math.round = function(x) return math.floor(x + 0.5) end
math.clamp = function(x, lo, hi) if x < lo then return lo elseif x > hi then return hi else return x end end
math.sign = function(x) if x > 0 then return 1 elseif x < 0 then return -1 else return 0 end end
string.split = function(s, sep)
  local out = {}
  if sep == nil or sep == '' then for i = 1, #s do out[i] = s:sub(i, i) end return out end
  local pat = '([^' .. sep .. ']*)'
  for m in string.gmatch(s, pat) do out[#out + 1] = m end
  return out
end
table.find = function(t, v) for i, x in ipairs(t) do if x == v then return i end end return nil end
table.findLast = function(t, v) local last = nil for i, x in ipairs(t) do if x == v then last = i end end return last end
table.create = function(n) return {} end
table.clear = function(t) for k in pairs(t) do t[k] = nil end end
table.clone = function(t) local o = {} for k, v in pairs(t) do o[k] = v end return o end
coroutine.close = function(co) return true end

-- bit32 / bit over native 5.3 int ops (full Luau surface incl. countlz etc.)
local __f = 0xffffffff
-- v2.14.0: Lua 5.3 bitwise ops demand integers — Luraph v15's decrypt
-- arithmetic feeds FLOATS into bit32 (verified live: 'number (local v) has no
-- integer representation' killed the loader at bit32.bxor). bit32 semantics:
-- every input is reduced mod 2^32 (floats floored, negatives normalized).
local __n32 = function(v)
  if type(v) ~= 'number' then v = 0 end
  -- math.floor(v) % 2^32 returns a FLOAT when the left operand is float —
  -- bitwise ops still reject it. math.tointeger makes the value a real
  -- integer; inf/nan fall back to 0.
  return math.tointeger(math.floor(v) % 4294967296) or 0
end
bit32 = {
  band = function(...) local r = -1 for _, v in ipairs({ ... }) do r = r & __n32(v) end return r & __f end,
  bor = function(...) local r = 0 for _, v in ipairs({ ... }) do r = r | __n32(v) end return r & __f end,
  bxor = function(...) local r = 0 for _, v in ipairs({ ... }) do r = r ~ __n32(v) end return r & __f end,
  bnot = function(a) return (~__n32(a)) & __f end,
  lshift = function(a, b) b = __n32(b) % 32 return (__n32(a) << b) & __f end,
  rshift = function(a, b) b = __n32(b) % 32 return (__n32(a) >> b) & __f end,
  arshift = function(a, b) b = __n32(b) % 32 local x = __n32(a); if x >= 0x80000000 then x = x - 4294967296 end return (x >> b) & __f end,
  tobit = function(a) return __n32(a) end,
  btest = function(...) return bit32.band(...) ~= 0 end,
  extract = function(n, f, w) n = __n32(n) f = __n32(f) w = (w == nil) and 1 or __n32(w) if f < 0 then f = 0 end if w <= 0 then return 0 end
    return (n >> f) & ((1 << w) - 1) end,
  replace = function(n, v, f, w) n = __n32(n) v = __n32(v) f = __n32(f) w = (w == nil) and 1 or __n32(w) if f < 0 then f = 0 end if w <= 0 then return n & __f end
    local mask = ((1 << w) - 1) << f
    return ((n & __f) & ~mask) | ((v << f) & mask) end,
  countlz = function(n) n = __n32(n) if n == 0 then return 32 end local r = 0 while n < 0x80000000 do r = r + 1; n = n << 1 end return r end,
  countrz = function(n) n = __n32(n) if n == 0 then return 32 end local r = 0 while n & 1 == 0 do r = r + 1; n = n >> 1 end return r end,
  byteswap = function(n) n = __n32(n)
    return ((n & 0xff) << 24) | ((n & 0xff00) << 8) | ((n >> 8) & 0xff00) | ((n >> 24) & 0xff) end,
  lrotate = function(n, d) n = __n32(n) d = __n32(d) % 32 if d == 0 then return n & __f end
    return (((n & __f) << d) | ((n & __f) >> (32 - d))) & __f end,
  rrotate = function(n, d) n = __n32(n) d = __n32(d) % 32 if d == 0 then return n & __f end
    return (((n & __f) >> d) | ((n & __f) << (32 - d))) & __f end,
}
bit = bit32

-- Luau buffer library (Luraph v15.1+ loaders bind it at init). Buffers are
-- represented as { __bx_buf = true, s = <string> }; reads via string.byte +
-- string.unpack, writes rebuild the string (loader workloads are read-heavy).
buffer = {}
local function bx_isbuf(t) return type(t) == 'table' and t.__bx_buf == true end
local function bx_pad(s, n) if #s >= n then return s end return s .. string.rep('\\0', n - #s) end
buffer.create = function(size) return { __bx_buf = true, s = string.rep('\\0', math.max(0, size)) } end
buffer.fromstring = function(s) return { __bx_buf = true, s = s or '' } end
buffer.tostring = function(b) if bx_isbuf(b) then return b.s end return '' end
buffer.isbuffer = function(b) return bx_isbuf(b) end
buffer.len = function(b) if bx_isbuf(b) then return #b.s end return 0 end
buffer.readstring = function(b, o, n)
  if not bx_isbuf(b) then return '' end
  local s = b.s:sub(o + 1, o + n)
  __bx_rec(s)
  return s
end
buffer.writestring = function(b, o, s, count)
  if not bx_isbuf(b) then return end
  s = s or ''
  if count ~= nil then s = s:sub(1, math.max(0, math.floor(count))) end
  b.s = b.s:sub(1, o) .. s .. b.s:sub(o + #s + 1)
end
buffer.readi8 = function(b, o) if not bx_isbuf(b) then return 0 end local v = b.s:byte(o + 1) or 0; if v >= 128 then v = v - 256 end return v end
buffer.readu8 = function(b, o) if not bx_isbuf(b) then return 0 end return b.s:byte(o + 1) or 0 end
local function bx_int(b, o, n, signed)
  if not bx_isbuf(b) then return 0 end
  local part = bx_pad(b.s:sub(o + 1, o + n), n)
  local fmt = signed and ('<i' .. n) or ('<I' .. n)
  local ok, v = pcall(string.unpack, fmt, part)
  if ok then return v end
  return 0
end
buffer.readi16 = function(b, o) return bx_int(b, o, 2, true) end
buffer.readu16 = function(b, o) return bx_int(b, o, 2, false) end
buffer.readi32 = function(b, o) return bx_int(b, o, 4, true) end
buffer.readu32 = function(b, o) return bx_int(b, o, 4, false) end
buffer.readf32 = function(b, o) if not bx_isbuf(b) then return 0 end local ok, v = pcall(string.unpack, '<f', bx_pad(b.s:sub(o + 1, o + 4), 4)); if ok then return v end return 0 end
buffer.readf64 = function(b, o) if not bx_isbuf(b) then return 0 end local ok, v = pcall(string.unpack, '<d', bx_pad(b.s:sub(o + 1, o + 8), 8)); if ok then return v end return 0 end
local function bx_write(b, o, n, v, signed)
  if not bx_isbuf(b) then return end
  local fmt = n == 1 and (signed and '<b' or '<B') or ((signed and '<i' or '<I') .. n)
  local ok, packed = pcall(string.pack, fmt, v)
  if not ok then return end
  b.s = b.s:sub(1, o) .. packed .. b.s:sub(o + n + 1)
end
buffer.writei8 = function(b, o, v) bx_write(b, o, 1, v, true) end
buffer.writeu8 = function(b, o, v) bx_write(b, o, 1, v, false) end
buffer.writei16 = function(b, o, v) bx_write(b, o, 2, v, true) end
buffer.writeu16 = function(b, o, v) bx_write(b, o, 2, v, false) end
buffer.writei32 = function(b, o, v) bx_write(b, o, 4, v, true) end
buffer.writeu32 = function(b, o, v) bx_write(b, o, 4, v, false) end
buffer.writef32 = function(b, o, v) if bx_isbuf(b) then local ok, packed = pcall(string.pack, '<f', v); if ok then b.s = b.s:sub(1, o) .. packed .. b.s:sub(o + 5) end end end
buffer.writef64 = function(b, o, v) if bx_isbuf(b) then local ok, packed = pcall(string.pack, '<d', v); if ok then b.s = b.s:sub(1, o) .. packed .. b.s:sub(o + 9) end end end
-- Luau readbits/writebits: LSB-first bit fields crossing byte boundaries
buffer.readbits = function(b, o, n)
  if not bx_isbuf(b) or n <= 0 then return 0 end
  local bytes = math.ceil(n / 8)
  local acc = 0
  for i = 0, bytes - 1 do acc = acc + (b.s:byte(o + i + 1) or 0) * 256 ^ i end
  return acc % (2 ^ n)
end
buffer.writebits = function(b, o, n, v)
  if not bx_isbuf(b) or n <= 0 then return end
  v = math.floor(v) % (2 ^ n)
  local bytes = math.ceil(n / 8)
  for i = 0, bytes - 1 do
    local byte = math.floor(v / 256 ^ i) % 256
    b.s = b.s:sub(1, o + i) .. string.char(byte) .. b.s:sub(o + i + 2)
  end
end
buffer.copy = function(target, to, source, from, count)
  if not bx_isbuf(target) or not bx_isbuf(source) then return end
  local part = source.s:sub(from + 1, from + count)
  target.s = target.s:sub(1, to) .. part .. target.s:sub(to + #part + 1)
end
buffer.fill = function(b, o, count, value)
  if not bx_isbuf(b) then return end
  local byte = math.max(0, math.min(255, math.floor((value or 0) % 256)))
  b.s = b.s:sub(1, o) .. string.rep(string.char(byte), math.max(0, count)) .. b.s:sub(o + count + 1)
end

-- exploit-monitor / debug-probe globals MUST read nil (as in production
-- Roblox): MoonSec's anti-tamper derives garbage keys when they exist, which
-- poisons the decrypted pool. The inert fallback below would have made them
-- truthy — the anti-dump trap.
local __NILPROBE = {
  islclosure = true, is_l_closure = true, iscclosure = true, checkclosure = true,
  getconstants = true, getconstant = true, getprotos = true,
  getupvalue = true, getupvalues = true, setupvalue = true, setupvaluename = true,
  getregistry = true, getsenv = true, getcallingscript = true,
  hookfunction = true, hookmetamethod = true, newcclosure = true,
  getconnections = true, getgc = true, getloadedmodules = true,
  getrawmetatable = true, setreadonly = true, setclipboard = true,
  identifyexecutor = true, getexecutorname = true,
  -- v2.12.0 (env-sanity suite): host-reaching libraries nil-assigned above are
  -- ABSENT keys — without this list the polyglot __index resurrected them as
  -- callable polyglot objects (pcall(require, '@lune/roblox') SUCCEEDED — an
  -- executor tell; leaked UnveilR-V3 detection 8 fingerprints exactly this).
  require = true, package = true, loadfile = true, dofile = true, io = true,
  -- v2.15.0 (AntiTamper V2): the complete executor-only surface reads NIL in
  -- production shape. Every name here ships as a REAL implementation in the
  -- executor masquerade layer (src/antitamper/env-hardening.js) on escalation;
  -- in the default jail they read nil exactly like live Roblox. Previously
  -- several of these (checkcaller, getgenv, getrenv, clonefunction,
  -- compareinstances, writefile/readfile, request, Drawing, …) fell through
  -- to the polyglot object — a truthy read was an executor tell.
  checkcaller = true, getgenv = true, getrenv = true, getreg = true,
  clonefunction = true, replaceclosure = true, compareinstances = true,
  isexecutorclosure = true, is_executor_closure = true,
  queue_on_teleport = true, gethui = true, getscriptbytecode = true,
  getscriptclosure = true, getthreadidentity = true, setthreadidentity = true,
  isfile = true, readfile = true, writefile = true, appendfile = true,
  delfile = true, isfolder = true, makefolder = true, delfolder = true,
  listdir = true, request = true, http_request = true,
  gethiddenproperty = true, sethiddenproperty = true, toclipboard = true,
  getnamecallmethod = true, firesignal = true, Drawing = true, syn = true,
  messagebox = true, rconsoleprint = true, rconsoleinfo = true,
  rconsolewarn = true, rconsoleerr = true, rconsoleclear = true,
  rconsolename = true, printconsole = true, setfpscap = true,
  fireclickdetector = true, firetouchinterest = true, fireproximityprompt = true,
}

-- inert Roblox universe (v1.8.0 production-shaped):
--   • executor-only service methods (HttpGet/HttpPost/websocket/…) read NIL —
--     a truthy read used to make anti-dump think an executor was present.
--   • calling an inert member returns production booleans for Is*/Has* probes
--     (IsStudio/IsEdit/IsRunMode/IsServer/IsRemote/IsMobile → false,
--     IsClient → true) instead of a truthy object — MoonSec escrow feeds
--     garbage keys when IsStudio() reads truthy ("Studio env" path).
--   • game exposes real-shaped identity fields (PlaceId/JobId/CreatorId/…).
--   • PER-OBJECT keys (v1.8.0 fix): every member read yields a fresh object
--     carrying ITS OWN key — a shared "last indexed key" went stale across
--     statements (GetService after IsStudio returned false → "index a
--     boolean" crash) and poisoned whole runs.
local __NILSERVICE = {
  HttpGet = true, HttpPost = true, HttpRequest = true, request = true,
  websocket = true, WebSocket = true, RequestAsync = true,
  GetAsync = true, PostAsync = true, execConsoleCommand = true,
}
local __ARRAY_METHODS = {
  GetPlayers = true, GetChildren = true, GetDescendants = true,
  GetConnectedParts = true, GetPropertiesOfClass = true, GetMethodsOfClass = true,
  GetClasses = true, GetEnums = true, GetTags = true, GetTagged = true, GetVertices = true,
}
local __COLL_TAGS = {}
local __MEM_STORAGE = {}
local __INERTMT
__INERTMT = {
  __index = function(t, k)
    if __NILSERVICE[k] then return nil end
    local sk = rawget(t, '__bx_key')
    if sk == 'CollectionService' then
      if k == 'AddTag' then return function(_, obj, tag) __COLL_TAGS[tostring(tag)] = __COLL_TAGS[tostring(tag)] or {}; __COLL_TAGS[tostring(tag)][obj] = true end end
      if k == 'RemoveTag' then return function(_, obj, tag) if __COLL_TAGS[tostring(tag)] then __COLL_TAGS[tostring(tag)][obj] = nil end end end
      if k == 'HasTag' then return function(_, obj, tag) return Boolean and false or (__COLL_TAGS[tostring(tag)] ~= nil and __COLL_TAGS[tostring(tag)][obj] == true) end end
      if k == 'GetTagged' then return function(_, tag) local r = {}; if __COLL_TAGS[tostring(tag)] then for o in pairs(__COLL_TAGS[tostring(tag)]) do r[#r + 1] = o end end return r end end
    elseif sk == 'MemStorageService' then
      if k == 'SetItem' then return function(_, key, val) __MEM_STORAGE[tostring(key)] = tostring(val) end end
      if k == 'GetItem' then return function(_, key) return __MEM_STORAGE[tostring(key)] end end
      if k == 'HasItem' then return function(_, key) return __MEM_STORAGE[tostring(key)] ~= nil end end
    end
    local o = setmetatable({}, __INERTMT)
    rawset(o, '__bx_key', k)
    return o
  end,
  __newindex = function() end,
  __call = function(t, ...)
    local k = rawget(t, '__bx_key')
    if type(k) == 'string' then
      if k == 'IsClient' or k == 'IsRobloxClient' or k == 'IsLua' or k == 'IsRunning' or k == 'IsLoaded' then return true end
      if k:sub(1, 2) == 'Is' or k:sub(1, 2) == 'Has' then return false end
      if __ARRAY_METHODS[k] then return {} end
      if k == 'FireServer' or k == 'InvokeServer' or k == 'FireClient' or k == 'FireAllClients' then
        for i = 2, select('#', ...) do
          local v = select(i, ...)
          if type(v) == 'string' then __bx_rec(v) end
        end
        return nil
      end
    end
    return setmetatable({}, __INERTMT) -- neutral object for further chaining
  end,
  __add = function() return 0 end, __sub = function() return 0 end, __mul = function() return 0 end,
  __div = function() return 0 end, __mod = function() return 0 end, __pow = function() return 1 end,
  __idiv = function() return 0 end, __band = function() return 0 end, __bor = function() return 0 end,
  __bxor = function() return 0 end, __bnot = function() return -1 end, __shl = function() return 0 end,
  __shr = function() return 0 end, __concat = function() return '' end, __len = function() return 0 end,
  __unm = function() return 0 end,
  -- v2.15.0 (AntiTamper V2): production-shaped tostring — live Roblox renders
  -- instances as their class/key name; a jail-branded string ("BypassXInert")
  -- was a self-scan tell (catalog fp-regex-self).
  __tostring = function(self) local k = rawget(self, '__bx_key') if type(k) == 'string' then return k end return 'Instance' end,
  __eq = function() return false end, __lt = function() return false end, __le = function() return false end,
  -- v2.15.0: live Roblox sets game's __metatable to the string 'The game'
  -- (documented shape); a branded string fingerprinted the jail.
  __metatable = 'The game',
}
local __INERT = setmetatable({}, __INERTMT)
game = setmetatable({}, {
  __index = function(t, k)
    if __NILSERVICE[k] then return nil end
    if k == 'PlaceId' then return 18774239 end
    if k == 'GameId' then return 9947321 end
    if k == 'CreatorId' then return 1 end
    if k == 'JobId' then return 'b1a2c3d4-e5f6-7890-abcd-ef1234567890' end
    if k == 'Workspace' then return __INERT end
    if k == 'Loaded' then return true end
    return __INERT[k]
  end,
  __call = function() return __INERT end,
})
workspace = __INERT
script = __INERT
shared = {}
Enum = __INERT
Instance = { new = function() return __INERT end }
-- v2.8.0 exploit upgrade: YIELDING PRIMITIVES RESOLVE INSTANTLY.
-- Hard-erroring on wait/spawn used to KILL builds whose init yields (MoonSec
-- V2/V3 escrow gates on game.Loaded/wait before decrypting the constant pool)
-- — the jail then captured only pre-decryption garbage. wait() returns 0 and
-- spawn/defer/delay run their function immediately; runaway yield-loops are
-- still bounded by the instruction budget (count hook → partial capture).
task = {
  wait = function() return 0 end,
  spawn = function(f, ...) if type(f) == 'function' then local ok, err = pcall(f, ...) if not ok and _BX_LOG and #_BX_LOG < 200 then _BX_LOG[#_BX_LOG + 1] = 'spawn-error: ' .. tostring(err) end return end end,
  defer = function(f, ...) if type(f) == 'function' then local ok, err = pcall(f, ...) if not ok and _BX_LOG and #_BX_LOG < 200 then _BX_LOG[#_BX_LOG + 1] = 'defer-error: ' .. tostring(err) end return end end,
  delay = function(_, f, ...) if type(f) == 'function' then local ok, err = pcall(f, ...) if not ok and _BX_LOG and #_BX_LOG < 200 then _BX_LOG[#_BX_LOG + 1] = 'delay-error: ' .. tostring(err) end return end end,
  -- v2.12.0 (env-sanity suite / leaked detection 7): task.cancel exists on the
  -- real Luau task library — its absence made task.bindings error mid-init.
  cancel = function() return end,
  synchronize = function() return end,
  desynchronize = function() return end,
}
wait = task.wait
spawn = task.spawn
delay = task.delay
tick = function() __bx_clock = __bx_clock + 0.01; return 1762500000 + __bx_clock end
time = function() return math.floor(__bx_clock) end
elapsedTime = os.clock
ElapsedTime = os.clock
if math and math.nan == nil then math.nan = 0 / 0 end
print = function(...) local t = {} for i = 1, select('#', ...) do t[#t + 1] = tostring(select(i, ...)) end if #_BX_LOG < 200 then _BX_LOG[#_BX_LOG + 1] = table.concat(t, ' ') end end
warn = print

-- Roblox Datatype Mocks (Vector2, Vector3, CFrame, Color3, UDim/UDim2, Rect, Ray, Sequences, Path2DControlPoint)
do
  local sqrt, sin, cos, atan2, acos, abs, floor, max, min =
    math.sqrt, math.sin, math.cos, math.atan2, math.acos, math.abs, math.floor, math.max, math.min

  local v2mt = {}
  local function mkv2(x, y) return setmetatable({ X = x or 0, Y = y or 0, x = x or 0, y = y or 0 }, v2mt) end
  v2mt.__index = {
    Dot = function(a, b) return a.X * b.X + a.Y * b.Y end,
    Cross = function(a, b) return a.X * b.Y - a.Y * b.X end,
    Lerp = function(a, b, t) return mkv2(a.X + (b.X - a.X) * t, a.Y + (b.Y - a.Y) * t) end,
    Abs = function(a) return mkv2(abs(a.X), abs(a.Y)) end,
    Floor = function(a) return mkv2(floor(a.X), floor(a.Y)) end,
  }
  local oldV2Idx = v2mt.__index
  v2mt.__index = function(t, k)
    if k == 'Magnitude' then return sqrt(t.X * t.X + t.Y * t.Y) end
    if k == 'Unit' then local m = sqrt(t.X * t.X + t.Y * t.Y); return m > 0 and mkv2(t.X / m, t.Y / m) or mkv2(0, 0) end
    return oldV2Idx[k]
  end
  v2mt.__add = function(a, b) return mkv2(a.X + b.X, a.Y + b.Y) end
  v2mt.__sub = function(a, b) return mkv2(a.X - b.X, a.Y - b.Y) end
  v2mt.__unm = function(a) return mkv2(-a.X, -a.Y) end
  v2mt.__mul = function(a, b)
    if type(a) == 'number' then return mkv2(a * b.X, a * b.Y) end
    if type(b) == 'number' then return mkv2(a.X * b, a.Y * b) end
    return mkv2(a.X * b.X, a.Y * b.Y)
  end
  v2mt.__div = function(a, b)
    if type(b) == 'number' then return mkv2(a.X / b, a.Y / b) end
    return mkv2(a.X / b.X, a.Y / b.Y)
  end
  v2mt.__eq = function(a, b) return type(b) == 'table' and a.X == b.X and a.Y == b.Y end
  v2mt.__tostring = function(a) return string.format('%g, %g', a.X, a.Y) end
  Vector2 = { new = mkv2, zero = mkv2(0, 0), one = mkv2(1, 1), xAxis = mkv2(1, 0), yAxis = mkv2(0, 1) }

  local v3mt = {}
  local function mkv3(x, y, z) return setmetatable({ X = x or 0, Y = y or 0, Z = z or 0, x = x or 0, y = y or 0, z = z or 0 }, v3mt) end
  local v3methods = {
    Dot = function(a, b) return a.X * b.X + a.Y * b.Y + a.Z * b.Z end,
    Cross = function(a, b) return mkv3(a.Y * b.Z - a.Z * b.Y, a.Z * b.X - a.X * b.Z, a.X * b.Y - a.Y * b.X) end,
    Lerp = function(a, b, t) return mkv3(a.X + (b.X - a.X) * t, a.Y + (b.Y - a.Y) * t, a.Z + (b.Z - a.Z) * t) end,
    FuzzyEq = function(a, b, eps) eps = eps or 1e-5; return abs(a.X - b.X) <= eps and abs(a.Y - b.Y) <= eps and abs(a.Z - b.Z) <= eps end,
    Abs = function(a) return mkv3(abs(a.X), abs(a.Y), abs(a.Z)) end,
    Floor = function(a) return mkv3(floor(a.X), floor(a.Y), floor(a.Z)) end,
  }
  v3mt.__index = function(t, k)
    if k == 'Magnitude' then return sqrt(t.X * t.X + t.Y * t.Y + t.Z * t.Z) end
    if k == 'Unit' then local m = sqrt(t.X * t.X + t.Y * t.Y + t.Z * t.Z); return m > 0 and mkv3(t.X / m, t.Y / m, t.Z / m) or mkv3(0, 0, 0) end
    return v3methods[k]
  end
  v3mt.__add = function(a, b) return mkv3(a.X + b.X, a.Y + b.Y, a.Z + b.Z) end
  v3mt.__sub = function(a, b) return mkv3(a.X - b.X, a.Y - b.Y, a.Z - b.Z) end
  v3mt.__unm = function(a) return mkv3(-a.X, -a.Y, -a.Z) end
  v3mt.__mul = function(a, b)
    if type(a) == 'number' then return mkv3(a * b.X, a * b.Y, a * b.Z) end
    if type(b) == 'number' then return mkv3(a.X * b, a.Y * b, a.Z * b) end
    return mkv3(a.X * b.X, a.Y * b.Y, a.Z * b.Z)
  end
  v3mt.__div = function(a, b)
    if type(b) == 'number' then return mkv3(a.X / b, a.Y / b, a.Z / b) end
    return mkv3(a.X / b.X, a.Y / b.Y, a.Z / b.Z)
  end
  v3mt.__eq = function(a, b) return type(b) == 'table' and a.X == b.X and a.Y == b.Y and a.Z == b.Z end
  v3mt.__tostring = function(a) return string.format('%g, %g, %g', a.X, a.Y, a.Z) end
  Vector3 = {
    new = mkv3,
    zero = mkv3(0, 0, 0), one = mkv3(1, 1, 1),
    xAxis = mkv3(1, 0, 0), yAxis = mkv3(0, 1, 0), zAxis = mkv3(0, 0, 1),
    FromNormalId = function() return mkv3(0, 1, 0) end,
    FromAxis = function() return mkv3(1, 0, 0) end,
  }

  local cfmt = {}
  local function mkcf(x, y, z, r00, r01, r02, r10, r11, r12, r20, r21, r22)
    return setmetatable({
      X = x or 0, Y = y or 0, Z = z or 0,
      _r = { r00 or 1, r01 or 0, r02 or 0, r10 or 0, r11 or 1, r12 or 0, r20 or 0, r21 or 0, r22 or 1 },
    }, cfmt)
  end
  local cfmethods = {
    GetComponents = function(c) local r = c._r; return c.X, c.Y, c.Z, r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9] end,
    components = function(c) return c:GetComponents() end,
    Inverse = function(c)
      local r = c._r
      local ix = -(r[1]*c.X + r[4]*c.Y + r[7]*c.Z)
      local iy = -(r[2]*c.X + r[5]*c.Y + r[8]*c.Z)
      local iz = -(r[3]*c.X + r[6]*c.Y + r[9]*c.Z)
      return mkcf(ix, iy, iz, r[1], r[4], r[7], r[2], r[5], r[8], r[3], r[6], r[9])
    end,
    PointToWorldSpace = function(c, v)
      local r = c._r
      return mkv3(c.X + r[1]*v.X + r[2]*v.Y + r[3]*v.Z, c.Y + r[4]*v.X + r[5]*v.Y + r[6]*v.Z, c.Z + r[7]*v.X + r[8]*v.Y + r[9]*v.Z)
    end,
    PointToObjectSpace = function(c, v)
      local dx, dy, dz = v.X - c.X, v.Y - c.Y, v.Z - c.Z
      local r = c._r
      return mkv3(r[1]*dx + r[4]*dy + r[7]*dz, r[2]*dx + r[5]*dy + r[8]*dz, r[3]*dx + r[6]*dy + r[9]*dz)
    end,
    VectorToWorldSpace = function(c, v)
      local r = c._r
      return mkv3(r[1]*v.X + r[2]*v.Y + r[3]*v.Z, r[4]*v.X + r[5]*v.Y + r[6]*v.Z, r[7]*v.X + r[8]*v.Y + r[9]*v.Z)
    end,
    ToWorldSpace = function(a, b) return a * b end,
    ToObjectSpace = function(a, b) return a:Inverse() * b end,
    Lerp = function(a, b, t)
      return mkcf(a.X + (b.X - a.X) * t, a.Y + (b.Y - a.Y) * t, a.Z + (b.Z - a.Z) * t,
        a._r[1], a._r[2], a._r[3], a._r[4], a._r[5], a._r[6], a._r[7], a._r[8], a._r[9])
    end,
    ToEulerAnglesXYZ = function(c)
      local r = c._r
      return atan2(-r[6], r[9]), atan2(r[3], sqrt(r[1]*r[1] + r[2]*r[2])), atan2(-r[2], r[1])
    end,
  }
  cfmt.__index = function(c, k)
    local r = c._r
    if k == 'Position' or k == 'p' then return mkv3(c.X, c.Y, c.Z) end
    if k == 'LookVector' then return mkv3(-r[3], -r[6], -r[9]) end
    if k == 'RightVector' then return mkv3(r[1], r[4], r[7]) end
    if k == 'UpVector' then return mkv3(r[2], r[5], r[8]) end
    if k == 'Rotation' then return mkcf(0, 0, 0, r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9]) end
    return cfmethods[k]
  end
  cfmt.__mul = function(a, b)
    if getmetatable(b) == v3mt then return a:PointToWorldSpace(b) end
    local ar, br = a._r, b._r
    local x = a.X + ar[1]*b.X + ar[2]*b.Y + ar[3]*b.Z
    local y = a.Y + ar[4]*b.X + ar[5]*b.Y + ar[6]*b.Z
    local z = a.Z + ar[7]*b.X + ar[8]*b.Y + ar[9]*b.Z
    return mkcf(x, y, z,
      ar[1]*br[1]+ar[2]*br[4]+ar[3]*br[7], ar[1]*br[2]+ar[2]*br[5]+ar[3]*br[8], ar[1]*br[3]+ar[2]*br[6]+ar[3]*br[9],
      ar[4]*br[1]+ar[5]*br[4]+ar[6]*br[7], ar[4]*br[2]+ar[5]*br[5]+ar[6]*br[8], ar[4]*br[3]+ar[5]*br[6]+ar[6]*br[9],
      ar[7]*br[1]+ar[8]*br[4]+ar[9]*br[7], ar[7]*br[2]+ar[8]*br[5]+ar[9]*br[8], ar[7]*br[3]+ar[8]*br[6]+ar[9]*br[9])
  end
  cfmt.__add = function(a, v) return mkcf(a.X + v.X, a.Y + v.Y, a.Z + v.Z, a._r[1], a._r[2], a._r[3], a._r[4], a._r[5], a._r[6], a._r[7], a._r[8], a._r[9]) end
  cfmt.__sub = function(a, v) return mkcf(a.X - v.X, a.Y - v.Y, a.Z - v.Z, a._r[1], a._r[2], a._r[3], a._r[4], a._r[5], a._r[6], a._r[7], a._r[8], a._r[9]) end
  cfmt.__tostring = function(c) return string.format('%g, %g, %g, %g, %g, %g, %g, %g, %g, %g, %g, %g', c:GetComponents()) end
  local function cfAngles(rx, ry, rz)
    rx, ry, rz = rx or 0, ry or 0, rz or 0
    local cx, sx, cy, sy, cz, sz = cos(rx), sin(rx), cos(ry), sin(ry), cos(rz), sin(rz)
    return mkcf(0, 0, 0,
      cy*cz, -cy*sz, sy,
      sx*sy*cz + cx*sz, -sx*sy*sz + cx*cz, -sx*cy,
      -cx*sy*cz + sx*sz, cx*sy*sz + sx*cz, cx*cy)
  end
  CFrame = {
    identity = mkcf(0, 0, 0),
    new = function(a, b, c, ...)
      if type(a) == 'table' and a.X ~= nil then
        if type(b) == 'table' and b.X ~= nil then return CFrame.lookAt(a, b) end
        return mkcf(a.X, a.Y, a.Z)
      end
      return mkcf(a or 0, b or 0, c or 0, ...)
    end,
    Angles = cfAngles,
    fromEulerAnglesXYZ = cfAngles,
    fromOrientation = function(rx, ry, rz) return cfAngles(0, ry or 0, 0) * cfAngles(rx or 0, 0, 0) * cfAngles(0, 0, rz or 0) end,
    lookAt = function(at, lookAt, up)
      up = up or mkv3(0, 1, 0)
      local f = (lookAt - at).Unit
      local r = f:Cross(up).Unit
      local u = r:Cross(f).Unit
      return mkcf(at.X, at.Y, at.Z, r.X, u.X, -f.X, r.Y, u.Y, -f.Y, r.Z, u.Z, -f.Z)
    end,
  }

  local c3mt = {}
  local function mkc3(r, g, b) return setmetatable({ R = r or 0, G = g or 0, B = b or 0 }, c3mt) end
  c3mt.__index = {
    Lerp = function(a, b, t) return mkc3(a.R + (b.R - a.R) * t, a.G + (b.G - a.G) * t, a.B + (b.B - a.B) * t) end,
    ToHSV = function(c)
      local mx, mn = max(c.R, c.G, c.B), min(c.R, c.G, c.B)
      local d = mx - mn
      local h = 0
      if d > 0 then
        if mx == c.R then h = ((c.G - c.B) / d) % 6
        elseif mx == c.G then h = (c.B - c.R) / d + 2
        else h = (c.R - c.G) / d + 4 end
        h = h / 6
      end
      return h, mx == 0 and 0 or d / mx, mx
    end,
    ToHex = function(c) return string.format('%02x%02x%02x', floor(c.R * 255 + 0.5), floor(c.G * 255 + 0.5), floor(c.B * 255 + 0.5)) end,
  }
  c3mt.__eq = function(a, b) return type(b) == 'table' and a.R == b.R and a.G == b.G and a.B == b.B end
  c3mt.__tostring = function(c) return string.format('%g, %g, %g', c.R, c.G, c.B) end
  Color3 = {
    new = mkc3,
    fromRGB = function(r, g, b) return mkc3((r or 0) / 255, (g or 0) / 255, (b or 0) / 255) end,
    fromHSV = function(h, s, v)
      h, s, v = (h or 0) % 1, s or 1, v or 1
      local i = floor(h * 6)
      local f = h * 6 - i
      local p, q, t = v * (1 - s), v * (1 - f * s), v * (1 - (1 - f) * s)
      local m = i % 6
      if m == 0 then return mkc3(v, t, p) elseif m == 1 then return mkc3(q, v, p)
      elseif m == 2 then return mkc3(p, v, t) elseif m == 3 then return mkc3(p, q, v)
      elseif m == 4 then return mkc3(t, p, v) else return mkc3(v, p, q) end
    end,
    fromHex = function(hex)
      hex = tostring(hex):gsub('^#', '')
      local n = tonumber(hex, 16) or 0
      return mkc3(floor(n / 65536) % 256 / 255, floor(n / 256) % 256 / 255, n % 256 / 255)
    end,
  }

  local udmt = {}
  local function mkud(s, o) return setmetatable({ Scale = s or 0, Offset = o or 0 }, udmt) end
  udmt.__add = function(a, b) return mkud(a.Scale + b.Scale, a.Offset + b.Offset) end
  udmt.__sub = function(a, b) return mkud(a.Scale - b.Scale, a.Offset - b.Offset) end

  local u2mt = {}
  local function mku2(xs, xo, ys, yo)
    if type(xs) == 'table' then return setmetatable({ X = xs, Y = xo or mkud(0, 0) }, u2mt) end
    return setmetatable({ X = mkud(xs, xo), Y = mkud(ys, yo) }, u2mt)
  end
  u2mt.__index = { Lerp = function(a, b, t) return mku2(a.X.Scale + (b.X.Scale - a.X.Scale)*t, a.X.Offset + (b.X.Offset - a.X.Offset)*t, a.Y.Scale + (b.Y.Scale - a.Y.Scale)*t, a.Y.Offset + (b.Y.Offset - a.Y.Offset)*t) end }
  u2mt.__add = function(a, b) return mku2(a.X + b.X, a.Y + b.Y) end
  u2mt.__sub = function(a, b) return mku2(a.X - b.X, a.Y - b.Y) end

  Rect = { new = function(a, b, c, d)
    local mn = type(a) == 'table' and a or mkv2(a or 0, b or 0)
    local mx = type(a) == 'table' and (b or mkv2(0, 0)) or mkv2(c or 0, d or 0)
    return { Min = mn, Max = mx, Width = mx.X - mn.X, Height = mx.Y - mn.Y }
  end }
  Ray = { new = function(o, d) return { Origin = o or mkv3(0,0,0), Direction = d or mkv3(0,0,0) } end }
  NumberRange = { new = function(a, b) return { Min = a or 0, Max = b or a or 0 } end }
  NumberSequenceKeypoint = { new = function(t, v, e) return { Time = t or 0, Value = v or 0, Envelope = e or 0 } end }
  NumberSequence = { new = function(v)
    if type(v) == 'table' then return { Keypoints = v } end
    return { Keypoints = { NumberSequenceKeypoint.new(0, v or 0), NumberSequenceKeypoint.new(1, v or 0) } }
  end }
  ColorSequenceKeypoint = { new = function(t, c) return { Time = t or 0, Value = c or mkc3(0,0,0) } end }
  ColorSequence = { new = function(a, b)
    if type(a) == 'table' and a.R == nil then return { Keypoints = a } end
    return { Keypoints = { ColorSequenceKeypoint.new(0, a or mkc3(0,0,0)), ColorSequenceKeypoint.new(1, b or a or mkc3(0,0,0)) } }
  end }
  Path2DControlPoint = { new = function(pos, lt, rt)
    return { Position = pos or mku2(0,0,0,0), LeftTangent = lt or mku2(0,0,0,0), RightTangent = rt or mku2(0,0,0,0) }
  end }
end

-- v2.24.0 (ported from the OmniDBF goofy-trace mocks): Luau's Random class.
-- VM builds that seed decryptors with Random.new(seed) died here with
-- "attempt to index a nil value (global 'Random')" — Random is a REAL Luau
-- stdlib type (not an executor-only global), so the production-shape jail
-- must provide it. Deterministic LCG → stable captures across runs.
local __RNG_STATE = 2654435761
local __RNG_NEXT = function()
  __RNG_STATE = (__RNG_STATE * 1103515245 + 12345) % 4294967296
  return __RNG_STATE / 4294967296
end
Random = setmetatable({
  new = function(seed)
    if type(seed) == 'number' then __RNG_STATE = math.floor(seed) % 4294967296 end
    return {
      NextNumber = function(min, max)
        local v = __RNG_NEXT()
        if type(min) == 'number' and type(max) == 'number' then return min + (max - min) * v end
        return v
      end,
      NextInteger = function(min, max)
        if type(min) ~= 'number' then min = 0 end
        if type(max) ~= 'number' then max = 1 end
        return math.floor(min + (max - min + 1) * __RNG_NEXT())
      end,
      NextUnitVector = function()
        local v = __RNG_NEXT()
        return { X = v * 2 - 1, Y = v, Z = 1 - v }
      end,
      Clone = function(self) return self end,
    }
  end,
}, { __call = function(self, seed) return self.new(seed) end })

function typeof(v)
  local t = type(v)
  if t == 'table' then
    if rawget(v, '__bx_buf') then return 'buffer' end
    if v == game or v == workspace or v == script or getmetatable(v) == __INERTMT then return 'Instance' end
  end
  return t
end

-- v2.12.0 (env-sanity suite / leaked detection 10): Luau's debug.info exists
-- on every executor; fengari's 5.3 debug lib lacks it. A nil-returning shim
-- keeps obfuscator probes alive without leaking a fake line number.
debug.info = function(...) return nil end

-- polyglot fallback: ANY missing global resolves to a value that tolerates
-- indexing, calling, arithmetic and concat — obfuscator state machines that
-- probe odd globals keep running instead of dying on nil. Installed LAST so
-- the compat shims above bind real values first.
-- v2.25.0 env logger V2: the polyglot fallback is now ALSO the env-access
-- sensor — every missing-global read and every global write passes through the
-- recorder (mute-guarded, capped) before production semantics apply.
local __N2; __N2 = setmetatable({}, {
  __index = function() return __N2 end, __call = function() return __N2 end,
  __add = function() return 0 end, __sub = function() return 0 end, __mul = function() return 0 end,
  __div = function() return 0 end, __mod = function() return 0 end, __pow = function() return 0 end, __idiv = function() return 0 end,
  __band = function() return 0 end, __bor = function() return 0 end, __bxor = function() return 0 end,
  __bnot = function() return 0 end, __shl = function() return 0 end, __shr = function() return 0 end,
  __concat = function() return '' end, __len = function() return 0 end, __unm = function() return 0 end,
  __tostring = function() return '0' end, __eq = function() return false end,
  __lt = function() return false end, __le = function() return false end, __metatable = 'The game',
})
setmetatable(_G, {
  __index = function(t, k)
    __bx_envrec('r', k)
    if __NILPROBE[k] then return nil end
    if type(k) == 'string' and (__raw_sub(k, 1, 4) == 'LUAQ' or k == 'LuaqSeal' or __raw_sub(k, 1, 11) == 'Test_table:') then return nil end
    return __N2
  end,
  __newindex = function(t, k, v)
    __bx_envrec('w', k)
    rawset(t, k, v)
  end,
})
` + PRODUCTION_LUA;
