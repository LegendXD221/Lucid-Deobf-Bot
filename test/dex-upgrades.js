/**
 * Tests for dex src improvements:
 *  - detectService (Luarmor runtime client, Hercules VM, MoonSec V3 dispatcher math, Luraph generated header)
 *  - env-hardening executor aliases + pure-Lua base64 / crypt.base64
 *  - notable / .scan / redact IOC & cookie patterns
 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { detectService } from '../src/detect.js';
import { PRELUDE } from '../src/jail-prelude.js';
import { harden } from '../src/antitamper/env-hardening.js';
import { EXECUTOR_IDENTITIES } from '../src/antitamper/catalog.js';
import { classifyString } from '../src/notable.js';
import { scanScriptBuffer } from '../src/commands/scan.js';
import { redactSecrets } from '../src/redact.js';

const require = createRequire(import.meta.url);
const fengari = require('fengari');
const { lua, lauxlib, lualib, to_luastring } = fengari;

function evalLuaExecutor(code) {
  const L = lauxlib.luaL_newstate();
  lualib.luaL_openlibs(L);
  const exec = harden(EXECUTOR_IDENTITIES[0]);
  const combined = PRELUDE + '\n' + exec.lua + '\n' + code;
  const rc = lauxlib.luaL_dostring(L, to_luastring(combined));
  if (rc !== lua.LUA_OK) {
    const err = fengari.to_jsstring(lua.lua_tostring(L, -1));
    throw new Error(`Lua error: ${err}`);
  }
  return lua.lua_toboolean(L, -1);
}

const tests = [];
const test = (name, fn) => tests.push({ name, fn });

test('detect: Luarmor runtime client without _bsdata', () => {
  const sample = `
    local s = GetTutorialState("nil nil init")
    luraph_runtime1(s)
    if err then writefile("luarmor-error-log.txt", err) end
    local url = "https://au1-roblox-auth.luarmor.net/v1/check"
    Kick("[Luarmor] Invalid key")
  `;
  const r = detectService(Buffer.from(sample));
  assert.equal(r.best?.service?.id, 'luarmor');
  assert.ok(r.best.score >= 100);
});

test('detect: Hercules structural signature without header', () => {
  const sample = `
    -- hercules-obfuscator.xyz
    return WrapState(BcToState({ 1, 2, 3 }))
  `;
  const r = detectService(Buffer.from(sample));
  assert.equal(r.best?.service?.id, 'hercules');
});

test('detect: MoonSec V3 dispatcher modulus signature', () => {
  const sample = `
    local l = {}
    while n<200 do
      l[e]=0x1
      if e%0xf9c<0x7ce then break end
    end
  `;
  const r = detectService(Buffer.from(sample));
  assert.equal(r.best?.service?.id, 'moonsec_v3');
});

test('detect: Luraph v14 generated header routes to luraph/tokrascript', () => {
  const sample = `-- This file was generated using Luraph Obfuscator v14.4.1`;
  const r = detectService(Buffer.from(sample));
  assert.ok(r.best?.service?.id === 'luraph' || r.best?.service?.id === 'tokrascript');
});

test('env-hardening: executor snake_case aliases & base64 roundtrip in jailed fengari', () => {
  const ok = evalLuaExecutor(`
    local function f() return 1 end
    local cf = newcclosure(f)
    assert(is_c_closure(cf) == true, 'is_c_closure')
    assert(is_our_closure(f) == true, 'is_our_closure')
    assert(isrbxactive() == true, 'isrbxactive')
    assert(#get_nil_instances() == 0, 'get_nil_instances')
    assert(#get_scripts() >= 1, 'get_scripts')
    assert(#get_modules() >= 1 and #getmodules() >= 1, 'get_modules')
    set_namecall_method('FireServer')
    assert(getnamecallmethod() == 'FireServer', 'set_namecall_method')
    local t = { a = 1 }
    assert(iswritable(t) == true, 'iswritable')
    make_readonly(t)
    writefile('tmp.txt', 'abc')
    assert(isfile('tmp.txt') == true)
    deletefile('tmp.txt')
    assert(isfile('tmp.txt') == false, 'deletefile')
    loginfo('x') logdebug('x') debugprint('x') printdebug('x')
    local enc = base64_encode('Hello World!')
    assert(enc == 'SGVsbG8gV29ybGQh', 'enc=' .. tostring(enc))
    assert(base64decode(enc) == 'Hello World!', 'base64decode')
    assert(crypt.base64.decode(crypt.base64.encode('fo')) == 'fo', 'crypt.base64')
    assert(crypt.base64decode(crypt.base64encode('f')) == 'f', 'crypt.base64 1-byte')
    return true
  `);
  assert.equal(ok, true);
});

test('notable / scan / redact: cookie, JWT, trycloudflare, whatismyip, require(id)', () => {
  assert.equal(classifyString('https://sub.trycloudflare.com/exfil'), 'webhook');
  assert.equal(classifyString('https://whatismyip.com/json'), 'iplogger');
  assert.equal(classifyString('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'), 'token');
  assert.equal(classifyString('Bearer abcdefghijklmnopqrstuvwxyz123456'), 'token');
  assert.equal(classifyString('_|WARNING:-DO-NOT-SHARE-THIS.--Roblox-Cookie_AAAA1111'), 'stealer');
  assert.equal(classifyString('rbxthumb://type=Asset&id=123456'), 'asset');
  assert.equal(classifyString('require(12345678)'), 'asset');

  const scan = scanScriptBuffer(Buffer.from(`
    local c = "_|WARNING:-DO-NOT-SHARE-THIS.--FAKECOOKIE999"
    local m = require(12345678)
    game:HttpGet("https://sub.trycloudflare.com/log")
  `));
  assert.ok(scan.crit >= 1 && scan.high >= 1 && scan.med >= 1);

  const red = redactSecrets('cookie=_|WARNING:-DO-NOT-SHARE-THIS.--FAKECOOKIE123 X-API-Key="secret_key_value_999"');
  assert.ok(!red.includes('FAKECOOKIE123'));
  assert.ok(!red.includes('secret_key_value_999'));
  assert.ok(red.includes('[REDACTED_ROBLOX_COOKIE]'));
  assert.ok(red.includes('[REDACTED_KEY]'));
});

let failed = 0;
for (const t of tests) {
  try {
    await t.fn();
    console.log(`  PASS ${t.name}`);
  } catch (e) {
    failed += 1;
    console.error(`  FAIL ${t.name}:`, e?.stack || e);
  }
}
if (failed) process.exit(1);
console.log(`\n${tests.length} passed, 0 failed`);
