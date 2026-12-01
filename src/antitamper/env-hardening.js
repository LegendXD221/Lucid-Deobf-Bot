/**
 * Lucid Deobf Bot — AntiTamper V2 environment hardening.
 *
 * Two Lua layers, composed per run:
 *
 *   PRODUCTION_LUA   appended to the shared jail prelude on EVERY run.
 *                    Production-shape upgrades that are safe for all 16
 *                    supported families (they only REMOVE jail tells — they
 *                    never add executor surface):
 *                      • game's metatable locks (__metatable = 'The game'):
 *                        getmetatable(game) reads exactly like live Roblox and
 *                        setmetatable(game, {}) errors — a succeeding pcall
 *                        was an instant jail tell (catalog env-metatable-locked).
 *                      • hidden internals: pairs(_G) skips _BX_/__bx/_bx_
 *                        instrumentation keys via a __pairs shim (Lua 5.3
 *                        honors it) — self-scan probes find no jail residue.
 *
 *   executorLua(id)  the EXECUTOR MASQUERADE layer, applied only when the
 *                    catalog decides a sample is executor-gated (adaptive
 *                    escalation). Full UNC-shaped executor surface with
 *                    rotate-able identity (Synapse Z / Script-Ware / Krnl):
 *                      identifyexecutor, getexecutorname, checkcaller,
 *                      getgenv/getrenv, getregistry, cloneref,
 *                      compareinstances, islclosure/iscclosure pairs,
 *                      newcclosure, hookfunction/hookmetamethod,
 *                      getrawmetatable, setreadonly/isreadonly, getsenv,
 *                      getcallingscript, getscriptbytecode,
 *                      getloadedmodules, gethui, hidden-property API,
 *                      thread identity, in-memory filesystem, http stubs,
 *                      getgc, Drawing, console/setclipboard no-ops.
 *
 * The layers are pure Lua strings — the workers install them verbatim after
 * the prelude. This module imports nothing from src/ (no cycles).
 */

// Installation-time check for the layer itself: must parse standalone.
export const PRODUCTION_LUA = `
-- ==== AntiTamper V2 — production-shape upgrades (v2.15.0) ===================
-- 1. DataModel metatable lock: live Roblox sets game's __metatable to the
--    string 'The game' (documented easter-egg shape). Any probe reading
--    getmetatable(game) sees the production value; setmetatable(game, {})
--    errors with the exact protected-metatable message instead of succeeding
--    (a succeeding pcall was a jail tell — catalog env-metatable-locked).
do
  local __bx_gmt = debug.getmetatable(game)
  if type(__bx_gmt) == 'table' then
    __bx_gmt.__metatable = 'The game'
  end
end
-- 2. Hidden internals: pairs(_G) must not reveal jail instrumentation keys
--    (_BX_SINK/_BX_LOG/_BX_CHUNKS/_BX_MUTE/_BXCAP). A __pairs shim skips any
--    key prefixed _BX_ / __bx / _bx_ (Lua 5.3 honors __pairs; fengari is 5.3).
--    rawget-based internal access is unaffected — the workers keep working.
do
  local __bx_oldmt = getmetatable(_G)
  local __bx_newmt = {}
  if type(__bx_oldmt) == 'table' then
    for __bx_k, __bx_v in pairs(__bx_oldmt) do __bx_newmt[__bx_k] = __bx_v end
  end
  local function __bx_hidden(k)
    if type(k) ~= 'string' then return false end
    local p = k:sub(1, 4)
    return p == '_BX_' or p == '__bx' or p == '_bx_'
  end
  __bx_newmt.__pairs = function(t)
    local function __bx_iter(_t, k)
      local nk, nv
      while true do
        nk, nv = next(_t, k)
        if nk == nil then return nil, nil end
        if not __bx_hidden(nk) then return nk, nv end
        k = nk
      end
    end
    return __bx_iter, t, nil
  end
  setmetatable(_G, __bx_newmt)
end
-- 3. Sandbox-freeze probes read the env table as writable (production Lua
--    tables are not readonly; catalog misc-env-sandbox-check). No action
--    needed — recorded here as the contract: never install isreadonly in the
--    production profile.
`;

/**
 * Build the executor masquerade layer for one identity.
 * @param {{name:string, version:string, identity:number}} id executor identity
 * @returns {string} Lua source implementing the full executor surface.
 */
export function executorLua(id) {
  const name = String(id.name || 'Synapse Z').replace(/['\\]/g, '');
  const version = String(id.version || 'v2.0.3').replace(/['\\]/g, '');
  const ident = Number.isFinite(+id.identity) ? +id.identity : 8;
  return `
-- ==== AntiTamper V2 — executor masquerade (${name} ${version}) ================
-- Installed ONLY on escalation (catalog: executor-gated sample). Provides the
-- UNC-shaped executor surface with behavior-level implementations of the
-- functions anti-tamper actually calls. Production-shape keys (NILPROBE) are
-- overridden by real assignments — rawset bypasses the polyglot __index.
do
  local __bx_was_mute = rawget(_G, '_BX_MUTE')
  rawset(_G, '_BX_MUTE', true)
  local __bx_cc = setmetatable({}, { __mode = 'k' })   -- newcclosure registry
  local __bx_nc = nil                                  -- last namecall method
  local __bx_fs = {}                                   -- in-memory filesystem
  local __bx_queue = {}                                -- queue_on_teleport
  local __bx_reg = nil

  -- identity ----------------------------------------------------------------
  identifyexecutor = function()
    return '${name} ${version}'
  end
  getexecutorname = function()
    return '${name}', '${version}'
  end
  local __bx_thread_id = ${ident}
  getthreadidentity = function() return __bx_thread_id end
  setthreadidentity = function(n) if type(n) == 'number' then __bx_thread_id = n end end
  checkcaller = function() return true end

  -- env tables (distinct, like real executors) --------------------------------
  getgenv = function() return _G end
  local __bx_renv = setmetatable({}, { __index = _G, __metatable = 'locked' })
  getrenv = function() return __bx_renv end
  __bx_reg = { [_G] = _G }
  getregistry = function()
    local t = { _G = _G, script = script, game = game }
    return t
  end
  getreg = getregistry

  -- references ----------------------------------------------------------------
  local __bx_clone_ref = setmetatable({}, { __mode = 'k' })
  cloneref = function(ref)
    if type(ref) ~= 'table' and type(ref) ~= 'userdata' then return ref end
    local real = __bx_clone_ref[ref] or ref
    local proxy = setmetatable({}, {
      __index = function(_, k) local v = real[k] return v end,
      __newindex = function(_, k, v) real[k] = v end,
      __call = function(_, ...) return real(...) end,
      __tostring = function() return tostring(real) end,
      __eq = function() return false end,
      __metatable = 'The game',
    })
    __bx_clone_ref[proxy] = real
    return proxy
  end
  compareinstances = function(a, b) return a == b end
  gethui = function() return Instance.new('Folder') end
  local __bx_hidden = setmetatable({}, { __mode = 'k' })
  gethiddenproperty = function(obj, prop)
    local t = __bx_hidden[obj]
    if t and t[prop] ~= nil then return t[prop], true end
    return rawget(obj, prop), true
  end
  sethiddenproperty = function(obj, prop, val)
    if type(obj) ~= 'table' and type(obj) ~= 'userdata' then return false end
    local t = __bx_hidden[obj]
    if not t then t = {}; __bx_hidden[obj] = t end
    t[prop] = val
    return true
  end

  -- closure classification (weak-registry: no proxies, type() stays honest) ---
  iscclosure = function(f)
    if type(f) ~= 'function' then return false end
    if __bx_cc[f] then return true end
    local ok, info = pcall(debug.getinfo, f, 'S')
    if ok and info and info.what == 'C' then return true end
    return false
  end
  is_c_closure = iscclosure
  checkclosure = iscclosure
  islclosure = function(f)
    if type(f) ~= 'function' then return false end
    if __bx_cc[f] then return false end
    local ok, info = pcall(debug.getinfo, f, 'S')
    if ok and info and info.what == 'Lua' then return true end
    return false
  end
  isLclosure = islclosure
  is_l_closure = islclosure
  isexecutorclosure = function(f) return type(f) == 'function' end
  is_executor_closure = isexecutorclosure
  isourclosure = isexecutorclosure
  is_our_closure = isexecutorclosure
  newlclosure = function(f) return function(...) return f(...) end end
  newcclosure = function(f)
    if type(f) ~= 'function' then error("bad argument #1 to 'newcclosure' (function expected)", 2) end
    -- real executors return a DISTINCT C-wrapped closure: iscclosure(wrapped)
    -- is true while the original stays an L-closure. A wrapper + weak-registry
    -- marker reproduces both semantics (identity differs, behavior forwards).
    local w = function(...) return f(...) end
    __bx_cc[w] = true
    return w
  end
  clonefunction = function(f)
    if type(f) ~= 'function' then error("bad argument #1 to 'clonefunction' (function expected)", 2) end
    -- behavior-identical callable with independent closure identity
    return function(...) return f(...) end
  end

  -- hooks (globals + metamethod fields — the two shapes antitamper uses) ------
  local __HOOKED_FUNCS = setmetatable({}, { __mode = 'k' })
  hookfunction = function(target, hook)
    if type(target) ~= 'function' or type(hook) ~= 'function' then
      error("bad argument (function expected)", 2)
    end
    __HOOKED_FUNCS[target] = hook
    -- global function swap: find the global bound to this exact function
    for k, v in next, _G do
      if v == target then
        _G[k] = hook
        return target
      end
    end
    -- non-global target: return original (call sites keep working)
    return target
  end
  replaceclosure = hookfunction
  isfunctionhooked = function(fn)
    return __HOOKED_FUNCS[fn] ~= nil
  end
  restorefunction = function(fn)
    local h = __HOOKED_FUNCS[fn]
    if not h then return end
    __HOOKED_FUNCS[fn] = nil
    for k, v in next, _G do
      if v == h then _G[k] = fn end
    end
  end
  getrawmetatable = function(obj) return debug.getmetatable(obj) end
  setrawmetatable = function(obj, mt) return debug.setmetatable(obj, mt) end
  setreadonly = function() return true end
  makereadonly = function(obj) return setreadonly(obj, true) end
  make_readonly = makereadonly
  isreadonly = function(obj)
    if type(obj) ~= 'table' then return false end
    local mt = debug.getmetatable(obj)
    return type(mt) == 'table' and mt.__metatable ~= nil
  end
  iswritable = function(obj) return not isreadonly(obj) end
  hookmetamethod = function(obj, metamethod, hook)
    if type(obj) ~= 'table' then error("bad argument #1 to 'hookmetamethod' (table expected)", 2) end
    local mt = debug.getmetatable(obj)
    if type(mt) ~= 'table' then error('metatable not found', 2) end
    local old = rawget(mt, metamethod)
    rawset(mt, metamethod, hook)
    return old
  end
  getnamecallmethod = function() return __bx_nc end
  setnamecallmethod = function(m) __bx_nc = tostring(m or '') end
  set_namecall_method = setnamecallmethod
  getnilinstances = function() return {} end
  get_nil_instances = getnilinstances
  getscripts = function() return { script } end
  get_scripts = getscripts
  getrunningscripts = function() return { script } end

  -- script identity ------------------------------------------------------------
  getsenv = function(s)
    return setmetatable({}, { __index = _G })
  end
  getcallingscript = function() return script end
  getscriptbytecode = function()
    return '\\x4C\\x75\\x61\\x75\\x05\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x00\\x00'
  end
  getscriptclosure = function(s) return function() end end
  getloadedmodules = function() return { script } end
  getmodules = getloadedmodules
  get_modules = getloadedmodules
  getconnections = function() return {} end
  firesignal = function() end

  -- debug introspection (real where fengari gives it to us) ---------------------
  getupvalue = debug.getupvalue
  getupvalues = function(f)
    local t = {}
    local i = 1
    while true do
      local ok, name, v = pcall(debug.getupvalue, f, i)
      if not ok or not name then break end
      t[i] = v
      i = i + 1
    end
    return t
  end
  setupvalue = debug.setupvalue
  setupvaluename = function() return true end
  getconstants = function() return {} end
  getconstant = function() return nil end
  getprotos = function() return {} end
  getstack = function() return {} end
  getgc = function()
    return { checkcaller, newcclosure, identifyexecutor, hookfunction, game, script, string, math, table, task }
  end

  -- filesystem (in-memory; executor workspace semantics) ------------------------
  local __bx_dirs = {}
  writefile = function(p, c)
    if type(p) ~= 'string' then error("bad argument #1 to 'writefile' (string expected)", 2) end
    local s = tostring(c or '')
    __bx_fs[p] = s
    if #s >= 16 and _BX_LOG and #_BX_LOG < 200 then _BX_LOG[#_BX_LOG + 1] = 'writefile:' .. p .. ':' .. s:sub(1, 200) end
  end
  appendfile = function(p, c)
    if type(p) ~= 'string' then error("bad argument #1 to 'appendfile' (string expected)", 2) end
    __bx_fs[p] = (__bx_fs[p] or '') .. tostring(c or '')
  end
  readfile = function(p)
    if type(p) ~= 'string' then error("bad argument #1 to 'readfile' (string expected)", 2) end
    if __bx_fs[p] ~= nil then return __bx_fs[p] end
    error('File does not exist', 2)
  end
  isfile = function(p) return type(p) == 'string' and __bx_fs[p] ~= nil end
  delfile = function(p) __bx_fs[p] = nil end
  deletefile = delfile
  isfolder = function(p) return type(p) == 'string' and __bx_dirs[p] == true end
  makefolder = function(p) if type(p) == 'string' then __bx_dirs[p] = true end end
  delfolder = function(p)
    if type(p) ~= 'string' then return end
    __bx_dirs[p] = nil
    local pref = p .. '/'
    for k in pairs(__bx_fs) do if k:sub(1, #pref) == pref then __bx_fs[k] = nil end end
  end
  listfiles = function(dir)
    local out = {}
    local pref = type(dir) == 'string' and dir ~= '' and (dir:gsub('/+$', '') .. '/') or ''
    for k in pairs(__bx_fs) do
      if pref == '' or k:sub(1, #pref) == pref then out[#out + 1] = k end
    end
    return out
  end
  listdir = listfiles
  israwfile = isfile

  -- misc executor surface ---------------------------------------------------------
  isrbxactive = function() return true end
  setclipboard = function() end
  toclipboard = setclipboard
  setfpscap = function() end
  queue_on_teleport = function(c)
    local s = tostring(c or '')
    __bx_queue[#__bx_queue + 1] = s
    if #s >= 8 and _BX_LOG and #_BX_LOG < 200 then _BX_LOG[#_BX_LOG + 1] = 'queue_on_teleport:' .. s:sub(1, 300) end
  end
  fireclickdetector = function() end
  firetouchinterest = function() end
  fireproximityprompt = function() end
  messagebox = function() end
  rconsoleprint = function() end
  rconsoleinfo = function() end
  rconsolewarn = function() end
  rconsoleerr = function() end
  rconsoleclear = function() end
  rconsolename = function() end
  printconsole = function() end
  loginfo = function() end
  logdebug = function() end
  debugprint = function() end
  printdebug = function() end

  -- pure-Lua base64 / crypt surface (shared across Lua 5.3 & Fengari) -----------
  local __b64a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  local __b64d = {}
  for i = 1, #__b64a do __b64d[string.sub(__b64a, i, i)] = i - 1 end
  base64_encode = function(data)
    data = tostring(data or '')
    local out = {}
    for i = 1, #data, 3 do
      local b1, b2, b3 = string.byte(data, i, i + 2)
      local n = b1 * 65536 + (b2 or 0) * 256 + (b3 or 0)
      local c1 = math.floor(n / 262144) % 64 + 1
      local c2 = math.floor(n / 4096) % 64 + 1
      local c3 = math.floor(n / 64) % 64 + 1
      local c4 = n % 64 + 1
      out[#out + 1] = string.sub(__b64a, c1, c1)
      out[#out + 1] = string.sub(__b64a, c2, c2)
      out[#out + 1] = b2 and string.sub(__b64a, c3, c3) or '='
      out[#out + 1] = b3 and string.sub(__b64a, c4, c4) or '='
    end
    return table.concat(out)
  end
  base64_decode = function(data)
    data = tostring(data or ''):gsub('[^A-Za-z0-9+/=]', '')
    local out, acc, bits = {}, 0, 0
    for i = 1, #data do
      local v = __b64d[string.sub(data, i, i)]
      if v ~= nil then
        acc = acc * 64 + v
        bits = bits + 6
        if bits >= 8 then
          bits = bits - 8
          local p = 2 ^ bits
          out[#out + 1] = string.char(math.floor(acc / p) % 256)
          acc = acc % p
        end
      end
    end
    return table.concat(out)
  end
  base64encode = base64_encode
  base64decode = base64_decode
  crypt = {
    base64encode = base64_encode,
    base64decode = base64_decode,
    base64 = { encode = base64_encode, decode = base64_decode },
  }

  -- http (failure-shaped; nothing leaves the jail) ---------------------------------
  local __bx_httpresp = { Success = false, StatusCode = 0, Headers = {}, Body = '', FinalUrl = '' }
  request = function() return __bx_httpresp end
  http_request = request
  syn = { request = request, protect_gui = function() end, unprotect_gui = function() end }

  -- Drawing (inert shapes) ----------------------------------------------------------
  Drawing = {
    Fonts = { UI = 0, System = 1, Plex = 2, Monospace = 3 },
    new = function()
      return setmetatable({}, {
        __index = function() return 0 end,
        __newindex = function() end,
        __tostring = function() return 'Drawing' end,
      })
    end,
  }
  rawset(_G, '_BX_MUTE', __bx_was_mute)
end
`;
}

/**
 * Compose the hardening layer set for a profile.
 * @param {string} profile 'production' | executor identity key
 * @returns {{lua: string, features: string[]}}
 */
export function harden(profile = 'production') {
  if (profile === 'production') {
    return { lua: PRODUCTION_LUA, features: ['game-mt-lock', 'hidden-globals', 'production-shape'] };
  }
  return { lua: executorLua(profile), features: ['executor-masquerade', String(profile && profile.name ? profile.name : 'identity')] };
}

/**
 * Full escalation ladder Lua — one layer per identity, pre-rendered so the
 * workers do not import this module (they install strings verbatim).
 * @param {Array<{key,name,version,identity}>} identities from catalog
 * @returns {Array<{key:string, lua:string}>}
 */
export function executorLadder(identities) {
  return (identities || []).map((id) => ({ key: id.key, lua: executorLua(id) }));
}
