/**
 * Lucid Deobf Bot — post-processing passes for recovered code.
 *
 * Output purity policy: the delivered code contains ONLY deobfuscated source.
 * No "honest wall" banners, no string-aggregate headers, no engine chatter.
 *
 *   1. WALL-MARKER STRIP — drop engine annotation banners (`-- ===== … =====`,
 *      "annotated VM dump", "honest wall") so the paste starts at real code.
 *   2. TRAILING-JUNK TIDY.
 *   3. LUA BEAUTIFY — conservative indentation (string-aware, no tokenizer).
 *   4. JS BEAUTIFY — brace-depth indentation (string/comment/template aware).
 *
 * All passes are pure functions over Buffer → Buffer; never throw.
 */
import path from 'node:path';
import { redactSecrets, sanitizePaths } from './redact.js';

const LUA_EXT = new Set(['.lua', '.luac', '.glua']);
const JS_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx']);

// v2.10.0 ReDoS fix: the anchors used to use `\s*` after `^` with the `m`
// flag — `\s` crosses newlines, so on whitespace-heavy input (CRLF floods,
// blank-line seas) the engine backtracked across the whole file per line:
// 100k blank lines burned ~55 s across three passes. `[ ^\S\n ]` keeps the
// same line-local semantics and stays linear.
const NW = '[^\\S\n]';
const WALL_HEADER_RE = new RegExp(`^${NW}*--${NW}*=+${NW}*\n(?:^${NW}*--${NW}.*\n){0,12}^${NW}*--${NW}*=+${NW}*\n`, 'gm');
const HONEST_WALL_RE = new RegExp(`^${NW}*--${NW}*(?:Lucid|BypassX)\\s+Deobf\\s*[—:-]\\s+.*?(?:honest wall|annotated VM dump|stop-gap|VM dump|Pending|envelope payload decoded).*?\n(?:^${NW}*--.*\n){0,8}`, 'gim');

function stripWallMarkers(text) {
  let out = text.replace(HONEST_WALL_RE, '');
  out = out.replace(WALL_HEADER_RE, '');
  out = out.replace(/\n{3,}/g, '\n\n');
  return out;
}

function tidyTrailingJunk(text) {
  let out = text.replace(/\s+$/g, '\n');
  out = out.replace(/^[^\S\n]*-{3,}[^\S\n]*$/gm, '');
  return out;
}

const LUA_KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function',
  'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then',
  'true', 'until', 'while',
]);

const KNOWN_LUA_ROBLOX_GLOBALS = new Set([
  'game', 'workspace', 'script', 'shared', 'math', 'string', 'table', 'task',
  'bit32', 'buffer', 'utf8', 'os', 'coroutine', 'debug', 'Instance', 'Vector3',
  'Vector2', 'CFrame', 'Color3', 'UDim', 'UDim2', 'Rect', 'Ray', 'Enum',
  'Random', 'NumberRange', 'NumberSequence', 'ColorSequence', 'Players',
  'RunService', 'HttpService', 'UserInputService', 'ReplicatedStorage',
  'TweenService', 'StarterGui', 'CoreGui', 'Lighting', 'SoundService',
  'pairs', 'ipairs', 'next', 'type', 'typeof', 'tostring', 'tonumber',
  'pcall', 'xpcall', 'error', 'assert', 'select', 'unpack', 'loadstring',
  'spawn', 'wait', 'delay', 'tick', 'time', 'print', 'warn', 'rawget', 'rawset',
]);

/**
 * Conservative, syntax-preserving Lua idiom cleanup (ported from PostProcess.luau & finalize.py).
 */
function cleanLuaIdioms(text) {
  let out = text;
  // 1. Boolean negations: not (a == b) -> a ~= b, not (a ~= b) -> a == b
  out = out.replace(/\bnot\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*==\s*([A-Za-z0-9_."']+)\s*\)/g, '$1 ~= $2');
  out = out.replace(/\bnot\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*~=\s*([A-Za-z0-9_."']+)\s*\)/g, '$1 == $2');
  // 2. Unwrap getfenv()/getgenv()/getrenv()/_G/_ENV lookups for known globals
  out = out.replace(/\b(?:getfenv|getgenv|getrenv)\(\)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\b/g, (m, g) => (KNOWN_LUA_ROBLOX_GLOBALS.has(g) ? g : m));
  out = out.replace(/\b(?:getfenv|getgenv|getrenv)\(\)\s*\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]/g, (m, g) => (KNOWN_LUA_ROBLOX_GLOBALS.has(g) ? g : m));
  out = out.replace(/\b(?:_G|_ENV)\s*\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]/g, (m, g) => (KNOWN_LUA_ROBLOX_GLOBALS.has(g) ? g : m));
  // 3. Simplify obj["Key"] -> obj.Key and { ["key"] = v } -> { key = v } for valid non-keyword identifiers
  out = out.replace(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\]/g, (m, obj, k) => (LUA_KEYWORDS.has(k) ? m : `${obj}.${k}`));
  out = out.replace(/\{\s*\[\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\]\s*=/g, (m, k) => (LUA_KEYWORDS.has(k) ? m : `{ ${k} =`));
  // 4. Method call sugar: obj.Method(obj, ...) -> obj:Method(...)
  out = out.replace(/\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\(\1\s*,\s*/g, '$1:$2(');
  out = out.replace(/\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\(\1\)/g, '$1:$2()');
  // 5. Fold simple literal string method calls: ("abc"):upper() -> "ABC"
  out = out.replace(/\("([^"\n\\]{1,120})"\):(upper|lower|reverse)\(\)/g, (_, s, fn) => {
    if (fn === 'upper') return `"${s.toUpperCase()}"`;
    if (fn === 'lower') return `"${s.toLowerCase()}"`;
    return `"${s.split('').reverse().join('')}"`;
  });
  return out;
}

function stripLuaStrings(line) {
  let out = line.replace(/--\[\[[^\]]*\]\]/g, '-- ');
  out = out.replace(/'(?:[^'\\]|\\.)*'/g, "''");
  out = out.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  return out;
}

/**
 * Expand densely minified single-line Lua into line-per-statement structure
 * so beautifyLua can indent it cleanly. String/comment/brace-depth aware.
 */
function expandMinifiedLua(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  let sq = 0, pa = 0;
  const braceKinds = []; // { kind: 'table' } | { kind: 'fn', depth: number, basePa: number, baseSq: number }
  let fnParamTargetPa = -1;
  const top = () => braceKinds[braceKinds.length - 1];
  const inFn = () => top()?.kind === 'fn';
  while (i < n) {
    const c = src[i];
    if (c === '-' && src[i + 1] === '-') {
      const lm = /^--\[(=*)\[/.exec(src.slice(i, i + 32));
      if (lm) {
        const close = `]${lm[1]}]`;
        const end = src.indexOf(close, i + 4);
        const stop = end === -1 ? n : end + close.length;
        out += src.slice(i, stop) + '\n';
        i = stop;
      } else {
        const end = src.indexOf('\n', i);
        const stop = end === -1 ? n : end + 1;
        out += src.slice(i, stop);
        i = stop;
      }
      continue;
    }
    if (c === '[') {
      const ls = /^\[(=*)\[/.exec(src.slice(i, i + 32));
      if (ls) {
        const close = `]${ls[1]}]`;
        const end = src.indexOf(close, i + ls[0].length);
        const stop = end === -1 ? n : end + close.length;
        out += src.slice(i, stop);
        i = stop;
        continue;
      }
      sq += 1; out += c; i += 1; continue;
    }
    if (c === ']') { if (sq > 0) sq -= 1; out += c; i += 1; continue; }
    if (c === '{') { braceKinds.push({ kind: 'table' }); out += c; i += 1; continue; }
    if (c === '}') {
      while (braceKinds.length && braceKinds[braceKinds.length - 1].kind !== 'table') braceKinds.pop();
      if (braceKinds.length) braceKinds.pop();
      out += c; i += 1; continue;
    }
    if (c === '(') { pa += 1; out += c; i += 1; continue; }
    if (c === ')') {
      if (pa > 0) pa -= 1;
      out += c;
      i += 1;
      if (fnParamTargetPa !== -1 && pa === fnParamTargetPa) {
        fnParamTargetPa = -1;
        out += '\n';
        while (i < n && (src[i] === ' ' || src[i] === '\t')) i += 1;
      }
      continue;
    }
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') j += 2;
        else if (src[j] === c || src[j] === '\n') { j += 1; break; }
        else j += 1;
      }
      out += src.slice(i, j);
      i = j;
      continue;
    }
    const atTopStmt = (braceKinds.length === 0 && pa === 0 && sq === 0)
      || (inFn() && pa === top().basePa && sq === top().baseSq);
    if (c === ';' && atTopStmt) {
      let k = i + 1;
      while (k < n && (src[k] === ' ' || src[k] === '\t')) k += 1;
      // Preserve `;` if next statement begins with `(` so `x = (y)` + `\n(z)[1] = 2` doesn't fuse into a call.
      out += (src[k] === '(' ? ';\n' : '\n');
      i = k;
      continue;
    }
    const atBound = i === 0 || !/[A-Za-z0-9_.:]/.test(src[i - 1]);
    if (atBound && src.startsWith('function', i) && !/[A-Za-z0-9_]/.test(src[i + 8] || '')) {
      braceKinds.push({ kind: 'fn', depth: 1, basePa: pa, baseSq: sq });
      fnParamTargetPa = pa;
      out += 'function'; i += 8; continue;
    }
    if (braceKinds.length === 0 || inFn()) {
      if (atBound && src.startsWith('if', i) && !/[A-Za-z0-9_]/.test(src[i + 2] || '')) {
        if (inFn()) top().depth += 1;
        out += 'if'; i += 2; continue;
      }
      if (atBound && src.startsWith('then', i) && !/[A-Za-z0-9_]/.test(src[i + 4] || '')) {
        out += 'then\n'; i += 4;
        while (i < n && (src[i] === ' ' || src[i] === '\t')) i += 1;
        continue;
      }
      if (atBound && src.startsWith('do', i) && !/[A-Za-z0-9_]/.test(src[i + 2] || '')) {
        if (inFn()) top().depth += 1;
        out += 'do\n'; i += 2;
        while (i < n && (src[i] === ' ' || src[i] === '\t')) i += 1;
        continue;
      }
      if (atBound && src.startsWith('repeat', i) && !/[A-Za-z0-9_]/.test(src[i + 6] || '')) {
        out += 'repeat\n'; i += 6;
        while (i < n && (src[i] === ' ' || src[i] === '\t')) i += 1;
        continue;
      }
      if (atBound && src.startsWith('elseif', i) && !/[A-Za-z0-9_]/.test(src[i + 6] || '')) {
        if (out.length && out[out.length - 1] !== '\n') out += '\n';
        out += 'elseif'; i += 6; continue;
      }
      if (atBound && src.startsWith('until', i) && !/[A-Za-z0-9_]/.test(src[i + 5] || '')) {
        if (out.length && out[out.length - 1] !== '\n') out += '\n';
        out += 'until'; i += 5; continue;
      }
      if (atBound && src.startsWith('else', i) && !/[A-Za-z0-9_]/.test(src[i + 4] || '')) {
        if (out.length && out[out.length - 1] !== '\n') out += '\n';
        out += 'else\n'; i += 4;
        while (i < n && (src[i] === ' ' || src[i] === '\t')) i += 1;
        continue;
      }
      if (atBound && src.startsWith('end', i) && !/[A-Za-z0-9_]/.test(src[i + 3] || '')) {
        if (out.length && out[out.length - 1] !== '\n') out += '\n';
        out += 'end'; i += 3;
        if (inFn()) {
          top().depth -= 1;
          if (top().depth <= 0) braceKinds.pop();
        }
        if (i < n && (src[i] === ' ' || src[i] === '\t' || src[i] === ';')) {
          out += '\n';
          while (i < n && (src[i] === ' ' || src[i] === '\t' || src[i] === ';')) i += 1;
        }
        continue;
      }
    }
    out += c;
    i += 1;
  }
  return out;
}

function beautifyLua(src) {
  let pre = src;
  const rawLines = pre.split(/\r?\n/);
  const maxLine = rawLines.reduce((m, l) => Math.max(m, l.length), 0);
  if (rawLines.length <= 10 && pre.length > 300 && pre.length <= 1_500_000 && maxLine > 240) {
    pre = expandMinifiedLua(pre);
  }
  const lines = pre.split(/\r?\n/);
  const out = [];
  let depth = 0;
  let inLongString = false;
  let longBracketLevel = 0;
  for (const line of lines) {
    if (inLongString) {
      out.push(line);
      const close = line.match(/\](=*)\]/);
      if (close && close[1].length === longBracketLevel) { inLongString = false; longBracketLevel = 0; }
      continue;
    }
    const open = line.match(/\[(=*)\[(?!.*\]\1\])/);
    if (open) {
      out.push(line);
      inLongString = true;
      longBracketLevel = open[1].length;
      continue;
    }
    const stripped = stripLuaStrings(line);
    const isElse = /^\s*else\b/.test(stripped);
    const isElseIf = /^\s*elseif\b/.test(stripped);
    if (isElse || isElseIf || /^\s*(end|until|\)|\}|\])\b/.test(stripped)) depth = Math.max(0, depth - 1);
    out.push('  '.repeat(depth) + line.replace(/^\s+/, ''));
    if (isElse) {
      depth += 1;
    } else {
      const openers = (stripped.match(/\b(?:then|do|repeat|function)\b/g) || []).length;
      const closers = (stripped.match(/\b(?:end|until)\b/g) || []).length;
      const leadingClose = (!isElseIf && /^\s*(end|until|\)|\}|\])\b/.test(stripped)) ? 1 : 0;
      const net = openers - closers + leadingClose
        + (stripped.match(/\{/g) || []).length - (stripped.match(/\}/g) || []).length
        + (stripped.match(/\(/g) || []).length - (stripped.match(/\)/g) || []).length;
      if (net > 0) depth += net;
    }
  }
  return out.join('\n');
}

function stripJsStringsAndComments(line) {
  let out = line.replace(/\/\/[^\n]*/g, '');
  out = out.replace(/\/\*[^*]*\*\//g, '');
  out = out.replace(/'(?:[^'\\]|\\.)*'/g, "''");
  out = out.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  out = out.replace(/`(?:[^`\\]|\\.)*`/g, '``');
  return out;
}

function beautifyJs(src) {
  const lines = src.split(/\r?\n/);
  const out = [];
  let depth = 0;
  let inBlockComment = false;
  let inTemplate = false;
  for (const raw of lines) {
    const line = raw;
    if (inBlockComment) {
      out.push(line);
      if (line.includes('*/')) inBlockComment = false;
      continue;
    }
    if (inTemplate) {
      out.push(line);
      if (/`\s*;?\s*$/.test(line)) inTemplate = false;
      continue;
    }
    if (line.includes('/*') && !line.includes('*/')) inBlockComment = true;
    const backticks = (line.match(/`/g) || []).length;
    if (backticks % 2 === 1 && !/`.*`/.test(line)) inTemplate = true;
    const stripped = stripJsStringsAndComments(line);
    const leadingClose = /^\s*[}\])]/.test(stripped) ? 1 : 0;
    if (leadingClose) depth = Math.max(0, depth - 1);
    out.push('  '.repeat(depth) + line.replace(/^\s+/, ''));
    const net = (stripped.match(/\{/g) || []).length - (stripped.match(/\}/g) || []).length
      + (stripped.match(/\(/g) || []).length - (stripped.match(/\)/g) || []).length
      + leadingClose;
    if (net > 0) depth += net;
    else if (net < 0) depth = Math.max(0, depth + net);
  }
  return out.join('\n');
}

/**
 * Post-process one recovered file. Returns { data, passes[] }.
 */
export function postprocessFile(name, data) {
  const passes = [];
  if (!Buffer.isBuffer(data) || data.length === 0) return { data, passes };
  if (data.subarray(0, 1024).includes(0)) return { data, passes };

  let text = data.toString('utf8');
  const original = text;

  let lang = null;
  const ext = path.extname(name).toLowerCase();
  if (LUA_EXT.has(ext)) lang = 'lua';
  else if (JS_EXT.has(ext)) lang = 'js';
  else if (/\blocal\s+(function|\w)/.test(text.slice(0, 4000)) && /\bend\b/.test(text.slice(0, 4000))) lang = 'lua';
  else if (/\b(function|const|let|var)\b/.test(text.slice(0, 4000))) lang = 'js';
  if (!lang) return { data, passes };

  try {
    const stripped = stripWallMarkers(text);
    if (stripped !== text) { text = stripped; passes.push('wall-marker strip'); }
  } catch { /* ignore */ }
  try {
    const tidied = tidyTrailingJunk(text);
    if (tidied !== text) { text = tidied; passes.push('trailing-junk tidy'); }
  } catch { /* ignore */ }
  if (lang === 'lua') {
    try {
      const cleaned = cleanLuaIdioms(text);
      if (cleaned !== text) { text = cleaned; passes.push('lua idiom cleanup'); }
    } catch { /* ignore */ }
  }
  try {
    const lines = text.split('\n');
    const avgLen = lines.reduce((s, l) => s + l.length, 0) / Math.max(1, lines.length);
    const indented = lines.filter((l) => /^\s+/.test(l)).length;
    if (avgLen > 90 || (avgLen > 50 && indented < lines.length * 0.15)) {
      const beautified = lang === 'lua' ? beautifyLua(text) : beautifyJs(text);
      if (beautified && beautified.length > 0 && beautified !== text) { text = beautified; passes.push(`${lang} beautify`); }
    }
  } catch { /* best effort */ }

  text = redactSecrets(sanitizePaths(text)).replace(/\s+$/g, '\n');
  if (text !== original) passes.push('pure-output tidy');
  return { data: Buffer.from(text, 'utf8'), passes };
}

/**
 * Forced beautify for the `.beautify` command — always re-indents (no size
 * heuristics), plus the tidy passes. Never throws.
 */
export function beautifyCode(name, data) {
  const passes = [];
  try {
    if (!Buffer.isBuffer(data) || data.length === 0 || data.subarray(0, 1024).includes(0)) {
      return { data, passes };
    }
    let text = data.toString('utf8');
    const ext = path.extname(name).toLowerCase();
    const lang = LUA_EXT.has(ext) ? 'lua'
      : JS_EXT.has(ext) ? 'js'
      : (/\blocal\s+(function|\w)\b/.test(text.slice(0, 4000)) && /\bend\b/.test(text.slice(0, 4000))) ? 'lua'
      : (/\b(function|const|let|var)\b/.test(text.slice(0, 4000)) && !/\bthen\b/.test(text.slice(0, 4000))) ? 'js'
      : null;
    if (!lang) return { data, passes };

    text = stripWallMarkers(text);
    text = tidyTrailingJunk(text);
    if (lang === 'lua') {
      const cleaned = cleanLuaIdioms(text);
      if (cleaned !== text) { text = cleaned; passes.push('lua idiom cleanup'); }
    }
    const beautified = lang === 'lua' ? beautifyLua(text) : beautifyJs(text);
    if (beautified && beautified !== text) { text = beautified; passes.push(`${lang} beautify`); }
    text = redactSecrets(sanitizePaths(text)).replace(/\s+$/g, '\n');
    return { data: Buffer.from(text, 'utf8'), passes };
  } catch {
    return { data, passes };
  }
}

function stripLuaCommentsSafe(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '\'' || ch === '"') {
      const q = ch;
      let j = i + 1;
      while (j < n && src[j] !== q) {
        if (src[j] === '\\') j += 2;
        else j++;
      }
      out += src.slice(i, Math.min(n, j + 1));
      i = j + 1;
      continue;
    }
    if (ch === '[') {
      const m = src.slice(i, i + 32).match(/^\[(=*)\[/);
      if (m) {
        const close = ']' + m[1] + ']';
        const end = src.indexOf(close, i + m[0].length);
        if (end !== -1) {
          out += src.slice(i, end + close.length);
          i = end + close.length;
          continue;
        }
      }
    }
    if (ch === '-' && src[i + 1] === '-') {
      const m = src.slice(i + 2, i + 34).match(/^\[(=*)\[/);
      if (m) {
        const close = ']' + m[1] + ']';
        const end = src.indexOf(close, i + 2 + m[0].length);
        if (end !== -1) { i = end + close.length; out += ' '; continue; }
      }
      const nl = src.indexOf('\n', i);
      if (nl === -1) break;
      out += '\n';
      i = nl + 1;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

/**
 * Minify Lua or JS source safely (preserves string literals and long brackets).
 */
export function minifyCode(name, data) {
  const passes = [];
  try {
    if (!Buffer.isBuffer(data) || data.length === 0 || data.subarray(0, 1024).includes(0)) {
      return { data, passes };
    }
    let text = data.toString('utf8');
    const ext = path.extname(name).toLowerCase();
    const lang = LUA_EXT.has(ext) ? 'lua'
      : JS_EXT.has(ext) ? 'js'
      : (/\blocal\s+(function|\w)\b/.test(text.slice(0, 4000)) && /\bend\b/.test(text.slice(0, 4000))) ? 'lua'
      : (/\b(function|const|let|var)\b/.test(text.slice(0, 4000)) && !/\bthen\b/.test(text.slice(0, 4000))) ? 'js'
      : null;
    if (!lang) return { data, passes };

    if (lang === 'lua') {
      text = stripLuaCommentsSafe(text);
      passes.push('lua comment strip');
    } else {
      text = text.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:\\])\/\/[^\n]*/g, '$1');
      passes.push('js comment strip');
    }
    text = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .join('\n');
    passes.push(`${lang} minify`);
    text = redactSecrets(sanitizePaths(text)).replace(/\s+$/g, '\n');
    return { data: Buffer.from(text, 'utf8'), passes };
  } catch {
    return { data, passes };
  }
}
