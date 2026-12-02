/**
 * Lucid Deobf Bot — Luau → plain Lua 5.x text-level shim.
 *
 * Roblox-targeted obfuscated files (MoonSec V2/V3 Luau builds, Luraph luau,
 * 25ms…) use Luau-only syntax that standard Lua VMs reject:
 *   • compound assignments (`o*=-1`, `h+=b`, `s..=t`, `x//=y`) — Luraph v15.1
 *     emits ~200 per build,
 *   • if-expressions (`x = if c then a else b`) — Luraph v15.1 emits 4–24 per
 *     build, incl. elseif chains; MoonSec V3 uses them in loader prologues.
 * The jailed fengari VM (Lua 5.3) needs both rewritten before loading.
 *
 * String/comment-aware scan (long strings & comments included); rewrites only
 * machine-generated-shaped LHS (identifier + .field / [expr] chains), which is
 * all obfuscator output ever emits. Unknown Luau constructs are left as-is so
 * the loader fails with its own precise error instead of us corrupting code.
 */

const COMPOUND_OPS = ['..=', '//=', '*=', '/=', '%=', '+=', '-=', '^='];

/** Does the source use Luau-only syntax (compound assign / if-expressions /
 *  binary literals / digit separators / `continue` statements)? */
export function hasLuauCompoundAssign(src) {
  let out;
  try { out = stripForScan(src); } catch { return true; } // be safe, run transform
  if (COMPOUND_OPS.some((op) => scanForOp(out, op))) return true;
  if (findIfExprs(out).length > 0) return true;
  return hasLuauOnlyLiterals(out);
}

/**
 * Transform Luau-only syntax into plain Lua:
 *   • binary literals (`0b1010_0111`) + digit separators (`0X9D0_3`) → plain
 *     numbers, `continue` statements → `goto` + end-of-loop label, `\u{…}`
 *     string escapes → `\ddd` byte escapes (v2.5.0 — Luraph v14.x emits all
 *     of these; the jailed fengari VM is a Lua 5.3 and rejects them),
 *   • compound assignments → `x = x + (rhs)`
 *   • if-expressions → `(function() if c then return a else return b end end)()`
 * All are located on the same 1:1 stripped scan; edits are applied back to
 * front with an overlap guard so a mis-scan can never double-rewrite.
 */
export function transformLuauToLua(src) {
  if (!src) return src;
  // v2.18.0: backtick interpolated strings FIRST — every later pass scans for
  // quotes/keywords and treats a backtick as data; rewriting them up front
  // means the if-expr / compound / literal passes always see backtick-free
  // source. 25ms (Luraph macro family) seals its whole string pool in
  // backticks — without this pass every tier bails at parse time.
  let inSrc = src;
  try {
    const bt = rewriteBacktickStrings(inSrc);
    if (bt.changed) inSrc = bt.code;
  } catch { /* the pre-pass never blocks the pipeline */ }
  // v2.18.0: type annotations are erased by the Luau compiler — stripping
  // them is semantics-preserving by construction (25ms: `local j:str=…`).
  try {
    const ta = stripTypeAnnotations(inSrc);
    if (ta.changed) inSrc = ta.code;
  } catch { /* same contract */ }
  // Luau `const` declarations (`const x = ...`, `const function F(...)`)
  // behave identically to `local` at runtime in Lua 5.3 / Fengari.
  try {
    const rc = rewriteConstDecls(inSrc);
    if (rc.changed) inSrc = rc.code;
  } catch { /* same contract */ }
  // v2.14.0 ORDER FIX — if-expressions MUST be rewritten before the
  // continue→goto block walk: a raw `if c then a else b` has NO `end`, so
  // every unconverted if-expression shifted the continue-walk's block stack
  // by one and the loop-end labels landed on wrong closers (verified live:
  // `no visible label '__bxc68_m4n'` on a 140KB moonveil dispatcher).
  // Order is now: if-exprs → compound assigns → literals/continue.
  const { ifEdits, compoundEdits } = collectLuauEdits(inSrc);
  let out = inSrc;

  // PASS 1 — apply if-expression edits (positions are src-space)
  if (ifEdits.length) {
    ifEdits.sort((a, b) => b.start - a.start);
    let lastStart = Infinity;
    for (const e of ifEdits) {
      if (e.end > lastStart) continue; // overlap guard
      lastStart = e.start;
      out = out.slice(0, e.start) + e.replacement + out.slice(e.end);
    }
  }

  // PASS 2 — apply compound edits (positions are pass-1-output space)
  if (compoundEdits.length) {
    compoundEdits.sort((a, b) => b.start - a.start);
    let lastStart = Infinity;
    for (const e of compoundEdits) {
      if (e.end > lastStart) continue; // overlap guard
      lastStart = e.start;
      out = out.slice(0, e.start) + e.replacement + out.slice(e.end);
    }
  }

  // PASS 3 — literal normalizer LAST (binary/separators/\u/continue→goto);
  // re-scans its own output, so the walk sees only balanced if/end pairs.
  const lit = normalizeLuauLiterals(out);
  if (lit.changed) out = lit.code;
  return out;
}

/** Collect all Luau edits as { start, end, replacement } — if-expressions
 *  first (rewritten into valid Lua so pass-2 scans see clean expressions),
 *  then compound assignments re-scanned on the if-expr-rewritten source.
 *  @internal exported for diagnostics/tests */
function hasOuterVararg(snippet) {
  if (!snippet.includes('...')) return false;
  const st = stripForScan(snippet);
  let fnDepth = 0, pa = 0;
  for (let i = 0; i < st.length; i += 1) {
    const c = st[i];
    if (c === '(') pa += 1;
    else if (c === ')') { if (pa > 0) pa -= 1; }
    else if (i === 0 || !/[A-Za-z0-9_.]/.test(st[i - 1])) {
      if (st.startsWith('function', i) && !/[A-Za-z0-9_]/.test(st[i + 8] || '')) { fnDepth += 1; i += 7; continue; }
      if (fnDepth > 0 && st.startsWith('if', i) && !/[A-Za-z0-9_]/.test(st[i + 2] || '')) { fnDepth += 1; i += 1; continue; }
      if (fnDepth > 0 && st.startsWith('do', i) && !/[A-Za-z0-9_]/.test(st[i + 2] || '')) { fnDepth += 1; i += 1; continue; }
      if (fnDepth > 0 && st.startsWith('end', i) && !/[A-Za-z0-9_]/.test(st[i + 3] || '')) { fnDepth -= 1; i += 2; continue; }
    }
    if (fnDepth === 0 && st.startsWith('...', i)) return true;
  }
  return false;
}

export function collectLuauEdits(src) {
  // PASS 1 — Luau if-expressions (expression position):
  //   `x = if c then a else b` → `x = (function() if c then return a else return b end end)()`
  const stripped1 = stripForScan(src);
  const ifEdits = [];
  // Branch bodies are expressions; prefix `=` so leading nested if-exprs are
  // seen in expression position by the recursive pass, then strip the prefix.
  const rw = (t) => (t && t.includes('if') ? transformLuauToLua(`=${t}`).slice(1) : t);
  for (const ie of findIfExprs(stripped1)) {
    if (hasOuterVararg(src.slice(ie.start, ie.end))) continue; // IIFE cannot capture outer `...`
    let ok = true;
    const parts = ie.branches.map((b) => ({
      kw: b.kw,
      cond: b.cond != null ? rw(src.slice(b.cond.start, b.cond.end)) : null,
      body: rw(src.slice(b.body.start, b.body.end)),
    }));
    for (const p of parts) if (!p.body || !p.body.trim() || (p.kw !== 'else' && (!p.cond || !p.cond.trim()))) ok = false;
    if (!ok) continue;
    // Flatten to independent `if c then return body end` statements + final
    // fallthrough `return elseBody`. (A single `if c then return a else return
    // b end` as the whole IIFE body trips a fengari parser quirk when the
    // function-body `end` immediately follows — verified against fengari 0.1.4.)
    const elsePart = parts.find((p) => p.kw === 'else');
    const ifParts = parts.filter((p) => p.kw !== 'else');
    const lua = ifParts.map((p) => `if ${p.cond} then return ${p.body} end`).join(' ')
      + ` return ${elsePart ? elsePart.body : 'nil'}`;
    ifEdits.push({ start: ie.start, end: ie.end, replacement: `(function() ${lua} end)()` });
  }

  // PASS 2 — compound assignments → `x = x + (rhs)` (re-scanned post pass 1)
  let pre = src;
  if (ifEdits.length) {
    ifEdits.sort((a, b) => b.start - a.start);
    let lastStart = Infinity;
    for (const e of ifEdits) {
      if (e.end > lastStart) continue;
      lastStart = e.start;
      pre = pre.slice(0, e.start) + e.replacement + pre.slice(e.end);
    }
  }
  const stripped = stripForScan(pre);
  const compoundEdits = [];
  for (const op of COMPOUND_OPS) {
    let idx = 0;
    // eslint-disable-next-line no-constant-condition
    while (true) {
      const at = stripped.indexOf(op, idx);
      if (at === -1) break;
      idx = at + op.length;
      if (op === '..=' && stripped[at - 1] === '.') continue;
      if (op === '-=' && stripped[at - 1] === '-') continue;
      const lhs = matchLhs(stripped, at);
      if (!lhs) continue;
      const rhs = matchRhs(stripped, at + op.length);
      if (!rhs) continue;
      const lhsText = pre.slice(lhs.start, at);
      const rhsText = pre.slice(at + op.length, rhs.end);
      const luaOp = op === '..=' ? '..' : op === '//=' ? '//' : op.slice(0, 1);
      const replacement = `${lhsText}= ${lhsText.trim()} ${luaOp} (${rhsText.trim()})`;
      // v2.18.0 insurance: the wrap paren must never emit unbalanced code.
      // On corrupt sources (rar-damaged one-liners) the RHS scan can end at
      // unmatched depth — rejecting the edit leaves the original `+=` for the
      // parse filter to report honestly instead of corrupting valid regions.
      if (!balancedDelims(replacement)) continue;
      compoundEdits.push({
        start: lhs.start, end: rhs.end,
        replacement,
      });
      idx = rhs.end;
    }
  }
  return { ifEdits, compoundEdits };
}

// ---- Luau literal normalizer (v2.5.0) ----------------------------------------
// Luraph v14.x (and other Luau-targeted builds) emit literals/statements a
// Lua 5.3 VM cannot parse:
//   • binary literals `0b1001111`, `0B1_0__01` — 1100+ per build
//   • digit separators `0X9D0_3`, `0Xd__e1`, `1_000_000`
//   • `continue` statements inside loops — ~110 per build
//   • `\u{21}` unicode escapes in short strings
// The normalizer rewrites all four; everything else is left untouched so a
// hostile payload still fails with its own precise parse error.

const LUAU_NUM_RE = /(?<![\w.])0[xX][0-9a-fA-F_]+|(?<![\w.])0[bB][01_]+|(?<![\w.])\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?[\d_]+)?/g;
const LUAU_WORD_RE = /[A-Za-z_]+/g;

/** Quick probe: any Luau-only literal/statement present in the source? */
export function hasLuauOnlyLiterals(src) {
  // v2.18.0: backtick interpolated strings are Luau-only syntax — the 25ms
  // family seals its pool in them. Code-position scan (a backtick inside a
  // comment/string is data).
  try { if (hasBacktickStrings(src)) return true; } catch { /* fall through */ }
  const stripped = stripForScan(src);
  let m;
  LUAU_NUM_RE.lastIndex = 0;
  while ((m = LUAU_NUM_RE.exec(stripped))) {
    if (m[0].includes('_') || /^0[bB]/.test(m[0])) return true;
  }
  if (/\\u\{[0-9a-fA-F]+\}/.test(src)) return true;
  if (/(?<![A-Za-z0-9_.:])\bconst\s+(?:function\b|[A-Za-z_])/.test(stripped)) return true;
  return /\bcontinue\b/.test(stripped);
}

// ---- v2.14.0: invalid string-escape repair ---------------------------------
// Obfuscators embed their encrypted payload inside short-string literals and
// their own string-encryption emits LENIENT escapes: `\x4Cur\x61\z ph \z Sc\z
// \114\i\z p\116\x3A` decodes to "Luraph Script:" — `\i` is not a real Lua
// escape but the intended byte is literally `i`. A strict Lua 5.3 lexer (the
// jailed fengari VM) refuses the whole file on it. The repair pass rewrites
// only escapes that are INVALID in Lua 5.3, inside short strings only, and
// always to the char the lenient reading intends (`\X` → `X`).

const VALID_SIMPLE_ESCAPES = new Set(['a', 'b', 'f', 'n', 'r', 't', 'v', '\\', '"', "'", 'z', '\n', '\r']);

/** Quick probe: any invalid escape sequence inside a short string? */
export function hasInvalidEscapes(src) {
  let out;
  try { out = repairInvalidEscapes(src); } catch { return false; }
  return out.changed;
}

/** Rewrite invalid `\X` escapes to the literal char X inside short strings.
 *  Long strings/comments are skipped (their content is raw). Never throws.
 *  @returns {{ changed: boolean, code: string, repaired: number }} */
export function repairInvalidEscapes(src) {
  const edits = [];
  let i = 0;
  const n = src.length;
  const LONG_EQ = /^\]*=*\[/; // not used; explicit scans below
  while (i < n) {
    const c = src[i];
    if (c === '-' && src[i + 1] === '-') {
      // comment — long comment?[[ level ]] else line comment
      const m = /^-{2}(=*\[)/.exec(src.slice(i, i + 40));
      if (m) {
        const level = m[1].length - 1; // number of '='
        const openTok = '[' + '='.repeat(level) + '[';
        const closeTok = ']' + '='.repeat(level) + ']';
        const end = src.indexOf(closeTok, i + openTok.length);
        i = end < 0 ? n : end + closeTok.length;
      } else {
        const end = src.indexOf('\n', i);
        i = end < 0 ? n : end + 1;
      }
      continue;
    }
    if (c === '[') {
      const m = /^\[=*\[/.exec(src.slice(i, i + 40));
      if (m) {
        const level = m[0].length - 2;
        const closeTok = ']' + '='.repeat(level) + ']';
        const end = src.indexOf(closeTok, i + m[0].length);
        i = end < 0 ? n : end + closeTok.length;
        continue;
      }
      i += 1;
      continue;
    }
    if (c === '"' || c === "'") {
      const quote = c;
      let j = i + 1;
      while (j < n) {
        const d = src[j];
        if (d === '\\') {
          const e = src[j + 1];
          if (e === undefined) { j += 1; continue; }
          if (VALID_SIMPLE_ESCAPES.has(e)) { j += 2; continue; }
          if (e === 'x') {
            if (/^[0-9a-fA-F]{2}/.test(src.slice(j + 2, j + 4))) { j += 4; continue; }
            edits.push({ start: j, end: j + 2 }); // \x without 2 hex digits → drop backslash+x
            j += 2;
            continue;
          }
          if (e === 'u' && src[j + 2] === '{') {
            const endB = src.indexOf('}', j + 3);
            if (endB > 0 && endB - j < 12) { j = endB + 1; continue; }
            edits.push({ start: j, end: j + 2 });
            j += 2;
            continue;
          }
          if (e >= '0' && e <= '9') {
            const dm = /^\d{1,3}/.exec(src.slice(j + 1, j + 4));
            const dd = dm ? dm[0] : '';
            if (Number(dd) <= 255) { j += 1 + dd.length; continue; }
            edits.push({ start: j, end: j + 1 }); // >255 — drop backslash, keep digits
            j += 1;
            continue;
          }
          // INVALID escape — lenient decode: drop the backslash, keep the char
          edits.push({ start: j, end: j + 1 });
          j += 1;
          continue;
        }
        if (d === quote) { j += 1; break; }
        if (d === '\n') break; // unterminated on this line — bail out of this string
        j += 1;
      }
      i = Math.max(j, i + 1);
      continue;
    }
    i += 1;
  }
  if (!edits.length) return { changed: false, code: src, repaired: 0 };
  // apply back-to-front
  let code = src;
  for (const ed of edits.reverse()) {
    code = code.slice(0, ed.start) + code.slice(ed.end);
  }
  return { changed: true, code, repaired: edits.length };
}

/** Statement-position check for `continue` (machine-generated code separates
 *  statements with `;`; identifiers named `continue` never sit in this exact
 *  boundary shape). */
function isStatementContinue(stripped, at) {
  // previous non-space char must end a statement / open a branch
  // v2.14.0: widened — obfuscators emit `continue` after ANY statement end:
  //   `W'',5266 continue` (moonveil — string literal end + numeric literal end)
  //   `x = [[…]] continue` (long-bracket end), `f(1) continue` was already OK.
  let p = at;
  while (p > 0 && (stripped[p - 1] === ' ' || stripped[p - 1] === '\t')) p -= 1;
  if (p > 0) {
    const ch = stripped[p - 1];
    if (ch === ';' || ch === '}' || ch === ')' || ch === '\n' || ch === '\r'
      || ch === "'" || ch === '"' || ch === ']') {
      // ok — statement boundary (string end / long-bracket end)
    } else if (/[A-Za-z0-9_]/.test(ch)) {
      // v2.14.0: identifiers, numeric literals and the literal keywords all
      // end statements — `a_,ge=…,oc continue` (moonveil) has a local-name
      // prev; machine code never uses `continue` as an identifier, and the
      // NEXT-side check below still guards the right boundary.
    } else {
      return false; // operator / open bracket — not a statement end
    }
  }
  // next non-space char must start a statement end / branch keyword
  let q = at + 8;
  while (q < stripped.length && (stripped[q] === ' ' || stripped[q] === '\t')) q += 1;
  if (q >= stripped.length) return true; // chunk end
  const ch2 = stripped[q];
  if (ch2 === ';' || ch2 === '\n' || ch2 === '}') return true;
  let w2 = q;
  while (w2 < stripped.length && w2 - q < 8 && /[A-Za-z_]/.test(stripped[w2])) w2 += 1;
  const word2 = stripped.slice(q, w2);
  return /^(end|elseif|else|until)$/.test(word2);
}

/** Collect numeric-literal + unicode-escape + continue edits on one scan.
 *  @returns {{ changed: boolean, code: string, numbers: number, unicode: number, continues: number }} */
export function normalizeLuauLiterals(src) {
  const stripped = stripForScan(src);
  const edits = [];
  let numbers = 0;
  let unicode = 0;
  let continues = 0;

  // 1. numeric literals (positions identical in src and stripped — numbers
  //    contain no escapes, so the token text is the real source text)
  let m;
  LUAU_NUM_RE.lastIndex = 0;
  while ((m = LUAU_NUM_RE.exec(stripped))) {
    const tok = m[0];
    if (/^0[bB]/.test(tok)) {
      const digits = tok.slice(2).replace(/_/g, '');
      let dec;
      try { dec = BigInt(digits, 2).toString(10); } catch { continue; }
      edits.push({ start: m.index, end: m.index + tok.length, replacement: dec });
      numbers += 1;
    } else if (tok.includes('_')) {
      edits.push({ start: m.index, end: m.index + tok.length, replacement: tok.replace(/_/g, '') });
      numbers += 1;
    }
  }

  // 2. string-escape normalization inside SHORT strings. Two Luau-only forms
  //    appear (long strings have no escapes):
  //      • `\u{…}` unicode escapes → `\ddd` UTF-8 byte escapes
  //      • lenient punctuation escapes — Luau accepts `\<punct>` as the bare
  //        literal char (`\)` `\[` `\-` …); Lua 5.3 rejects them, so the
  //        backslash is dropped. Valid Lua escapes pass untouched.
  {
    // walk short-string regions of the raw source
    let i = 0;
    const n = src.length;
    while (i < n) {
      const c = src[i];
      if (c === "'" || c === '"') {
        const q = c;
        let j = i + 1;
        while (j < n) {
          if (src[j] === '\\') {
            const rest = src.slice(j, j + 12);
            const um = /^\\u\{([0-9a-fA-F]+)\}/.exec(rest);
            if (um) {
              const cp = parseInt(um[1], 16);
              if (Number.isFinite(cp) && cp <= 0x10ffff) {
                const bytes = cp <= 0x7f
                  ? [cp]
                  : cp <= 0x7ff
                    ? [0xc0 | (cp >> 6), 0x80 | (cp & 63)]
                    : cp <= 0xffff
                      ? [0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63)]
                      : [0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63)];
                // 3-digit padding: `\73` followed by a digit would re-parse
                // as the too-large escape `\734` — `\073` + digit is safe.
                edits.push({ start: j, end: j + um[0].length, replacement: bytes.map((b) => `\\${String(b).padStart(3, '0')}`).join('') });
                unicode += 1;
              }
              j += um[0].length;
              continue;
            }
            const nx = src[j + 1];
            if (nx === '\n' || nx === '\r') { j += 2; continue; } // line continuation
            if (nx === 'z') { j += 2; continue; }                  // \z whitespace skip (5.3 native)
            if (nx === 'x' && /^[xX][0-9a-fA-F]{2}/.test(rest)) { j += 4; continue; }
            if (nx && /[0-9]/.test(nx)) { j += 2 + (/^\\[0-9]{2}/.test(rest) ? 1 : 0); continue; } // \ddd
            if (nx && 'abfnrtv\\\'"'.includes(nx)) { j += 2; continue; } // valid 5.3 escapes
            if (nx && nx !== q && !/[A-Za-z0-9]/.test(nx) && nx !== ' ') {
              // Luau lenient punctuation escape: `\<punct>` IS `<punct>`
              edits.push({ start: j, end: j + 2, replacement: nx });
              unicode += 1;
              j += 2;
              continue;
            }
            j += 2; // unknown / invalid escape — fail loud on the parser
            continue;
          }
          if (src[j] === q) { j += 1; break; }
          if (src[j] === '\n') break; // unterminated — leave as-is
          j += 1;
        }
        i = j;
        continue;
      }
      if (c === '[') {
        const lm = /^\[(=*)\[/.exec(src.slice(i, i + 64));
        if (lm) {
          const close = `]${lm[1]}]`;
          const end = src.indexOf(close, i + lm[0].length);
          i = end === -1 ? n : end + close.length;
          continue;
        }
      }
      if (c === '-' && src[i + 1] === '-') {
        const lmc = /^--\[(=*)\[/.exec(src.slice(i, i + 64));
        if (lmc) {
          const close = `]${lmc[1]}]`;
          const end = src.indexOf(close, i + lmc[0].length);
          i = end === -1 ? n : end + close.length;
          continue;
        }
        while (i < n && src[i] !== '\n') i += 1;
        continue;
      }
      i += 1;
    }
  }

  // 3. `continue` statements → goto + end-of-loop label. One block walk:
  //    `if`/`function`/`do`/`repeat` push, `end`/`until` pop, `then`/`else`
  //    belong to the open if-block. `continue` attaches to the innermost
  //    enclosing LOOP; each such loop gets one label before its closer.
  {
    const stack = []; // { isLoop, conts: [] }
    let pendingLoop = false;
    let pendingThen = false;
    const continueEdits = [];
    let wm;
    LUAU_WORD_RE.lastIndex = 0;
    const words = [];
    while ((wm = LUAU_WORD_RE.exec(stripped))) words.push({ w: wm[0], at: wm.index });
    for (let wi = 0; wi < words.length; wi++) {
      const { w, at } = words[wi];
      if (w === 'if' || w === 'function') {
        // v2.14.0: mark function blocks — a `continue` can never bind across
        // a function boundary (its goto+label would be invisible from inside
        // the closure, verified live: `no visible label '__bxc68_m4n'`).
        stack.push({ isLoop: false, isFunction: w === 'function', conts: [] });
        pendingThen = w === 'if';
      } else if (w === 'for' || w === 'while') {
        pendingLoop = true;
      } else if (w === 'then') {
        // `then` belongs to the if/elseif already on the stack; only a stray
        // one (blanked header edge) pushes a balancing block
        if (!pendingThen) stack.push({ isLoop: false, isFunction: false, conts: [] });
        pendingThen = false;
      } else if (w === 'elseif') {
        pendingThen = true; // its `then` belongs to the SAME if-block (no push)
      } else if (w === 'do') {
        stack.push({ isLoop: pendingLoop, isFunction: false, conts: [] });
        pendingLoop = false;
      } else if (w === 'repeat') {
        stack.push({ isLoop: true, isFunction: false, conts: [] });
      } else if (w === 'end' || w === 'until') {
        const blk = stack.pop();
        if (blk && blk.conts.length) {
          const label = `__bxc${blk.conts.length}_${at.toString(36)}`;
          continueEdits.push({ start: at, end: at, replacement: `::${label}:: ` });
          for (const cAt of blk.conts) {
            continueEdits.push({ start: cAt, end: cAt + 8, replacement: `goto ${label}` });
          }
          continues += blk.conts.length;
        }
      } else if (w === 'continue' && isStatementContinue(stripped, at)) {
        // bind to the innermost enclosing loop IN THE SAME FUNCTION — never
        // cross a function boundary (Lua label visibility rule)
        for (let si = stack.length - 1; si >= 0; si--) {
          if (stack[si].isFunction) break;
          if (stack[si].isLoop) { stack[si].conts.push(at); break; }
        }
      }
    }
    edits.push(...continueEdits);
  }

  if (!edits.length) return { changed: false, code: src, numbers, unicode, continues: 0 };
  // apply back-to-front with overlap guard
  edits.sort((a, b) => (b.start - a.start) || (b.end - a.end));
  let out = src;
  let lastStart = Infinity;
  let applied = 0;
  for (const e of edits) {
    if (e.end > lastStart) continue;
    lastStart = e.start;
    out = out.slice(0, e.start) + e.replacement + out.slice(e.end);
    applied += 1;
  }
  return { changed: applied > 0, code: out, numbers, unicode, continues };
}

// ---- Luau if-expressions ------------------------------------------------------
// Expression-position `if c then a else b` / `if c then a elseif c2 then d
// else e`. Only matches when the preceding non-space token can START an
// expression context (`=`, `(`, `,`, `{`, binary op, return/and/or) — never a
// statement-position `if` (`;if`, `)if` after a param list, line start, …).

const IFEXPR_PRECEDING_RE = /[[=(,{+\-*/%^~<>]$/;
const IFEXPR_PRECEDING_WORD = /(?:\breturn|\band|\bor)[ \t]*$/;

function findIfExprs(stripped) {
  const out = [];
  const re = /\bif\b/g;
  let m;
  while ((m = re.exec(stripped))) {
    const at = m.index;
    // preceding non-space char (manual scan — a `[ \t]+$` regex is super-linear
    // on the huge blanked string-data regions these files contain)
    let p = at;
    while (p > 0 && (stripped[p - 1] === ' ' || stripped[p - 1] === '\t')) p -= 1;
    if (p === 0) continue; // statement if at chunk start
    const ch = stripped[p - 1];
    let pass = IFEXPR_PRECEDING_RE.test(ch);
    if (!pass) {
      // word immediately before (`return`/`and`/`or` + space can precede an expr)
      let w = p;
      while (w > 0 && p - w < 12 && /[A-Za-z]/.test(stripped[w - 1])) w -= 1;
      const word = stripped.slice(w, p);
      pass = word === 'return' || word === 'and' || word === 'or';
    }
    if (!pass) continue; // statement-position if — not our target
    const parsed = parseIfExpr(stripped, at);
    if (!parsed) continue;
    out.push(parsed);
    re.lastIndex = parsed.end;
  }
  return out;
}

/** Balanced-scan helper: from `from`, stop when the text at a depth-0
 *  position matches /^kw/ for one of `kws` (word-bounded). Strings and
 *  comments are already blanked in the stripped copy; only structural
 *  brackets are tracked. Scans at most `limit` chars (bounds false-positive
 *  matches inside string-data regions — their keywords are blanked anyway,
 *  so a limited scan can only ever produce a safe `null`).
 *  With `nestedIf` = true, `if` keywords at depth 0 open a nested if-expression
 *  whose own `else`/`elseif` are consumed instead of terminating the scan.
 *  Returns { end, kw } or null. */
function scanUntilKeyword(s, from, kws, limit = 4096, nestedIf = false) {
  let depthSq = 0, depthCu = 0, depthPa = 0;
  let depthIf = 0;
  let stmtDepth = 0; // tracks inner `function(...) ... end` bodies inside exprs
  let i = from;
  const stop = Math.min(s.length, from + limit);
  while (i < stop) {
    const c = s[i];
    if (c === '[') depthSq += 1;
    else if (c === ']') { if (depthSq === 0) return null; depthSq -= 1; }
    else if (c === '{') depthCu += 1;
    else if (c === '}') { if (depthCu === 0) return null; depthCu -= 1; }
    else if (c === '(') depthPa += 1;
    else if (c === ')') { if (depthPa === 0) return null; depthPa -= 1; }
    else if (depthSq === 0 && depthCu === 0 && depthPa === 0) {
      if (stmtDepth > 0) {
        if (i === 0 || !/[A-Za-z0-9_.]/.test(s[i - 1])) {
          if (s.startsWith('function', i) && !/[A-Za-z0-9_]/.test(s[i + 8] || '')) { stmtDepth += 1; i += 8; continue; }
          if (s.startsWith('if', i) && !/[A-Za-z0-9_]/.test(s[i + 2] || '')) {
            // inside a function body, check if expression-if? Lua statement `if` pairs with `end`.
            stmtDepth += 1; i += 2; continue;
          }
          if (s.startsWith('do', i) && !/[A-Za-z0-9_]/.test(s[i + 2] || '')) { stmtDepth += 1; i += 2; continue; }
          if (s.startsWith('end', i) && !/[A-Za-z0-9_]/.test(s[i + 3] || '')) { stmtDepth -= 1; i += 3; continue; }
        }
        i += 1;
        continue;
      }
      if ((i === 0 || !/[A-Za-z0-9_.]/.test(s[i - 1])) && c === 'f' && s.startsWith('function', i) && !/[A-Za-z0-9_]/.test(s[i + 8] || '')) {
        stmtDepth += 1;
        i += 8;
        continue;
      }
      if (nestedIf && (i === 0 || !/[A-Za-z0-9_.]/.test(s[i - 1])) && c === 'i' && s.startsWith('if', i) && !/[A-Za-z0-9_]/.test(s[i + 2] || '')) {
        depthIf += 1;
        i += 2;
        continue;
      }
      if (i === 0 || !/[A-Za-z0-9_.]/.test(s[i - 1])) {
        for (const kw of kws) {
          if (s.startsWith(kw, i) && !/[A-Za-z0-9_]/.test(s[i + kw.length] || '')) {
            // keywords belonging to a nested if-expression are consumed instead
            // of terminating the scan (`then`/`elseif` keep it open, `else`
            // closes the innermost nested if)
            if (depthIf > 0 && (kw === 'else' || kw === 'elseif' || kw === 'then')) {
              if (kw === 'else') depthIf -= 1;
              i += kw.length;
              break;
            }
            return { end: i, kw };
          }
        }
      }
    }
    i += 1;
  }
  return null;
}

/** Parse an if-expression starting at `at` (position of the `if` keyword).
 *  Returns { start: at, end, branches: [{kw, cond?, body}] } or null.
 *  The else-branch extent reuses matchRhs (expression terminator scan). */
function parseIfExpr(s, at) {
  const branches = [];
  let pos = at + 2; // past `if`
  // eslint-disable-next-line no-constant-condition
  while (true) {
    const kw = scanUntilKeyword(s, pos, ['then'], 4096, true);
    if (!kw) return null;
    const cond = { start: pos, end: kw.end };
    pos = kw.end + 4; // past `then`
    const brk = scanUntilKeyword(s, pos, ['elseif', 'else'], 65536, true);
    if (!brk) return null;
    branches.push({ kw: 'if', cond, body: { start: pos, end: brk.end } });
    pos = brk.end + brk.kw.length;
    if (brk.kw === 'elseif') continue; // next loop parses the elseif branch
    // `else` — the final branch extends like any RHS expression
    const fin = matchRhs(s, pos, 65536);
    if (!fin) return null;
    branches.push({ kw: 'else', body: { start: pos, end: fin.end } });
    return { start: at, end: fin.end, branches };
  }
}

/** @internal exported for diagnostics/tests */
export function debugIfExprs(src) {
  const stripped = stripForScan(src);
  return findIfExprs(stripped).map((ie) => ({
    start: ie.start,
    end: ie.end,
    text: src.slice(ie.start, ie.end),
  }));
}

// ---- internals ---------------------------------------------------------------

/** 1:1-length stripped copy: strings/long strings/comments → spaces. */
function stripForScan(src) {
  const out = src.split('');
  let i = 0;
  const n = src.length;
  const blank = (from, to) => { for (let k = from; k < to && k < n; k += 1) if (out[k] !== '\n') out[k] = ' '; };
  while (i < n) {
    const c = src[i];
    const two = src.slice(i, i + 2);
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') {
          if (src[j + 1] === 'z') {
            j += 2;
            while (j < n && (src[j] === ' ' || src[j] === '\t' || src[j] === '\r' || src[j] === '\n')) j += 1;
            continue;
          }
          if (src[j + 1] === '\r' && src[j + 2] === '\n') { j += 3; continue; }
          j += 2;
          continue;
        }
        if (src[j] === c) { j += 1; break; }
        if (src[j] === '\n') break; // unterminated — bail, leave as-is
        j += 1;
      }
      blank(i, j);
      i = j;
      continue;
    }
    // long string [=*[
    if (c === '[') {
      const m = /^\[(=*)\[/.exec(src.slice(i, i + 64));
      if (m) {
        const close = `]${m[1]}]`;
        const end = src.indexOf(close, i + m[0].length);
        const stop = end === -1 ? n : end + close.length;
        blank(i, stop);
        i = stop;
        continue;
      }
    }
    if (two === '--') {
      const lm = /^--\[(=*)\[/.exec(src.slice(i, i + 64));
      if (lm) {
        const close = `]${lm[1]}]`;
        const end = src.indexOf(close, i + lm[0].length);
        const stop = end === -1 ? n : end + close.length;
        blank(i, stop);
        i = stop;
        continue;
      }
      let j = i + 2;
      while (j < n && src[j] !== '\n') j += 1;
      blank(i, j);
      i = j;
      continue;
    }
    i += 1;
  }
  return out.join('');
}

function scanForOp(stripped, op) {
  let idx = 0;
  // eslint-disable-next-line no-constant-condition
  while (true) {
    const at = stripped.indexOf(op, idx);
    if (at === -1) return false;
    idx = at + op.length;
    if (op === '..=' && stripped[at - 1] === '.') continue;
    if (matchLhs(stripped, at)) return true;
  }
}

/**
 * Match a machine-shaped LHS ending right before `at` (position of op).
 * Walks backward over: identifiers, `.field` suffixes and balanced `[expr]`
 * suffixes — the only LHS shapes obfuscator output emits.
 */
function matchLhs(s, at) {
  let i = at;
  let hadSpace = false;
  // eslint-disable-next-line no-constant-condition
  while (true) {
    while (i > 0 && s[i - 1] === ' ') { i -= 1; hadSpace = true; } // skip spaces
    if (i <= 0) return hadSpace ? { start: i } : null;
    const c = s[i - 1];
    if (/[A-Za-z0-9_]/.test(c)) {
      // consume identifier
      let k = i;
      while (k > 0 && /[A-Za-z0-9_]/.test(s[k - 1])) k -= 1;
      i = k;
      let j = i;
      let dotSpace = false;
      while (j > 0 && s[j - 1] === ' ') { j -= 1; dotSpace = true; }
      if (j > 0 && s[j - 1] === '.') {
        if (s[j - 2] === '.' && s[j - 3] === '.') break; // previous statement ended with vararg `...`
        if (dotSpace) hadSpace = true;
        i = j - 1;
        continue;
      }
      break;
    }
    if (c === ']') {
      // balanced walk back to the matching '['
      let depth = 0;
      while (i > 0) {
        const ch = s[i - 1];
        if (ch === ']') depth += 1;
        else if (ch === '[') { depth -= 1; if (depth === 0) { i -= 1; break; } }
        i -= 1;
      }
      if (depth !== 0 || i <= 0) return null;
      // v2.18.0: the LHS text is copied VERBATIM into the replacement, so the
      // only correctness risk is a side-effectful expression evaluating
      // TWICE (`t[f(x)] += 1` runs f twice; `t[a+b] += 1` is pure). The old
      // check rejected ANY arithmetic — but 25ms/SomeCool build every index
      // from obfuscated arithmetic (`X[(394056+-455100)+-227382]`), which
      // sealed hundreds of real compound assignments behind the rejection.
      // Reject only calls / method calls / varargs / function expressions.
      const inner = s.slice(i, at).replace(/^\[[^\[]*/, '').replace(/\]\]*$/, '');
      if (/\bfunction\b|\.\.\./.test(inner)) return null;
      if (/[\w)\]"\']\s*\(/.test(inner)) return null; // call: `f(`, `)(`, `"s`(`
      if (/[\w)\]"\']\s*\{/.test(inner)) return null; // table-literal call
      if (/[\w)\]"\']\s*["']/.test(inner)) return null; // string-literal call
      if (/:\s*[A-Za-z_]\w*\s*[({"']/.test(inner)) return null; // method call
      while (i > 0 && s[i - 1] === ' ') { i -= 1; hadSpace = true; }
      if (i > 0 && s[i - 1] === '.') {
        if (s[i - 2] === '.' && s[i - 3] === '.') break; // previous statement ended with vararg `...`
        i -= 1; continue;
      }
      continue; // consume the root identifier / another suffix next
    }
    if (c === ')') {
      // v2.18.0: paren-root target `(C)[k] += v` — valid Lua var (prefixexp
      // suffixes). 25ms assigns through `(C)[(r)[…]]` shapes. The LHS text is
      // copied verbatim and evaluated TWICE, so the paren inner must be
      // side-effect-free (identifier/arithmetic — no calls), and a call
      // before the paren (`f(C)[k]`) is rejected.
      let depth = 0;
      while (i > 0) {
        const ch = s[i - 1];
        if (ch === ')') depth += 1;
        else if (ch === '(') { depth -= 1; if (depth === 0) { i -= 1; break; } }
        i -= 1;
      }
      if (depth !== 0 || i <= 0) return null;
      const core = parenInner(s, i);
      if (!core) return null;
      if (/\bfunction\b|\.\.\./.test(core)) return null;
      if (/[\w)\]"\']\s*[({"']/.test(core)) return null;
      if (/:\s*[A-Za-z_]\w*\s*[({"']/.test(core)) return null;
      let j = i;
      while (j > 0 && s[j - 1] === ' ') j -= 1;
      if (j > 0 && /[A-Za-z0-9_]/.test(s[j - 1])) return null; // `f(C)[k]` — call result
      i = j;
      let dj = i;
      let dotSpace = false;
      while (dj > 0 && s[dj - 1] === ' ') { dj -= 1; dotSpace = true; }
      if (dj > 0 && s[dj - 1] === '.') {
        if (s[dj - 2] === '.' && s[dj - 3] === '.') break; // previous statement ended with vararg `...`
        if (dotSpace) hadSpace = true;
        i = dj - 1;
        continue;
      }
      break; // `(C)` root consumed — a complete var
    }
    return null;
  }
  if (i <= 0) return { start: i }; // LHS at chunk start is valid
  const before = s[i - 1];
  // fused-token reject: an identifier glued to alnum can't start a statement
  // (`x=1y+=2` — the parser reads `1y` and dies). `)` IS allowed — machine
  // Luau puts the first statement directly after the param list
  // (`function(P)P%=4294967296`) — and v2.18.0 allows `]` too: one-liner
  // output juxtaposes statements without separators, so `X[...]K[...]+=…`
  // (previous RHS closes at `]`, next assignment starts at `K`) is a valid
  // statement boundary. Verified live: SomeCool/25ms emit thousands of these;
  // the old reject sealed every compound assignment after an indexed RHS.
  if (!hadSpace && /[A-Za-z0-9_]/.test(before)) return null;
  if (!hadSpace && (before === '=' || before === '<' || before === '>')) return null;
  return { start: i };
}

/**
 * RHS: balanced scan from `from` until a top-level `,` `;` `then`/`do`/`end`
 * keyword, a statement boundary (space + identifier start at depth 0), or
 * EOF/`maxChars`. Returns { end } (exclusive).
 */
function matchRhs(s, from, maxChars = 0) {
  let depthSq = 0;
  let depthCu = 0;
  let depthPa = 0;
  let stmtDepth = 0;
  let i = from;
  while (i < s.length && s[i] === ' ') i += 1; // skip leading spaces
  const stop = maxChars > 0 ? Math.min(s.length, from + maxChars) : s.length;
  while (i < stop) {
    const c = s[i];
    if (c === '[') depthSq += 1;
    else if (c === ']') { if (depthSq === 0) break; depthSq -= 1; }
    else if (c === '{') depthCu += 1;
    else if (c === '}') { if (depthCu === 0) break; depthCu -= 1; }
    else if (c === '(') depthPa += 1;
    else if (c === ')') { if (depthPa === 0 && stmtDepth === 0) break; if (depthPa > 0) depthPa -= 1; }
    else if (c === "'" || c === '"') {
      // skip string literal
      i += 1;
      while (i < s.length && s[i] !== c) { if (s[i] === '\\') i += 1; i += 1; }
    } else if (depthPa === 0 && depthSq === 0 && depthCu === 0) {
      if (stmtDepth > 0) {
        if (i === 0 || !/[A-Za-z0-9_.]/.test(s[i - 1])) {
          if (s.startsWith('function', i) && !/[A-Za-z0-9_]/.test(s[i + 8] || '')) { stmtDepth += 1; i += 8; continue; }
          if (s.startsWith('if', i) && !/[A-Za-z0-9_]/.test(s[i + 2] || '')) { stmtDepth += 1; i += 2; continue; }
          if (s.startsWith('do', i) && !/[A-Za-z0-9_]/.test(s[i + 2] || '')) { stmtDepth += 1; i += 2; continue; }
          if (s.startsWith('end', i) && !/[A-Za-z0-9_]/.test(s[i + 3] || '')) { stmtDepth -= 1; i += 3; continue; }
        }
        i += 1;
        continue;
      }
      if ((i === 0 || !/[A-Za-z0-9_.]/.test(s[i - 1])) && c === 'f' && s.startsWith('function', i) && !/[A-Za-z0-9_]/.test(s[i + 8] || '')) {
        stmtDepth += 1;
        i += 8;
        continue;
      }
      if (c === ',' || c === ';' || c === '\n') break;
      if (c === ' ' && i + 1 < s.length && /[A-Za-z0-9_]/.test(s[i + 1])) {
        // space followed by identifier: statement boundary UNLESS the chunk
        // after continues the expression (binary op/closer) — scan ahead
        let j = i + 1;
        while (j < s.length && /[A-Za-z0-9_]/.test(s[j])) j += 1;
        const word = s.slice(i + 1, j);
        if (/^(then|do|end|and|or|until|elseif|else)$/.test(word)) break;
        // an identifier right after a complete operand ends the expression
        const headTrim = s.slice(from, i).trimEnd();
        const prev = headTrim.slice(-1);
        const prevWord = /([A-Za-z_][A-Za-z0-9_]*)$/.exec(headTrim)?.[1];
        if (prevWord !== 'not' && prevWord !== 'and' && prevWord !== 'or' && !/[+\-*/%^#~<>=,(.[:]/.test(prev)) break;
      }
      if (/[A-Za-z_]/.test(c) && i > from && /[)\]}]/.test(s[i - 1])) break;
      if (i === 0 || !/[A-Za-z0-9_]/.test(s[i - 1])) {
        if (/^(then|do)\b/.test(s.slice(i, i + 5))) break;
        if (/^end\b/.test(s.slice(i, i + 4))) break;
        if (/^and\b/.test(s.slice(i, i + 4))) break;
        if (/^or\b/.test(s.slice(i, i + 3))) break;
      }
    }
    i += 1;
  }
  const end = i;
  if (end === from) return null;
  return { end };
}

// ---- v2.18.0: delimiter-balance insurance -----------------------------------
// The compound-assign wrap paren must never emit unbalanced code. Counts
// (), [], {} outside string literals; depth must never go negative and must
// end at zero. Exported for tests.

/** Inner text of the paren group whose `(` sits at openAt (null if unbalanced). */
function parenInner(s, openAt) {
  let depth = 0;
  for (let k = openAt; k < s.length; k += 1) {
    const ch = s[k];
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return s.slice(openAt + 1, k);
    } else if (ch === '"' || ch === "'") {
      k = skipShortString(s, k) - 1;
    }
  }
  return null;
}

export function balancedDelims(s) {
  let pa = 0, sq = 0, cu = 0;
  let i = 0;
  const n = s.length;
  while (i < n) {
    const c = s[i];
    if (c === "'" || c === '"') {
      const q = c;
      i += 1;
      while (i < n) {
        if (s[i] === '\\') { i += 2; continue; }
        if (s[i] === q) { i += 1; break; }
        i += 1;
      }
      continue;
    }
    if (c === '(') pa += 1;
    else if (c === ')') { pa -= 1; if (pa < 0) return false; }
    else if (c === '[') sq += 1;
    else if (c === ']') { sq -= 1; if (sq < 0) return false; }
    else if (c === '{') cu += 1;
    else if (c === '}') { cu -= 1; if (cu < 0) return false; }
    i += 1;
  }
  return pa === 0 && sq === 0 && cu === 0;
}

// ---- v2.18.0: Luau backtick interpolated strings -----------------------------
// 25ms (Luraph macro family, discord.gg/25ms) wraps its ENTIRE string pool in
// backtick literals: `44MjFfa=` — Luau interpolated strings, which Lua 5.3's
// lexer rejects outright ("unexpected symbol near '`'") so every tier bails
// at parse time and the pool stays sealed. Rewrite each backtick literal:
//   • without {expr}  → double-quoted string
//   • with {expr}     → concat chain with tostring(expr) per interpolation
//     (Luau interpolated strings stringify values — tostring semantics)
// The scanner is comment/long-string/short-string aware: a backtick inside
// --, --[[ ]], [=[ ]=], '…' or "…" is data, never syntax.

function skipShortString(src, start) {
  const q = src[start];
  let j = start + 1;
  const n = src.length;
  while (j < n) {
    if (src[j] === '\\') { j += 2; continue; }
    if (src[j] === q) return j + 1;
    if (src[j] === '\n') return j; // unterminated — bail, leave as-is
    j += 1;
  }
  return j;
}

/** Quick probe: any backtick literal in CODE position? */
export function hasBacktickStrings(src) {
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '-' && src[i + 1] === '-') {
      const m = /^--\[(=*)\[/.exec(src.slice(i, i + 64));
      if (m) {
        const close = ']' + m[1] + ']';
        const e = src.indexOf(close, i + m[0].length);
        i = e < 0 ? n : e + close.length;
      } else {
        const e = src.indexOf('\n', i);
        i = e < 0 ? n : e + 1;
      }
      continue;
    }
    if (c === '[') {
      const m = /^\[(=*)\[/.exec(src.slice(i, i + 64));
      if (m) {
        const close = ']' + m[1] + ']';
        const e = src.indexOf(close, i + m[0].length);
        i = e < 0 ? n : e + close.length;
        continue;
      }
      i += 1;
      continue;
    }
    if (c === '"' || c === "'") { i = skipShortString(src, i); continue; }
    if (c === '`') return true;
    i += 1;
  }
  return false;
}

/** Parse one backtick literal starting at src[start] === '`'.
 *  @returns {{ end: number, parts: Array<{lit?:string, expr?:string}> }} or null */
function parseBacktickLiteral(src, start) {
  const parts = [];
  let lit = '';
  let i = start + 1;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '\\') {
      const e = src[i + 1];
      if (e === undefined) return null;
      if (e === '`' || e === '{' || e === '}') { lit += e; i += 2; continue; }
      if (e === 'u' && src[i + 2] === '{') {
        const m = /^\\u\{([0-9a-fA-F]+)\}/.exec(src.slice(i, i + 12));
        if (!m) return null;
        const cp = parseInt(m[1], 16);
        if (!Number.isFinite(cp) || cp > 0x10ffff) return null;
        const bytes = cp <= 0x7f ? [cp]
          : cp <= 0x7ff ? [0xc0 | (cp >> 6), 0x80 | (cp & 63)]
            : cp <= 0xffff ? [0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63)]
              : [0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63)];
        lit += bytes.map((b) => '\\' + String(b).padStart(3, '0')).join('');
        i += m[0].length;
        continue;
      }
      if ('abfnrtv\\\'"'.includes(e)) { lit += '\\' + e; i += 2; continue; }
      if (e === 'z') { lit += '\\z'; i += 2; continue; }
      if (/[0-9]/.test(e)) {
        const m = /^\\([0-9]{1,3})/.exec(src.slice(i, i + 5));
        if (!m) return null;
        lit += '\\' + String(parseInt(m[1], 10)).padStart(3, '0');
        i += m[0].length;
        continue;
      }
      if (e === '\n' || e === '\r') { lit += '\\n'; i += 2; continue; }
      // Luau lenient punctuation escape → bare char (matches the literal pass)
      lit += e;
      i += 2;
      continue;
    }
    if (c === '`') {
      parts.push({ lit });
      return { end: i + 1, parts };
    }
    if (c === '{') {
      let depth = 1;
      let j = i + 1;
      while (j < n && depth > 0) {
        const d = src[j];
        if (d === "'" || d === '"') { j = skipShortString(src, j); continue; }
        if (d === '{') { depth += 1; j += 1; continue; }
        if (d === '}') { depth -= 1; j += 1; continue; }
        j += 1;
      }
      if (depth !== 0) return null;
      const expr = src.slice(i + 1, j - 1).trim();
      if (!expr || expr.includes('`')) return null; // empty/nested — bail, keep original
      if (lit || !parts.length) { parts.push({ lit }); lit = ''; }
      parts.push({ expr });
      i = j;
      continue;
    }
    if (c === '"') { lit += '\\"'; i += 1; continue; }
    if (c === '\n' || c === '\r') { lit += '\\n'; i += (c === '\r' && src[i + 1] === '\n') ? 2 : 1; continue; }
    lit += c;
    i += 1;
  }
  return null; // unterminated
}

function buildBacktickReplacement(parts) {
  const chunks = [];
  for (const p of parts) {
    if (p.lit !== undefined) {
      if (p.lit.length) chunks.push('"' + p.lit + '"');
    } else {
      chunks.push('tostring(' + p.expr + ')');
    }
  }
  if (!chunks.length) return '""';
  return chunks.join('..');
}

/** Rewrite every code-position backtick literal to Lua 5.3 source.
 *  @returns {{ changed: boolean, code: string, count: number }} */
export function rewriteBacktickStrings(src) {
  if (!src || !src.includes('`')) return { changed: false, code: src, count: 0 };
  const edits = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '-' && src[i + 1] === '-') {
      const m = /^--\[(=*)\[/.exec(src.slice(i, i + 64));
      if (m) {
        const close = ']' + m[1] + ']';
        const e = src.indexOf(close, i + m[0].length);
        i = e < 0 ? n : e + close.length;
      } else {
        const e = src.indexOf('\n', i);
        i = e < 0 ? n : e + 1;
      }
      continue;
    }
    if (c === '[') {
      const m = /^\[(=*)\[/.exec(src.slice(i, i + 64));
      if (m) {
        const close = ']' + m[1] + ']';
        const e = src.indexOf(close, i + m[0].length);
        i = e < 0 ? n : e + close.length;
        continue;
      }
      i += 1;
      continue;
    }
    if (c === '"' || c === "'") { i = skipShortString(src, i); continue; }
    if (c === '`') {
      const lit = parseBacktickLiteral(src, i);
      if (lit) {
        edits.push({ start: i, end: lit.end, replacement: buildBacktickReplacement(lit.parts) });
        i = lit.end;
        continue;
      }
      i += 1;
      continue;
    }
    i += 1;
  }
  if (!edits.length) return { changed: false, code: src, count: 0 };
  edits.sort((a, b) => b.start - a.start);
  let out = src;
  let lastStart = Infinity;
  let applied = 0;
  for (const e of edits) {
    if (e.end > lastStart) continue;
    lastStart = e.start;
    out = out.slice(0, e.start) + e.replacement + out.slice(e.end);
    applied += 1;
  }
  return { changed: applied > 0, code: out, count: applied };
}

// ---- v2.18.0: Luau type annotations ------------------------------------------
// 25ms annotates two locals: `local j:str=function(J)...` — Luau type
// annotations are erased by the Luau compiler, so stripping them for the Lua
// 5.3 parser is semantics-preserving BY CONSTRUCTION. Conservative shapes
// only:
//   • `local <name> : <type> =` — the type is scanned to the depth-0 `=` and
//     must look like a type (identifiers, dots, generics, braces, unions);
//     anything unusual is left untouched (the parse then fails honestly).
// Function-signature annotations (`(x: T)`, `): T`) are NOT rewritten — no
// corpus sample uses them, and a mis-detection there would eat real code.

const TYPE_CHAR_RE = /^[\w\s.<>{}(),|?[\]-]*$/;

export function stripTypeAnnotations(src) {
  if (!/\blocal\s+[A-Za-z_]\w*\s*:/.test(src)) return { changed: false, code: src, count: 0 };
  const edits = [];
  const re = /\blocal\s+([A-Za-z_]\w*)\s*:/g;
  let m;
  while ((m = re.exec(src))) {
    const colonAt = m.index + m[0].length - 1;
    // scan the type expression to the depth-0 `=`
    let i = colonAt + 1;
    const n = src.length;
    let pa = 0, sq = 0, cu = 0;
    let eqAt = -1;
    while (i < n) {
      const c = src[i];
      if (c === '(') pa += 1;
      else if (c === ')') { if (pa === 0) break; pa -= 1; }
      else if (c === '[') sq += 1;
      else if (c === ']') { if (sq === 0) break; sq -= 1; }
      else if (c === '{') cu += 1;
      else if (c === '}') { if (cu === 0) break; cu -= 1; }
      else if (c === '=' && pa === 0 && sq === 0 && cu === 0) {
        if (src[i + 1] === '=') { i += 2; continue; } // `==` — not an assignment
        eqAt = i;
        break;
      }
      else if (c === '\n') break;
      i += 1;
    }
    if (eqAt < 0) continue;
    const typeText = src.slice(colonAt + 1, eqAt);
    if (!typeText.length || typeText.length > 120 || !TYPE_CHAR_RE.test(typeText)) continue;
    edits.push({ start: colonAt, end: eqAt, replacement: '' });
  }
  if (!edits.length) return { changed: false, code: src, count: 0 };
  edits.sort((a, b) => b.start - a.start);
  let out = src;
  let lastStart = Infinity;
  let applied = 0;
  for (const e of edits) {
    if (e.end > lastStart) continue;
    lastStart = e.start;
    out = out.slice(0, e.start) + e.replacement + out.slice(e.end);
    applied += 1;
  }
  return { changed: applied > 0, code: out, count: applied };
}

/** Rewrite Luau `const` declarations (`const x = …`, `const function f(…)`)
 *  to `local` outside strings and comments using 1:1 stripped scan. */
export function rewriteConstDecls(src) {
  if (!/\bconst\b/.test(src)) return { changed: false, code: src, count: 0 };
  const stripped = stripForScan(src);
  const re = /(?<![A-Za-z0-9_.:])\bconst\s+(?:function\b|[A-Za-z_])/g;
  const edits = [];
  let m;
  while ((m = re.exec(stripped))) {
    const start = m.index;
    if (src.slice(start, start + 5) === 'const') {
      edits.push({ start, end: start + 5, replacement: 'local' });
    }
  }
  if (!edits.length) return { changed: false, code: src, count: 0 };
  let out = src;
  for (let k = edits.length - 1; k >= 0; k--) {
    const e = edits[k];
    out = out.slice(0, e.start) + e.replacement + out.slice(e.end);
  }
  return { changed: true, code: out, count: edits.length };
}
