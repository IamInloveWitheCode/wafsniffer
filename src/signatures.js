/**
 * signatures.js
 * ----------------------------------------------------------------------------
 * Loader for the externalized WAF signature dataset (signatures.json).
 *
 * The dataset itself lives entirely OUTSIDE this codebase now — this file
 * only loads, validates, and exposes it. That means the 172 (or more)
 * signature rules can be updated, extended, or replaced by editing
 * signatures.json directly, without touching any JS, and without a new
 * release of this package. Optionally point --signatures at a different
 * file entirely (see cli.js) to use a custom/private ruleset.
 *
 * SOURCE (default dataset): extracted from wafw00f's open-source plugin
 * definitions (github.com/EnableSecurity/wafw00f, BSD-3-Clause;
 * Copyright (c) 2009-2026, WAFW00F Developers — full license text in
 * THIRD_PARTY_LICENSES.md). See
 * signatures.json's own `_meta` block for provenance/version info — and see
 * `loadSignaturesWithMeta()` / `SIGNATURE_META` below, which actually
 * surface that block now instead of silently discarding it after loading
 * it into memory (a real, if harmless, gap found during review).
 *
 * STRUCTURE — "OR of AND-groups": see signatures.json's `_meta.format` for
 * the full explanation; summary: a WAF is detected if ANY ONE of its
 * `groups` has ALL of its conditions satisfied.
 * ----------------------------------------------------------------------------
 */
import fs from 'node:fs';
import { Worker } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SIGNATURES_PATH = path.join(__dirname, 'signatures.json');

const CONDITION_FIELDS = {
  header: ['name', 'regex'],
  cookie: ['regex'],
  body: ['regex'],
  reason: ['regex'],
  status: ['code'],
  // v2.16.2: true only on a probe response that was blocked compared with a clean request.
  blocked: []
};

function validate(entries, sourcePath) {
  if (!Array.isArray(entries)) {
    throw new Error(`Signature file ${sourcePath} must contain a JSON array of WAF entries.`);
  }
  for (const [i, entry] of entries.entries()) {
    if (!entry || typeof entry.name !== 'string' || !Array.isArray(entry.groups)) {
      throw new Error(`Signature entry #${i} in ${sourcePath} is malformed (needs "name" + "groups").`);
    }
    if (entry.kind !== undefined && entry.kind !== 'waf' && entry.kind !== 'edge') {
      throw new Error(`Signature "${entry.name}" in ${sourcePath}: "kind" must be "waf" or "edge".`);
    }
    for (const group of entry.groups) {
      if (!Array.isArray(group) || group.length === 0) {
        throw new Error(`Signature "${entry.name}" in ${sourcePath} has an empty/invalid AND-group.`);
      }
      for (const cond of group) {
        if (!cond || typeof cond.type !== 'string') {
          throw new Error(`Signature "${entry.name}" in ${sourcePath} has a condition with no "type".`);
        }
        // Each type's required fields (v2.15.2). Before, a misspelled type or
        // a missing field loaded fine and silently never matched — or worse,
        // a header rule without "regex" matched the literal text "undefined".
        const required = CONDITION_FIELDS[cond.type];
        if (!required) {
          throw new Error(
            `Signature "${entry.name}" in ${sourcePath}: unknown condition type "${cond.type}" (use ${Object.keys(CONDITION_FIELDS).join(', ')}).`
          );
        }
        for (const field of required) {
          if (cond[field] === undefined) {
            throw new Error(`Signature "${entry.name}" in ${sourcePath}: a "${cond.type}" condition needs "${field}".`);
          }
        }
        if (cond.type === 'status' && !(Number.isInteger(cond.code) && cond.code >= 100 && cond.code <= 999)) {
          throw new Error(`Signature "${entry.name}" in ${sourcePath}: "code" must be a number from 100 to 999 (got ${JSON.stringify(cond.code)}).`);
        }
        for (const key of ['regex', 'name']) {
          if (cond[key] === undefined) continue;
          if (typeof cond[key] !== 'string' || cond[key].length > 500) {
            throw new Error(`Signature "${entry.name}" in ${sourcePath}: "${key}" must be a string of at most 500 characters.`);
          }
          try {
            new RegExp(cond[key], 'i');
          } catch (err) {
            throw new Error(`Signature "${entry.name}" in ${sourcePath}: invalid regex "${cond[key]}" (${err.message}).`, { cause: err });
          }
        }
      }
    }
  }
  return entries;
}

// ---------------------------------------------------------------------------
// ReDoS check
// ---------------------------------------------------------------------------
// Signature regexes run against response headers and bodies (up to 2 MB),
// on Node's single thread: one pattern with super-linear backtracking lets a
// target freeze the whole scan. Three bundled patterns had exactly this
// problem before v2.11.0 (e.g. "(.*)?powercdn.com(.*)?" — ~270 ms on a 4 KB
// header). JavaScript regexes can't be given a timeout, so instead every
// pattern is timed against adversarial inputs; anything slow is refused.
// It's a heuristic (it can't prove a pattern safe), but it catches the
// common shapes: optional/repeated groups next to overlapping repeats.
const REDOS_PROBE_LENGTH = 16384;
// 25 ms (v2.15.2; was 100). Every bundled pattern takes about 1 ms on these
// inputs, while the slowest known-bad shape ("(\\w+\\.)?airee\\.cloud")
// measured 117–186 ms: 100 ms was too close, and a fast moment let it pass.
export const REDOS_LIMIT_MS = 25;
const REDOS_INPUTS = ['a', ' ', '<', 'x=', '1.', '0', 'a.', '-', '/'].map(
  (unit) => unit.repeat(Math.ceil(REDOS_PROBE_LENGTH / unit.length)) + '!'
);

/**
 * Extra inputs built from the pattern's OWN characters (v2.16.2, external
 * review): the fixed list above missed shapes like "(b+)+$" or "q*q*q*\\$",
 * which only blow up on runs of the characters they mention.
 */
const CLASS_SAMPLES = { d: '1', w: 'a', s: ' ', D: 'x', W: '-', S: 'x' };
export function patternInputs(pattern) {
  const chars = new Set();
  for (let i = 0; i < pattern.length && chars.size < 12; i++) {
    const c = pattern[i];
    if (c === '\\') {
      const n = pattern[++i];
      if (n === undefined) break;
      chars.add(CLASS_SAMPLES[n] ?? (/[a-z0-9]/i.test(n) ? null : n));
    } else if (!'()[]{}|^$*+?.'.includes(c)) chars.add(c);
  }
  chars.delete(null);
  chars.delete(undefined);
  const inputs = [...chars].map((c) => c.repeat(REDOS_PROBE_LENGTH) + '\u0001');
  // v2.18.0 (external review S-01): ambiguity can come from multi-character
  // units — "^(kv|k|v)+z" never slows down on "kkkk" or "vvvv", only on
  // "kvkvkv…". So each group's alternatives, joined, are repeated too.
  for (const unit of groupUnits(pattern).slice(0, 8)) {
    inputs.push(unit.repeat(Math.ceil(REDOS_PROBE_LENGTH / unit.length)) + '\u0001');
  }
  return inputs;
}

/** Literal text of each group's alternatives, joined ("(kv|k|v)" -> "kvkv"). */
function groupUnits(pattern) {
  const units = [];
  const stack = [];
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === '\\') {
      i++;
      continue;
    }
    if (c === '(') stack.push(i);
    else if (c === ')' && stack.length) {
      const inner = pattern.slice(stack.pop() + 1, i).replace(/^\?(?::|=|!|<=|<!)/, '');
      const literal = inner
        .split('|')
        .map((alt) => alt.replace(/\\(.)/g, (m, ch) => CLASS_SAMPLES[ch] ?? (/[a-z0-9]/i.test(ch) ? '' : ch)).replace(/[()[\]{}^$*+?.]/g, ''))
        .join('');
      if (literal) units.push(literal + literal);
    }
  }
  return units;
}

/**
 * v2.18.0 (S-01): shapes that are refused outright in custom signature files,
 * whatever the timing says — a repeated group that itself repeats or has
 * alternatives: "(a+)+", "(x|xy)*", "(?:\\w+\\s?){2,}". These are the classic
 * catastrophic-backtracking forms; timing alone can miss the one input that
 * triggers them. Returns a description, or null if the pattern looks safe.
 */
export function nestedRepetition(pattern) {
  const stack = [];
  let inClass = false;
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === '\\') {
      i++;
      continue;
    }
    if (inClass) {
      if (c === ']') inClass = false;
      continue;
    }
    if (c === '[') {
      inClass = true;
      continue;
    }
    if (c === '(') stack.push({ start: i, risky: false });
    // An exact count like {2} adds no ambiguity; {2,} / {1,5} do.
    else if ((c === '+' || c === '*' || c === '|' || (c === '{' && !/^\{\d+\}/.test(pattern.slice(i)))) && stack.length) {
      stack[stack.length - 1].risky = true;
    }
    else if (c === ')' && stack.length) {
      const group = stack.pop();
      const next = pattern[i + 1];
      const repeats = next === '+' || next === '*' || (next === '{' && !/^\{(0,)?1\}/.test(pattern.slice(i + 1)));
      if (group.risky && repeats) return `repeated group "${pattern.slice(group.start, i + 2)}" contains a repetition or alternatives`;
      if (group.risky && stack.length) stack[stack.length - 1].risky = true;
    }
  }
  return null;
}

// Runs in a worker thread so that an EXPONENTIAL pattern — one that would
// never finish, e.g. "(a+)+$" — can be killed instead of hanging the tool.
// Progress is shared through a SharedArrayBuffer; the main thread waits
// with Atomics.wait (synchronous, so signature loading stays synchronous).
// (Dynamic import: works whether Node runs eval'd worker code as CommonJS or as a module.)
const REDOS_WORKER = `
import('node:worker_threads').then(({ workerData }) => {
const { patterns, start, inputs, extraInputs, limitMs, state, times } = workerData;
for (let i = start; i < patterns.length; i++) {
  const rx = new RegExp(patterns[i], 'i');
  let worst = 0;
  for (const s of inputs.concat(extraInputs[i])) {
    const t = process.hrtime.bigint();
    rx.test(s);
    worst = Math.max(worst, Number(process.hrtime.bigint() - t) / 1e6);
    if (worst > limitMs) break;
  }
  Atomics.store(times, i, Math.ceil(worst));
  Atomics.store(state, 0, i + 1);
  Atomics.notify(state, 0);
}
});`;
// A pattern still running after this long is treated as catastrophic.
const REDOS_HARD_TIMEOUT_MS = 3000;

/**
 * @returns {Array<{ name: string, pattern: string, ms: number|string }>} patterns slower than limitMs
 */
export function findSlowPatterns(entries, limitMs = REDOS_LIMIT_MS) {
  const list = [];
  const seen = new Set();
  for (const entry of entries) {
    for (const group of entry.groups) {
      for (const cond of group) {
        for (const key of ['regex', 'name']) {
          const pattern = cond[key];
          if (typeof pattern !== 'string' || seen.has(pattern)) continue;
          seen.add(pattern);
          list.push({ name: entry.name, pattern });
        }
      }
    }
  }
  const n = list.length;
  const patterns = list.map((x) => x.pattern);
  const extraInputs = patterns.map(patternInputs);
  const times = new Int32Array(new SharedArrayBuffer(4 * Math.max(1, n))).fill(-1);
  const slow = [];
  let next = 0;
  while (next < n) {
    const state = new Int32Array(new SharedArrayBuffer(4));
    state[0] = next;
    const worker = new Worker(REDOS_WORKER, { eval: true, workerData: { patterns, start: next, inputs: REDOS_INPUTS, extraInputs, limitMs, state, times } });
    worker.unref();
    for (;;) {
      const current = Atomics.load(state, 0);
      if (current >= n) {
        next = n;
        break;
      }
      // The first wait also covers worker start-up.
      const r = Atomics.wait(state, 0, current, REDOS_HARD_TIMEOUT_MS);
      if (r === 'timed-out' && Atomics.load(state, 0) === current) {
        slow.push({ ...list[current], ms: `>${REDOS_HARD_TIMEOUT_MS} (did not finish)` });
        worker.terminate();
        next = current + 1;
        break;
      }
    }
  }
  for (let i = 0; i < n; i++) if (times[i] > limitMs) slow.push({ ...list[i], ms: times[i] });
  return slow;
}

/**
 * Validates `_meta.count` against the actual entry count, if `_meta` is
 * present. This used to be a completely unenforced invariant — nothing
 * checked whether a hand-edited signatures.json's declared count still
 * matched reality after entries were added/removed, per CONTRIBUTING.md's
 * own instructions for updating the dataset by hand.
 */
function validateMetaCount(meta, entries, sourcePath) {
  if (!meta || typeof meta.count !== 'number') return; // no _meta block, or no count field -> nothing to check
  if (meta.count !== entries.length) {
    throw new Error(
      `Signature file "${sourcePath}" has drifted: _meta.count says ${meta.count}, but the file actually ` +
        `contains ${entries.length} signature(s). Update _meta.count to match after adding/removing entries.`
    );
  }
}

/**
 * Loads and validates a signature dataset, returning both the entries and
 * the (optional) _meta block together, rather than silently discarding the
 * latter.
 * @param {string} [customPath] Optional path to an alternate signatures.json
 * @returns {{ signatures: Array, meta: object|null }}
 */
export function loadSignaturesWithMeta(customPath) {
  const target = customPath ?? DEFAULT_SIGNATURES_PATH;
  let raw;
  try {
    // A UTF-8 byte-order mark (Windows PowerShell 5.1 writes one) is not JSON
    // and used to make the file fail to load (v2.16.2).
    raw = fs.readFileSync(target, 'utf8').replace(/^\uFEFF/, '');
  } catch (err) {
    throw new Error(`Could not read signature file "${target}": ${err.message}`, { cause: err });
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Signature file "${target}" is not valid JSON: ${err.message}`, { cause: err });
  }
  const entries = Array.isArray(parsed) ? parsed : parsed.signatures;
  const meta = Array.isArray(parsed) ? null : (parsed._meta ?? null);
  validate(entries, target);
  validateMetaCount(meta, entries, target);
  // The bundled file is checked by the test suite; custom files at load time.
  if (customPath) {
    const shapes = [];
    for (const entry of entries) {
      for (const group of entry.groups) {
        for (const cond of group) {
          for (const key of ['regex', 'name']) {
            const problem = typeof cond[key] === 'string' ? nestedRepetition(cond[key]) : null;
            if (problem) shapes.push(`  ${entry.name}: /${cond[key]}/ — ${problem}`);
          }
        }
      }
    }
    if (shapes.length) {
      throw new Error(
        `Signature file "${target}" has regex(es) with nested repetition (possible ReDoS: catastrophic backtracking) — refused:\n${shapes.join('\n')}\nRewrite them without a repeated group that itself repeats or has alternatives.`
      );
    }
    const slow = findSlowPatterns(entries);
    if (slow.length) {
      throw new Error(
        `Signature file "${target}" has regex(es) that are too slow on adversarial input (possible ReDoS) — refused:\n` +
          slow.map((x) => `  ${x.name}: /${x.pattern}/ took ${x.ms} ms on a ${REDOS_PROBE_LENGTH}-character input`).join('\n')
      );
    }
  }
  return { signatures: entries, meta };
}

/**
 * Loads and validates a signature dataset.
 * @param {string} [customPath] Optional path to an alternate signatures.json
 * @returns {Array} validated signature entries, in priority order
 */
export function loadSignatures(customPath) {
  return loadSignaturesWithMeta(customPath).signatures;
}

// Default, eagerly-loaded dataset — the common case (no --signatures override).
const { signatures: DEFAULT_SIGNATURES, meta: DEFAULT_META } = loadSignaturesWithMeta();
export const WAF_SIGNATURES = DEFAULT_SIGNATURES;

/** The bundled dataset's _meta block (version, source, count, format docs) — null if absent. */
export const SIGNATURE_META = DEFAULT_META;

/** Return the list of every WAF name in a given signature set, in priority order. */
export function listAllWafNames(signatures = WAF_SIGNATURES) {
  return signatures.map((w) => w.name);
}

/** Look up a signature entry by (case-insensitive, punctuation-insensitive) name or partial name. */
export function findSignatureByName(name, signatures = WAF_SIGNATURES) {
  return findSignaturesByName(name, signatures)[0];
}

/**
 * --test / -t: an exact name match, otherwise EVERY partial match (v2.16.2:
 * the first partial match was picked silently). A query with no letters or
 * digits ("!!") matches nothing instead of everything.
 */
export function findSignaturesByName(name, signatures = WAF_SIGNATURES) {
  const norm = (s) => String(s ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');
  const target = norm(name);
  if (!target) return [];
  const exact = signatures.filter((w) => norm(w.name) === target);
  return exact.length ? exact : signatures.filter((w) => norm(w.name).includes(target));
}
