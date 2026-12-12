/**
 * diff.js
 * ----------------------------------------------------------------------------
 * Compares a probe response against the baseline response beyond just the
 * status code — catches WAFs that intervene silently (serve a subtly
 * different page, strip content, redirect quietly) without ever returning a
 * "loud" 403/406.
 * ----------------------------------------------------------------------------
 */
import crypto from 'node:crypto';

function sha256(text) {
  return crypto.createHash('sha256').update(text ?? '', 'utf8').digest('hex');
}

/**
 * Structural signature. HTML bodies use tag-name sequence (ignoring
 * attributes/text — resilient to dynamic content like CSRF tokens or
 * timestamps embedded in otherwise-identical markup). JSON bodies use the
 * sorted set of key paths instead — tag-based comparison would be blind to
 * JSON entirely, which matters since some active probes send/receive JSON.
 */
const MAX_JSON_PARSE_BYTES = 512 * 1024;
const MAX_JSON_PARSE_DEPTH = 64;

/** Linear scan: does bracket nesting go deeper than `limit` (outside strings)? */
export function jsonNestingExceeds(text, limit) {
  let depth = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 92) i++; // backslash: skip the escaped character
      else if (c === 34) inString = false;
    } else if (c === 34) inString = true;
    else if (c === 91 || c === 123) {
      if (++depth > limit) return true;
    } else if (c === 93 || c === 125) depth--;
  }
  return false;
}

function structuralSignature(body, contentType) {
  if (!body) return '';

  const looksJson = /application\/json/i.test(contentType ?? '') || /^\s*[[{]/.test(body);
  // v2.18.0 (external review S-06): the walk below was bounded, but
  // JSON.parse itself ran first — a 2 MB "[[[[…" document cost ~170 MB and
  // 220 ms per response. Too-deep or too-large JSON is not parsed; it is
  // compared as text (tag sequence) instead.
  if (looksJson && (body.length > MAX_JSON_PARSE_BYTES || jsonNestingExceeds(body, MAX_JSON_PARSE_DEPTH))) {
    return `json:unparsed:${body.length > MAX_JSON_PARSE_BYTES ? 'large' : 'deep'}`;
  }
  if (looksJson) {
    try {
      const parsed = JSON.parse(body);
      // Bounded (v2.16.2, external review): a hostile 2 MB deeply nested
      // document built key paths whose total size grew quadratically and
      // ran the process out of memory. Depth, number of paths and path
      // length are capped; beyond them the structure is summarised.
      const MAX_DEPTH = 32;
      const MAX_PATHS = 5000;
      const keyPaths = [];
      let truncated = false;
      const walk = (node, path, depth) => {
        if (keyPaths.length >= MAX_PATHS || depth > MAX_DEPTH) {
          truncated = true;
          return;
        }
        if (Array.isArray(node)) {
          walk(node[0], `${path}[]`, depth + 1);
        } else if (node && typeof node === 'object') {
          for (const key of Object.keys(node).sort()) {
            if (keyPaths.length >= MAX_PATHS) {
              truncated = true;
              return;
            }
            const next = `${path}.${key.length > 64 ? `${key.slice(0, 64)}…` : key}`;
            keyPaths.push(next);
            walk(node[key], next, depth + 1);
          }
        }
      };
      walk(parsed, '$', 0);
      return sha256(keyPaths.sort().join('|') + (truncated ? '|…' : ''));
    } catch {
      // Not actually valid JSON despite looking like it — fall through to HTML/text handling.
    }
  }

  const tags = body.match(/<\/?[a-zA-Z][a-zA-Z0-9]*/g) ?? [];
  if (tags.length > 0) return sha256(tags.join(''));

  // Plain text / non-HTML, non-JSON body: no structure to compare, so
  // structural equality can't be assessed — return null (distinct from ''
  // which would falsely count as "identical structure") to signal "unknown".
  return null;
}

/**
 * @param {{status:number, body:string, headers?: any}} baseline
 * @param {{status:number, body:string, headers?: any}} probeResponse
 * @returns {{
 *   statusChanged: boolean,
 *   bodyHashChanged: boolean,
 *   structureChanged: boolean|null,
 *   lengthDeltaBytes: number,
 *   lengthDeltaPct: number,
 *   significant: boolean
 * }}
 */
// Per-response cache of { hash, sig }. The same baseline response is
// compared against every probe; hashing and tag-scanning a large baseline
// body once instead of ~10 times cuts the diff cost per target by about a third.
const fingerprintCache = new WeakMap();
function fingerprintOf(response) {
  if (response === null || typeof response !== 'object') {
    return { hash: sha256(''), sig: '' };
  }
  let fp = fingerprintCache.get(response);
  if (!fp) {
    fp = {
      hash: sha256(response.body),
      sig: structuralSignature(response.body, response.headers?.get?.('content-type'))
    };
    fingerprintCache.set(response, fp);
  }
  return fp;
}

export function diffResponses(baseline, probeResponse) {
  const baseLen = baseline.body?.length ?? 0;
  const probeLen = probeResponse.body?.length ?? 0;
  const lengthDeltaBytes = probeLen - baseLen;
  const lengthDeltaPct = baseLen === 0 ? (probeLen === 0 ? 0 : 100) : Math.abs(lengthDeltaBytes / baseLen) * 100;

  const baseFp = fingerprintOf(baseline);
  const probeFp = fingerprintOf(probeResponse);
  const bodyHashChanged = baseFp.hash !== probeFp.hash;
  const baseSig = baseFp.sig;
  const probeSig = probeFp.sig;
  // null on either side means "couldn't assess structure" (plain text) —
  // treat as "unknown", not "unchanged", so it doesn't silently suppress
  // a real content change the way `false` would.
  const structureChanged = baseSig === null || probeSig === null ? null : baseSig !== probeSig;

  const statusChanged = baseline.status !== probeResponse.status;

  // "Significant" = a real, likely-intentional change worth surfacing.
  // For structured bodies (HTML/JSON), structural change is the strongest
  // signal. For plain text (structureChanged === null), fall back to the
  // raw content hash — better an occasional false positive from dynamic
  // content than silently missing every plain-text WAF block page.
  const significant =
    statusChanged ||
    structureChanged === true ||
    (structureChanged === null && bodyHashChanged) ||
    lengthDeltaPct > 15;

  return { statusChanged, bodyHashChanged, structureChanged, lengthDeltaBytes, lengthDeltaPct, significant };
}
