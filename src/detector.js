/**
 * detector.js
 * ----------------------------------------------------------------------------
 * The detection engine. Two complementary strategies, exactly like wafw00f:
 *
 *  1. PASSIVE ANALYSIS
 *      Fetch the page normally and inspect headers/cookies/body for known
 *      WAF fingerprints (signatures.js). No "attack" traffic is sent.
 *
 *  2. ACTIVE PROBING
 *      Send a handful of harmless-but-suspicious-looking payloads (classic
 *      SQLi/XSS/path traversal *strings*, never functional exploit code) as
 *      query parameters, and compare each response against the baseline
 *      response. A WAF is inferred if:
 *        - a probe triggers a different status code than the baseline
 *          (typically 403/406/419/429 style "blocked" codes), OR
 *        - the response body matches a known WAF block-page signature, OR
 *        - headers/cookies newly present on the probe response match a
 *          signature.
 *      If we see blocking behavior but can't match it to a known vendor,
 *      we report a "Generic" WAF/IPS detection, matching wafw00f's behavior.
 *
 * Requests are always sent sequentially and honor `--delay` between them,
 * so the tool is polite by default and won't hammer the target.
 * ----------------------------------------------------------------------------
 */
// fetch is taken from the SAME undici package as Agent/ProxyAgent (v2.14.1).
// Node's built-in fetch bundles its own undici, whose version depends on the
// Node release (Node 23+/24 ship undici 7); handing it a dispatcher from a
// different undici major breaks every request with a bare "fetch failed".
import { ProxyAgent, Agent, fetch as undiciFetch } from 'undici';
import { sameSite, urlHost } from './site.js';
import { WAF_SIGNATURES, findSignaturesByName } from './signatures.js';
import { logger } from './logger.js';
import { MULTI_VECTOR_PROBES } from './probes.js';
import { diffResponses } from './diff.js';
import { TOOL_NAME, VERSION } from './version.js';
import net from 'node:net';
import { isInternalIp, resolveAll } from './netGuard.js';

const MAX_REDIRECTS = 10;
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);
// Headers that may follow a redirect to ANOTHER origin (v2.16.2). Everything
// else — Cookie, Authorization, and any custom header from --headers such as
// X-Api-Key — is dropped, since we can't know which custom headers are secret.
const CROSS_ORIGIN_SAFE_HEADERS = new Set(['user-agent', 'accept', 'accept-language', 'accept-encoding', 'content-type']);
export function crossOriginSafeHeaders(headers) {
  return Object.fromEntries(Object.entries(headers ?? {}).filter(([k]) => CROSS_ORIGIN_SAFE_HEADERS.has(k.toLowerCase())));
}

// ---------------------------------------------------------------------------
// Redirect guard (v2.11.0, rebuilt in v2.14.0)
// ---------------------------------------------------------------------------
// When the TARGET is public, every connection made for it — the first
// request and every redirect hop — goes through GUARDED_AGENT, whose DNS
// lookup runs AT CONNECT TIME and refuses to connect if ANY resolved address
// is internal. Checking at the moment of connecting is what closes DNS
// rebinding: there is no gap between "checked" and "connected", and nothing
// is cached. Unresolvable names fail closed (the connection fails).
// IP-literal hops skip DNS entirely, so they are checked directly.
// With --proxy, the proxy (not us) connects to the destination, so hops are
// pre-checked instead — fail-closed and uncached, but a proxy-side
// resolution can still differ; documented in the README.
let classifyIp = isInternalIp;
let resolveForGuard = resolveAll;
/** Test hooks: replace the IP classifier and/or the resolver (null restores). */
export function setNetGuardForTests({ classify = null, resolve = null } = {}) {
  classifyIp = classify ?? isInternalIp;
  resolveForGuard = resolve ?? resolveAll;
  targetCache.clear();
}

/**
 * Connect-time lookup that refuses internal addresses. Exported (v2.16.1) so
 * the TLS certificate check and the JARM/JA3S handshakes — raw sockets that
 * don't go through undici — get the same protection as HTTP requests.
 */
export function guardedLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  resolveForGuard(hostname)
    .then((addresses) => {
      if (!addresses.length) throw Object.assign(new Error(`${hostname} did not resolve`), { code: 'ENOTFOUND' });
      const internal = addresses.find((a) => classifyIp(a));
      if (internal) {
        throw Object.assign(new Error(`${hostname} resolves to internal address ${internal}`), { code: 'EINTERNALBLOCKED', host: hostname });
      }
      const list = addresses.map((address) => ({ address, family: net.isIPv6(address) ? 6 : 4 }));
      if (options?.all) callback(null, list);
      else callback(null, list[0].address, list[0].family);
    })
    .catch((err) => callback(err));
}
// Agents are cached per (kind, timeout). The connect timeout is set from
// --timeout (v2.15.0): undici's own default (10 s) used to cut connections
// off early when a longer --timeout was asked for, and kept waiting when a
// shorter one was.
const agents = new Map();
function cachedAgent(key, create) {
  let agent = agents.get(key);
  if (!agent) {
    agent = create();
    agents.set(key, agent);
  }
  return agent;
}
function connectTimeoutFor(timeoutMs) {
  return Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.ceil(timeoutMs) : 10000;
}
function getGuardedAgent(timeoutMs) {
  const timeout = connectTimeoutFor(timeoutMs);
  return cachedAgent(`guarded|${timeout}`, () => new Agent({ connect: { lookup: guardedLookup, timeout } }));
}
function getPlainAgent(timeoutMs) {
  const timeout = connectTimeoutFor(timeoutMs);
  return cachedAgent(`plain|${timeout}`, () => new Agent({ connect: { timeout } }));
}

/**
 * Resolves a guarded host ONCE and returns a public address to pin, so a
 * tool that does its own DNS (nmap) can't be rebound to an internal address
 * between our check and its connection. Rejects with EINTERNALBLOCKED.
 */
export function resolvePinned(host) {
  return new Promise((resolve, reject) => {
    guardedLookup(host, {}, (err, address) => (err ? reject(err) : resolve(address)));
  });
}

// Should the redirect guard protect requests for the USER'S target?
// (v2.16.0; before, ANY private answer — or a failed lookup — switched the
// guard off for the whole scan, so a hostname answering with one public and
// one private address got no protection at all.)
//
//   localhost / *.localhost, private IP typed by the user  -> no guard (explicit)
//   public IP, hostname resolving only to public addresses -> guard
//   lookup failed / no answer                              -> guard (fail closed;
//                                                             checked again at connect time)
//   hostname with ANY private answer                       -> refused, unless the user
//                                                             passes --allow-internal
//
// --allow-internal only changes how the TARGET'S OWN NAME is treated. A
// public target's redirects into private networks are still blocked.
const targetCache = new Map();
async function computeTargetMode(h, allowInternal) {
  if (h === 'localhost' || h.endsWith('.localhost')) return { guarded: false };
  if (net.isIP(h)) return { guarded: !classifyIp(h) };
  let addresses;
  try {
    addresses = await resolveForGuard(h);
  } catch {
    return { guarded: true };
  }
  const internal = addresses.filter((a) => classifyIp(a));
  if (addresses.length === 0 || internal.length === 0) return { guarded: true };
  const mixed = internal.length < addresses.length;
  if (allowInternal) return { guarded: false, mixed };
  return {
    guarded: true,
    refused:
      `${h} resolves to ${mixed ? 'both public and private addresses' : 'private address(es) only'} (${internal.join(', ')}). ` +
      'A host name could point a scan into your own network, so it is not scanned. ' +
      'If this is a network you are authorized to test, re-run with --allow-internal, or scan the IP address directly.'
  };
}
export function classifyTarget(host, { allowInternal = false } = {}) {
  const h = host.replace(/^\[(.*)\]$/, '$1').toLowerCase().replace(/\.$/, '');
  const key = `${allowInternal ? 1 : 0}|${h}`;
  if (!targetCache.has(key)) targetCache.set(key, computeTargetMode(h, allowInternal));
  return targetCache.get(key);
}

// Redirect hops with --proxy (the proxy connects, not us): pre-checked here,
// uncached and FAIL-CLOSED — an unresolvable hop counts as internal.
async function hopLooksInternal(h) {
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (net.isIP(h)) return classifyIp(h);
  try {
    const addresses = await resolveForGuard(h);
    return addresses.length === 0 || addresses.some((a) => classifyIp(a));
  } catch {
    return true;
  }
}

function hostOf(u) {
  return new URL(u).hostname.replace(/^\[(.*)\]$/, '$1');
}

// Status codes that count as "this probe was blocked". 429 is deliberately
// NOT here (v2.11.0): rate limiting is not payload filtering, and plenty of
// applications rate-limit on their own. 429s are still handled by back-off.
const BLOCK_STATUS_CODES = new Set([403, 406, 419, 501, 999]);
// One blocked probe can be the application itself (a 403 on an odd query
// parameter, a 406 from content negotiation...). "Generic WAF/IPS" needs at
// least this many DIFFERENT probes blocked; a single one is inconclusive.
export const MIN_BLOCKED_PROBES = 2;

// Responses are read up to this many bytes; the rest is discarded and the
// connection cancelled. WAF block pages and the signatures that match them
// live well within the first few hundred KB, and capping stops a huge or
// hostile response from exhausting memory (and from slowing the SHA-256 /
// structure diff in diff.js).
export const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;

// After this many 429s in a row the target is clearly rate-limiting us:
// further probes would only sleep through back-off and measure the rate
// limiter, so active probing stops early.
const MAX_CONSECUTIVE_429 = 3;

/**
 * Reads a fetch() Response body as text, but stops after `maxBytes`.
 * @returns {Promise<{ text: string, truncated: boolean }>}
 */
export async function readBodyLimited(res, maxBytes = DEFAULT_MAX_BODY_BYTES) {
  if (!res.body) return { text: '', truncated: false };
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let received = 0;
  let text = '';
  let truncated = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const remaining = maxBytes - received;
      if (value.byteLength > remaining) {
        text += decoder.decode(value.subarray(0, remaining), { stream: true });
        truncated = true;
        break;
      }
      received += value.byteLength;
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
  } finally {
    if (truncated) await reader.cancel().catch(() => {});
    else reader.releaseLock();
  }
  return { text, truncated };
}

// One ProxyAgent per proxy URL (and timeout) for the whole run. Creating a
// new agent per request (as before v2.7) opened a fresh connection pool every
// time, so proxy connections were never reused and the agents never closed.
function getProxyAgent(proxy, timeoutMs) {
  const timeout = connectTimeoutFor(timeoutMs);
  return cachedAgent(`proxy|${timeout}|${proxy}`, () =>
    new ProxyAgent({ uri: proxy, proxyTls: { timeout }, requestTls: { timeout } })
  );
}

/** Closes the shared connection pools (end of run). */
export async function closeProxyAgents() {
  const all = [...agents.values()];
  agents.clear();
  await Promise.allSettled(all.map((a) => a.close()));
}

// Consecutive probes that fail at the network level (reset, timeout) while
// the normal baseline request worked. Some WAFs drop or tarpit suspicious
// requests; without a stop, each of the remaining probes would wait out the
// full timeout (10 probes x timeout per target).
const MAX_CONSECUTIVE_PROBE_FAILURES = 3;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Performs a single HTTP GET with timeout, optional proxy, and redirect
 * control. Returns a normalized shape so the rest of the engine doesn't
 * need to know it's built on `fetch`.
 */
async function httpRequest(
  url,
  { timeoutMs, proxy, noRedirect, headers, method = 'GET', body, maxBodyBytes = DEFAULT_MAX_BODY_BYTES, stayOnSite = null, guarded = true } = {}
) {
  const controller = new AbortController();
  // Tagged (v2.16.2) so the baseline retry can recognise its own timeout.
  const timer = setTimeout(() => controller.abort(Object.assign(new Error('Request timed out'), { code: 'EWAFSNIFFER_TIMEOUT' })), timeoutMs);

  try {
    const opts = {
      method,
      signal: controller.signal,
      headers: {
        'User-Agent':
          `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 ${TOOL_NAME}/${VERSION}`,
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        ...headers
      }
    };
    if (body !== undefined) opts.body = body;

    if (proxy) {
      try {
        opts.dispatcher = getProxyAgent(proxy, timeoutMs);
      } catch (err) {
        return { ok: false, error: new Error(`Invalid --proxy value: ${err.message}`) };
      }
    }

    let hopsDone = 0; // for error results: did the failure happen on a redirect hop?
    try {
      // Redirects are followed here, hop by hop (fetch's own 'follow' mode
      // hides the hops), so that:
      //   - a PUBLIC target can't redirect probes to an INTERNAL address
      //     (localhost, LAN, cloud metadata) — see netGuard.js;
      //   - credentials from --cookie/--bearer/--headers are not forwarded
      //     to a different origin;
      //   - POST becomes GET on 303 (and 301/302), as browsers do.
      let currentUrl = url;
      let hops = 0;
      let res;
      let crossSiteRedirect = null;
      // `guarded` is decided once per target by classifyTarget() (default:
      // on). Without a proxy the guarded agent enforces it at connect time.
      if (!proxy) opts.dispatcher = guarded ? getGuardedAgent(timeoutMs) : getPlainAgent(timeoutMs);
      for (;;) {
        res = await undiciFetch(currentUrl, { ...opts, redirect: 'manual' });
        const location = res.headers.get('location');
        if (noRedirect || !REDIRECT_CODES.has(res.status) || !location) break;
        let next;
        try {
          next = new URL(location, currentUrl);
        } catch {
          break; // unparseable Location: report the 3xx itself
        }
        // Attack probes must never be steered to a different site (v2.15.0):
        // the 3xx is returned as the probe's response instead of followed.
        if (stayOnSite && !sameSite(urlHost(next.href), stayOnSite)) {
          crossSiteRedirect = next.href;
          break;
        }
        await res.body?.cancel().catch(() => {});
        if (hops >= MAX_REDIRECTS) return { ok: false, error: new Error(`Too many redirects (more than ${MAX_REDIRECTS}) starting at ${url}`) };

        if (next.protocol !== 'http:' && next.protocol !== 'https:') {
          return { ok: false, error: new Error(`Redirect to unsupported scheme "${next.protocol}" was not followed`) };
        }
        const nextHost = hostOf(next.href);
        // IP literals never go through DNS, so the connect-time lookup can't
        // see them: check them here. With --proxy, hostnames are pre-checked
        // here too (uncached, fail-closed), since the proxy connects for us.
        const blockedHere =
          guarded &&
          (net.isIP(nextHost) ? classifyIp(nextHost) : proxy ? await hopLooksInternal(nextHost.toLowerCase()) : false);
        if (blockedHere) {
          return {
            ok: false,
            redirectBlocked: true,
            error: new Error(
              `Redirect from ${new URL(currentUrl).host} to internal address ${next.host} was not followed — a public target must not steer probes into this network. Scan ${next.origin} directly if you are authorized to.`
            )
          };
        }
        if (next.origin !== new URL(currentUrl).origin) {
          opts.headers = crossOriginSafeHeaders(opts.headers);
        }
        if (res.status === 303 || ((res.status === 301 || res.status === 302) && opts.method === 'POST')) {
          opts.method = 'GET';
          delete opts.body;
          opts.headers = Object.fromEntries(Object.entries(opts.headers).filter(([k]) => k.toLowerCase() !== 'content-type'));
        }
        currentUrl = next.href;
        hops++;
        hopsDone = hops;
      }
      const { text: responseBody, truncated } = await readBodyLimited(res, maxBodyBytes).catch(() => ({
        text: '',
        truncated: false
      }));
      if (truncated) logger.verbose(`Response from ${url} exceeded ${maxBodyBytes} bytes — only the first ${maxBodyBytes} bytes were analysed.`);
      const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
      return {
        ok: true,
        status: res.status,
        statusText: res.statusText ?? '',
        headers: res.headers,
        setCookies,
        body: responseBody,
        redirected: hops > 0,
        finalUrl: currentUrl,
        crossSiteRedirect
      };
    } catch (err) {
      const cause = err?.cause;
      if (cause?.code === 'EINTERNALBLOCKED') {
        return {
          ok: false,
          redirectBlocked: true,
          error: new Error(
            `Connection refused by the redirect guard: ${cause.message}. A public target must not steer probes into this network (checked at connect time, so DNS rebinding can't get around it). Scan that host directly if you are authorized to.`
          )
        };
      }
      // "fetch failed" alone says nothing: surface the underlying cause.
      const detail = cause ? [cause.code, cause.message].filter(Boolean).join(': ') : '';
      return { ok: false, hops: hopsDone, error: detail && !err.message.includes(detail) ? new Error(`${err.message} — ${detail}`, { cause: err }) : err };
    }
  } finally {
    clearTimeout(timer);
  }
}

const TRANSIENT_ERROR_CODES = new Set(['ECONNRESET', 'ETIMEDOUT', 'EPIPE', 'UND_ERR_SOCKET']);

/** First error code found along the cause chain (fetch wraps the real one, and v2.14.1 wraps fetch's). */
export function errorCode(err) {
  for (let e = err, depth = 0; e && depth < 6; e = e.cause, depth++) {
    if (typeof e.code === 'string') return e.code;
  }
  return undefined;
}

export function isTransientError(err) {
  for (let e = err, depth = 0; e && depth < 6; e = e.cause, depth++) {
    if (TRANSIENT_ERROR_CODES.has(e.code)) return true;
  }
  return false;
}

const MAX_RETRY_AFTER_MS = 30000;

// Errors that mean "nothing answered on that port" (v2.17.0), as opposed to
// a TLS, DNS or HTTP-level problem.
const NO_ANSWER_CODES = new Set(['EWAFSNIFFER_TIMEOUT', 'UND_ERR_CONNECT_TIMEOUT', 'ETIMEDOUT', 'ECONNREFUSED']);

/**
 * A short hint for an https:// target that got no answer: many small or
 * test sites only serve plain HTTP (v2.17.0, from a real test run). Only
 * for the default port — with an explicit port the user chose it.
 * @returns {string} '' when no hint applies
 */
export function httpsNoAnswerHint(url, err, { hops = 0, credentials = false } = {}) {
  // v2.18.0 (S-05): only when the FIRST connection got no answer — if a later
  // redirect hop failed, the target's own HTTPS port did answer.
  if (hops > 0) return '';
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return '';
  }
  if (parsed.protocol !== 'https:' || parsed.port !== '') return '';
  if (!NO_ANSWER_CODES.has(errorCode(err))) return '';
  parsed.protocol = 'http:';
  return (
    ` — nothing answered on HTTPS (port 443). If the site only serves plain HTTP, try ${parsed.href}` +
    (credentials ? ' (your --cookie/--bearer/--header values would then be sent unencrypted — only do that on a network you trust)' : '')
  );
}

export function parseRetryAfterMs(headers) {
  const raw = headers?.get?.('retry-after');
  if (!raw) return null;

  const asSeconds = Number(raw);
  if (Number.isFinite(asSeconds) && asSeconds >= 0) {
    return Math.min(asSeconds * 1000, MAX_RETRY_AFTER_MS);
  }

  const asDate = Date.parse(raw);
  if (!Number.isNaN(asDate)) {
    const deltaMs = asDate - Date.now();
    if (deltaMs > 0) return Math.min(deltaMs, MAX_RETRY_AFTER_MS);
  }

  return null;
}

async function httpRequestWithRetry(url, opts, { maxRetries = 2 } = {}) {
  maxRetries = Math.max(0, maxRetries);
  let lastResult;
  let timeoutRetried = false;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    lastResult = await httpRequest(url, opts);

    // A timeout is retried ONCE (v2.16.2; before, never): a slow moment
    // shouldn't fail the target, but a dead host shouldn't cost
    // (retries + 1) full timeouts either.
    if (!lastResult.ok && errorCode(lastResult.error) === 'EWAFSNIFFER_TIMEOUT') {
      if (timeoutRetried || attempt >= maxRetries) return lastResult;
      timeoutRetried = true;
      logger.verbose(`Baseline request timed out; retrying once (attempt ${attempt + 1}/${maxRetries})...`);
      continue;
    }

    if (lastResult.ok && lastResult.status === 429 && attempt < maxRetries) {
      const retryAfterMs = parseRetryAfterMs(lastResult.headers);
      const backoffMs = retryAfterMs ?? 500 * 2 ** attempt;
      logger.verbose(
        `Baseline request was rate-limited (429)${retryAfterMs !== null ? ` — honoring Retry-After (${backoffMs}ms)` : ` — no Retry-After header, using backoff (${backoffMs}ms)`} (attempt ${attempt + 1}/${maxRetries})...`
      );
      await sleep(backoffMs);
      continue;
    }

    if (lastResult.ok || !isTransientError(lastResult.error)) return lastResult;
    if (attempt < maxRetries) {
      const backoffMs = 250 * 2 ** attempt;
      logger.verbose(`Baseline request hit a transient error (${errorCode(lastResult.error) ?? 'network error'}); retrying in ${backoffMs}ms (attempt ${attempt + 1}/${maxRetries})...`);
      await sleep(backoffMs);
    }
  }
  return lastResult;
}

const regexCache = new Map();
function compileRegex(pattern) {
  let rx = regexCache.get(pattern);
  if (!rx) {
    rx = new RegExp(pattern, 'i');
    regexCache.set(pattern, rx);
  }
  return rx;
}

/** Evaluates a single condition and produces a human-readable description if it matches. */
function evaluateCondition(cond, response) {
  switch (cond.type) {
    case 'header': {
      const valueRx = compileRegex(cond.regex);
      if (!/[[\](){}|^$*+?\\]/.test(cond.name)) {
        const val = response.headers.get(cond.name);
        if (val && valueRx.test(val)) {
          return { matched: true, description: `Matched header "${cond.name}" (value: "${val}")` };
        }
        return { matched: false };
      }
      const nameRx = compileRegex(cond.name);
      for (const [key, value] of response.headers.entries()) {
        if (nameRx.test(key) && valueRx.test(value)) {
          return { matched: true, description: `Matched header matching "${cond.name}" -> "${key}: ${value}"` };
        }
      }
      return { matched: false };
    }
    case 'cookie': {
      const cookieLine = response.setCookies?.find((line) => compileRegex(cond.regex).test(line));
      if (cookieLine) {
        return { matched: true, description: `Matched tracking cookie signature matching "${cond.regex}"` };
      }
      return { matched: false };
    }
    case 'body':
      if (response.body && compileRegex(cond.regex).test(response.body)) {
        return { matched: true, description: `Matched body signature pattern "${cond.regex}"` };
      }
      return { matched: false };
    case 'reason':
      if (response.statusText && compileRegex(cond.regex).test(response.statusText)) {
        return { matched: true, description: `Matched status text pattern "${cond.regex}"` };
      }
      return { matched: false };
    case 'status':
      if (response.status === cond.code) {
        return { matched: true, description: `Matched HTTP status code ${cond.code}` };
      }
      return { matched: false };
    case 'blocked':
      // Only true for a probe response that was blocked compared with a clean
      // request of the same kind (set by the caller, see matchContext).
      return response.__blocked ? { matched: true, description: 'Response was a block (compared with a clean request)' } : { matched: false };
    default:
      return { matched: false };
  }
}

// v2.18.1 (external review D-13): on the NORMAL page, page-text rules count
// only on a block-type status. A 404/401/500 root page that happens to
// mention a vendor (a "Safeline Logistics" footer) is not a block page.
const BASELINE_TEXT_STATUSES = new Set([400, 403, 406, 419, 501, 503, 999]);

/** Does every condition of `group` hold on `response` (no context rules)? */
function groupMatchesRaw(group, response) {
  if (!response?.ok) return false;
  return group.every((cond) => evaluateCondition(cond, response).matched);
}

/**
 * Word-set similarity of two pages (Jaccard over words of 3+ letters/digits,
 * first 200 KB). A vendor's block page REPLACES the site's page, so it shares
 * few words with it; the site's own page with a rotating box still shares
 * most of them (v2.18.2, review R-02).
 */
const SIMILAR_PAGE = 0.5;
/**
 * True if `response` shares clearly fewer words with every clean response
 * than the clean responses share with each other: below half of that, and
 * below SIMILAR_PAGE in any case.
 */
function looksReplaced(response, clean) {
  let ref = 1;
  if (clean.length >= 2) {
    ref = 0;
    for (let i = 0; i < clean.length; i++) for (let j = i + 1; j < clean.length; j++) ref = Math.max(ref, pageSimilarity(clean[i], clean[j]));
  }
  const limit = Math.min(SIMILAR_PAGE, ref / 2);
  return clean.every((c) => pageSimilarity(c, response) < limit);
}
function pageWords(r) {
  if (!r) return new Set();
  if (!r.__words) {
    Object.defineProperty(r, '__words', { value: new Set(String(r.body ?? '').slice(0, 200_000).toLowerCase().match(/[a-z0-9]{3,}/g) ?? []), enumerable: false });
  }
  return r.__words;
}
export function pageSimilarity(a, b) {
  const A = pageWords(a);
  const B = pageWords(b);
  if (A.size === 0 && B.size === 0) return 1;
  let common = 0;
  for (const w of A) if (B.has(w)) common++;
  return common / (A.size + B.size - common);
}

/**
 * Checks a single signature entry against one response and collects matching
 * reasons.
 *
 * Context rules (v2.16.2, reworked in v2.18.1 after the third external
 * review):
 * - On the NORMAL page (role 'baseline'): header/cookie groups count; groups
 *   with `status`/`blocked` don't (blocking needs a comparison); page-text
 *   groups only on a block-type status (BASELINE_TEXT_STATUSES).
 * - On a PROBE, the deciding question is whether the group shows evidence
 *   that is NEW on this response: the group's non-status conditions do not
 *   hold on the clean twin, nor on any extra clean sample (`newEvidence`).
 *     · page-text groups need new evidence, and a probe that was blocked or
 *       whose response changed (before noise filtering — D-03: noise must not
 *       hide a vendor's 200 block page). Text the clean page also carries (a
 *       footer naming a vendor) never counts — blocked or not (D-02).
 *     · `blocked` groups need a blocked probe; `status` groups a probe whose
 *       status is that code AND differs from the clean twin, or whose other
 *       conditions are new (D-07: 200/404/405/222/493 rules could never match).
 *     · if a status/blocked group's other conditions are already on the clean
 *       twin ("Server: LiteSpeed" + 403, "Via: 1.1 google" + blocked), it says
 *       only "this platform answered with a block status". That is
 *       `platformOnly`: it names the platform only after at least
 *       MIN_BLOCKED_PROBES such probes, and never counts as a block page (D-01).
 * @returns {{matched: boolean, reasons: string[], pageText?: boolean, newEvidence?: boolean, platformOnly?: boolean}}
 */
function matchSignatureWithReasons(sig, response, ctx = { role: 'baseline' }) {
  if (!response.ok) return { matched: false, reasons: [] };
  const probe = ctx.role === 'probe';
  const view = ctx.blocked ? { ...response, __blocked: true } : response;

  for (const group of sig.groups) {
    const types = group.map((c) => c.type);
    const hasStatus = types.includes('status');
    const hasBlocked = types.includes('blocked');
    const textOnly = types.every((t) => t === 'body' || t === 'reason');
    const pageText = types.some((t) => t === 'body' || t === 'reason');
    if (!probe) {
      if (hasStatus || hasBlocked) continue;
      if (textOnly && !BASELINE_TEXT_STATUSES.has(response.status)) continue;
    } else if (hasBlocked && !ctx.blocked) continue;

    let groupMatched = true;
    const groupReasons = [];
    for (const cond of group) {
      const evalResult = evaluateCondition(cond, view);
      if (!evalResult.matched) {
        groupMatched = false;
        break;
      }
      groupReasons.push(evalResult.description);
    }
    if (!groupMatched) continue;
    if (!probe) return { matched: true, reasons: groupReasons, pageText, newEvidence: false, platformOnly: false };

    const rest = group.filter((c) => c.type !== 'status' && c.type !== 'blocked');
    const clean = [ctx.compare, ...(ctx.samples ?? [])].filter(Boolean);
    const newEvidence = rest.length > 0 && !clean.some((r) => groupMatchesRaw(rest, r));
    if (hasStatus && !(ctx.blocked || ctx.statusChanged || newEvidence)) continue;
    if (textOnly && !(newEvidence && (ctx.blocked || ctx.changedRaw))) continue;
    // v2.18.2 (review R-02): vendor text on a probe answered with the SAME
    // status as its clean twin counts only if the page was REPLACED (a block
    // page), not if it is still the site's page — a rotating "partners" box
    // naming Barracuda used to give 90%.
    if (types.includes('body') && !ctx.blocked && !ctx.statusChanged && !looksReplaced(response, clean)) continue;
    return { matched: true, reasons: groupReasons, pageText, newEvidence, platformOnly: (hasStatus || hasBlocked) && !newEvidence };
  }

  return { matched: false, reasons: [] };
}

/** Passive pass: check baseline response against signatures and collect structured reasons. */
function passiveDetect(baselineResponse, signatures) {
  const hits = [];
  const reasonsMap = new Map();

  for (const sig of signatures) {
    const { matched, reasons } = matchSignatureWithReasons(sig, baselineResponse);
    if (matched) {
      hits.push(sig.name);
      reasonsMap.set(sig.name, reasons);
    }
  }
  return { hits, reasonsMap };
}

/**
 * Active pass: fire each multi-vector probe, collecting reasons and diffs.
 */
async function activeDetect(url, baselineResponse, { signatures, timeoutMs, proxy, noRedirect, delayMs, findAll, baseHeaders, stayOnSite = null, guarded = true }) {
  const confirmed = new Set();
  const blockPageSigs = new Set(); // matched on a response that really was a block page
  const activeReasonsMap = new Map();
  const blockedProbes = [];
  const significantDiffs = [];
  const inconclusiveProbes = [];
  const inconclusiveDetail = [];
  const cleanBaselines = new Map();
  const cleanStatuses = new Map(); // cleanKey -> status of the clean request (or null on network failure)
  let consecutive429WithoutRetryAfter = 0;
  let consecutive429 = 0;
  let rateLimitedEarlyStop = false;
  let consecutiveProbeFailures = 0;
  let probeFailureEarlyStop = false;
  const crossSiteProbes = [];
  const rateLimitedProbes = []; // probes answered 429: not compared (v2.18.0, D-06)
  const attack429Probes = []; // 429 on the probe while its clean twin, re-sent right after, passed (v2.18.1, D-12)
  const limiterBlocks = []; // blocked, but the clean twin re-sent right after was blocked too (v2.18.1, D-14)
  const platformCounts = new Map(); // sig name -> probes where only a platform + block status matched (D-01)
  const flakyProbes = []; // blocked once, but not when the same probe was sent again (v2.18.2)
  let flakyBlocks = false; // a blocked probe was NOT blocked when sent again
  let comparedProbes = 0; // probes sent AND compared with a usable clean request
  const noisyKeys = new Map(); // cleanKey -> true once clean requests of that kind differ from each other
  const cleanSamples = new Map(); // cleanKey -> extra clean responses fetched for the noise check

  /**
   * v2.18.0 (external review D-11): on a page that changes on every load
   * (rotating widgets, timestamps, ads) a probe "differs" from its clean twin
   * for reasons that have nothing to do with the payload. When a probe
   * differs, ask for the clean twin again (at most 2 extra times per kind):
   *  - if two CLEAN requests already differ significantly, body/length
   *    differences of that kind are noise (status-code changes still count);
   *  - if the probe looks like one of the clean samples, it did not differ.
   * @returns {Promise<boolean>} true if the difference is real
   */
  async function differenceIsReal(probe, compareBaseline, res) {
    if (noisyKeys.get(probe.cleanKey)) return false;
    const samples = cleanSamples.get(probe.cleanKey) ?? [];
    cleanSamples.set(probe.cleanKey, samples);
    for (const s of samples) if (!diffResponses(s, res).significant) return false;
    while (samples.length < 2) {
      if (delayMs > 0) await sleep(delayMs);
      const { url: cleanUrl, init } = probe.cleanApply(url, { headers: baseHeaders ?? {} });
      const again = await httpRequest(cleanUrl, {
        timeoutMs,
        proxy,
        noRedirect,
        headers: init.headers,
        method: init.method ?? 'GET',
        body: init.body,
        stayOnSite,
        guarded
      });
      const noisy =
        !again.ok ||
        again.status !== compareBaseline.status ||
        [compareBaseline, ...samples].some((c) => diffResponses(c, again).significant);
      if (noisy) {
        logger.verbose(`Clean "${probe.cleanKey}" requests already differ from each other — body differences of this kind are treated as noise.`);
        noisyKeys.set(probe.cleanKey, true);
        // Kept (v2.18.2, review R-02): page text later found on a probe must
        // be absent from EVERY clean response, this one included.
        if (again.ok && again.status === compareBaseline.status) samples.push(again);
        return false;
      }
      samples.push(again);
      if (!diffResponses(again, res).significant) return false;
    }
    return true;
  }

  /**
   * Returns the response to compare a probe against: the GET baseline for
   * GET probes, or a clean request with the SAME method and content type
   * for POST/JSON probes. If that clean request fails or returns an error
   * (e.g. 405 because the endpoint doesn't accept POST), returns null — the
   * probe is then INCONCLUSIVE for blocking/diff purposes. Falling back to
   * the GET baseline here used to compare a POST against a GET and report
   * the method change itself as WAF blocking.
   */
  /** Send the clean twin of `probe` once more (no caching). */
  async function resendClean(probe) {
    if (delayMs > 0) await sleep(delayMs);
    const { url: cleanUrl, init } = probe.cleanApply(url, { headers: baseHeaders ?? {} });
    return httpRequest(cleanUrl, {
      timeoutMs,
      proxy,
      noRedirect,
      headers: init.headers,
      method: init.method ?? 'GET',
      body: init.body,
      stayOnSite,
      guarded
    });
  }

  async function getCleanBaseline(probe) {
    if (!probe.cleanApply) return baselineResponse;
    if (cleanBaselines.has(probe.cleanKey)) return cleanBaselines.get(probe.cleanKey);

    if (delayMs > 0) await sleep(delayMs);
    const { url: cleanUrl, init } = probe.cleanApply(url, { headers: baseHeaders ?? {} });
    logger.verbose(`Fetching clean same-method baseline for "${probe.cleanKey}" -> ${cleanUrl}`);
    const sendClean = () =>
      httpRequest(cleanUrl, {
        timeoutMs,
        proxy,
        noRedirect,
        headers: init.headers,
        method: init.method ?? 'GET',
        body: init.body,
        stayOnSite,
        guarded
      });
    let cleanRes = await sendClean();
    // A 429 on a NORMAL request means the site is rate-limiting this client,
    // not reacting to a payload (v2.17.0). Back off and ask once more; if it
    // is still 429, count it towards the early stop so the scan slows down
    // instead of carrying on with the attack probes.
    if (cleanRes.ok && cleanRes.status === 429) {
      const retryAfterMs = parseRetryAfterMs(cleanRes.headers);
      const waitMs = Math.min(retryAfterMs ?? 2000, MAX_RETRY_AFTER_MS);
      logger.verbose(`Clean "${probe.cleanKey}" request was rate-limited (429); waiting ${waitMs}ms and asking once more.`);
      await sleep(waitMs);
      cleanRes = await sendClean();
      if (cleanRes.ok && cleanRes.status === 429) consecutive429++;
    }
    const usable = cleanRes.ok && cleanRes.status < 400;
    cleanStatuses.set(probe.cleanKey, cleanRes.ok ? cleanRes.status : null);
    if (!usable) {
      logger.verbose(
        `Clean "${probe.cleanKey}" baseline unusable (${cleanRes.ok ? `HTTP ${cleanRes.status}` : cleanRes.error?.message}) — related probes are inconclusive.`
      );
    }
    const result = usable ? cleanRes : null;
    cleanBaselines.set(probe.cleanKey, result);
    return result;
  }

  // Stop once a WAF is named — a CDN/hosting fingerprint (kind "edge") on a
  // probe response is not one (v2.18.1: it used to stop probing after the
  // first probe, so a WAF behind CloudFront/Fastly was never seen).
  const kindOfSig = new Map(signatures.map((sg) => [sg.name, sg.kind ?? 'waf']));
  for (const probe of MULTI_VECTOR_PROBES) {
    if (!findAll && (blockPageSigs.size > 0 || [...confirmed].some((n) => kindOfSig.get(n) !== 'edge'))) break;
    if (consecutive429 >= MAX_CONSECUTIVE_429) {
      logger.verbose(`Target returned ${consecutive429} rate-limit (429) responses in a row — stopping active probing early.`);
      rateLimitedEarlyStop = true;
      break;
    }

    // Fetch the clean comparison baseline BEFORE the suspicious probe, so a
    // probe that trips a stateful WAF (temporary IP block, session flag)
    // can't contaminate its own comparison baseline.
    const compareBaseline = await getCleanBaseline(probe);
    // No usable comparison (v2.17.0): the probe could not show blocking, so
    // it is not sent at all — "Skipped" in the report means exactly that.
    if (compareBaseline === null) {
      inconclusiveProbes.push(probe.label);
      inconclusiveDetail.push({ probe: probe.label, cleanKey: probe.cleanKey, cleanStatus: cleanStatuses.get(probe.cleanKey) ?? null });
      continue;
    }

    if (delayMs > 0) await sleep(delayMs);

    const { url: probeUrl, init } = probe.apply(url, { headers: baseHeaders ?? {} });
    logger.verbose(`Sending ${probe.label} probe [${probe.vector}] -> ${probeUrl}`);
    const res = await httpRequest(probeUrl, {
      timeoutMs,
      proxy,
      noRedirect,
      headers: init.headers,
      method: init.method ?? 'GET',
      body: init.body,
      stayOnSite,
      guarded
    });

    if (!res.ok) {
      logger.verbose(`Probe "${probe.label}" failed: ${res.error?.message}`);
      consecutiveProbeFailures++;
      if (consecutiveProbeFailures >= MAX_CONSECUTIVE_PROBE_FAILURES) {
        logger.verbose(`${consecutiveProbeFailures} probes in a row failed at the network level — stopping active probing early.`);
        probeFailureEarlyStop = true;
        break;
      }
      continue;
    }
    consecutiveProbeFailures = 0;
    if (res.crossSiteRedirect) {
      crossSiteProbes.push(probe.label);
      logger.verbose(`Probe "${probe.label}" was redirected to another site (${res.crossSiteRedirect}) — not followed.`);
    }

    // A 429 is rate limiting of this client, not a reaction to the payload
    // (v2.18.0, D-06): not compared, not matched, only used for back-off.
    // v2.18.1 (D-12): unless the clean twin, asked right after, passes — then
    // the 429 is about the payload (some WAFs answer attacks with 429).
    let attack429 = false;
    if (res.status === 429) {
      const twin = await resendClean(probe);
      attack429 = twin.ok && twin.status < 400;
      if (attack429) {
        attack429Probes.push(probe.label);
        logger.verbose(`Probe "${probe.label}" got 429, but its clean twin right after got ${twin.status}: 429 only on the attack-looking request.`);
      } else rateLimitedProbes.push(probe.label);
    } else {
      comparedProbes++;
    }
    // Blocked / changed are decided FIRST (v2.16.2), so signature matching
    // knows whether this response is a block page or just a page.
    const statusChanged = res.status !== 429 && res.status !== compareBaseline.status;
    let blocked = statusChanged && BLOCK_STATUS_CODES.has(res.status);
    // Every block is verified (v2.18.2, review R-01 / R-05): the SAME probe is
    // sent twice more, back to back, then its clean twin twice, back to back.
    // A WAF blocks the payload every time and lets the twin through:
    //   - a re-sent probe NOT blocked -> flaky (one bad backend, or a limiter
    //     that rejects every second request); not counted;
    //   - a twin blocked too -> rate limiting / a ban, not the payload
    //     (v2.18.1, D-14); not counted.
    // Back-to-back pairs mean no alternating or token-bucket limiter can
    // produce "probe blocked, probe blocked, twin passed, twin passed".
    if (blocked) {
      const resendProbe = async () => {
        if (delayMs > 0) await sleep(delayMs);
        return httpRequest(probeUrl, { timeoutMs, proxy, noRedirect, headers: init.headers, method: init.method ?? 'GET', body: init.body, stayOnSite, guarded });
      };
      const isBlock = (r) => r.ok && BLOCK_STATUS_CODES.has(r.status);
      const passes = (r) => r.ok && !BLOCK_STATUS_CODES.has(r.status) && r.status !== 429;
      const again1 = await resendProbe();
      const again2 = isBlock(again1) ? await resendProbe() : null;
      if (!isBlock(again1) || !isBlock(again2)) {
        blocked = false;
        flakyBlocks = true;
        flakyProbes.push(probe.label);
        const seen = again2 ? again2 : again1;
        logger.verbose(`Probe "${probe.label}" got ${res.status}, but ${seen.ok ? seen.status : 'no answer'} when sent again — blocks on this site are not consistent.`);
      } else {
        const twin1 = await resendClean(probe);
        const twin2 = passes(twin1) ? await resendClean(probe) : null;
        if (!passes(twin1) || !passes(twin2)) {
          blocked = false;
          limiterBlocks.push(probe.label);
          const seen = twin2 ? twin2 : twin1;
          logger.verbose(`Probe "${probe.label}" got ${res.status}, but its clean twin right after got ${seen.ok ? seen.status : 'no answer'} — not counted as a block.`);
        }
      }
    }
    if (blocked) {
      blockedProbes.push({ probe: probe.label, status: res.status });
      logger.verbose(
        `Probe "${probe.label}" returned ${res.status} (comparison baseline was ${compareBaseline.status}) — looks like blocking behavior.`
      );
    }

    const diff = res.status === 429 ? { significant: false } : diffResponses(compareBaseline, res);
    // changedRaw: before noise filtering — used for vendor page text (D-03).
    const changedRaw = diff.significant || statusChanged;
    if (diff.significant && !statusChanged && !(await differenceIsReal(probe, compareBaseline, res))) diff.significant = false;
    if (diff.significant) {
      significantDiffs.push({ probe: probe.label, vector: probe.vector, ...diff });
      logger.verbose(
        `Probe "${probe.label}" caused a significant response diff (length delta ${diff.lengthDeltaPct.toFixed(1)}%, structureChanged=${diff.structureChanged}).`
      );
    }

    const samples = cleanSamples.get(probe.cleanKey) ?? [];
    for (const sig of res.status === 429 && !attack429 ? [] : signatures) {
      const m = matchSignatureWithReasons(sig, res, { role: 'probe', blocked, statusChanged, changedRaw, compare: compareBaseline, samples });
      if (!m.matched) continue;
      if (!activeReasonsMap.has(sig.name)) activeReasonsMap.set(sig.name, []);
      if (m.platformOnly) {
        // Only "this platform answered with a block status" — named after
        // MIN_BLOCKED_PROBES such probes, never a block page (v2.18.1, D-01).
        platformCounts.set(sig.name, (platformCounts.get(sig.name) ?? 0) + 1);
        activeReasonsMap.get(sig.name).push(`[Probe: ${probe.label}]`, ...m.reasons);
        continue;
      }
      // A vendor page on a probe that was NOT blocked (same status as the
      // clean twin, e.g. a 200 block page) must hold up (v2.18.2, review R-02):
      //  - against at least 3 clean responses of this kind (more are fetched
      //    if needed): the text is on none of them, and the page is not just
      //    the site's own page with a different rotating box;
      //  - on the same probe sent twice more: a WAF serves its block page for
      //    the same payload every time, a rotating box does not.
      if (m.pageText && !blocked && !statusChanged) {
        const pool = cleanSamples.get(probe.cleanKey) ?? [];
        cleanSamples.set(probe.cleanKey, pool);
        while (pool.length < 2) {
          const extra = await resendClean(probe);
          if (!extra.ok || extra.status !== compareBaseline.status) break;
          pool.push(extra);
        }
        const ctxFor = (r) => ({ role: 'probe', blocked: false, statusChanged: r.ok && r.status !== compareBaseline.status, changedRaw: true, compare: compareBaseline, samples: pool });
        let holds = pool.length >= 2 && matchSignatureWithReasons(sig, res, ctxFor(res)).matched;
        for (let k = 0; holds && k < 2; k++) {
          if (delayMs > 0) await sleep(delayMs);
          const again = await httpRequest(probeUrl, { timeoutMs, proxy, noRedirect, headers: init.headers, method: init.method ?? 'GET', body: init.body, stayOnSite, guarded });
          holds = again.ok && matchSignatureWithReasons(sig, again, ctxFor(again)).matched;
        }
        if (!holds) {
          logger.verbose(`"${sig.name}" text on probe "${probe.label}" did not hold up (clean pages or a repeat of the probe) — not counted.`);
          if (activeReasonsMap.get(sig.name)?.length === 0) activeReasonsMap.delete(sig.name);
          continue;
        }
      }
      confirmed.add(sig.name);
      // A "block page" is evidence that is NEW on this probe's response —
      // vendor text, a vendor block header, a vendor status line — not on the
      // clean twin (v2.18.1). A header that is on every response (Envoy on
      // every POST) is a fingerprint, not a block page.
      if (m.newEvidence) blockPageSigs.add(sig.name);
      activeReasonsMap.get(sig.name).push(`[Active Probe: ${probe.label}]`, ...m.reasons);
    }

    if (res.status === 429 && !attack429) {
      consecutive429++;
      const retryAfterMs = parseRetryAfterMs(res.headers);
      let waitMs;
      if (retryAfterMs !== null) {
        waitMs = retryAfterMs;
        consecutive429WithoutRetryAfter = 0;
      } else {
        consecutive429WithoutRetryAfter++;
        waitMs = Math.min(1000 * 2 ** consecutive429WithoutRetryAfter, MAX_RETRY_AFTER_MS);
      }
      if (consecutive429 < MAX_CONSECUTIVE_429) {
        logger.verbose(
          `Probe "${probe.label}" was rate-limited (429)${retryAfterMs !== null ? ' — honoring Retry-After' : ' — no Retry-After header, using escalating backoff'}; waiting ${waitMs}ms before the next probe.`
        );
        await sleep(waitMs);
      }
    } else {
      consecutive429 = 0;
      consecutive429WithoutRetryAfter = 0;
    }
  }

  // Re-check (v2.16.2): is a NORMAL request still let through? If the clean
  // request is now blocked too, the blocks may not be about the payloads at
  // all (a ban after N requests, or a WAF that banned this client after the
  // first attack) — the two can't be told apart, so blocking alone is no
  // longer called a WAF.
  let clientBlocked = false;
  if (blockedProbes.length > 0) {
    if (delayMs > 0) await sleep(delayMs);
    const recheck = await httpRequest(url, { timeoutMs, proxy, noRedirect, headers: baseHeaders ?? {}, stayOnSite, guarded });
    clientBlocked = recheck.ok && BLOCK_STATUS_CODES.has(recheck.status) && recheck.status !== baselineResponse.status;
    if (clientBlocked) logger.verbose(`Re-check: a clean request now gets ${recheck.status} too — this client appears to be blocked as a whole.`);
  }
  // Platform + block-status rules name the platform only after enough
  // blocked probes, like generic blocking (v2.18.1, D-01).
  const platformConfirmed = [];
  for (const [name, n] of platformCounts) {
    if (n >= MIN_BLOCKED_PROBES && !clientBlocked && !flakyBlocks) {
      confirmed.add(name);
      platformConfirmed.push(name);
    }
    else activeReasonsMap.delete(name);
  }

  return {
    confirmed: Array.from(confirmed),
    blockPageSigs: Array.from(blockPageSigs),
    platformConfirmed,
    clientBlocked,
    activeReasonsMap,
    genericBlockSeen: !clientBlocked && !flakyBlocks && blockedProbes.length >= MIN_BLOCKED_PROBES,
    flakyBlocks,
    flakyProbes,
    blockedProbes,
    significantDiffs,
    inconclusiveProbes,
    inconclusiveDetail,
    comparedProbes,
    rateLimitedProbes,
    attack429Probes,
    limiterBlocks,
    rateLimitedEarlyStop,
    probeFailureEarlyStop,
    crossSiteProbes
  };
}

export async function scanTarget(url, options) {
  const {
    findAll,
    noRedirect,
    testWaf,
    proxy,
    timeoutMs,
    delayMs,
    baseHeaders,
    signatures: signaturesOverride,
    retries = 2,
    allowInternal = false,
    passive = false
  } = options;

  logger.addActiveTarget(url);
  logger.info(`Scanning ${url} ...`);

  try {
    let signatures = signaturesOverride ?? WAF_SIGNATURES;
    if (testWaf) {
      const matches = findSignaturesByName(testWaf, signatures);
      if (matches.length === 0) {
        return {
          url,
          ok: false,
          reason: `Unknown WAF name "${testWaf}". Use --list to see supported WAFs.`
        };
      }
      signatures = matches;
    }

    const mode = await classifyTarget(hostOf(url), { allowInternal });
    if (mode.refused) return { url, ok: false, reason: mode.refused };
    const { guarded } = mode;
    if (mode.mixed) {
      logger.warn(
        `${hostOf(url)} resolves to both public and private addresses; scanning it unprotected because of --allow-internal. Its redirects are not checked either.`
      );
    }

    // --passive really is one request (v2.18.0, D-09/S-03): no retries.
    const baseline = await httpRequestWithRetry(url, { timeoutMs, proxy, noRedirect, headers: baseHeaders, guarded }, { maxRetries: passive ? 0 : retries });
    if (!baseline.ok) {
      return {
        url,
        ok: false,
        reason: `Could not reach target (${baseline.error?.message ?? 'unknown network error'})${httpsNoAnswerHint(url, baseline.error, {
          hops: baseline.hops ?? 0,
          credentials: Object.keys(baseHeaders ?? {}).some((k) => !['user-agent', 'accept', 'accept-language', 'accept-encoding'].includes(k.toLowerCase()))
        })}`
      };
    }
    logger.verbose(`Baseline response: HTTP ${baseline.status}, ${baseline.body?.length ?? 0} bytes`);

    const passiveResult = passiveDetect(baseline, signatures);

    // Where the baseline ended up after redirects. Probes go THERE (v2.15.0):
    // sending them to the original URL made every probe re-run the redirect
    // chain, which turns POST into GET (dropping the payload) on 301/302 and
    // can drop query strings. If the target redirects to a DIFFERENT site,
    // no attack probes are sent at all.
    const finalUrl = baseline.finalUrl ?? url;
    const crossSite = !sameSite(urlHost(finalUrl), urlHost(url));
    // Probes and re-checks go to finalUrl. If that is another ORIGIN (other
    // subdomain, port or scheme), the user's credentials and custom headers
    // must not go with them (v2.16.2, external review: since 2.15.0 every
    // probe carried --cookie/--bearer there although the redirect itself
    // dropped them).
    const crossOrigin = new URL(finalUrl).origin !== new URL(url).origin;
    const probeHeaders = crossOrigin ? crossOriginSafeHeaders(baseHeaders) : baseHeaders;
    const droppedHeaders = crossOrigin ? Object.keys(baseHeaders ?? {}).filter((k) => !(k in probeHeaders)) : [];
    if (crossSite) logger.warn(`${url} redirects to another site (${finalUrl}); attack probes will not be sent there.`);

    let activeResult = {
      confirmed: [],
      activeReasonsMap: new Map(),
      genericBlockSeen: false,
      blockedProbes: [],
      significantDiffs: [],
      inconclusiveProbes: [],
      inconclusiveDetail: [],
      comparedProbes: 0,
      rateLimitedProbes: [],
      attack429Probes: [],
      limiterBlocks: [],
      flakyBlocks: false,
      flakyProbes: [],
      platformConfirmed: [],
      blockPageSigs: [],
      clientBlocked: false,
      rateLimitedEarlyStop: false,
      probeFailureEarlyStop: false,
      crossSiteProbes: []
    };
    // Why no attack probes were sent, if none were (v2.17.0: the report used
    // to say "no probe was blocked" although none had been sent).
    const signatureKind = new Map(signatures.map((sg) => [sg.name, sg.kind ?? 'waf']));
    let probesSkippedReason = null;
    if (passive) probesSkippedReason = 'passive mode (--passive): no attack probes were sent';
    // v2.18.0 (S-04): a normal page that is already rate-limited gets no
    // attack probes on top.
    else if (baseline.status === 429) {
      probesSkippedReason = 'the normal page answered 429 Too Many Requests (this client is rate-limited), so no attack probes were sent. Re-run later, slower (-T 1 or --delay 3000)';
    } else if (crossSite) probesSkippedReason = 'the target redirects to another site, so no attack probes were sent';
    // v2.18.1 (external review D-04): a CDN/hosting fingerprint on the normal
    // page says nothing about a WAF behind it, so it no longer stops probing.
    else if (passiveResult.hits.some((n) => signatureKind.get(n) !== 'edge') && !findAll) {
      probesSkippedReason = 'a vendor signature already matched the normal page, so no attack probes were sent (-a sends them anyway — only on a site you are allowed to test)';
    }
    if (!probesSkippedReason) {
      activeResult = await activeDetect(finalUrl, baseline, {
        signatures,
        timeoutMs,
        proxy,
        noRedirect,
        delayMs,
        findAll,
        baseHeaders: probeHeaders,
        stayOnSite: urlHost(url),
        guarded
      });
    }

    const allMatches = Array.from(new Set([...passiveResult.hits, ...activeResult.confirmed]));
    // v2.18.2 (review R-04 / R-07): a CDN / hosting fingerprint names the
    // platform, not the WAF. Unless that vendor's own block page was seen,
    // edge names are kept apart, and the blocking evidence is judged as if
    // they were not there (a WAF behind Fastly is a Generic WAF behind Fastly).
    // A platform signature's OWN block rule (OpenResty + 403, Envoy + blocked,
    // on at least MIN_BLOCKED_PROBES verified blocks) still names it, as the
    // signature defines; a bare CDN header (Fastly, CloudFront) never does.
    const isEdge = (n) => signatureKind.get(n) === 'edge' && !activeResult.blockPageSigs.includes(n) && !activeResult.platformConfirmed.includes(n);
    const namedWafs = allMatches.filter((n) => !isEdge(n));
    const edgePlatforms = allMatches.filter(isEdge);

    // Aggregate structured detection reasons transparently for final output
    const reasons = [];
    for (const name of allMatches) {
      const pReasons = passiveResult.reasonsMap.get(name) ?? [];
      const aReasons = activeResult.activeReasonsMap.get(name) ?? [];
      const combined = Array.from(new Set([...pReasons, ...aReasons]));
      for (const msg of combined) {
        reasons.push({ category: name, message: msg });
      }
    }

    if (namedWafs.length === 0) {
      const blocked = activeResult.blockedProbes;
      if (activeResult.genericBlockSeen) {
        reasons.push({
          category: 'Generic WAF',
          message: `${blocked.length} probes got block status codes that a clean request of the same kind did not: ${blocked.map((b) => `${b.probe} → ${b.status}`).join(', ')}`
        });
      } else if (activeResult.clientBlocked && blocked.length > 0) {
        reasons.push({
          category: 'Inconclusive',
          message: `${blocked.length} probe(s) got block status codes (${blocked.map((b) => `${b.probe} → ${b.status}`).join(', ')}), but afterwards a clean request was blocked too. Either a WAF banned this client after an attack probe, or the site blocks clients after a number of requests — the two can't be told apart from here. Re-run later with -T 1 or --delay to check.`
        });
      } else if (blocked.length === 1) {
        reasons.push({
          category: 'Inconclusive',
          message: `Only one probe was blocked (${blocked[0].probe} → ${blocked[0].status}) — could be the application itself; at least ${MIN_BLOCKED_PROBES} are needed to call it a WAF`
        });
      }
      // A probe already listed as blocked above isn't repeated as a "diff".
      const blockedLabels = new Set(blocked.map((b) => b.probe));
      for (const diff of activeResult.significantDiffs) {
        if (activeResult.genericBlockSeen && blockedLabels.has(diff.probe)) continue;
        reasons.push({
          category: activeResult.genericBlockSeen ? 'Generic WAF' : 'Inconclusive',
          message: `Probe "${diff.probe}" changed the response compared with a clean request of the same kind`
        });
      }
    }
    if (activeResult.inconclusiveDetail.length > 0) {
      // Say what the clean request actually got (v2.16.2), instead of always
      // guessing "may not accept POST".
      const byStatus = new Map();
      for (const d of activeResult.inconclusiveDetail) {
        const key = d.cleanStatus ?? 'network error';
        if (!byStatus.has(key)) byStatus.set(key, []);
        byStatus.get(key).push(d.probe);
      }
      // "Skipped" (v2.17.0, was "Inconclusive"): these probes tell nothing
      // either way, and the label made users read them as a weak WAF signal.
      const why = (st) =>
        st === 'network error'
          ? 'a normal request of the same kind failed, so there was nothing to compare against'
          : st === 405
            ? 'the page does not accept this kind of request (a normal one got 405 Method Not Allowed), so there was nothing to compare against. This is normal for static pages'
            : st === 429
              ? 'the site rate-limited a normal request of the same kind (429 Too Many Requests), even after waiting. Re-run later, slower (-T 1 or --delay 3000)'
              : st === 403 || st === 419
                ? `a normal request of the same kind already got ${st} (e.g. CSRF protection, a login requirement, or this client being blocked), so there was nothing to compare against`
                : `a normal request of the same kind already got ${st}, so there was nothing to compare against`;
      for (const [st, probes] of byStatus) {
        reasons.push({
          category: 'Skipped',
          message: `${probes.join(', ')}: ${why(st)}. Not counted for or against a WAF.`
        });
      }
    }
    if (activeResult.probeFailureEarlyStop) {
      reasons.push({
        category: 'Inconclusive',
        message: 'Several probe requests failed (connection reset/timeout) while normal requests worked — possibly a WAF dropping suspicious traffic, or network trouble; active probing stopped early'
      });
    }
    if (droppedHeaders.length && !crossSite) {
      reasons.push({
        category: 'Note',
        message: `The target redirected to another origin (${new URL(finalUrl).origin}); probes were sent there WITHOUT your ${droppedHeaders.join(', ')} header(s). Scan that origin directly with its own credentials if you need them.`
      });
    }
    if (crossSite) {
      reasons.push({
        category: 'Note',
        message: `Target redirects to another site (${finalUrl}); the HTTP results describe that site, and no attack probes were sent there. Scan it directly if you are authorized to.`
      });
    }
    if (activeResult.crossSiteProbes.length > 0) {
      reasons.push({
        category: 'Note',
        message: `Some probes were redirected to another site and the redirect was not followed: ${activeResult.crossSiteProbes.join(', ')}`
      });
    }
    if (activeResult.attack429Probes.length > 0) {
      reasons.push({
        category: 'Inconclusive',
        message: `429 Too Many Requests only on attack-looking requests (their clean twins, asked right after, passed): ${activeResult.attack429Probes.join(', ')}. Some WAFs block this way; it is reported, not counted as a WAF.`
      });
    }
    if (activeResult.flakyBlocks) {
      reasons.push({
        category: 'Inconclusive',
        message: `Blocked once, but not when the same probe was sent again: ${activeResult.flakyProbes.join(', ')}. The blocks are not consistent (a flaky backend, a load balancer, or a limiter rejecting every other request — not a rule a WAF applies every time), so blocking is not counted as a WAF.`
      });
    }
    if (activeResult.limiterBlocks.length > 0) {
      reasons.push({
        category: 'Note',
        message: `Blocked, but a normal request asked right after was blocked too (rate limiting or a temporary ban, not the payload), so not counted: ${activeResult.limiterBlocks.join(', ')}.`
      });
    }
    if (activeResult.rateLimitedProbes.length > 0 && !activeResult.rateLimitedEarlyStop) {
      reasons.push({
        category: 'Note',
        message: `Rate-limited (429), not compared: ${activeResult.rateLimitedProbes.join(', ')}. Rate limiting is not proof of a WAF.`
      });
    }
    if (activeResult.rateLimitedEarlyStop) {
      reasons.push({
        category: 'Note',
        message: 'The site kept answering 429 Too Many Requests, so the remaining probes were not sent. That is rate limiting of this client, not proof of a WAF. Re-run later, slower (-T 1 or --delay 3000)'
      });
    }
    if (passive) {
      reasons.push({
        category: 'Note',
        message: 'Passive mode: one normal request only, no attack probes. Whether the site BLOCKS attacks was not checked.'
      });
    }

    // detected     a named signature matched
    // generic      no signature, but probes were BLOCKED (block status code
    //              that a clean same-kind request didn't get)
    // inconclusive no signature or blocking — only response differences,
    //              which dynamic content, validation or backend errors can
    //              also cause; reported, but not called a WAF
    // none         nothing observed
    // edge         (v2.18.0, external review D-08) only CDN / hosting /
    //              load-balancer fingerprints matched (signature "kind":
    //              "edge") and no blocking was seen: the platform is
    //              identified, an active WAF is not
    const activeConfirmed = activeResult.blockPageSigs.filter((name) => !passiveResult.hits.includes(name));
    let verdict;
    if (namedWafs.length > 0) {
      verdict = 'detected';
    } else if (activeResult.genericBlockSeen) {
      verdict = 'generic';
    } else if (
      activeResult.significantDiffs.length > 0 ||
      activeResult.blockedProbes.length > 0 ||
      activeResult.attack429Probes.length > 0 ||
      // v2.18.2 (review R-07): blocks that were not counted still mean
      // "something reacted" — never hidden behind a CDN fingerprint.
      activeResult.flakyBlocks ||
      // Connections reset/dropped only on attack probes (v2.16.2: this used
      // to end as "none" although the reasons said "Inconclusive").
      activeResult.probeFailureEarlyStop
    ) {
      verdict = 'inconclusive';
    } else if (edgePlatforms.length > 0) {
      verdict = 'edge';
    } else {
      verdict = 'none';
    }
    // wafs: the named WAFs ("detected"), or the platform names for an "edge"
    // verdict (as before); `edge` always lists the CDN/hosting platforms seen.
    const wafs = verdict === 'detected' ? allMatches : verdict === 'edge' ? edgePlatforms : [];

    return {
      url,
      ok: true,
      detected: verdict === 'detected',
      verdict,
      wafs,
      edge: edgePlatforms,
      reasons, // Transparent detection reasons list
      baselineStatus: baseline.status,
      genericBlockSeen: activeResult.genericBlockSeen,
      blockedProbes: activeResult.blockedProbes,
      // WAFs whose signature matched on a PROBE response (a block page), as
      // opposed to passively on the baseline — direct evidence of filtering.
      // Signatures already matching the baseline are excluded (v2.15.0): their
      // reappearing on a probe says nothing about blocking.
      // v2.16.2: only matches on responses that really were block pages count.
      activeConfirmed,
      clientBlocked: activeResult.clientBlocked,
      probesSent: probesSkippedReason === null,
      comparedProbes: activeResult.comparedProbes,
      rateLimitedProbes: activeResult.rateLimitedProbes,
      attack429Probes: activeResult.attack429Probes,
      limiterBlocks: activeResult.limiterBlocks,
      flakyBlocks: activeResult.flakyBlocks,
      flakyProbes: activeResult.flakyProbes,
      probesSkippedReason,
      passive,
      finalUrl,
      crossSiteRedirect: crossSite,
      guarded,
      significantDiffs: activeResult.significantDiffs,
      inconclusiveProbes: activeResult.inconclusiveProbes,
      rateLimitedEarlyStop: activeResult.rateLimitedEarlyStop,
      probeFailureEarlyStop: activeResult.probeFailureEarlyStop
    };
  } finally {
    logger.removeActiveTarget(url);
  }
}