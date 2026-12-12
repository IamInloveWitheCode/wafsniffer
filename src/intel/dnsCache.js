/**
 * dnsCache.js
 * ----------------------------------------------------------------------------
 * A small caching wrapper around a DNS resolver, shared by the mail
 * intelligence modules (mx.js, spf.js) so the same name is never queried
 * twice in one scan (e.g. an MX host that SPF's `mx` mechanism resolves
 * again). Failures are cached too, so a timing-out name doesn't stall the
 * scan repeatedly.
 *
 * Every lookup resolves (never rejects) to:
 *   { ok: true,  data }                       records found
 *   { ok: false, state: 'absent', code }      the name exists-or-not but has
 *                                             no such records (NXDOMAIN / NODATA)
 *   { ok: false, state: 'failed', code }      the lookup itself failed
 *                                             (timeout, SERVFAIL, refused...)
 * Keeping "absent" and "failed" apart matters: "this domain has no MX" is a
 * fact, "we couldn't ask" is not.
 * ----------------------------------------------------------------------------
 */
import { Resolver } from 'node:dns/promises';

// Node's codes for "the answer is: nothing here".
const ABSENT_CODES = new Set(['ENODATA', 'ENOTFOUND', 'ENONAME']);

export function classifyDnsError(err) {
  return ABSENT_CODES.has(err?.code) ? 'absent' : 'failed';
}

/**
 * @param {object} [opts]
 * @param {object} [opts.resolver] anything with resolveMx/resolve4/resolve6/resolveTxt (injectable for tests)
 * @param {number} [opts.timeoutMs=3000]  per-query timeout
 * @param {number} [opts.maxQueries=Infinity]  hard cap on distinct queries sent
 * @param {number} [opts.timeBudgetMs=Infinity] no new queries after this long
 *   Past either budget, lookups resolve immediately as
 *   { ok: false, state: 'failed', code: 'EBUDGET' } — the caller marks its
 *   result partial instead of the scan stalling.
 */
export function createDnsCache(opts = {}) {
  const resolver = opts.resolver ?? new Resolver({ timeout: opts.timeoutMs ?? 3000, tries: 2 });
  const maxQueries = opts.maxQueries ?? Infinity;
  const deadline = Date.now() + (opts.timeBudgetMs ?? Infinity);
  const cache = new Map();
  let queries = 0;
  let budgetHit = false;

  function query(method, name) {
    const key = `${method} ${String(name).toLowerCase()}`;
    if (!cache.has(key)) {
      if (queries >= maxQueries || Date.now() > deadline) {
        budgetHit = true;
        return Promise.resolve({ ok: false, state: 'failed', code: 'EBUDGET' });
      }
      queries++;
      cache.set(
        key,
        Promise.resolve()
          .then(() => resolver[method](name))
          .then(
            (data) => ({ ok: true, data }),
            (err) => ({ ok: false, state: classifyDnsError(err), code: err?.code ?? 'ERROR' })
          )
      );
    }
    return cache.get(key);
  }

  return {
    mx: (name) => query('resolveMx', name),
    a: (name) => query('resolve4', name),
    aaaa: (name) => query('resolve6', name),
    /** TXT records with each record's chunks joined (RFC 7208 §3.3). */
    txt: async (name) => {
      const r = await query('resolveTxt', name);
      return r.ok ? { ok: true, data: r.data.map((chunks) => chunks.join('')) } : r;
    },
    /** Number of distinct DNS queries actually sent (cache misses). */
    get queryCount() {
      return queries;
    },
    /** True once a query was refused because a budget was exhausted. */
    get budgetExhausted() {
      return budgetHit;
    }
  };
}
