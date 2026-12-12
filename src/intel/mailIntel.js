/**
 * mailIntel.js
 * ----------------------------------------------------------------------------
 * Runs MX + SPF collection for --mail-intel, choosing the domain to ask.
 *
 * Mail records usually live on the registrable domain (example.com), not on
 * the web host (www.api.example.com). So: query the host first; if it has
 * neither MX nor SPF, query its REGISTRABLE domain once, as determined by
 * the Public Suffix List (tldts; v2.14.0 — before that only one label was
 * stripped, so www.api.example.com fell back to api.example.com). Private
 * PSL entries are honoured: user.github.io is its own domain, not github.io.
 *
 * All queries go through one dnsCache, so the MX hosts that SPF's `mx`
 * mechanism resolves again cost nothing extra. Bounded: at most 2 domains,
 * 10 MX hosts each, 10 SPF lookup terms each — and, as a backstop against
 * hostile records, at most MAX_DNS_QUERIES distinct queries and
 * TIME_BUDGET_MS per target, after which the result is marked partial.
 * ----------------------------------------------------------------------------
 */
import net from 'node:net';
import { createDnsCache } from './dnsCache.js';
import { collectMx } from './mx.js';
import { analyzeSpf } from './spf.js';
import { getDomain } from 'tldts';

export const MAX_DNS_QUERIES = 150;
export const TIME_BUDGET_MS = 20000;

/**
 * The registrable domain to fall back to for mail records, or null when the
 * host already is one (or has none, e.g. "localhost").
 */
export function parentMailDomain(host) {
  const h = String(host ?? '').toLowerCase().replace(/\.$/, '');
  const domain = getDomain(h, { allowPrivateDomains: true });
  return domain && domain !== h ? domain : null;
}

/**
 * @param {string} hostname
 * @param {object} [opts]
 * @param {ReturnType<typeof createDnsCache>} [opts.dns] injectable for tests
 * @returns {Promise<{ status: 'checked'|'not_applicable', reason?: string, domain?: string, triedDomains?: string[], mx?: object, spf?: object, dnsQueries?: number }>}
 */
export async function collectMailIntel(hostname, opts = {}) {
  if (net.isIP(hostname)) {
    return { status: 'not_applicable', reason: 'target is an IP address — there is no domain to look up mail records for' };
  }
  const dns = opts.dns ?? createDnsCache({ maxQueries: MAX_DNS_QUERIES, timeBudgetMs: TIME_BUDGET_MS });
  const tried = [];

  async function collect(domain) {
    tried.push(domain);
    const [mx, spf] = await Promise.all([collectMx(domain, dns), analyzeSpf(domain, dns)]);
    return { domain, mx, spf };
  }

  let found = await collect(hostname);
  const nothing = (r) => r.mx.status === 'absent' && r.spf.status === 'absent';
  const parent = parentMailDomain(hostname);
  if (nothing(found) && parent) found = await collect(parent);

  if (dns.budgetExhausted) {
    const note = `DNS query budget reached (${MAX_DNS_QUERIES} queries or ${TIME_BUDGET_MS / 1000} s); some mail records were not examined.`;
    found.spf.partial = true;
    if (!found.spf.warnings.includes(note)) found.spf.warnings.push(note);
  }
  return { status: 'checked', ...found, triedDomains: tried, dnsQueries: dns.queryCount, budgetExhausted: dns.budgetExhausted };
}
