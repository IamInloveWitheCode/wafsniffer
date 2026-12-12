/**
 * spf.js
 * ----------------------------------------------------------------------------
 * Bounded SPF (RFC 7208) analysis for --mail-intel. The goal is NOT to
 * validate mail delivery — it is to collect the sender IPs/networks a domain
 * publishes, because self-hosted senders sometimes sit next to (or on) the
 * website's real origin server.
 *
 * Evaluated:  ip4, ip6, a, mx, include, redirect=
 * Recorded but NOT evaluated (result marked partial): exists, ptr, macros (%{...})
 * Not expanded: includes/redirects that belong to a known mail service
 *   (mailProviders.js) — e.g. include:_spf.google.com is reported as
 *   "third-party mail: Google Workspace" instead of thousands of Google ranges.
 *
 * Bounds (so a hostile or broken record can't run away):
 *   - at most 10 DNS-querying terms evaluated (RFC 7208 §4.6.4's limit)
 *   - at most 2 "void" lookups (no answer), per §4.6.4
 *   - at most 10 MX hosts per `mx` mechanism (§4.6.4)
 *   - include/redirect loop detection and a depth limit
 *   - every DNS answer is cached (dnsCache.js)
 *   Hitting any bound sets partial: true with a warning — never an exception.
 *
 * Result:
 *   {
 *     status: 'found' | 'absent' | 'multiple' | 'failed',
 *     domain, record, allQualifier,
 *     mechanisms: [{ domain, qualifier, type, value }],
 *     networks:   [{ value, family: 4|6, qualifier, source, domain }],
 *     thirdParty: [{ provider, via, qualifier }],
 *     lookupCount, partial, warnings, errors
 *   }
 * `networks` only contains what was actually resolved — an unresolved
 * mechanism is never presented as confirmed infrastructure.
 * ----------------------------------------------------------------------------
 */
import net from 'node:net';
import { parseCidr, parseIpv4 } from '../ipv4.js';
import { matchMailProvider } from './mailProviders.js';
import { normalizeHost } from './mx.js';

export const MAX_DNS_LOOKUPS = 10;
export const MAX_VOID_LOOKUPS = 2;
export const MAX_DEPTH = 10;
const MAX_MX_PER_MECHANISM = 10;

const SPF_RE = /^v=spf1(\s|$)/i;

/** Splits "a:host/24//64" style args into { host, cidr4, cidr6 }. */
function splitDomainCidr(arg) {
  const m = /^([^/]*)(?:\/(\d{1,2}))?(?:\/\/(\d{1,3}))?$/.exec(arg ?? '');
  if (!m) return null;
  const cidr4 = m[2] ? Number(m[2]) : null;
  const cidr6 = m[3] ? Number(m[3]) : null;
  // Out-of-range prefixes (/99) make the term invalid (v2.16.2).
  if ((cidr4 !== null && cidr4 > 32) || (cidr6 !== null && cidr6 > 128)) return null;
  return { host: m[1] || null, cidr4, cidr6 };
}

/** Parses one SPF record into terms. Pure; no DNS. */
export function parseSpfRecord(record) {
  const terms = String(record).trim().split(/\s+/).slice(1);
  const mechanisms = [];
  const modifiers = {};
  const unknown = [];
  for (const term of terms) {
    if (!term) continue;
    const mod = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(term);
    if (mod) {
      modifiers[mod[1].toLowerCase()] = mod[2];
      continue;
    }
    let qualifier = '+';
    let body = term;
    if ('+-~?'.includes(body[0])) {
      qualifier = body[0];
      body = body.slice(1);
    }
    const m = /^([a-z0-9]+)(?::(.*)|(\/.*))?$/i.exec(body);
    if (!m) {
      unknown.push(term);
      continue;
    }
    const type = m[1].toLowerCase();
    const value = m[2] ?? (m[3] ? m[3] : null); // "a/24" keeps "/24" as value
    if (!['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists'].includes(type)) {
      unknown.push(term);
      continue;
    }
    mechanisms.push({ qualifier, type, value });
  }
  return { mechanisms, modifiers, unknown };
}

/**
 * @param {string} domain
 * @param {ReturnType<import('./dnsCache.js').createDnsCache>} dns
 * @param {object} [opts]
 */
export async function analyzeSpf(domain, dns, opts = {}) {
  const maxLookups = opts.maxLookups ?? MAX_DNS_LOOKUPS;
  const result = {
    status: 'absent',
    domain,
    record: null,
    allQualifier: null,
    mechanisms: [],
    networks: [],
    thirdParty: [],
    lookupCount: 0,
    partial: false,
    warnings: [],
    errors: []
  };
  let voidLookups = 0;
  let stopped = false;
  const visited = new Set();
  const seenNetworks = new Set();

  const warn = (msg) => {
    if (!result.warnings.includes(msg)) result.warnings.push(msg);
  };
  const markPartial = (msg) => {
    result.partial = true;
    warn(msg);
  };
  const spend = () => {
    if (stopped) return false;
    if (result.lookupCount >= maxLookups) {
      stopped = true;
      markPartial(`Stopped after ${maxLookups} DNS-querying terms (RFC 7208 lookup limit); the rest of the policy was not evaluated.`);
      return false;
    }
    result.lookupCount++;
    return true;
  };
  const voidHit = () => {
    voidLookups++;
    if (voidLookups > MAX_VOID_LOOKUPS && !stopped) {
      stopped = true;
      markPartial(`Stopped after more than ${MAX_VOID_LOOKUPS} lookups returned nothing (RFC 7208 void-lookup limit).`);
    }
  };
  const addNetwork = (value, family, qualifier, source, policyDomain) => {
    const key = `${qualifier}${value}`;
    if (seenNetworks.has(key)) return;
    seenNetworks.add(key);
    result.networks.push({ value, family, qualifier, source, domain: policyDomain });
  };

  async function addressesOf(host, cidr4, cidr6, qualifier, source, policyDomain) {
    const [v4, v6] = await Promise.all([dns.a(host), dns.aaaa(host)]);
    const ips4 = v4.ok ? v4.data : [];
    const ips6 = v6.ok ? v6.data : [];
    if (v4.state === 'failed' || v6.state === 'failed') {
      // Even if one family resolved, a failed lookup means the list may be incomplete.
      const which = v4.state === 'failed' && v6.state === 'failed' ? 'A and AAAA' : v4.state === 'failed' ? 'A' : 'AAAA';
      result.errors.push(`Could not resolve ${host} (${which}: ${v4.code ?? v6.code})`);
      result.partial = true;
    }
    for (const ip of ips4) addNetwork(cidr4 !== null && cidr4 !== 32 ? `${ip}/${cidr4}` : ip, 4, qualifier, source, policyDomain);
    for (const ip of ips6) addNetwork(cidr6 !== null && cidr6 !== 128 ? `${ip}/${cidr6}` : ip, 6, qualifier, source, policyDomain);
    // `void` only when both families really answered "nothing" — a timeout
    // is a temporary error, not a void lookup (RFC 7208 §4.6.4; v2.16.2).
    return { count: ips4.length + ips6.length, void: ips4.length + ips6.length === 0 && v4.state !== 'failed' && v6.state !== 'failed' };
  }

  async function fetchPolicy(target) {
    const r = await dns.txt(target);
    if (!r.ok) return { state: r.state, code: r.code };
    const spf = r.data.filter((t) => SPF_RE.test(t.trim()));
    if (spf.length === 0) return { state: 'absent' };
    if (spf.length > 1) return { state: 'multiple', record: spf[0] };
    return { state: 'found', record: spf[0] };
  }

  async function follow(target, qualifier, kind, depth, fromDomain, topLevel = false) {
    const host = normalizeHost(target);
    const provider = matchMailProvider(host);
    if (provider) {
      result.thirdParty.push({ provider, via: `${kind}:${host}`, qualifier });
      return;
    }
    if (visited.has(host)) {
      warn(`Loop: ${kind}:${host} was already evaluated (referenced again from ${fromDomain}); skipped.`);
      return;
    }
    if (depth >= MAX_DEPTH) {
      markPartial(`Nesting deeper than ${MAX_DEPTH} levels at ${kind}:${host}; not followed.`);
      return;
    }
    if (!spend()) return;
    const p = await fetchPolicy(host);
    if (p.state === 'failed') {
      result.errors.push(`SPF lookup for ${host} failed (${p.code})`);
      result.partial = true;
      return;
    }
    if (p.state === 'absent') {
      voidHit();
      warn(`${kind}:${host} has no SPF record.`);
      return;
    }
    if (p.state === 'multiple') warn(`${host} publishes more than one SPF record (invalid); the first was used.`);
    // A redirect= REPLACES the policy, so the target's "all" is the domain's
    // own when redirected from the top level (v2.16.2: it was lost).
    await evaluate(host, p.record, depth + 1, kind === 'redirect' ? redirectQualifier(qualifier) : qualifier, kind === 'redirect' && topLevel);
  }
  const redirectQualifier = (q) => (q === '+' ? null : q);

  async function evaluate(policyDomain, record, depth, inheritedQualifier = null, topLevel = depth === 0) {
    visited.add(policyDomain);
    const { mechanisms, modifiers, unknown } = parseSpfRecord(record);
    for (const u of unknown) warn(`Unrecognised term "${u}" in ${policyDomain}'s SPF record.`);
    const hasAll = mechanisms.some((m) => m.type === 'all');

    for (const m of mechanisms) {
      if (stopped) break;
      // Inside an include, a "+" match means "authorized if the include
      // passes", so the include's own qualifier is what applies.
      const qualifier = inheritedQualifier && m.qualifier === '+' ? inheritedQualifier : m.qualifier;
      result.mechanisms.push({ domain: policyDomain, qualifier: m.qualifier, type: m.type, value: m.value });

      if (m.value && m.value.includes('%')) {
        markPartial(`Macro in ${m.type}:${m.value} (${policyDomain}) was not evaluated.`);
        continue;
      }
      switch (m.type) {
        case 'ip4': {
          const v = m.value ?? '';
          if (parseIpv4(v) !== null) addNetwork(v, 4, qualifier, 'ip4', policyDomain);
          else if (parseCidr(v)) addNetwork(v, 4, qualifier, 'ip4', policyDomain);
          else warn(`Invalid ip4 value "${v}" in ${policyDomain}'s SPF record.`);
          break;
        }
        case 'ip6': {
          const v = m.value ?? '';
          const [addr, len] = v.split('/');
          if (net.isIPv6(addr) && (len === undefined || (/^\d{1,3}$/.test(len) && Number(len) <= 128))) {
            addNetwork(v, 6, qualifier, 'ip6', policyDomain);
          } else warn(`Invalid ip6 value "${v}" in ${policyDomain}'s SPF record.`);
          break;
        }
        case 'a':
        case 'mx': {
          const spec = splitDomainCidr(m.value ?? ''); // "host/24", "/24" or ""
          if (!spec) {
            warn(`Invalid ${m.type} value "${m.value}" in ${policyDomain}'s SPF record.`);
            break;
          }
          const host = normalizeHost(spec.host ?? policyDomain);
          if (!spend()) break;
          if (m.type === 'a') {
            const r = await addressesOf(host, spec.cidr4, spec.cidr6, qualifier, `a:${host}`, policyDomain);
            if (r.void) voidHit();
          } else {
            const mx = await dns.mx(host);
            const hosts = mx.ok ? mx.data.map((r) => normalizeHost(r?.exchange)).filter(Boolean) : [];
            if (hosts.length === 0) {
              if (mx.state === 'failed') {
                result.errors.push(`MX lookup for ${host} failed (${mx.code})`);
                result.partial = true;
              } else voidHit();
              break;
            }
            if (hosts.length > MAX_MX_PER_MECHANISM) markPartial(`mx:${host} has more than ${MAX_MX_PER_MECHANISM} MX hosts; only the first ${MAX_MX_PER_MECHANISM} were used.`);
            const own = [];
            for (const h of hosts.slice(0, MAX_MX_PER_MECHANISM)) {
              const provider = matchMailProvider(h);
              if (provider) {
                if (!result.thirdParty.some((t) => t.provider === provider)) result.thirdParty.push({ provider, via: `mx:${h}`, qualifier });
              } else own.push(h);
            }
            // Resolve in parallel: up to 10 hosts x a 3 s timeout must not
            // add up one after another.
            await Promise.all(own.map((h) => addressesOf(h, spec.cidr4, spec.cidr6, qualifier, `mx:${h}`, policyDomain)));
          }
          break;
        }
        case 'include':
          if (!m.value) warn(`include without a domain in ${policyDomain}'s SPF record.`);
          else await follow(m.value, qualifier, 'include', depth, policyDomain);
          break;
        case 'exists':
          // Counts toward the 10-lookup limit like any DNS-querying term (v2.16.2).
          if (!spend()) break;
          markPartial(`exists:${m.value} (${policyDomain}) was recorded but not evaluated.`);
          break;
        case 'ptr':
          markPartial(`ptr (${policyDomain}) is deprecated (RFC 7208 §5.5) and was not evaluated.`);
          break;
        case 'all':
          if (topLevel) result.allQualifier = m.qualifier;
          break;
        default:
          break;
      }
    }

    // redirect= only applies when the record has no "all" (RFC 7208 §6.1).
    if (modifiers.redirect && !hasAll && !stopped) {
      if (modifiers.redirect.includes('%')) markPartial(`Macro in redirect=${modifiers.redirect} was not evaluated.`);
      else await follow(modifiers.redirect, inheritedQualifier ?? '+', 'redirect', depth, policyDomain, topLevel);
    }
  }

  const top = await fetchPolicy(domain);
  if (top.state === 'failed') {
    result.status = 'failed';
    result.errors.push(`TXT lookup for ${domain} failed (${top.code})`);
    return result;
  }
  if (top.state === 'absent') return result;
  result.status = top.state; // 'found' or 'multiple'
  if (top.state === 'multiple') warn(`${domain} publishes more than one SPF record, which makes SPF invalid (RFC 7208 §4.5); the first was analysed.`);
  result.record = top.record;
  await evaluate(normalizeHost(domain), top.record, 0);
  return result;
}
