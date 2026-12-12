/**
 * mx.js
 * ----------------------------------------------------------------------------
 * MX discovery for --mail-intel: which hosts receive mail for the domain,
 * and which IPs they resolve to. Read-only DNS; nothing is sent to the
 * target itself.
 *
 * Result:
 *   {
 *     status: 'found' | 'absent' | 'null_mx' | 'failed',
 *     domain,
 *     records: [{ exchange, priority, addresses: [...], addressStatus }],
 *     truncated: boolean,          // more than MAX_MX_HOSTS records existed
 *     errors: [...]
 *   }
 *   addressStatus: 'resolved' | 'partial' | 'absent' | 'failed' (per MX host)
 *     partial = some addresses found, but the A or AAAA lookup FAILED, so
 *     the list may be incomplete (v2.14.0; before, this looked "resolved").
 *   v4Status / v6Status: 'resolved' | 'absent' | 'failed' for each lookup
 *
 * 'null_mx' is RFC 7505's explicit "this domain accepts no mail" (a single
 * MX with exchange "."). This module never decides what an address MEANS;
 * that's originHints.js's job.
 * ----------------------------------------------------------------------------
 */

export const MAX_MX_HOSTS = 10;

/** Lower-cases and strips a trailing dot. */
export function normalizeHost(h) {
  return String(h ?? '').trim().toLowerCase().replace(/\.$/, '');
}

/**
 * @param {string} domain
 * @param {ReturnType<import('./dnsCache.js').createDnsCache>} dns
 */
export async function collectMx(domain, dns) {
  const result = { status: 'absent', domain, records: [], truncated: false, errors: [] };
  const r = await dns.mx(domain);
  if (!r.ok) {
    result.status = r.state; // 'absent' or 'failed'
    if (r.state === 'failed') result.errors.push(`MX lookup for ${domain} failed (${r.code})`);
    return result;
  }

  // Deduplicate by host (keep the lowest priority value = most preferred).
  const byHost = new Map();
  for (const rec of Array.isArray(r.data) ? r.data : []) {
    if (!rec || typeof rec !== 'object') continue;
    const exchange = normalizeHost(rec.exchange);
    const priority = Number.isInteger(rec.priority) ? rec.priority : null;
    const prev = byHost.get(exchange);
    if (!prev || (priority ?? Infinity) < (prev.priority ?? Infinity)) byHost.set(exchange, { exchange, priority });
  }

  if (byHost.size === 1 && byHost.has('')) {
    result.status = 'null_mx';
    return result;
  }
  byHost.delete(''); // a null MX mixed with real ones is invalid; ignore the null one

  let hosts = [...byHost.values()].sort((a, b) => (a.priority ?? Infinity) - (b.priority ?? Infinity) || a.exchange.localeCompare(b.exchange));
  if (hosts.length === 0) return result; // malformed answer: treat as absent
  if (hosts.length > MAX_MX_HOSTS) {
    result.truncated = true;
    hosts = hosts.slice(0, MAX_MX_HOSTS);
  }

  result.status = 'found';
  result.records = await Promise.all(
    hosts.map(async ({ exchange, priority }) => {
      const [v4, v6] = await Promise.all([dns.a(exchange), dns.aaaa(exchange)]);
      const addresses = [...new Set([...(v4.ok ? v4.data : []), ...(v6.ok ? v6.data : [])])];
      const v4Status = v4.ok ? 'resolved' : v4.state;
      const v6Status = v6.ok ? 'resolved' : v6.state;
      const anyFailed = v4Status === 'failed' || v6Status === 'failed';
      let addressStatus;
      if (addresses.length === 0) addressStatus = anyFailed ? 'failed' : 'absent';
      else addressStatus = anyFailed ? 'partial' : 'resolved';
      if (addressStatus === 'failed') result.errors.push(`Could not resolve MX host ${exchange}`);
      if (addressStatus === 'partial') {
        result.errors.push(`MX host ${exchange}: the ${v4Status === 'failed' ? 'IPv4 (A)' : 'IPv6 (AAAA)'} lookup failed — address list may be incomplete`);
      }
      return { exchange, priority, addresses, addressStatus, v4Status, v6Status };
    })
  );
  return result;
}
