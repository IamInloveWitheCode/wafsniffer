/**
 * dns.js
 * ----------------------------------------------------------------------------
 * Network-layer intelligence: resolves a target's CNAME chain and A records,
 * then checks them against known WAF/CDN infrastructure signatures — BEFORE
 * any HTTP probe is sent. This can identify the provider even when the WAF
 * is otherwise invisible at the HTTP layer (no distinguishing headers, no
 * block page), and it's cheap: one DNS lookup vs a round trip of HTTP probes.
 *
 * CNAME-suffix matching is the PRIMARY signal here (not IP ranges) because
 * it's far lower-maintenance and, for most major providers, highly reliable:
 * customers are typically instructed to CNAME their hostname directly to a
 * provider-owned domain (e.g. "xyz.cloudfront.net"), which doesn't drift the
 * way IP ranges do.
 * ----------------------------------------------------------------------------
 */
import { Resolver } from 'node:dns/promises';
import net from 'node:net';

// A resolver with an explicit per-query timeout (3s, 2 tries). Node's default
// resolver can spend a long time retrying an unresponsive nameserver, and
// the CNAME walk below may issue up to 10 lookups per target.
const defaultResolver = new Resolver({ timeout: 3000, tries: 2 });
// "the name has no such record" vs "we couldn't ask" (v2.14.0)
const ABSENT = new Set(['ENODATA', 'ENOTFOUND', 'ENONAME']);
import { matchProvidersByIp, unavailableDynamicProviders } from './providerRanges.js';
import { isInternalIp } from '../netGuard.js';

// Known CNAME target suffixes for major WAF/CDN providers. Matched against
// EVERY hop in the CNAME chain (a domain can be multiple levels deep,
// e.g. site.com -> site.com.cdn.cloudflare.net -> ...).
const CNAME_SUFFIXES = [
  { provider: 'Cloudflare', suffixes: ['.cloudflare.net'] },
  { provider: 'Akamai', suffixes: ['.akamaiedge.net', '.akamai.net', '.akamaitechnologies.com', '.edgekey.net', '.edgesuite.net'] },
  { provider: 'AWS CloudFront', suffixes: ['.cloudfront.net'] },
  { provider: 'Fastly', suffixes: ['.fastly.net', '.fastlylb.net'] },
  { provider: 'Imperva Incapsula', suffixes: ['.incapdns.net'] },
  { provider: 'Sucuri', suffixes: ['.sucuri.net'] },
  { provider: 'Azure Front Door', suffixes: ['.azurefd.net'] },
  // Not listed (v2.15.2): .trafficmanager.net (Azure Traffic Manager only
  // answers DNS; clients still connect straight to the server) and
  // .googleusercontent.com (also the name of plain Google Cloud VMs). Both
  // counted a directly reachable server as a CDN/WAF edge.
  { provider: 'Azure', suffixes: ['.azureedge.net'] },
  { provider: 'Google Cloud CDN / Cloud Armor', suffixes: ['.googlehosted.com'] },
  { provider: 'StackPath', suffixes: ['.stackpathdns.com', '.stackpathcdn.com'] },
  { provider: 'KeyCDN', suffixes: ['.kxcdn.com'] },
  { provider: 'Cloudbric', suffixes: ['.cloudbric.net'] },
  { provider: 'Reblaze', suffixes: ['.reblaze.com'] },
  { provider: 'DDoS-Guard', suffixes: ['.ddos-guard.net'] },
  { provider: 'Wallarm', suffixes: ['.wallarm.com'] },
  { provider: 'Instart / Instart DX', suffixes: ['.instartlogic.com', '.inscname.net'] },
  { provider: 'Edgecast / Verizon', suffixes: ['.edgecastcdn.net', '.systemcdn.net'] },
  { provider: 'BunnyCDN', suffixes: ['.b-cdn.net'] },
  // Vercel's newer per-project CNAME targets look like
  // "<hash>.vercel-dns-017.com" (v2.17.0), hence the pattern.
  { provider: 'Vercel', suffixes: ['.vercel-dns.com'], pattern: /\.vercel-dns-\d+\.com$/ },
  // v2.17.0. Netlify: "<site>.netlify.app" for subdomains, and
  // "apex-loadbalancer.netlify.com" for apex ALIAS records (Netlify docs).
  // v2.18.0 (D-13): only Netlify's documented apex target, not every
  // netlify.com name.
  { provider: 'Netlify', suffixes: ['.netlify.app'], pattern: /^apex-loadbalancer\.netlify\.com$/ },
  // GitHub Pages custom domains CNAME to "<user>.github.io" (GitHub docs);
  // GitHub Pages is served through Fastly (see vendors.js).
  { provider: 'GitHub Pages (Fastly)', suffixes: ['.github.io'] }
];

/**
 * @param {string} hostname bare hostname (no scheme/path)
 * @param {object} [opts]
 * @param {boolean} [opts.includeDynamicIpRanges=true]
 * @returns {Promise<{
 *   cnameChain: string[],
 *   resolvedIps: string[],
 *   cnameProviderMatches: string[],
 *   ipProviderMatches: string[],
 *   error?: string
 * }>}
 */
export async function analyzeDns(hostname, opts = {}) {
  const { includeDynamicIpRanges = true } = opts;
  const resolver = opts.resolver ?? defaultResolver; // injectable for tests
  const result = {
    cnameChain: [],
    resolvedIps: [],
    cnameProviderMatches: [],
    ipProviderMatches: []
  };

  // An IP-literal target (every host of a CIDR scan) has no DNS records of
  // its own: use the address directly. Before v2.9.0 it was "resolved" as a
  // hostname, which always failed, so IP-range (and ASN) matching never ran
  // for IP targets.
  // v2.18.1 (external review O-15): "localhost" / "*.localhost" are
  // loopback by definition (RFC 6761) and must not be sent to a resolver.
  const lower = hostname.toLowerCase().replace(/\.$/, '');
  if (lower === 'localhost' || lower.endsWith('.localhost')) {
    result.resolvedIps = ['127.0.0.1'];
    result.ipLiteral = true;
    result.loopbackName = true;
    result.ipRangesUnavailable = [];
    return result;
  }
  if (net.isIP(hostname)) {
    result.resolvedIps = [hostname];
    result.ipLiteral = true;
    // v2.18.1 (D-11): the same data-gap handling and the same "no downloads
    // for internal addresses" rule as for host names.
    const includeDynamic = includeDynamicIpRanges && !isInternalIp(hostname);
    result.ipProviderMatches = await matchProvidersByIp(hostname, { includeDynamic });
    result.ipRangesUnavailable = includeDynamic ? await unavailableDynamicProviders() : [];
    return result;
  }

  // Walk the CNAME chain manually (dns.resolveCname only returns one hop at
  // a time in Node; a target can be CNAME'd through several provider-owned
  // domains before reaching a final A record).
  let current = hostname;
  const seen = new Set();
  for (let hop = 0; hop < 10; hop++) {
    if (seen.has(current)) break; // guard against a CNAME loop
    seen.add(current);
    try {
      const cnames = await resolver.resolveCname(current);
      if (cnames.length === 0) break;
      result.cnameChain.push(cnames[0]);
      current = cnames[0];
    } catch (err) {
      // ENODATA / ENOTFOUND: no more CNAME hops, this is the final name.
      // Anything else (timeout, SERVFAIL) means the chain is UNKNOWN — before
      // v2.14.0 that was treated as "no CNAME", which made the CNAME
      // category "not applicable" and rescaled the confidence on a failure.
      if (!ABSENT.has(err?.code)) result.cnameError = `CNAME lookup for ${current} failed (${err?.code ?? err?.message})`;
      break;
    }
  }

  for (const hop of result.cnameChain) {
    const name = hop.toLowerCase().replace(/\.$/, '');
    for (const { provider, suffixes, pattern } of CNAME_SUFFIXES) {
      if (suffixes.some((sfx) => name.endsWith(sfx)) || pattern?.test(name)) {
        if (!result.cnameProviderMatches.includes(provider)) {
          result.cnameProviderMatches.push(provider);
        }
      }
    }
  }

  // A and AAAA in parallel (v2.14.0: IPv6-only sites used to be reported
  // as a DNS failure). An error is reported only if neither family resolved.
  const [v4, v6] = await Promise.allSettled([resolver.resolve4(current), resolver.resolve6(current)]);
  result.resolvedIps = [...(v4.status === 'fulfilled' ? v4.value : []), ...(v6.status === 'fulfilled' ? v6.value : [])];
  if (result.resolvedIps.length === 0) {
    const err = v4.status === 'rejected' ? v4.reason : v6.reason;
    result.error = `Could not resolve ${current} (${err?.code ?? err?.message ?? 'no addresses'})`;
    return result;
  }

  // v2.18.0 (external review O-05): a loopback/private address can't be in
  // AWS's or Google's public lists, so they are not downloaded for it.
  const includeDynamic = includeDynamicIpRanges && result.resolvedIps.some((ip) => !isInternalIp(ip));
  const ipMatchSets = await Promise.all(result.resolvedIps.map((ip) => matchProvidersByIp(ip, { includeDynamic })));
  result.ipProviderMatches = [...new Set(ipMatchSets.flat())];
  result.ipRangesUnavailable = includeDynamic ? await unavailableDynamicProviders() : [];

  return result;
}
