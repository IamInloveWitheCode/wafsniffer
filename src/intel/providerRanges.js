/**
 * providerRanges.js
 * ----------------------------------------------------------------------------
 * Known WAF/CDN provider IP ranges, for matching a target's resolved IP
 * against known infrastructure blocks (a signal independent of anything in
 * the HTTP response — useful even against a WAF that's otherwise invisible
 * at the HTTP layer).
 *
 * Three data strategies, deliberately different, per provider:
 *
 *  1. EMBEDDED SNAPSHOT (Cloudflare, Fastly, Vercel, Netlify, GitHub Pages) — these providers publish
 *     short, stable, official range lists (~15-20 CIDRs). Vercel publishes no
 *     list page; its entry is the networks registered to "Vercel, Inc" at
 *     ARIN (the regional registry, so still an official source). Netlify and
 *     GitHub Pages are the apex addresses their own docs tell customers to
 *     use. Verified current
 *     as of this file's last update (see RANGES_SNAPSHOT_DATE below). Small
 *     and stable enough that embedding is reasonable; still, ranges DO
 *     drift over time, so treat matches as a strong-but-not-permanent
 *     signal, and periodically refresh from the official source URLs.
 *
 *  2. DYNAMIC FETCH + CACHE (AWS CloudFront, Google Cloud) — these
 *     providers publish HUGE, frequently-changing official JSON range
 *     files (hundreds of entries), at a STABLE, fixed, unauthenticated
 *     URL. Embedding a snapshot of these would go stale fast and be
 *     misleading. Instead, fetch live from the official endpoint on first
 *     use, cache in-memory for the process lifetime, and degrade
 *     gracefully (skip this signal) if the fetch fails — e.g. no internet
 *     access, or the endpoint is unreachable from a restricted network.
 *
 *  3. DELIBERATELY NOT INCLUDED (Akamai, Azure, Imperva/Incapsula) — these
 *     were investigated and specifically NOT added, because none of them
 *     has a source that fits either strategy above without compromising
 *     accuracy:
 *       - Akamai publishes NO official public IP range list at all. What
 *         exists is either third-party scraped/aggregated data (of
 *         unverifiable accuracy) or an authenticated customer-only API
 *         (Akamai's own "IP/Subnet information" support threads confirm
 *         this directly). Embedding third-party-scraped data as if it
 *         were authoritative would be exactly the kind of fabrication
 *         this project avoids elsewhere (see jarmReferenceDatabase.js).
 *       - Azure DOES publish official ranges, but at a rotating,
 *         versioned download URL requiring the download page's HTML to be
 *         scraped to find the current JSON link each time (Microsoft's
 *         own support forum confirms there is no stable API for this).
 *         That's a fragile scraping dependency, not a real "dynamic fetch
 *         from a fixed endpoint" the way AWS/Google are.
 *       - Imperva/Incapsula's official IP range data is served through
 *         their customer/account management API, which requires
 *         authentication this tool doesn't (and shouldn't assume the
 *         user has) have credentials for.
 *     All three vendors are still detectable via CNAME-suffix matching
 *     (see intel/dns.js) — Akamai/Azure/Imperva customers are typically
 *     instructed to CNAME to a provider-owned domain regardless of IP
 *     allocation, so that signal doesn't depend on any of the above.
 * ----------------------------------------------------------------------------
 */
import { fetch as undiciFetch, ProxyAgent } from 'undici';
import { parseIpv4, parseCidr } from '../ipv4.js';
import { parseIpv6, parseCidr6, inCidr6 } from '../ipv6.js';

// The OLDEST check date across the embedded lists (Vercel: 2026-11-27).
export const RANGES_SNAPSHOT_DATE = '2026-07-24';

// --- Embedded snapshots (official sources, verified at RANGES_SNAPSHOT_DATE) ---
export const EMBEDDED_RANGES = {
  Cloudflare: {
    source: 'https://www.cloudflare.com/ips-v4',
    cidrs: [
      '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
      '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
      '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
      '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'
    ],
    // https://www.cloudflare.com/ips-v6 — verified 2026-11-24 (v2.14.0)
    cidrs6: ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32']
  },
  Fastly: {
    source: 'https://api.fastly.com/public-ip-list',
    cidrs: [
      '23.235.32.0/20', '43.249.72.0/22', '103.244.50.0/24', '103.245.222.0/23',
      '103.245.224.0/24', '104.156.80.0/20', '140.248.64.0/18', '140.248.128.0/17',
      '146.75.0.0/17', '151.101.0.0/16', '157.52.64.0/18', '167.82.0.0/17',
      '167.82.128.0/20', '167.82.160.0/20', '167.82.224.0/20', '172.111.64.0/18',
      '185.31.16.0/22', '199.27.72.0/21', '199.232.0.0/16'
    ],
    // https://api.fastly.com/public-ip-list (ipv6_addresses) — verified 2026-11-24 (v2.14.0)
    cidrs6: ['2a04:4e40::/32', '2a04:4e42::/31', '2a04:4e44::/32']
  },
  // v2.17.0. Vercel's edge network (every Vercel deployment is served through
  // it, with Vercel's platform firewall in front). Some of these blocks are
  // announced through Amazon's AS16509, so an ASN lookup alone reads them as
  // "Amazon cloud" — the range match is what identifies them.
  // Networks VERCEL-01..14, registrant "Vercel, Inc", checked in ARIN RDAP
  // 2026-11-27. The two /16s were re-checked for v2.18.0 (external review):
  // VERCEL-13 (143.13.0.0/16) and VERCEL-14 (155.121.0.0/16) are each one
  // registration to Vercel, Inc covering the whole /16, with no
  // reassignments listed. 216.198.79.80/29 is a separate ARIN assignment to another
  // organisation, so VERCEL-05 (216.198.79.0/24) is listed around it.
  Vercel: {
    source: 'https://rdap.arin.net/registry/ip/76.76.21.0',
    cidrs: [
      '76.76.21.0/24', '66.33.60.0/24', '198.169.1.0/24', '198.169.2.0/24',
      '216.198.79.0/26', '216.198.79.64/28', '216.198.79.88/29', '216.198.79.96/27', '216.198.79.128/25',
      '216.230.84.0/24', '216.230.86.0/24', '216.150.16.0/24', '216.150.1.0/24',
      '64.239.123.0/24', '64.239.109.0/24', '64.29.17.0/24', '143.13.0.0/16', '155.121.0.0/16'
    ]
  },
  // v2.17.0. Netlify's documented apex load-balancer address (for sites that
  // can't use an ALIAS/CNAME). Subdomains are matched by CNAME instead.
  Netlify: {
    source: 'https://docs.netlify.com/manage/domains/configure-domains/configure-external-dns/',
    cidrs: ['75.2.60.5/32']
  },
  // v2.17.0. GitHub Pages' documented apex addresses. Before this, an apex
  // GitHub Pages site (Fastly headers, no CNAME, addresses not in Fastly's
  // public list) could be reported as a possible origin exposure.
  'GitHub Pages (Fastly)': {
    source: 'https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site',
    cidrs: ['185.199.108.153/32', '185.199.109.153/32', '185.199.110.153/32', '185.199.111.153/32'],
    cidrs6: ['2606:50c0:8000::153/128', '2606:50c0:8001::153/128', '2606:50c0:8002::153/128', '2606:50c0:8003::153/128']
  }
};

// --- Dynamic-fetch sources for large/volatile provider range lists ---
const DYNAMIC_SOURCES = {
  'AWS CloudFront': {
    url: 'https://ip-ranges.amazonaws.com/ip-ranges.json',
    parse: (json) => ({
      cidrs: json.prefixes.filter((p) => p.service === 'CLOUDFRONT').map((p) => p.ip_prefix),
      cidrs6: (json.ipv6_prefixes ?? []).filter((p) => p.service === 'CLOUDFRONT').map((p) => p.ipv6_prefix)
    })
  },
  // goog.json is ALL of Google's address space, including the ranges Google
  // Cloud customers rent (cloud.json). Google's own guidance: its services
  // are goog.json MINUS cloud.json. Without the subtraction (before v2.15.2)
  // any server on a Google Cloud VM counted as a "Google" edge. A Cloud
  // Armor / Cloud CDN load balancer also sits in customer ranges, so it is
  // no longer matched here — the same "cloud is ambiguous" rule asn.js uses.
  'Google': {
    url: 'https://www.gstatic.com/ipranges/goog.json',
    parse: parseGoogle,
    exclude: { url: 'https://www.gstatic.com/ipranges/cloud.json', parse: parseGoogle }
  }
};

function parseGoogle(json) {
  return {
    cidrs: json.prefixes.map((p) => p.ipv4Prefix).filter(Boolean),
    cidrs6: json.prefixes.map((p) => p.ipv6Prefix).filter(Boolean)
  };
}

// Caches the in-flight PROMISE, not just the resolved value — this is what
// makes concurrent calls coalesce into a single fetch instead of each firing
// their own duplicate request. (Fixed a real race: under --threads > 1,
// multiple targets could each miss the cache for the same provider at
// nearly the same time and all independently fetch the same URL, since the
// old code only wrote to the cache AFTER a fetch completed — there was a
// window where a concurrent second call would see nothing cached yet.)
// provider name -> Promise<{ cidrs, fetchedAt } | null>
const dynamicCache = new Map();

/** Test hook: replace the dynamic sources' fetch results (null clears). */
// v2.18.0 (external review S-08): with --proxy the range lists are
// downloaded through the same proxy as everything else.
let rangeDispatcher = null;
export function setRangeDownloadProxy(proxyUrl) {
  rangeDispatcher = proxyUrl ? new ProxyAgent(proxyUrl) : null;
}

export function setDynamicRangesForTests(map) {
  dynamicCache.clear();
  if (map) for (const [name, value] of Object.entries(map)) dynamicCache.set(name, Promise.resolve(value));
}

function fetchDynamicRanges(providerName, timeoutMs = 5000) {
  if (dynamicCache.has(providerName)) return dynamicCache.get(providerName);

  const source = DYNAMIC_SOURCES[providerName];
  if (!source) return Promise.resolve(null);

  // The promise is stored in the cache SYNCHRONOUSLY, before any `await`
  // runs — so a second concurrent call to fetchDynamicRanges() for the same
  // provider, arriving before this one resolves, sees this exact in-flight
  // promise already in the map (via the `dynamicCache.has()` check above)
  // and awaits the SAME fetch rather than starting its own.
  const promise = (async () => {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const getList = async ({ url, parse }) => {
        const res = rangeDispatcher
          ? await undiciFetch(url, { signal: controller.signal, dispatcher: rangeDispatcher })
          : await fetch(url, { signal: controller.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return parse(await res.json());
      };
      try {
        // If the exclusion list can't be fetched, the provider isn't used at
        // all: matching without it would bring the false positives back.
        const [main, exclude] = await Promise.all([getList(source), source.exclude ? getList(source.exclude) : null]);
        return { ...main, exclude, fetchedAt: Date.now() };
      } finally {
        // Guarantees cleanup on every path (success, HTTP error, or a
        // network-level throw before any response) — see the earlier fix
        // in this same function for why `finally` specifically matters here.
        clearTimeout(timer);
      }
    } catch {
      // Offline, blocked network, endpoint down, etc. — degrade gracefully.
      // Note: caching `null` here (rather than deleting the cache entry)
      // is deliberate — a single process run won't retry a provider that
      // just failed on every subsequent target in the same scan; that's
      // consistent with the existing "degrade gracefully, don't hammer a
      // failing endpoint" behavior, just now also applying under concurrency.
      return null;
    }
  })();

  dynamicCache.set(providerName, promise);
  return promise;
}

/**
 * Which downloaded provider lists could NOT be loaded this run (v2.18.0,
 * external review D-04): "no match" against a list that never arrived is
 * unknown, not absent.
 * @returns {Promise<string[]>}
 */
export async function unavailableDynamicProviders() {
  const names = Object.keys(DYNAMIC_SOURCES);
  const entries = await Promise.all(names.map((name) => fetchDynamicRanges(name)));
  return names.filter((_, i) => !entries[i]);
}

// --- CIDR matching (IPv4 here; IPv6 via ipv6.js, see ipInRanges6) ---

/**
 * True if `ip` is inside `cidr`. Both are validated strictly (ipv4.js):
 * an invalid address, a prefix outside 0-32, or an IPv6 entry is simply
 * "no match" rather than being coerced by the bitwise maths.
 */
export function ipInCidr(ip, cidr) {
  const ipInt = parseIpv4(ip);
  const range = parseCidr(cidr);
  if (ipInt === null || range === null) return false;
  return ((ipInt & range.mask) >>> 0) === range.network;
}

// Parsed-range cache: provider list (array identity) -> [{ network, mask }].
// AWS publishes thousands of prefixes; parsing them once instead of once
// per resolved IP per target keeps multi-target scans cheap.
const compiledRanges = new WeakMap();
function compileRanges(cidrs) {
  let compiled = compiledRanges.get(cidrs);
  if (!compiled) {
    compiled = cidrs.map(parseCidr).filter(Boolean);
    compiledRanges.set(cidrs, compiled);
  }
  return compiled;
}

const compiledRanges6 = new WeakMap();
function ipInRanges6(addr, cidrs6) {
  if (!cidrs6) return false;
  let compiled = compiledRanges6.get(cidrs6);
  if (!compiled) {
    compiled = cidrs6.map(parseCidr6).filter(Boolean);
    compiledRanges6.set(cidrs6, compiled);
  }
  return compiled.some((r) => inCidr6(addr, r));
}

function ipInRanges(ipInt, cidrs) {
  const ranges = compileRanges(cidrs);
  for (const r of ranges) {
    if (((ipInt & r.mask) >>> 0) === r.network) return true;
  }
  return false;
}

/**
 * Checks a resolved IP against every known provider (embedded + dynamic).
 * @param {string} ip
 * @param {object} [opts]
 * @param {boolean} [opts.includeDynamic=true] fetch AWS/Google ranges too (adds latency + needs network)
 * @returns {Promise<string[]>} matching provider names (usually 0 or 1)
 */
export async function matchProvidersByIp(ip, opts = {}) {
  const { includeDynamic = true } = opts;
  const matches = [];
  const ipInt = parseIpv4(ip);
  // IPv6 matching since v2.14.0 (Cloudflare, Fastly embedded; AWS, Google dynamic; Vercel IPv4 only).
  const ip6 = ipInt === null ? parseIpv6(ip) : null;
  if (ipInt === null && ip6 === null) return matches;
  const inList = (entry) => (ipInt !== null ? ipInRanges(ipInt, entry.cidrs) : ipInRanges6(ip6, entry.cidrs6));

  for (const [name, entry] of Object.entries(EMBEDDED_RANGES)) {
    if (inList(entry)) matches.push(name);
  }

  if (includeDynamic) {
    // Fetch both dynamic sources in parallel (each is fetched at most once
    // per process — see fetchDynamicRanges' in-flight promise cache).
    const names = Object.keys(DYNAMIC_SOURCES);
    const entries = await Promise.all(names.map((name) => fetchDynamicRanges(name)));
    names.forEach((name, i) => {
      if (entries[i] && inList(entries[i]) && !(entries[i].exclude && inList(entries[i].exclude))) matches.push(name);
    });
  }

  return matches;
}
