/**
 * asn.js
 * ----------------------------------------------------------------------------
 * IP -> ASN (which network owns an address). Opt-in, two sources:
 *
 *   --asn            Team Cymru's free DNS service (origin.asn.cymru.com).
 *                    PRIVACY: this sends the resolved IPs (aggregated to
 *                    their /24) to Team Cymru via DNS — a third party. Off by
 *                    default for that reason; don't use it where the target
 *                    list itself is confidential.
 *                    https://www.team-cymru.com/ip-asn-mapping
 *   --asn-db <file>  A local copy of iptoasn.com's ip2asn-v4.tsv(.gz)
 *                    (public domain, PDDL v1.0). Fully offline: nothing
 *                    leaves the machine. https://iptoasn.com/
 *
 * Why it matters for WAF detection: the network that owns an IP is strong
 * evidence of whether traffic really goes through a CDN/WAF edge. A site
 * claiming Cloudflare protection whose IP belongs to a hosting provider is
 * the classic exposed-origin pattern.
 *
 * Classification — deliberately conservative:
 *   edge   networks used ONLY for CDN/WAF edges (Cloudflare, Akamai, Fastly,
 *          Imperva/Incapsula, Sucuri). Counted as edge evidence.
 *   cloud  Amazon, Google, Microsoft: their ASNs carry CDN edges AND ordinary
 *          customer servers (an EC2 origin and CloudFront share AS16509), so
 *          an ASN match there proves nothing either way. Shown, not counted.
 *   other  everything else (hosting, ISPs, enterprises).
 * ----------------------------------------------------------------------------
 */
import { Resolver } from 'node:dns/promises';
import fs from 'node:fs';
import zlib from 'node:zlib';
import { parseIpv4 } from '../ipv4.js';

// Numbers from the operators' own registrations; names are matched too, so
// a new ASN registered under the same organisation name is still recognised.
const EDGE_ASNS = {
  13335: 'Cloudflare',
  209242: 'Cloudflare',
  20940: 'Akamai',
  16625: 'Akamai',
  21342: 'Akamai',
  32787: 'Akamai',
  54113: 'Fastly',
  19551: 'Imperva Incapsula',
  30148: 'Sucuri'
};
const EDGE_NAME_PATTERNS = [
  ['Cloudflare', /cloudflare/i],
  ['Akamai', /akamai|prolexic/i],
  ['Fastly', /fastly/i],
  ['Imperva Incapsula', /incapsula|imperva/i],
  ['Sucuri', /sucuri/i]
];
// AS63949 (AKAMAI-LINODE-AP, "Akamai Connected Cloud") is Linode's rentable
// cloud, not Akamai's CDN edge (v2.16.2: its name used to match /akamai/).
const CLOUD_ASNS = { 16509: 'Amazon', 14618: 'Amazon', 15169: 'Google', 396982: 'Google', 8075: 'Microsoft', 63949: 'Akamai Connected Cloud (Linode)' };
const CLOUD_NAME_PATTERNS = [
  ['Akamai Connected Cloud (Linode)', /linode|connected cloud/i],
  ['Amazon', /amazon/i],
  ['Google', /google/i],
  ['Microsoft', /microsoft/i]
];

/**
 * @param {number} asn
 * @param {string} [name] AS description
 * @returns {{ kind: 'edge'|'cloud'|'other', provider: string|null }}
 */
export function classifyAsn(asn, name = '') {
  // Known numbers first, then names; cloud names that contain an edge
  // vendor's name ("AKAMAI-LINODE-AP") are checked before edge names.
  if (EDGE_ASNS[asn]) return { kind: 'edge', provider: EDGE_ASNS[asn] };
  if (CLOUD_ASNS[asn]) return { kind: 'cloud', provider: CLOUD_ASNS[asn] };
  for (const [provider, rx] of CLOUD_NAME_PATTERNS) if (rx.test(name)) return { kind: 'cloud', provider };
  for (const [provider, rx] of EDGE_NAME_PATTERNS) if (rx.test(name)) return { kind: 'edge', provider };
  return { kind: 'other', provider: null };
}

// ---------------------------------------------------------------------------
// Team Cymru DNS source
// ---------------------------------------------------------------------------

/**
 * Parses an origin.asn.cymru.com TXT answer, e.g.
 *   "23028 | 216.90.108.0/24 | US | arin | 1998-09-25"
 * Multi-origin prefixes list several ASNs ("13335 209242 | ..."); the first is used.
 */
export function parseCymruOrigin(txt) {
  const parts = String(txt).split('|').map((s) => s.trim());
  const asn = Number((parts[0] ?? '').split(/\s+/)[0]);
  if (!Number.isInteger(asn) || asn <= 0) return null;
  return { asn, prefix: parts[1] || null, country: parts[2] || null };
}

/**
 * Parses an AS<n>.asn.cymru.com TXT answer, e.g.
 *   "23028 | US | arin | 2002-01-04 | TEAM-CYMRU - Team Cymru Inc., US"
 */
export function parseCymruAsName(txt) {
  const parts = String(txt).split('|').map((s) => s.trim());
  return parts.slice(4).join(' | ') || null;
}

function joinTxt(records) {
  // resolveTxt returns string[][] (chunks of each record)
  return (records ?? []).map((chunks) => chunks.join(''))[0] ?? null;
}

/**
 * Creates a cached Team Cymru lookup function.
 * @param {object} [opts]
 * @param {{ resolveTxt: (name: string) => Promise<string[][]> }} [opts.resolver] injectable for tests
 */
export function createCymruLookup(opts = {}) {
  const resolver = opts.resolver ?? new Resolver({ timeout: 3000, tries: 2 });
  const prefixCache = new Map(); // "a.b.c" (/24) -> Promise<origin|null>
  const nameCache = new Map(); // asn -> Promise<string|null>

  function originFor(ip) {
    // Team Cymru asks clients to aggregate to /24: one query per /24.
    const [a, b, c] = ip.split('.');
    const key = `${a}.${b}.${c}`;
    if (!prefixCache.has(key)) {
      prefixCache.set(
        key,
        resolver
          .resolveTxt(`0.${c}.${b}.${a}.origin.asn.cymru.com`)
          .then((r) => parseCymruOrigin(joinTxt(r)))
          .catch(() => null)
      );
    }
    return prefixCache.get(key);
  }

  function nameFor(asn) {
    if (!nameCache.has(asn)) {
      nameCache.set(
        asn,
        resolver
          .resolveTxt(`AS${asn}.asn.cymru.com`)
          .then((r) => parseCymruAsName(joinTxt(r)))
          .catch(() => null)
      );
    }
    return nameCache.get(asn);
  }

  return async function lookup(ip) {
    if (parseIpv4(ip) === null) return null;
    const origin = await originFor(ip);
    if (!origin) return null;
    const name = await nameFor(origin.asn);
    return { asn: origin.asn, name, country: origin.country, prefix: origin.prefix, source: 'team-cymru' };
  };
}

// ---------------------------------------------------------------------------
// Offline iptoasn.com database source
// ---------------------------------------------------------------------------

/**
 * Loads an iptoasn ip2asn-v4.tsv or .tsv.gz file into sorted arrays for
 * binary search. Columns: range_start, range_end, AS_number, country_code,
 * AS_description (tab-separated). ASN 0 ("Not routed") rows are skipped;
 * IPv6 rows are ignored.
 * @returns {{ size: number, lookup: (ip: string) => object|null }}
 */
export function loadAsnDatabase(filePath) {
  let raw = fs.readFileSync(filePath);
  if (filePath.endsWith('.gz') || (raw[0] === 0x1f && raw[1] === 0x8b)) raw = zlib.gunzipSync(raw);
  const lines = raw.toString('utf8').split('\n');

  const rows = [];
  for (const line of lines) {
    if (!line) continue;
    const cols = line.split('\t');
    if (cols.length < 5) continue;
    const asn = Number(cols[2]);
    if (!Number.isInteger(asn) || asn <= 0) continue;
    const start = parseIpv4(cols[0]);
    const end = parseIpv4(cols[1]);
    if (start === null || end === null || end < start) continue;
    rows.push({ start, end, asn, country: cols[3] === 'None' ? null : cols[3], name: cols[4].trim() || null });
  }
  if (rows.length === 0) {
    throw new Error(`"${filePath}" contains no usable IPv4 rows — expected iptoasn.com's ip2asn-v4.tsv(.gz) format.`);
  }
  rows.sort((x, y) => x.start - y.start);

  const starts = new Uint32Array(rows.map((r) => r.start));
  return {
    size: rows.length,
    lookup(ip) {
      const n = parseIpv4(ip);
      if (n === null) return null;
      // Last range whose start <= n.
      let lo = 0;
      let hi = starts.length - 1;
      let idx = -1;
      while (lo <= hi) {
        const mid = (lo + hi) >>> 1;
        if (starts[mid] <= n) {
          idx = mid;
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }
      if (idx === -1 || rows[idx].end < n) return null;
      const r = rows[idx];
      return { asn: r.asn, name: r.name, country: r.country, prefix: null, source: 'iptoasn-db' };
    }
  };
}

// ---------------------------------------------------------------------------
// Enrichment
// ---------------------------------------------------------------------------

/**
 * Looks up every resolved IP and classifies the owning networks.
 * @param {string[]} ips
 * @param {(ip: string) => Promise<object|null>|object|null} lookup
 * @returns {Promise<{ entries: Array<object>, edgeProviders: string[] }>}
 *   entries: one per IP that resolved to an ASN: { ip, asn, name, country, prefix, source, kind, provider }
 */
export async function lookupAsns(ips, lookup) {
  const entries = [];
  for (const ip of ips ?? []) {
    let info;
    try {
      info = await lookup(ip);
    } catch {
      info = null;
    }
    if (!info) continue;
    entries.push({ ip, ...info, ...classifyAsn(info.asn, info.name ?? '') });
  }
  const edgeProviders = [...new Set(entries.filter((e) => e.kind === 'edge').map((e) => e.provider))];
  return { entries, edgeProviders };
}

/** "AS13335 CLOUDFLARENET (US)" */
export function formatAsn(e) {
  return `AS${e.asn}${e.name ? ` ${e.name}` : ''}${e.country ? ` (${e.country})` : ''}`;
}
