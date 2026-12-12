/**
 * originHints.js
 * ----------------------------------------------------------------------------
 * Correlates mail infrastructure (MX + SPF) with the website's CDN/WAF
 * evidence to produce ORIGIN HINTS: hosts that might share infrastructure
 * with a website's hidden origin server.
 *
 * Ground rules (these are the point of the module):
 *   1. Hints only. `confirmedOriginExposure` is always false — confirming
 *      would mean requesting the website from the candidate IP, which this
 *      tool deliberately does not do.
 *   2. Hints never change WAF-detection confidence (scorer.js never sees
 *      them). They can raise RISK to Medium at most, via one discrepancy flag.
 *   3. Only meaningful when the site IS behind a CDN/WAF edge: otherwise the
 *      website's IP already is the origin and there's nothing hidden.
 *   4. Mail infrastructure of known email services (Google Workspace,
 *      Microsoft 365, Proofpoint... see mailProviders.js) and anything inside
 *      a CDN/WAF edge network is excluded — it says nothing about the origin.
 *   5. Each IP/range is ONE candidate, however many records mention it
 *      (MX + SPF + several includes = one piece of evidence, several sources).
 *
 * Candidate strength (points):
 *   +1  a self-managed mail host: not a CDN edge, not a known mail service
 *   +1  named under the site's own domain (mail.example.com, relay.example.com)
 *   +1  owned by a non-cloud, non-CDN network (hosting/ISP) — needs --asn/--asn-db
 *   SPF ranges wider than a single host are capped at 1 point; ranges wider
 *   than /24 (IPv4) or /48 (IPv6) are too broad to be a hint and are skipped.
 *
 * Levels (v2.14.0, more conservative): 1–2 points = low, 3 points = moderate.
 * Mail evidence ALONE never reaches high: a self-hosted mail server on a
 * hosting network is common and may have nothing to do with the website.
 * "high" is reserved for when evidence from outside mail records points at
 * the same host — wafsniffer doesn't collect such evidence yet, so it is
 * currently unreachable, deliberately.
 * IPv6 candidates are checked against CDN ranges but their network owner
 * can't be (ASN lookup is IPv4-only), so they are capped at low.
 *
 * Status: not_applicable | unknown | none | low | moderate | high
 * ----------------------------------------------------------------------------
 */
import { matchMailProvider } from './mailProviders.js';
import { formatAsn } from './asn.js';

export const MAX_CANDIDATES = 30;
const LEVELS = ['none', 'low', 'moderate', 'high'];
// points -> level index (mail-only evidence tops out at moderate)
const LEVEL_FOR_POINTS = [0, 1, 1, 2];

const BASE_LIMITATION =
  'Hints only: confirming an origin would require requesting the website directly from the candidate IP, which wafsniffer does not do. Mail servers often run on infrastructure unrelated to the website.';

function isUnderDomain(host, domain) {
  const h = String(host ?? '').toLowerCase();
  const d = String(domain ?? '').toLowerCase();
  return Boolean(d) && (h === d || h.endsWith(`.${d}`));
}

/** "203.0.113.10" -> {ip, prefix:null}; "198.51.100.0/28" -> {ip:"198.51.100.0", prefix:28} */
function splitTarget(value) {
  const [ip, len] = String(value).split('/');
  return { ip, prefix: len === undefined ? null : Number(len) };
}

/**
 * @param {object} input
 * @param {string} input.siteDomain       domain the mail records were collected for
 * @param {boolean} input.behindEdge      transport-layer evidence of a CDN/WAF edge
 * @param {string[]} [input.edgeProviders]
 * @param {object|null} input.mx          collectMx() result
 * @param {object|null} input.spf         analyzeSpf() result
 * @param {(ip: string) => Promise<{ rangeProviders: string[], asn: object|null, asnChecked: boolean }>} input.enrich
 */
export async function computeOriginHints({ siteDomain, behindEdge, edgeProviders = [], mx, spf, enrich }) {
  const out = {
    status: 'none',
    confirmedOriginExposure: false,
    behindEdge: Boolean(behindEdge),
    siteDomain,
    candidates: [],
    excluded: [],
    thirdPartyMail: [],
    limitations: [BASE_LIMITATION]
  };
  const thirdParty = new Set();
  const items = new Map(); // key (ip or cidr) -> { value, family, sources: [] }

  const add = (value, family, source) => {
    if (!items.has(value)) items.set(value, { value, family, sources: [] });
    items.get(value).sources.push(source);
  };

  // --- MX ---
  for (const rec of mx?.records ?? []) {
    const provider = matchMailProvider(rec.exchange);
    if (provider) {
      thirdParty.add(provider);
      continue;
    }
    for (const ip of rec.addresses ?? []) {
      add(ip, ip.includes(':') ? 6 : 4, { type: 'mx', host: rec.exchange, priority: rec.priority });
    }
  }

  // --- SPF (authorized "+" senders only; "-", "~", "?" are not authorizations) ---
  let tooBroad = 0;
  for (const t of spf?.thirdParty ?? []) thirdParty.add(t.provider);
  for (const n of spf?.networks ?? []) {
    if (n.qualifier !== '+') continue;
    const { prefix } = splitTarget(n.value);
    if (prefix !== null && ((n.family === 4 && prefix < 24) || (n.family === 6 && prefix < 48))) {
      tooBroad++;
      continue;
    }
    const host = /^(a|mx):(.+)$/.exec(n.source)?.[2] ?? null;
    add(n.value, n.family, { type: 'spf', via: n.source, host, policy: n.domain });
  }
  out.thirdPartyMail = [...thirdParty];
  if (tooBroad) out.limitations.push(`${tooBroad} SPF range(s) wider than /24 (IPv4) or /48 (IPv6) were skipped as too broad to point at one server.`);

  // --- Status before any enrichment ---
  if (!behindEdge) {
    out.status = 'not_applicable';
    out.limitations.push('The website is not behind a recognised CDN/WAF edge, so its own IP already is the origin; there is no hidden origin to look for.');
    return out;
  }
  const mxUnknown = !mx || mx.status === 'failed';
  const spfUnknown = !spf || spf.status === 'failed';
  if (spf?.partial) out.limitations.push('SPF analysis was incomplete (see SPF warnings); some sender infrastructure may be missing.');
  if (mx?.truncated) out.limitations.push('Only the first 10 MX hosts were examined.');

  let list = [...items.values()];
  if (list.length > MAX_CANDIDATES) {
    out.limitations.push(`Only the first ${MAX_CANDIDATES} of ${list.length} mail hosts/ranges were examined.`);
    list = list.slice(0, MAX_CANDIDATES);
  }

  let asnUnchecked = false;
  let hasV6 = false;
  for (const item of list) {
    const { ip, prefix } = splitTarget(item.value);
    let info = { rangeProviders: [], asn: null, asnChecked: false };
    try {
      info = (await enrich(ip)) ?? info; // IPv4 and IPv6 (CDN ranges); ASN for IPv4 only
    } catch {
      /* enrichment is best-effort */
    }
    const edge = info.rangeProviders?.[0] ?? (info.asn?.kind === 'edge' ? info.asn.provider : null);
    if (edge) {
      out.excluded.push({ target: item.value, reason: `inside ${edge} edge network`, sources: item.sources });
      continue;
    }

    const reasons = ['not a CDN/WAF edge and not a known email service'];
    let score = 1;
    const namedHost = item.sources.map((s) => s.host).find((h) => isUnderDomain(h, siteDomain));
    if (namedHost) {
      score++;
      reasons.push(`named under the site's own domain (${namedHost})`);
    }
    if (info.asn) {
      if (info.asn.kind === 'other') {
        score++;
        reasons.push(`owned by ${formatAsn(info.asn)}, a hosting/ISP network`);
      } else if (info.asn.kind === 'cloud') {
        reasons.push(`owned by ${formatAsn(info.asn)} (cloud — could be anything)`);
      }
    } else if (!info.asnChecked && item.family === 4) {
      asnUnchecked = true;
    }
    if (prefix !== null && !((item.family === 4 && prefix === 32) || (item.family === 6 && prefix === 128))) {
      score = 1;
      reasons.push(`a range (/${prefix}), not a single host — capped at low`);
    }
    if (item.family === 6) {
      hasV6 = true;
      if (score > 1) {
        score = 1;
        reasons.push('IPv6: checked against CDN ranges, but the network owner can\'t be checked — capped at low');
      } else {
        reasons.push('IPv6: network owner not checked');
      }
    }

    const level = LEVEL_FOR_POINTS[Math.min(score, 3)];
    out.candidates.push({
      target: item.value,
      strength: LEVELS[level],
      score: level,
      points: Math.min(score, 3),
      asn: info.asn ?? null,
      sources: item.sources,
      reasons
    });
  }
  if (asnUnchecked) out.limitations.push('Network ownership (ASN) of IPv4 candidates was not checked — enable --asn or --asn-db for stronger or weaker hints.');
  if (hasV6) out.limitations.push('IPv6 candidates: ASN lookup is IPv4-only, so their network owner is never checked (--asn/--asn-db don\'t change this); they are capped at low.');
  out.limitations.push('Mail evidence alone is capped at moderate: "high" would need evidence from outside mail records, which wafsniffer does not collect.');

  out.candidates.sort((a, b) => b.score - a.score || b.points - a.points);
  const best = out.candidates[0]?.score ?? 0;
  // Incomplete evidence is reported as such (v2.16.0). Before, a failed MX
  // lookup next to an absent SPF record, or a partly evaluated SPF policy,
  // ended up as "none" — which reads as "checked, nothing there".
  const mxIncomplete = mxUnknown || (mx?.records ?? []).some((r) => !matchMailProvider(r.exchange) && (r.addressStatus === 'failed' || r.addressStatus === 'partial'));
  const spfIncomplete = spfUnknown || Boolean(spf?.partial);
  out.complete = !mxIncomplete && !spfIncomplete;
  if (!out.complete) {
    const missing = [mxUnknown ? 'the MX lookup failed' : mxIncomplete ? 'some MX hosts could not be resolved' : null, spfUnknown ? 'the SPF lookup failed' : spf?.partial ? 'the SPF policy was only partly evaluated' : null].filter(Boolean);
    out.limitations.push(`Evidence is incomplete: ${missing.join('; ')}.`);
  }
  if (best > 0) out.status = LEVELS[best];
  else if (mxUnknown && spfUnknown) out.status = 'unknown';
  else if (!out.complete) out.status = 'incomplete';
  else out.status = 'none';
  if (edgeProviders.length) out.edgeProviders = edgeProviders;
  return out;
}

/** One-line human summary of a candidate's provenance. */
export function describeSources(sources) {
  return sources
    .map((s) => (s.type === 'mx' ? `MX ${s.host}${s.priority !== null && s.priority !== undefined ? ` (priority ${s.priority})` : ''}` : `SPF ${s.via}${s.policy ? ` in ${s.policy}` : ''}`))
    .join('; ');
}
