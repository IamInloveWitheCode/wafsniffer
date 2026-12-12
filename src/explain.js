/**
 * explain.js
 * ----------------------------------------------------------------------------
 * Explains a WAF-detection confidence score in words, and — most
 * importantly — keeps these states apart for every evidence category:
 *
 *   matched         the layer was checked and points to a CDN/WAF
 *   partial         weaker evidence (e.g. blocking with no vendor named)
 *   no_match        checked successfully, nothing found
 *   not_applicable  can't exist for this target (e.g. no CNAME on an apex)
 *   not_checked     skipped (--http-only, or an opt-in lookup not enabled)
 *   failed          we tried, but the lookup/connection failed — UNKNOWN,
 *                   not evidence of absence
 *
 * Before v2.10.0 a failed TLS check and a TLS check that found nothing
 * looked identical in every output.
 *
 * This module only explains; it never changes the score (scorer.js), and
 * mail/SPF origin hints are not an input to it.
 * ----------------------------------------------------------------------------
 */
import { formatAsn } from './intel/asn.js';

export const STATE_LABELS = {
  matched: 'matched',
  partial: 'partial',
  no_match: 'no match',
  not_applicable: 'not applicable',
  not_checked: 'not checked',
  failed: 'failed (unknown)'
};

/**
 * @param {object} p
 * @param {boolean} p.networkChecked   false with --http-only
 * @param {object} p.dns               analyzeDns result (+ asn fields)
 * @param {boolean} p.dnsFailed        the DNS task itself rejected
 * @param {object} p.tlsCert
 * @param {boolean} p.tlsFailed        the TLS task itself rejected
 * @param {object} p.http              scanTarget result
 * @param {object} p.signals           the scorer's input signals
 * @param {object} p.breakdown         scorer's confidenceBreakdown
 * @param {boolean} p.asnEnabled
 * @returns {Array<{ category, label, state, detail, contribution }>}
 */
export function buildEvidence({ networkChecked, dns, dnsFailed, tlsCert, tlsFailed, tlsSkippedReason = null, http, signals, breakdown, asnEnabled }) {
  const pct = (v) => (v === null || v === undefined ? null : Math.round(v * 1000) / 10);
  const dnsBroken = dnsFailed || (Boolean(dns?.error) && (dns?.resolvedIps?.length ?? 0) === 0);
  const items = [];

  // CNAME
  let cname;
  if (!networkChecked) cname = { state: 'not_checked', detail: 'DNS layer skipped (--http-only)' };
  // A matched CNAME stays matched even if resolving its addresses failed
  // (v2.16.2: it used to show "failed" while still adding 40 points).
  else if (signals.cnameMatch) cname = { state: 'matched', detail: `points to ${dns.cnameProviderMatches.join(', ')}` };
  else if (dnsBroken) cname = { state: 'failed', detail: dns?.error ?? 'DNS lookup failed' };
  else if (dns?.cnameError) cname = { state: 'failed', detail: dns.cnameError };
  else if (signals.cnameApplicable === false) {
    cname = { state: 'not_applicable', detail: dns?.ipLiteral ? 'target is an IP address (no DNS name to check)' : 'host has no CNAME (apex or plain A record)' };
  }
  else cname = { state: 'no_match', detail: dns?.cnameChain?.length ? `CNAME ${dns.cnameChain.at(-1)} is not a known CDN/WAF` : 'no CNAME' };
  items.push({ category: 'cname', label: 'CNAME', ...cname, contribution: pct(breakdown?.cname) });

  // TLS certificate
  let tls;
  if (!networkChecked) tls = { state: 'not_checked', detail: 'TLS layer skipped (--http-only)' };
  else if (tlsSkippedReason) tls = { state: 'not_checked', detail: `${tlsSkippedReason} (counted as missing evidence, to stay conservative)` };
  else if (tlsFailed || (tlsCert?.error && !tlsCert?.issuer)) tls = { state: 'failed', detail: tlsCert?.error ?? 'TLS connection failed' };
  else if (signals.tlsCertMatch) tls = { state: 'matched', detail: `issued by ${tlsCert.providerMatches.join(', ')}` };
  else if (tlsCert?.originCertificate) tls = { state: 'no_match', detail: `${tlsCert.originCertificate} Origin CA certificate: an origin server's own certificate, never shown by the CDN edge — not counted as edge evidence` };
  else if (tlsCert?.untrusted) tls = { state: 'no_match', detail: `issuer names ${tlsCert.weakProviderMatches.join(', ')}, but the certificate does not validate (self-signed or private CA) — anyone can write that name, so it is not counted` };
  else if (tlsCert?.weakProviderMatches?.length) tls = { state: 'no_match', detail: `issuer (${tlsCert.weakProviderMatches.join(', ')}) also issues to non-CDN sites, so it proves no CDN edge — not counted` };
  else tls = { state: 'no_match', detail: tlsCert?.issuer ? 'issuer is not a CDN/WAF provider' : 'no certificate' };
  items.push({ category: 'tlsCert', label: 'TLS certificate', ...tls, contribution: pct(breakdown?.tlsCert) });

  // IP range / ASN
  let ip;
  const ipProv = dns?.ipProviderMatches ?? [];
  const asnProv = dns?.asnProviderMatches ?? [];
  if (!networkChecked) ip = { state: 'not_checked', detail: 'DNS layer skipped (--http-only)' };
  else if (dnsBroken) ip = { state: 'failed', detail: 'no IPs resolved' };
  else if (signals.ipRangeMatch) {
    const parts = [...ipProv.map((p) => `IP range: ${p}`), ...asnProv.map((p) => `ASN: ${p}`)];
    ip = { state: 'matched', detail: parts.join(', ') };
  } else if ((dns?.ipRangesUnavailable ?? []).length > 0) {
    // v2.18.0 (D-04): a list that never arrived is unknown, not "no match".
    ip = { state: 'failed', detail: `partly checked: the ${dns.ipRangesUnavailable.join(' and ')} IP list(s) could not be downloaded; not in the other known ranges` };
  } else {
    const owners = [...new Set((dns?.asn ?? []).map(formatAsn))];
    ip = {
      state: 'no_match',
      detail: owners.length ? `owned by ${owners.join(', ')}` : asnEnabled ? 'not in a known CDN/WAF range' : 'not in a known CDN/WAF range (network owner not checked — --asn/--asn-db)'
    };
  }
  items.push({ category: 'ipRange', label: 'IP range / network', ...ip, contribution: pct(breakdown?.ipRange) });

  // HTTP
  const s = signals.httpMatchStrength;
  const httpItem = http?.crossSiteRedirect
    ? { state: 'not_applicable', detail: `target redirects to another site (${http.finalUrl}); its HTTP results describe that site and are not counted` }
    : {
    signature: { state: 'matched', detail: `signature: ${(http?.wafs ?? []).join(', ')}` },
    blocking: { state: 'partial', detail: 'probes were blocked, but no vendor signature matched' },
    diffOnly: { state: 'partial', detail: 'inconclusive: response changes or a single blocked probe' },
        // O-07: in passive mode blocking was not tested.
        none: { state: 'no_match', detail: http?.probesSent === false ? 'no signature on the normal page (blocking not tested)' : 'no signature, no blocking' }
      }[s] ?? { state: 'no_match', detail: '' };
  items.push({ category: 'http', label: 'HTTP', ...httpItem, contribution: pct(breakdown?.http) });

  // Observed blocking (v2.13.0): scored separately, see scorer.behaviourScore.
  const blocked = http?.blockedProbes ?? [];
  const activeSig = http?.activeConfirmed ?? [];
  let beh;
  // v2.17.0: say so when no probe was compared at all, instead of "no probe
  // was blocked" (results saved by older versions lack these fields).
  if (http?.probesSent === false) {
    beh = http.crossSiteRedirect
      ? { state: 'not_applicable', detail: http.probesSkippedReason }
      : { state: 'not_checked', detail: http.probesSkippedReason ?? 'no attack probes were sent' };
  } else if (http?.comparedProbes === 0 && !blocked.length && !activeSig.length) {
    // v2.18.0 (D-07): say WHY nothing was compared.
    const why = http.probeFailureEarlyStop
      ? 'attack probes were sent, but their connections failed (reset or timed out) while normal requests worked — see the Inconclusive reason'
      : (http.rateLimitedProbes?.length ?? 0) > 0
        ? 'attack probes were answered 429 Too Many Requests (rate limiting), so nothing could be compared'
        : 'every attack probe was skipped (no usable comparison request; see the Skipped reasons)';
    beh = { state: 'not_checked', detail: why };
  } else if (activeSig.length) beh = { state: 'matched', detail: `block page of ${activeSig.join(', ')} seen on a probe response` };
  else if (http?.clientBlocked && blocked.length) beh = { state: 'partial', detail: `${blocked.length} probe(s) blocked, but a clean request was blocked afterwards too (ban or request limit) — not counted` };
  else if (blocked.length >= 2) beh = { state: 'matched', detail: `${blocked.length} different attack probes blocked (${[...new Set(blocked.map((b) => b.status))].join('/')}) while normal requests passed` };
  else if (blocked.length === 1) beh = { state: 'partial', detail: 'only one probe blocked — not counted' };
  else beh = { state: 'no_match', detail: 'no probe was blocked' };
  items.push({ category: 'behaviour', label: 'Blocking observed', ...beh, contribution: pct(breakdown?.behaviour) });

  return items;
}

/**
 * @returns {{ summary: string, evidence: Array, limitations: string[] }}
 */
export function explainConfidence({ confidence, evidence, networkChecked, asnEnabled, mailIntel, passive = false }) {
  const matched = evidence.filter((e) => e.state === 'matched').map((e) => e.label);
  const partial = evidence.filter((e) => e.state === 'partial').map((e) => e.label);
  const unknown = evidence.filter((e) => e.state === 'failed').map((e) => e.label);
  const skipped = evidence.filter((e) => e.state === 'not_checked').map((e) => e.label);

  let summary;
  const onlyBehaviour = matched.length === 1 && matched[0] === 'Blocking observed';
  if (onlyBehaviour) {
    summary = networkChecked
      ? `${confidence}% — attack probes were blocked, so something filters traffic; no CDN/WAF edge was seen (likely an on-server or hosting-provider WAF).`
      : `${confidence}% — attack probes were blocked, so something filters traffic (DNS/TLS were not checked, so whether it runs on a CDN edge is unknown).`;
  }
  else if (matched.length) summary = `${confidence}% — evidence from ${matched.join(', ')}${partial.length ? ` (plus weaker ${partial.join(', ')} evidence)` : ''}.`;
  else if (partial.length) summary = `${confidence}% — only weak ${partial.join(', ')} evidence; no layer named a CDN/WAF.`;
  else summary = `${confidence}% — no layer pointed to a CDN/WAF.`;
  if (unknown.length) summary += ` ${unknown.join(', ')} could not be checked (failed), so the real value may be higher.`;

  const limitations = [];
  // v2.16.0: this used to say "confidence can be at most 10%", which has been
  // wrong since observed blocking was scored on its own (v2.13.0, up to 90%).
  if (!networkChecked) {
    limitations.push(
      `HTTP-only mode: ${skipped.filter((l) => l !== 'HTTP' && l !== 'Blocking observed').join(', ')} were not checked. Confidence reflects HTTP evidence only (signatures and observed blocking); it does not show whether a CDN/edge provider is in front of the site, and no cross-layer checks were made.`
    );
  }
  // v2.17.1: the old text said '"No WAF found" here only means…' even on
  // reports that had found one.
  if (passive) {
    const found = matched.filter((l) => l !== 'Blocking observed');
    limitations.push(
      found.length
        ? `Passive mode: no attack probes were sent. The provider was identified from ${found.join(', ')}; whether it actually blocks attacks was not tested.`
        : 'Passive mode: no attack probes were sent, so whether the site blocks attacks was not tested. "No signature" only means no vendor signature or CDN/WAF footprint was seen.'
    );
  }
  if (networkChecked && !asnEnabled) limitations.push('Network ownership (ASN) was not checked; enable --asn or --asn-db.');
  // O-08: only when mail was actually checked (the caller passes false with --http-only).
  if (mailIntel) limitations.push('Mail/SPF origin hints never change this score.');
  return { summary, evidence, limitations };
}
