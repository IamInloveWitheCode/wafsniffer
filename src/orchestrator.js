/**
 * orchestrator.js
 * ----------------------------------------------------------------------------
 * Ties every layer together for a single target:
 *   1. HTTP layer    -> detector.js (passive signatures + multi-vector active probing + diffing)
 *   2. DNS layer     -> intel/dns.js (CNAME chain + IP range matching)
 *   3. TLS cert layer -> intel/tlsCert.js (certificate issuer inspection)
 *   4. JARM/JA3S layer -> intel/jarmIntel.js (active TLS fingerprinting)
 *   5. Correlation    -> discrepancyEngine.js (cross-layer discrepancy rules)
 *   6. Scoring         -> scorer.js (weighted confidence % + risk category)
 *   +  Optional port scan (--nmap) -> intel/nmapScanner.js, run alongside 2-4
 *
 * Network-layer steps (DNS/TLS/JARM) run in parallel with each other, but
 * after the HTTP scan completes — HTTP scanning already does its own
 * sequential, delay-respecting probing, so this keeps total requests-per-
 * target predictable rather than firing everything simultaneously.
 * ----------------------------------------------------------------------------
 */
import { scanTarget, guardedLookup, resolvePinned } from './detector.js';
import { analyzeDns } from './intel/dns.js';
import { inspectCertificate } from './intel/tlsCert.js';
import { runTlsFingerprint } from './intel/jarmIntel.js';
import { runDiscrepancyRules, FINDING_GUIDANCE } from './discrepancyEngine.js';
import { scoreTarget } from './scorer.js';
import { logger } from './logger.js';
import { runNmapScan } from './intel/nmapScanner.js';
import net from 'node:net';
import { lookupAsns } from './intel/asn.js';
import { collectMailIntel } from './intel/mailIntel.js';
import { computeOriginHints } from './intel/originHints.js';
import { matchProvidersByIp } from './intel/providerRanges.js';
import { buildEvidence, explainConfidence } from './explain.js';

/**
 * Which port the TLS certificate / JARM layer should connect to.
 *   https://host:8443 -> 8443 (same service the HTTP layer talks to)
 *   https://host      -> 443
 *   http://host       -> 443: a plain-HTTP site on port 80 usually also serves
 *                        HTTPS on 443 for the same vhost (an assumption —
 *                        reported with the result).
 *   http://host:8080  -> null: a plain-HTTP service on a custom port is
 *                        typically a different service from whatever is on
 *                        443, so mixing their evidence would skew the
 *                        correlation. TLS/JARM are skipped ("not checked").
 * @param {URL} parsed
 * @returns {number|null}
 */
export function tlsPortFor(parsed) {
  if (parsed.protocol === 'https:') return parsed.port ? Number(parsed.port) : 443;
  return parsed.port ? null : 443;
}

/**
 * @param {string} url full URL (http(s)://host[:port]/...)
 * @param {object} options same shape as detector.scanTarget options, plus:
 * @param {boolean} [options.skipNetworkIntel=false] skip DNS/TLS/JARM layers (HTTP-only, faster)
 * @param {boolean} [options.includeDynamicIpRanges=true]
 * @param {(ip: string) => Promise<object|null>} [options.asnLookup] opt-in IP->ASN lookup (see intel/asn.js)
 * @param {boolean} [options.mailIntel=false] opt-in MX/SPF collection + origin hints (see intel/mailIntel.js)
 * @returns {Promise<object>} unified multi-layer result
 */
export async function runFullScan(url, options = {}) {
  const { skipNetworkIntel = false, includeDynamicIpRanges = true, jarmTimeoutMs = 8000 } = options;

  let hostname;
  let tlsPort;
  try {
    const parsed = new URL(url);
    // URL.hostname keeps IPv6 brackets ("[::1]"); DNS and TLS need them stripped.
    hostname = parsed.hostname.replace(/^\[(.*)\]$/, '$1');
    tlsPort = tlsPortFor(parsed);
  } catch {
    return { target: url, ok: false, reason: `Invalid URL: "${url}"` };
  }

  const httpResult = await scanTarget(url, options);
  if (!httpResult.ok) {
    return { target: url, ok: false, reason: httpResult.reason };
  }

  // Analyse the host the HTTP layer actually talked to (v2.15.0). example.com
  // often 301s to www.example.com, which is the one behind the CDN; checking
  // DNS/TLS on the apex while the HTTP evidence came from www produced false
  // "origin leak" flags. A redirect to ANOTHER site is not followed here:
  // the network layers stay on the target, and HTTP-vs-network comparisons
  // are skipped because the two layers describe different sites.
  const httpComparable = !httpResult.crossSiteRedirect;
  let analysedUrl = url;
  if (httpComparable && httpResult.finalUrl && httpResult.finalUrl !== url) {
    try {
      const finalParsed = new URL(httpResult.finalUrl);
      hostname = finalParsed.hostname.replace(/^\[(.*)\]$/, '$1');
      tlsPort = tlsPortFor(finalParsed);
      analysedUrl = httpResult.finalUrl;
    } catch {
      /* keep the original host */
    }
  }

  let dns = { cnameChain: [], resolvedIps: [], cnameProviderMatches: [], ipProviderMatches: [], asn: [], asnProviderMatches: [] };
  let tlsCert = { issuer: null, subject: null, subjectAltNames: [], cipher: null, protocol: null, providerMatches: [] };
  // 'not_checked' (v2.18.0, external review O-03) until the network layer
  // runs: with --http-only, JARM was never tried, which 'none' ("tried, no
  // answer") used to claim.
  let jarmIntel = { method: skipNetworkIntel ? 'not_checked' : 'none', jarm: null, ja3s: null, referenceMatch: null, timedOut: false };
  let dnsFailed = false;
  let tlsFailed = false;
  let mailIntel = null;
  // Port scan (opt-in via --nmap) runs alongside the network intel layer,
  // and independently of --http-only, which only skips DNS/TLS/JARM.
  // Every non-HTTP connection to a public target goes through the redirect
  // guard too (v2.16.1): the TLS check and JARM/JA3S get its resolver, and
  // nmap gets a pre-checked address pinned, since it resolves on its own.
  const lookup = httpResult.guarded ? guardedLookup : undefined;
  const nmapPromise = options.nmap
    ? (async () => {
        const targetHost = new URL(url).hostname.replace(/^\[(.*)\]$/, '$1');
        const pinnedAddress = httpResult.guarded && !net.isIP(targetHost) ? await resolvePinned(targetHost) : undefined;
        return runNmapScan(url, { ports: options.nmapPorts, nmapArgs: options.nmapArgs ?? [], pinnedAddress });
      })().catch((nmapErr) => {
        logger.warn(`Port scan failed for ${hostname}: ${nmapErr.message}`);
        return null;
      })
    : Promise.resolve(null);

  if (options.mailIntel && skipNetworkIntel) {
    mailIntel = { status: 'not_checked', reason: 'skipped by --http-only' };
  }

  if (!skipNetworkIntel) {
    logger.verbose(`Running network intelligence layer (DNS/TLS cert${options.passive ? '' : '/JARM'}${options.mailIntel ? '/mail' : ''}) for ${hostname} ...`);
    const mailPromise = options.mailIntel
      ? collectMailIntel(hostname).catch((err) => ({ status: 'failed', reason: err.message }))
      : Promise.resolve(null);
    const [dnsResult, tlsResult, jarmResult, mailResult] = await Promise.allSettled([
      analyzeDns(hostname, { includeDynamicIpRanges }).then(async (d) => {
        // ASN needs the resolved IPs, so it runs right after DNS (still in
        // parallel with the TLS/JARM tasks below).
        const asn = options.asnLookup ? await lookupAsns(d.resolvedIps, options.asnLookup) : { entries: [], edgeProviders: [] };
        return { ...d, asn: asn.entries, asnProviderMatches: asn.edgeProviders };
      }),
      tlsPort === null ? Promise.resolve(tlsCert) : inspectCertificate(hostname, tlsPort, 6000, { lookup }),
      // --passive (v2.17.0) skips JARM/JA3S: they open about ten unusual TLS
      // handshakes, which is more than "one normal visit". method 'skipped'
      // keeps the "TLS fingerprint got no answer" rule from firing.
      // A plain-HTTP target has no TLS to fingerprint (v2.17.1: reports said
      // "no response", as if JARM had been tried and failed).
      tlsPort === null
        ? Promise.resolve({ ...jarmIntel, method: 'no_tls' })
        : options.passive
          ? Promise.resolve({ ...jarmIntel, method: 'skipped' })
          : runTlsFingerprint(hostname, tlsPort, { timeoutMs: jarmTimeoutMs, lookup }),
      mailPromise
    ]);
    if (mailResult.status === 'fulfilled') mailIntel = mailResult.value;

    if (dnsResult.status === 'fulfilled') dns = dnsResult.value;
    else {
      dnsFailed = true;
      logger.verbose(`DNS analysis failed: ${dnsResult.reason?.message}`);
    }

    if (tlsResult.status === 'fulfilled') tlsCert = tlsResult.value;
    else {
      tlsFailed = true;
      logger.verbose(`TLS cert inspection failed: ${tlsResult.reason?.message}`);
    }

    if (jarmResult.status === 'fulfilled') jarmIntel = jarmResult.value;
    else logger.verbose(`JARM/JA3S fingerprinting failed: ${jarmResult.reason?.message}`);
  }

  const nmapScan = await nmapPromise;

  // Origin hints: correlate mail infrastructure with the site's edge evidence.
  // They feed ONE discrepancy flag (risk), never the confidence signals below.
  let originHints = null;
  if (mailIntel?.status === 'checked') {
    const edgeProviders = [
      ...new Set([...dns.cnameProviderMatches, ...dns.ipProviderMatches, ...(dns.asnProviderMatches ?? []), ...tlsCert.providerMatches])
    ];
    originHints = await computeOriginHints({
      siteDomain: mailIntel.domain,
      behindEdge: edgeProviders.length > 0,
      edgeProviders,
      mx: mailIntel.mx,
      spf: mailIntel.spf,
      enrich: async (ip) => {
        const rangeProviders = await matchProvidersByIp(ip, { includeDynamic: includeDynamicIpRanges });
        // ASN lookup is IPv4-only: IPv6 candidates are honestly "not checked".
        if (!options.asnLookup || net.isIPv6(ip)) return { rangeProviders, asn: null, asnChecked: false };
        const { entries } = await lookupAsns([ip], options.asnLookup);
        return { rangeProviders, asn: entries[0] ?? null, asnChecked: true };
      }
    }).catch((err) => {
      logger.verbose(`Origin-hint correlation failed: ${err.message}`);
      return null;
    });
  }

  const { discrepancies, confidence, confidenceBreakdown, confidenceExplanation, risk, riskReasons } = correlateLayers({
    httpResult,
    dns,
    tlsCert,
    jarmIntel,
    originHints,
    hostname,
    networkChecked: !skipNetworkIntel,
    httpComparable,
    dnsFailed,
    tlsFailed,
    tlsSkippedReason: tlsPort === null ? `plain-HTTP target on port ${new URL(analysedUrl).port}; no TLS port to check` : null,
    asnEnabled: Boolean(options.asnLookup),
    // O-08: the limitation needs mail to have been checked, not just asked for.
    mailIntel: Boolean(options.mailIntel) && !skipNetworkIntel
  });

  return {
    target: url,
    ok: true,
    analysedHost: hostname,
    http: httpResult,
    dns,
    tlsCert,
    jarmIntel,
    tlsPort: skipNetworkIntel ? null : tlsPort,
    nmapScan,
    networkChecked: !skipNetworkIntel,
    discrepancies,
    confidence,
    confidenceBreakdown,
    confidenceExplanation,
    // v2.18.0 (external review O-01): with --http-only the cross-layer risk
    // rules never ran, so "Low" would be a claim nothing supports.
    risk: skipNetworkIntel ? 'Not assessed' : risk,
    riskReasons: skipNetworkIntel ? ['Risk is not assessed with --http-only: the DNS/TLS checks it is based on were skipped.'] : riskReasons,
    ...(mailIntel ? { mailIntel } : {}),
    ...(originHints ? { originHints } : {})
  };
}

/**
 * Cross-layer correlation, scoring and explanation for one target's layer
 * results. Exported (v2.16.2) so the bundled sample report is produced by
 * exactly the code a real scan uses (scripts/make-sample-report.js).
 */
export function correlateLayers({
  httpResult,
  dns,
  tlsCert,
  jarmIntel,
  originHints = null,
  hostname,
  networkChecked = true,
  httpComparable = true,
  dnsFailed = false,
  tlsFailed = false,
  tlsSkippedReason = null,
  asnEnabled = false,
  mailIntel = false
}) {
  const discrepancies = runDiscrepancyRules({
    http: { detected: httpResult.detected, wafs: httpResult.wafs, verdict: httpResult.verdict, edge: httpResult.edge ?? [], probesSent: httpResult.probesSent },
    dns,
    tlsCert,
    jarmIntel,
    transportChecked: networkChecked,
    httpComparable,
    originHints
  });
  if (!httpComparable) {
    discrepancies.unshift({
      code: 'CROSS_SITE_REDIRECT',
      severity: 'info',
      ...FINDING_GUIDANCE.CROSS_SITE_REDIRECT,
      message: `The target redirects to another site (${httpResult.finalUrl}). HTTP results describe that site while DNS/TLS describe ${hostname}, so the two were not compared.`
    });
  }

  const signals = {
    cnameMatch: dns.cnameProviderMatches.length > 0,
    // No CNAME at all on a host that resolved fine (apex / plain A record):
    // the CNAME category can't apply, so the scorer rescales without it.
    // (A failed CNAME lookup is NOT "no CNAME": it stays applicable, and unmatched.)
    cnameApplicable: !(dns.resolvedIps.length > 0 && dns.cnameChain.length === 0 && !dns.cnameError),
    tlsCertMatch: tlsCert.providerMatches.length > 0,
    // An ASN owned by a dedicated CDN/WAF network is the same kind of
    // evidence as a published IP range, so it shares that category.
    ipRangeMatch: dns.ipProviderMatches.length > 0 || (dns.asnProviderMatches?.length ?? 0) > 0,
    // HTTP evidence about ANOTHER site (cross-site redirect) is not evidence about this target.
    httpMatchStrength: httpComparable
      ? ({ detected: 'signature', edge: 'signature', generic: 'blocking', inconclusive: 'diffOnly' }[httpResult.verdict] ?? 'none')
      : 'none',
    // Not counted when a clean request was blocked afterwards too (v2.16.2),
    // nor when the detector found the blocks inconsistent (v2.18.2, R-03).
    blockedProbeCount: httpComparable && !httpResult.clientBlocked && !httpResult.flakyBlocks ? (httpResult.blockedProbes?.length ?? 0) : 0,
    activeSignature: httpComparable && (httpResult.activeConfirmed?.length ?? 0) > 0
  };
  const { confidence, confidenceBreakdown, risk, riskReasons } = scoreTarget({ signals, discrepancyFlags: discrepancies });

  const evidence = buildEvidence({
    networkChecked,
    dns,
    dnsFailed,
    tlsCert,
    tlsFailed,
    tlsSkippedReason,
    http: httpResult,
    signals,
    breakdown: confidenceBreakdown,
    asnEnabled
  });
  const confidenceExplanation = explainConfidence({
    confidence,
    evidence,
    networkChecked,
    asnEnabled,
    mailIntel,
    passive: httpResult.passive === true
  });
  return { discrepancies, confidence, confidenceBreakdown, confidenceExplanation, risk, riskReasons };
}
