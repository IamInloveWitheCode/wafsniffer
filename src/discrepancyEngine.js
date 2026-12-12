/**
 * discrepancyEngine.js
 * ----------------------------------------------------------------------------
 * Correlates findings across layers instead of treating them as independent
 * scanners — and, since v2.6.0, checks whether the layers agree on WHICH
 * vendor is present (via vendors.js), not merely that each found something.
 *
 * Origin-leak logic: a missing edge signal only means something for WAF
 * vendors whose edge footprint this tool can actually see (vendorKey() is
 * non-null: CNAME suffix / IP range / certificate issuer data exists). For
 * on-premise appliances and plugins (ModSecurity, F5 BIG-IP, FortiWeb,
 * Wordfence, ...) there is no edge to find, so no edge signal is expected
 * and is NOT flagged as a bypass.
 *
 * IMPORTANT — what "JARM signal" means here: this engine does NOT assert
 * vendor identity from JARM hashes (see jarmReferenceDatabase.js for why:
 * CDN JARM values aren't reliably published/stable). JARM contributes here
 * as (a) a known-malicious/C2 match, or (b) a "some CDN-like TLS behavior
 * observed" signal only when corroborated by DNS/TLS-cert evidence — never
 * as the sole basis for a vendor claim.
 *
 * Only STRONG TLS issuer matches count as edge evidence; generic public CAs
 * (tlsCert.weakProviderMatches, e.g. Google Trust Services) are ignored here.
 * ----------------------------------------------------------------------------
 */
import net from 'node:net';
import { vendorKey, edgeVerifiableByAddress, vendorKeys, canRunWithoutEdge } from './vendors.js';
import { formatAsn } from './intel/asn.js';
import { describeSources } from './intel/originHints.js';

/**
 * @typedef {object} LayerFindings
 * @property {{detected: boolean, wafs: string[]}} http - application-layer WAF detection result
 * @property {{cnameProviderMatches: string[], ipProviderMatches: string[]}} dns
 * @property {{providerMatches: string[], issuer: string|null}} tlsCert
 * @property {{referenceMatch: object|null, jarm: string|null, method: string}} jarmIntel
 * @property {object} [originHints] computeOriginHints() result (only with --mail-intel)
 * @property {boolean} [httpComparable=true] false when the HTTP layer followed a redirect to another site (v2.15.0)
 * @property {boolean} [transportChecked=true] false when DNS/TLS/JARM were skipped (--http-only):
 *   absence-of-evidence rules (origin leak, no edge footprint) are then not applied,
 *   because nothing was actually checked.
 */

/**
 * @param {LayerFindings} findings
 * @returns {Array<{code: string, severity: string, message: string}>}
 */
export function runDiscrepancyRules(findings) {
  const flags = [];
  const { http, dns, tlsCert, jarmIntel, transportChecked = true, httpComparable = true, originHints } = findings;

  const edgeProviders = new Set([
    ...(dns.cnameProviderMatches ?? []),
    ...(dns.ipProviderMatches ?? []),
    ...(dns.asnProviderMatches ?? []),
    ...(tlsCert.providerMatches ?? [])
  ]);
  // Who actually owns the resolved IPs (only when an ASN lookup ran).
  const nonEdgeNetworks = [...new Set((dns.asn ?? []).filter((e) => e.kind !== 'edge').map(formatAsn))];
  const networkNote = nonEdgeNetworks.length
    ? ` The resolved IPs belong to ${nonEdgeNetworks.join(', ')} — not a dedicated CDN/WAF edge network.`
    : '';
  const edgeList = [...edgeProviders].join(', ');
  const edgeKeys = vendorKeys([...edgeProviders]);
  const hasEdgeSignal = edgeProviders.size > 0;
  // v2.18.1 (external review D-10 / O-01): an "edge" verdict (only a CDN /
  // hosting fingerprint, no blocking) is not a WAF detection: it gets its own
  // findings below, never "consistent WAF deployment" or "no edge footprint".
  const edgeVerdict = http.verdict === 'edge';
  // v2.18.2 (review R-04 / R-07): CDN/hosting platforms seen next to a
  // generic or inconclusive result (a WAF behind Fastly) are platforms too —
  // never the WAF the engine reasons about.
  const edgeNamesSeen = new Set(http.edge ?? []);
  const edgeWafs = edgeVerdict ? http.wafs ?? [] : http.verdict === 'detected' ? [] : [...edgeNamesSeen];
  const httpWafs = http.detected && !edgeVerdict ? (http.wafs ?? []).filter((w) => !edgeNamesSeen.has(w)) : [];
  const httpDetected = httpWafs.length > 0;

  // Split HTTP-detected WAFs by whether we can see their edge footprint.
  const edgeVendorWafs = httpWafs.filter((w) => vendorKey(w) !== null);
  // Regional WAFs (AWS WAF on an ALB, Azure App Gateway, Cloud Armor) can
  // legitimately have no visible edge, so without edge evidence they are
  // treated like footprintless WAFs (v2.16.2).
  const footprintlessWafs = httpWafs.filter((w) => vendorKey(w) === null || (!hasEdgeSignal && canRunWithoutEdge(w)));
  // v2.18.0 (external review D-04): a provider whose IP list could not be
  // downloaded this run can't be called "absent" from DNS/IP.
  const unavailableKeys = vendorKeys(dns.ipRangesUnavailable ?? []);
  const dataGapWafs = edgeVendorWafs.filter((w) => !canRunWithoutEdge(w) && unavailableKeys.has(vendorKey(w)));
  // v2.18.1 (D-09): with no CNAME at all (apex / A records), a vendor this
  // tool can only recognise by CNAME can't be checked — a data gap, not an
  // exposure.
  const noCname = (dns.cnameChain ?? []).length === 0;
  const unverifiableWafs = edgeVendorWafs.filter(
    (w) => !canRunWithoutEdge(w) && !unavailableKeys.has(vendorKey(w)) && noCname && !edgeVerifiableByAddress(w)
  );
  const alwaysEdgeWafs = edgeVendorWafs.filter(
    (w) => !canRunWithoutEdge(w) && !unavailableKeys.has(vendorKey(w)) && !unverifiableWafs.includes(w)
  );
  // v2.18.0 (D-05): when DNS itself failed, nothing was checked, so no
  // absence-of-evidence finding may be drawn from it.
  const absenceCheckable = transportChecked && !dns.error;
  const corroboratedWafs = edgeVendorWafs.filter((w) => edgeKeys.has(vendorKey(w)));

  // --- Rule 0 (v2.18.1): CDN/edge-only HTTP result ---
  const blockingNote =
    http.verdict === 'generic'
      ? 'An unnamed WAF behind it blocked attack probes (Generic WAF).'
      : http.verdict === 'inconclusive'
        ? 'Something reacted to some attack probes, but not consistently enough to call it a WAF (see the reasons).'
        : http.probesSent === false
          ? 'Whether attacks are blocked was not tested.'
          : 'No active WAF was identified (no blocking or block page seen).';
  if (httpComparable && edgeWafs.length > 0 && transportChecked) {
    const agree = edgeWafs.filter((w) => edgeKeys.has(vendorKey(w)));
    const gap = vendorKeys(dns.ipRangesUnavailable ?? []);
    if (agree.length === 0 && !hasEdgeSignal && edgeWafs.some((w) => gap.has(vendorKey(w)))) {
      flags.push({
        code: 'RANGE_DATA_UNAVAILABLE',
        severity: 'info',
        message: `HTTP headers name ${edgeWafs.join(', ')}, but the published IP list for ${(dns.ipRangesUnavailable ?? []).join(', ')} could not be downloaded this run, so the addresses could not be checked against it.`
      });
    } else if (agree.length > 0) {
      flags.push({
        code: 'CDN_CONFIRMED',
        severity: 'info',
        message: `HTTP headers and the transport layer agree: ${agree.join(', ')} (${edgeList}) serves this site. ${blockingNote}`
      });
    } else if (!hasEdgeSignal) {
      flags.push({
        code: 'EDGE_NOT_CORROBORATED',
        severity: 'info',
        message: `HTTP headers name ${edgeWafs.join(', ')} (a CDN / hosting platform), but DNS, IP and certificate show no footprint of it — e.g. an apex domain with A records, or addresses not in this tool's data. Not evidence of a bypass on its own.`
      });
    } else {
      flags.push({
        code: 'VENDOR_MISMATCH',
        severity: 'medium',
        message: `HTTP headers name ${edgeWafs.join(', ')}, but transport-layer evidence points to a different provider (${edgeList}). Possible layered setup (one service in front of another), or a forwarded header — worth a manual check.`
      });
    }
  }

  // --- Rule 1: Hidden Edge / CDN Mismatch ---
  if (httpComparable && hasEdgeSignal && !httpDetected && edgeWafs.length === 0) {
    flags.push({
      code: 'HIDDEN_CDN',
      severity: 'info',
      message: `Transport layer indicates ${edgeList} infrastructure, but no WAF signature matched at the HTTP layer. Likely a CDN/proxy without an active WAF ruleset, or a WAF not in the current signature set.`
    });
  }

  if (httpComparable && httpDetected && transportChecked && !absenceCheckable && corroboratedWafs.length === 0) {
    flags.push({
      code: 'TRANSPORT_UNCHECKED',
      severity: 'info',
      message: `HTTP layer identified ${httpWafs.join(', ')}, but the DNS lookup failed (${dns.error}), so whether traffic passes through a CDN/edge could not be checked.`
    });
  }

  if (httpComparable && httpDetected && absenceCheckable && dataGapWafs.length > 0 && !hasEdgeSignal) {
    flags.push({
      code: 'RANGE_DATA_UNAVAILABLE',
      severity: 'info',
      message: `HTTP layer identified ${dataGapWafs.join(', ')}, but the published IP list for ${(dns.ipRangesUnavailable ?? []).join(', ')} could not be downloaded this run, so its edge could not be checked. Not counted either way.`
    });
  }

  if (httpComparable && httpDetected && absenceCheckable && unverifiableWafs.length > 0 && !hasEdgeSignal) {
    flags.push({
      code: 'EDGE_NOT_VERIFIABLE',
      severity: 'info',
      message: `HTTP layer identified ${unverifiableWafs.join(', ')}. This tool knows that provider's edge only by CNAME name, and this host has no CNAME (A records), so whether traffic passes through its edge can't be checked here. Not counted either way.`
    });
  }

  if (httpComparable && httpDetected && absenceCheckable) {
    if (corroboratedWafs.length > 0) {
      // --- Rule 5: Consistent / well-protected (the "good news" case) ---
      flags.push({
        code: 'CONSISTENT_WAF_DEPLOYMENT',
        severity: 'ok',
        message: `HTTP-layer WAF detection (${corroboratedWafs.join(', ')}) is corroborated by transport-layer evidence for the same vendor (${edgeList}) — consistent, expected WAF deployment.`
      });
    } else if (alwaysEdgeWafs.length > 0 && !hasEdgeSignal) {
      // --- Rule 2: Possible origin exposure (v2.16.0; was CRITICAL_ORIGIN_LEAK) ---
      // Absence of an edge signal is NOT proof that the origin is reachable:
      // the provider datasets are incomplete (Akamai/Imperva publish no IP
      // ranges, custom certificates hide the CDN, apex domains have no
      // CNAME) and wafsniffer never connects to the origin to check. So this
      // is never Critical. It is High only when ASN data positively shows the
      // site's IPs belong to ordinary hosting/ISP networks; otherwise Medium.
      const asnEntries = dns.asn ?? [];
      // High needs EVERY IPv4 address covered (v2.16.1): if one lookup
      // failed, the others alone must not decide. (ASN data is IPv4-only.)
      const v4 = (dns.resolvedIps ?? []).filter((ip) => net.isIPv4(ip));
      const kindOf = new Map(asnEntries.map((e) => [e.ip, e.kind]));
      // High also needs a vendor whose edge addresses this tool knows (D-09).
      const ownedByOther =
        v4.length > 0 && v4.every((ip) => kindOf.get(ip) === 'other') && alwaysEdgeWafs.every((w) => edgeVerifiableByAddress(w));
      flags.push({
        code: 'POTENTIAL_ORIGIN_EXPOSURE',
        severity: ownedByOther ? 'high' : 'medium',
        message:
          `HTTP layer identified ${alwaysEdgeWafs.join(', ')}, but no matching CDN/edge signal was found in DNS (CNAME/IP${asnEntries.length ? '/ASN' : ''}) or the TLS certificate.` +
          (ownedByOther
            ? `${networkNote} If the site's traffic really reaches that network directly, the WAF may be bypassable.`
            : ` This can mean the site is reachable without passing through the WAF, but it can also be a gap in this tool's provider data.${networkNote}`) +
          ' Not verified: wafsniffer does not connect to the origin.'
      });
    } else if (edgeVendorWafs.length > 0 && hasEdgeSignal) {
      // --- Rule 6: Layers disagree on the vendor ---
      flags.push({
        code: 'VENDOR_MISMATCH',
        severity: 'medium',
        message: `HTTP layer identified ${edgeVendorWafs.join(', ')}, but transport-layer evidence points to a different provider (${edgeList}). Possible layered setup (one service in front of another), a shared/forwarded header, or a stale signature — worth a manual check.`
      });
    }

    // --- Rule 7: WAFs with no visible edge footprint (appliances, plugins, unmapped cloud WAFs) ---
    if (footprintlessWafs.length > 0 && corroboratedWafs.length === 0) {
      flags.push(
        hasEdgeSignal
          ? {
              code: 'LAYERED_PROTECTION',
              severity: 'info',
              message: `HTTP layer identified ${footprintlessWafs.join(', ')} (no known edge footprint), while the transport layer shows ${edgeList}. Most likely this WAF sits behind that CDN/edge.`
            }
          : {
              code: 'NO_EDGE_FOOTPRINT',
              severity: 'info',
              message: `HTTP layer identified ${footprintlessWafs.join(', ')}. No edge/CDN signal was found, which is expected for an on-premise appliance or plugin (or a cloud WAF whose footprint isn't in this tool's dataset) — not evidence of a bypass on its own.`
            }
      );
    }
  }

  // --- Rule 9 (v2.16.2): origin certificate served to us directly ---
  // A CDN's origin-only certificate (e.g. Cloudflare Origin CA) is never shown
  // by the CDN edge to visitors. Seeing it on the site's public address means
  // this connection reached the origin server itself.
  if (tlsCert.originCertificate) {
    flags.push({
      code: 'ORIGIN_CERTIFICATE_SERVED',
      severity: 'medium',
      message: `The server presented a ${tlsCert.originCertificate} Origin CA certificate. ${tlsCert.originCertificate}'s edge never shows this certificate to visitors, so this connection reached the origin server directly${httpDetected ? ` — while the HTTP layer identified ${httpWafs.join(', ')}` : ''}. If the site is meant to be behind ${tlsCert.originCertificate}, its origin may be reachable around the WAF.`
    });
  }

  // --- Rule 3: Anomalous TLS Stack ---
  if ((tlsCert.providerMatches?.length ?? 0) > 0 && jarmIntel.method === 'none') {
    flags.push({
      code: 'TLS_BEHAVIORAL_ANOMALY',
      severity: 'medium',
      message: `TLS certificate matches a known CDN provider (${tlsCert.providerMatches.join(', ')}), but active TLS handshake fingerprinting got no usable response. Possible anti-scanning behavior or an unusual edge configuration — worth a closer manual look.`
    });
  }

  // --- Rule 4: Known malicious/C2 JARM match ---
  if (jarmIntel.referenceMatch) {
    flags.push({
      code: 'KNOWN_MALICIOUS_TLS_PROFILE',
      severity: jarmIntel.referenceMatch.severity ?? 'high',
      message: `Active TLS fingerprint (JARM) matches a known reference profile: "${jarmIntel.referenceMatch.label}". ${jarmIntel.referenceMatch.note ?? ''}`.trim()
    });
  }

  // --- Rule 8: Mail/SPF origin hints (--mail-intel) ---
  // Never critical, never "confirmed": the strongest mail-only level
  // (moderate, since v2.14.0) raises risk to Medium ("verify manually");
  // low is informational.
  if (originHints && ['low', 'moderate', 'high'].includes(originHints.status)) {
    const top = originHints.candidates[0];
    const n = originHints.candidates.length;
    flags.push({
      code: 'POTENTIAL_ORIGIN_INFRASTRUCTURE',
      severity: originHints.status === 'low' ? 'info' : 'medium',
      message: `${originHints.status.toUpperCase()} origin hint: mail/SPF records point to ${n} host${n === 1 ? '' : 's'} outside the CDN and outside known email services — strongest: ${top.target} (${describeSources(top.sources)}${top.asn ? `, ${formatAsn(top.asn)}` : ''}). Possible origin infrastructure; NOT confirmed — verify manually before treating it as exposed.`
    });
  }

  // Every finding explains itself (v2.16.0): what else could cause it, and
  // what a person should check by hand before acting on it.
  return flags.map((f) => ({ ...f, ...(FINDING_GUIDANCE[f.code] ?? {}) }));
}

/**
 * Per-finding guidance: `basis` (what kind of evidence this is),
 * `alternatives` (other explanations) and `verify` (manual next steps).
 */
export const FINDING_GUIDANCE = {
  CONSISTENT_WAF_DEPLOYMENT: {
    basis: 'Two independent layers (HTTP and DNS/TLS/IP) name the same vendor.',
    alternatives: ['The WAF service may be on, but in a monitoring-only mode that does not block.'],
    verify: ['If blocking matters, check that at least one probe was actually blocked (run with -a -v — only on a site you are allowed to test).']
  },
  HIDDEN_CDN: {
    basis: 'DNS/TLS/IP point to a CDN; no WAF signature matched over HTTP.',
    alternatives: [
      'The CDN is used for caching only, with no WAF rules enabled.',
      'A WAF is active but not in the signature set, or only blocks real attacks.'
    ],
    verify: ['Check the CDN account (or ask its owner) whether WAF rules are enabled.', 'Re-run with -a -v and look for blocked probes (only on a site you are allowed to test).']
  },
  POTENTIAL_ORIGIN_EXPOSURE: {
    basis: 'Absence of evidence: the HTTP layer names a CDN-based WAF that the network layers could not see. Not verified.',
    alternatives: [
      "Gap in this tool's provider data (no published IP ranges, custom certificate, no CNAME on an apex domain).",
      'A forwarded or copied response header from another service, or a stale signature.',
      'An unusual layered setup (e.g. a different CDN in front, passing headers through).'
    ],
    verify: [
      'Run again with --asn or --asn-db to see who owns the IPs.',
      'Compare the DNS answer with the CDN dashboard: is the record proxied through the CDN?',
      'With permission, check whether the origin server answers requests that do not come through the CDN (firewall rules allowing only CDN addresses close this gap).'
    ]
  },
  VENDOR_MISMATCH: {
    basis: 'HTTP and network layers each name a vendor, but different ones.',
    alternatives: ['Two services stacked (one CDN in front of another).', 'A forwarded header from an upstream service.', 'A stale signature.'],
    verify: ['Look at the full response headers (-v) and the CNAME chain to see which service answers first.']
  },
  LAYERED_PROTECTION: {
    basis: 'A WAF with no edge footprint was named over HTTP while DNS/TLS show a CDN.',
    alternatives: ['The WAF runs on the origin behind the CDN (the usual case).', 'The CDN passes through a header set by the origin.'],
    verify: ['Usually nothing to do; confirm with the site owner which layer blocks attacks.']
  },
  TRANSPORT_UNCHECKED: {
    basis: 'A WAF was named over HTTP, but the DNS lookup failed, so the network layers could not be compared.',
    alternatives: ['A temporary DNS problem.', 'A resolver (VPN, hosts file) that the operating system uses but the DNS lookup here does not.'],
    verify: ['Re-run later, or with a different DNS resolver.']
  },
  RANGE_DATA_UNAVAILABLE: {
    basis: "A provider's published IP list could not be downloaded, so the site's addresses were not checked against it.",
    alternatives: ['No internet access to the list, a proxy or firewall in the way, or the provider endpoint was down.'],
    verify: ['Re-run with internet access (the lists come from ip-ranges.amazonaws.com and www.gstatic.com).']
  },
  CDN_CONFIRMED: {
    basis: 'A CDN / hosting fingerprint in the HTTP headers matches what DNS, IP or certificate show.',
    alternatives: ['A WAF may still be active on that CDN but did not block these probes (monitoring mode, or rules for other attack types).'],
    verify: ["If blocking matters, ask the site owner whether the CDN's WAF rules are on, or test with -a -v (only on a site you are allowed to test)."]
  },
  EDGE_NOT_CORROBORATED: {
    basis: 'HTTP headers name a CDN / hosting platform; DNS, IP and certificate show no footprint of it.',
    alternatives: ["An apex domain with plain A records.", "Edge addresses not in this tool's data.", 'A header forwarded from an upstream service.'],
    verify: ['Run with --asn to see who owns the addresses.']
  },
  EDGE_NOT_VERIFIABLE: {
    basis: 'A WAF/CDN was named over HTTP, but this tool can only recognise that provider by CNAME, and the host has none.',
    alternatives: ['A normal setup with A records pointing at the provider.', 'Traffic that does not pass through the provider (can\'t be told apart here).'],
    verify: ["Check the provider's dashboard or ask the site owner; run with --asn to see who owns the addresses."]
  },
  NO_EDGE_FOOTPRINT: {
    basis: 'A WAF with no edge footprint was named; no CDN was seen.',
    alternatives: ['An on-server WAF, appliance or plugin (normal).', "A cloud WAF whose footprint is not in this tool's data."],
    verify: ['Nothing required. If a cloud WAF is expected, run with --asn to check the network owner.']
  },
  CROSS_SITE_REDIRECT: {
    basis: 'The target redirects to another site, so the layers describe different sites.',
    alternatives: ['A domain that only forwards visitors to a main site.'],
    verify: ['Scan the destination directly if you are authorized to.']
  },
  TLS_BEHAVIORAL_ANOMALY: {
    basis: 'The certificate names a CDN, but the TLS fingerprinting handshakes got no answer.',
    alternatives: ['Anti-scanning or rate limiting at the edge.', 'A network path that drops unusual TLS handshakes.'],
    verify: ['Re-run later or from another network; check with a standard TLS client.']
  },
  KNOWN_MALICIOUS_TLS_PROFILE: {
    basis: 'The JARM fingerprint equals a documented fingerprint of a known malicious server type.',
    alternatives: ['A legitimate server with the same TLS library and settings (JARM collisions happen).'],
    verify: ['Treat as a lead, not proof: check the host with threat-intelligence sources and your security team.']
  },
  ORIGIN_CERTIFICATE_SERVED: {
    basis: 'Direct observation: the TLS certificate presented is one that a CDN only issues for origin servers.',
    alternatives: ['The DNS record is intentionally not proxied (e.g. "DNS only" in Cloudflare) for this host.', 'A test or staging host that is not meant to be behind the CDN.'],
    verify: ['Check in the CDN dashboard whether this host should be proxied.', 'Restrict the origin firewall to the CDN\'s published address ranges.']
  },
  POTENTIAL_ORIGIN_INFRASTRUCTURE: {
    basis: 'Mail (MX/SPF) records point to hosts outside the CDN and outside known mail services.',
    alternatives: ['A separate mail server unrelated to the website.', 'A mail service this tool does not recognise.'],
    verify: ['With permission, check whether the candidate host serves the website.']
  }
};
