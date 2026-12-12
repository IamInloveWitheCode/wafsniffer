import { SIGNATURE_META } from './signatures.js';
import { TOOL_NAME, VERSION } from './version.js';

/** Full structured JSON — every field, suitable for SIEM/telemetry ingestion. */
export function toJson(results, meta = {}) {
  return JSON.stringify(
    {
      scan_meta: {
        tool: TOOL_NAME,
        version: VERSION,
        generated_at: new Date().toISOString(),
        target_count: results.length,
        signature_meta: SIGNATURE_META,
        ...meta
      },
      results
    },
    null,
    2
  );
}

/**
 * Flattens a port-scan result (see intel/nmapScanner.js) into display
 * strings like "443/https" or "8080" (when no service name is known).
 * @returns {string[]}
 */
export function formatOpenPorts(nmapScan) {
  return (nmapScan?.hosts?.[0]?.ports ?? []).map((p) => (p.service ? `${p.portid}/${p.service}` : String(p.portid)));
}

/** Flat CSV — one row per target, suitable for spreadsheets. */
export function toCsv(results) {
  const header = [
    'target', 'ok', 'wafs', 'confidence', 'risk', 'discrepancy_codes',
    'dns_cname_providers', 'dns_ip_providers', 'tls_cert_providers',
    'tls_cert_issuer', 'jarm', 'jarm_method', 'jarm_known_match', 'reason',
    'portscan_engine', 'portscan_ip', 'open_ports', 'asn', 'asn_edge_providers',
    'evidence_states', 'mail_domain', 'mx_status', 'mx_hosts', 'mx_ips', 'spf_status', 'spf_networks', 'spf_lookups', 'spf_partial',
    'third_party_mail', 'origin_hint_status', 'origin_hint_candidates', 'origin_hint_limitations',
    // appended (v2.15.2) so existing column positions don't move
    'verdict', 'analysed_host',
    // appended (v2.17.0)
    'probes_sent'
  ].join(',');

  const FORMULA_TRIGGER_CHARS = /^[=+\-@\t\r]/;
  const escape = (v) => {
    let str = String(v ?? '');
    if (FORMULA_TRIGGER_CHARS.test(str)) str = `'${str}`;
    return `"${str.replace(/"/g, '""')}"`;
  };

  const rows = results.map((r) =>
    [
      escape(r.target),
      escape(r.ok),
      escape((r.http?.wafs ?? []).join('|')),
      escape(r.confidence ?? ''),
      escape(r.risk ?? ''),
      escape((r.discrepancies ?? []).map((d) => d.code).join('|')),
      escape((r.dns?.cnameProviderMatches ?? []).join('|')),
      escape((r.dns?.ipProviderMatches ?? []).join('|')),
      escape((r.tlsCert?.providerMatches ?? []).join('|')),
      escape(r.tlsCert?.issuer ?? ''),
      escape(r.jarmIntel?.jarm ?? r.jarmIntel?.ja3s ?? ''),
      escape(r.jarmIntel?.method ?? ''),
      escape(r.jarmIntel?.referenceMatch?.label ?? ''),
      escape(r.reason ?? ''),
      escape(r.nmapScan?.scanner ?? ''),
      escape(r.nmapScan?.hosts?.[0]?.address ?? ''),
      escape(r.nmapScan?.error ? `scan failed: ${r.nmapScan.error}` : formatOpenPorts(r.nmapScan).join('|')),
      escape([...new Set((r.dns?.asn ?? []).map((e) => `AS${e.asn}${e.name ? ` ${e.name}` : ''}`))].join('|')),
      escape((r.dns?.asnProviderMatches ?? []).join('|')),
      escape((r.confidenceExplanation?.evidence ?? []).map((e) => `${e.category}=${e.state}`).join('|')),
      escape(r.mailIntel?.domain ?? ''),
      escape(r.mailIntel ? (r.mailIntel.status === 'checked' ? r.mailIntel.mx.status : r.mailIntel.status) : ''),
      escape((r.mailIntel?.mx?.records ?? []).map((x) => x.exchange).join('|')),
      escape([...new Set((r.mailIntel?.mx?.records ?? []).flatMap((x) => x.addresses))].join('|')),
      escape(r.mailIntel ? (r.mailIntel.status === 'checked' ? r.mailIntel.spf.status : r.mailIntel.status) : ''),
      escape((r.mailIntel?.spf?.networks ?? []).filter((n) => n.qualifier === '+').map((n) => n.value).join('|')),
      escape(r.mailIntel?.spf?.lookupCount ?? ''),
      escape(r.mailIntel?.spf ? r.mailIntel.spf.partial : ''),
      escape((r.originHints?.thirdPartyMail ?? []).join('|')),
      escape(r.originHints?.status ?? ''),
      escape((r.originHints?.candidates ?? []).map((c) => `${c.target}:${c.strength}`).join('|')),
      escape((r.originHints?.limitations ?? []).join(' | ')),
      escape(r.ok ? (r.http?.verdict ?? '') : 'failed'),
      escape(r.analysedHost ?? ''),
      escape(r.ok && r.http?.probesSent !== undefined ? r.http.probesSent : '')
    ].join(',')
  );

  return [header, ...rows].join('\n');
}

/** High-level executive summary object */
export function toExecutiveSummary(results) {
  const total = results.length;
  const ok = results.filter((r) => r.ok);
  // v2.18.0: CDN/edge-only identifications are counted on their own.
  const isEdge = (r) => r.http?.verdict === 'edge';
  const wafDetectedCount = ok.filter((r) => (r.http?.wafs?.length ?? 0) > 0 && !isEdge(r)).length;
  const edgeCount = ok.filter(isEdge).length;
  // Blocking with no vendor named is still a WAF (v2.15.2: it used to be
  // counted as "no WAF detected").
  const genericCount = ok.filter((r) => (r.http?.wafs?.length ?? 0) === 0 && r.http?.verdict === 'generic').length;
  const inconclusiveCount = ok.filter((r) => (r.http?.wafs?.length ?? 0) === 0 && r.http?.verdict === 'inconclusive').length;
  const noWafCount = ok.length - wafDetectedCount - edgeCount - genericCount - inconclusiveCount;
  const failedCount = total - ok.length;

  const riskCounts = { Critical: 0, High: 0, Medium: 0, Low: 0, 'Not assessed': 0 };
  for (const r of ok) {
    if (r.risk && riskCounts[r.risk] !== undefined) riskCounts[r.risk]++;
  }

  const criticalFindings = ok
    .flatMap((r) => (r.discrepancies ?? []).filter((d) => d.severity === 'critical').map((d) => ({ target: r.target, ...d })));

  // WAF vendors only; CDN/hosting identifications are counted separately
  // (v2.18.1, external review O-06).
  const vendorCounts = {};
  const edgeVendorCounts = {};
  for (const r of ok) {
    for (const waf of r.http?.wafs ?? []) {
      if (isEdge(r)) {
        edgeVendorCounts[waf] = (edgeVendorCounts[waf] ?? 0) + 1;
        continue;
      }
      vendorCounts[waf] = (vendorCounts[waf] ?? 0) + 1;
    }
  }

  // null when nothing could be scanned (O-09): "0%" read like a measurement.
  const avgConfidence = ok.length ? Math.round(ok.reduce((sum, r) => sum + (r.confidence ?? 0), 0) / ok.length) : null;

  return {
    generated_at: new Date().toISOString(),
    targets_scanned: total,
    scan_failures: failedCount,
    waf_detected: wafDetectedCount,
    generic_waf_detected: genericCount,
    cdn_edge_identified: edgeCount,
    inconclusive: inconclusiveCount,
    no_waf_detected: noWafCount,
    average_confidence_pct: avgConfidence,
    risk_distribution: riskCounts,
    critical_findings: criticalFindings,
    edge_vendor_distribution: edgeVendorCounts,
    vendor_distribution: vendorCounts
  };
}
