import { toJson, toCsv, toExecutiveSummary } from '../../src/exporters.js';

const okResult = {
  target: 'https://a.com', ok: true,
  http: { wafs: ['Cloudflare (Cloudflare Inc.)'], baselineStatus: 200 },
  dns: { cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'] },
  tlsCert: { providerMatches: [], issuer: 'CN=Test' },
  jarmIntel: { jarm: 'a'.repeat(62), method: 'jarm', referenceMatch: null },
  discrepancies: [{ code: 'CONSISTENT_WAF_DEPLOYMENT', severity: 'ok', message: 'ok' }],
  confidence: 55, risk: 'Low'
};

describe('exporters.js - toJson', () => {
  test('produces valid, parseable JSON with a scan_meta envelope', () => {
    const json = toJson([okResult], { tool: 'wafsniffer' });
    const parsed = JSON.parse(json);
    expect(parsed.scan_meta.tool).toBe('wafsniffer');
    expect(parsed.scan_meta.target_count).toBe(1);
    expect(parsed.results).toHaveLength(1);
    expect(parsed.results[0].target).toBe('https://a.com');
  });

  test('handles an empty results array without throwing', () => {
    expect(() => JSON.parse(toJson([]))).not.toThrow();
    expect(JSON.parse(toJson([])).scan_meta.target_count).toBe(0);
  });
});

describe('exporters.js - toCsv', () => {
  test('produces a header row plus one row per result', () => {
    const csv = toCsv([okResult]);
    const lines = csv.split('\n');
    expect(lines[0]).toBe(
      'target,ok,wafs,confidence,risk,discrepancy_codes,dns_cname_providers,dns_ip_providers,tls_cert_providers,tls_cert_issuer,jarm,jarm_method,jarm_known_match,reason,portscan_engine,portscan_ip,open_ports,asn,asn_edge_providers,evidence_states,mail_domain,mx_status,mx_hosts,mx_ips,spf_status,spf_networks,spf_lookups,spf_partial,third_party_mail,origin_hint_status,origin_hint_candidates,origin_hint_limitations,verdict,analysed_host,probes_sent'
    );
    expect(lines.length).toBe(2);
    expect(lines[1]).toContain('https://a.com');
    expect(lines[1]).toContain('Cloudflare');
  });

  test('escapes embedded double-quotes correctly (standard CSV quoting)', () => {
    const csv = toCsv([{ ...okResult, target: 'https://a.com/path?q="quoted"' }]);
    expect(csv).toContain('""quoted""');
  });

  test('REGRESSION: neutralizes CSV/formula injection — a value starting with =, +, -, or @ must not be left as a live formula trigger', () => {
    const maliciousReason = '=cmd|\'/c calc\'!A1';
    const csv = toCsv([{ target: 'https://x.com', ok: false, reason: maliciousReason }]);
    // The raw formula-triggering value must NOT appear verbatim (i.e. must
    // not start a CSV field with a bare "="); it should be neutralized
    // with a leading single-quote so spreadsheet apps treat it as text.
    expect(csv).not.toContain('"=cmd|');
    expect(csv).toContain("'=cmd|");
  });

  test('REGRESSION: covers all four formula-trigger characters (=, +, -, @), not just one', () => {
    for (const trigger of ['=', '+', '-', '@']) {
      const csv = toCsv([{ target: 'https://x.com', ok: false, reason: `${trigger}HYPERLINK("http://evil.com")` }]);
      expect(csv).not.toContain(`"${trigger}HYPERLINK`);
      expect(csv).toContain(`'${trigger}HYPERLINK`);
    }
  });

  test('does not alter ordinary values that happen to contain (but not start with) a trigger character', () => {
    const csv = toCsv([{ target: 'https://x.com', ok: false, reason: 'error code = 42' }]);
    expect(csv).toContain('"error code = 42"');
  });

  test('handles an empty results array (header only)', () => {
    const csv = toCsv([]);
    expect(csv.split('\n').length).toBe(1);
  });
});

describe('exporters.js - toExecutiveSummary', () => {
  test('aggregates basic counts correctly', () => {
    const summary = toExecutiveSummary([okResult, { target: 'https://b.com', ok: false, reason: 'timeout' }]);
    expect(summary.targets_scanned).toBe(2);
    expect(summary.scan_failures).toBe(1);
    expect(summary.waf_detected).toBe(1);
    expect(summary.average_confidence_pct).toBe(55);
  });

  test('handles an all-empty results array without throwing (division by zero guard)', () => {
    const summary = toExecutiveSummary([]);
    expect(summary.targets_scanned).toBe(0);
    expect(summary.average_confidence_pct).toBeNull(); // v2.18.1 (O-09): nothing measured
    expect(summary.risk_distribution).toEqual({ Critical: 0, High: 0, Medium: 0, Low: 0, 'Not assessed': 0 });
  });

  test('collects critical findings across multiple targets', () => {
    const critical = { ...okResult, target: 'https://c.com', discrepancies: [{ code: 'EXAMPLE_CRITICAL_FINDING', severity: 'critical', message: 'leak' }] };
    const summary = toExecutiveSummary([okResult, critical]);
    expect(summary.critical_findings).toHaveLength(1);
    expect(summary.critical_findings[0].target).toBe('https://c.com');
  });
});
