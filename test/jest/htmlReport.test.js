import { renderHtmlReport, verdictOf } from '../../src/output/html.js';

const EVIL = '"><img src=x onerror=alert(1)>';

function okResult(overrides = {}) {
  return {
    target: 'https://a.example.com',
    ok: true,
    http: { wafs: ['Cloudflare (Cloudflare Inc.)'], verdict: 'detected', reasons: [], genericBlockSeen: false, significantDiffs: [] },
    dns: { cnameChain: [], resolvedIps: ['104.16.0.1'], cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'] },
    tlsCert: { issuer: 'O=Cloudflare, Inc.', providerMatches: ['Cloudflare'], weakProviderMatches: [] },
    jarmIntel: { jarm: 'abc123', ja3s: null, method: 'jarm', referenceMatch: null },
    discrepancies: [{ code: 'CONSISTENT_WAF_DEPLOYMENT', severity: 'ok', message: 'ok' }],
    confidence: 100,
    confidenceBreakdown: { cname: null, tlsCert: 0.5833, ipRange: 0.25, http: 0.1667 },
    risk: 'Low',
    ...overrides
  };
}

describe('html report v2.8.0 - verdicts', () => {
  test('verdictOf covers every state, including results saved by older versions', () => {
    expect(verdictOf({ ok: false })).toBe('failed');
    expect(verdictOf({ ok: true, http: { verdict: 'inconclusive' } })).toBe('inconclusive');
    expect(verdictOf({ ok: true, http: { wafs: ['X'] } })).toBe('detected');
    expect(verdictOf({ ok: true, http: { wafs: [], genericBlockSeen: true } })).toBe('generic');
    expect(verdictOf({ ok: true, http: { wafs: [], significantDiffs: [{}] } })).toBe('inconclusive');
    expect(verdictOf({ ok: true, http: { wafs: [] } })).toBe('none');
  });

  test('inconclusive and "no WAF" are shown differently', () => {
    const html = renderHtmlReport([
      okResult({ target: 'https://i.example.com', http: { wafs: [], verdict: 'inconclusive', reasons: [] } }),
      okResult({ target: 'https://n.example.com', http: { wafs: [], verdict: 'none', reasons: [] } })
    ]);
    expect(html).toContain('badge v-inconclusive');
    expect(html).toContain('badge v-none');
  });
});

describe('html report v2.8.0 - escaping of target-controlled data', () => {
  const evil = okResult({
    target: `https://x.example.com/${EVIL}`,
    http: { wafs: [EVIL], verdict: 'detected', reasons: [{ category: EVIL, message: `Matched header "server" (value: "${EVIL}")` }] },
    dns: { cnameChain: [EVIL], resolvedIps: [EVIL], cnameProviderMatches: [EVIL], ipProviderMatches: [] },
    tlsCert: { issuer: EVIL, providerMatches: [EVIL], weakProviderMatches: [] },
    jarmIntel: { jarm: EVIL, ja3s: null, method: 'jarm', referenceMatch: null },
    discrepancies: [{ code: EVIL, severity: 'critical', message: EVIL }],
    nmapScan: { scanner: EVIL, hosts: [{ address: '1.2.3.4', ports: [{ portid: '443', service: EVIL, product: EVIL, version: '' }] }] }
  });
  const html = renderHtmlReport([evil, { target: EVIL, ok: false, reason: EVIL }]);

  test('no raw markup from scan data anywhere in the page', () => {
    expect(html).not.toContain('<img src=x');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });

  test('attribute values (search index, copy buttons) cannot break out of their quotes', () => {
    // An unescaped `"` would end the attribute and let onerror= become a real attribute.
    expect(html).not.toMatch(/data-search="[^"]*"><img/);
    expect(html).not.toMatch(/data-copy="[^"]*"><img/);
    expect(html).toMatch(/data-copy="&quot;&gt;&lt;img/);
  });

  test('a strict Content-Security-Policy blocks all network access from the report', () => {
    expect(html).toContain("default-src 'none'");
    expect(html).not.toMatch(/<(script|link|img)[^>]+(src|href)="https?:/i);
  });
});

describe('html report v2.8.0 - structure', () => {
  const results = [
    okResult({ target: 'https://low.example.com' }),
    okResult({
      target: 'https://crit.example.com',
      risk: 'Critical',
      confidence: 17,
      discrepancies: [{ code: 'EXAMPLE_CRITICAL_FINDING', severity: 'critical', message: 'leak' }]
    }),
    okResult({
      target: 'https://med.example.com',
      risk: 'Medium',
      discrepancies: [{ code: 'VENDOR_MISMATCH', severity: 'medium', message: 'mismatch' }]
    }),
    { target: 'https://down.example.com', ok: false, reason: 'timeout' }
  ];
  const html = renderHtmlReport(results, { http_only: false });

  test('key findings list critical before medium, and mention failed scans', () => {
    const keySection = html.slice(html.indexOf('Key findings'), html.indexOf('class="charts"'));
    expect(keySection.indexOf('EXAMPLE_CRITICAL_FINDING')).toBeGreaterThan(-1);
    expect(keySection.indexOf('EXAMPLE_CRITICAL_FINDING')).toBeLessThan(keySection.indexOf('VENDOR_MISMATCH'));
    expect(keySection).not.toContain('CONSISTENT_WAF_DEPLOYMENT'); // "ok" items aren't key findings
    expect(keySection).toContain('1 target could not be scanned');
  });

  test('critical/high detail cards are open by default, others collapsed', () => {
    expect(html).toMatch(/<details class="detail risk-edge-critical" id="t-2" open>/);
    expect(html).toMatch(/<details class="detail risk-edge-low" id="t-1">/);
  });

  test('confidence breakdown shows CNAME as n/a when not applicable', () => {
    expect(html).toContain('CNAME <b>n/a</b>');
    expect(html).toContain('TLS cert <b>+58.3%</b>');
  });

  test('risk donut includes failed scans so its total matches "Targets scanned"', () => {
    expect(html).toMatch(/>4<\/text>/); // donut centre
    expect(html).toContain('Failed <strong>1</strong>');
  });

  test('vendor chart drops the company suffix so labels fit', () => {
    const vendors = html.slice(html.indexOf('WAF vendors'), html.indexOf('</section>', html.indexOf('WAF vendors')));
    expect(vendors).toContain('>Cloudflare<');
  });

  test('HTTP-only mode is flagged in the header', () => {
    expect(renderHtmlReport(results, { http_only: true })).toContain('HTTP-only mode');
  });

  test('a large scan renders quickly and only opens a bounded number of cards', () => {
    const many = Array.from({ length: 1024 }, (_, i) =>
      okResult({ target: `https://h${i}.example.com`, risk: 'High', discrepancies: [{ code: 'X', severity: 'high', message: 'm' }] })
    );
    const t = Date.now();
    const big = renderHtmlReport(many);
    expect(Date.now() - t).toBeLessThan(2000);
    expect((big.match(/<details [^>]*\sopen>/g) ?? []).length).toBe(20);
    expect(big).toContain('…and 974 more');
  });
});
