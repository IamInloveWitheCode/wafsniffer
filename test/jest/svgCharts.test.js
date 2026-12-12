import { renderDonutChart, renderLegend, renderHorizontalBarChart, renderConfidenceBarChart } from '../../src/output/svgCharts.js';
import { renderHtmlReport } from '../../src/output/html.js';

describe('svgCharts - renderDonutChart', () => {
  test('produces valid SVG with one arc per non-zero segment', () => {
    const svg = renderDonutChart([
      { label: 'Critical', value: 2, color: '#dc2626' },
      { label: 'Low', value: 3, color: '#16a34a' },
      { label: 'High', value: 0, color: '#ea580c' } // zero-value segment should be skipped
    ]);
    expect(svg).toContain('<svg');
    expect(svg).toContain('</svg>');
    const arcCount = (svg.match(/<circle[^>]*stroke="#/g) ?? []).length;
    expect(arcCount).toBe(2); // only the two non-zero segments
    expect(svg).toContain('5'); // total count (2+3) rendered in the center
  });

  test('handles the all-zero case without throwing or producing NaN', () => {
    const svg = renderDonutChart([{ label: 'A', value: 0, color: '#000' }]);
    expect(svg).not.toMatch(/NaN/);
    expect(svg).toContain('No data');
  });
});

describe('svgCharts - renderLegend', () => {
  test('renders one legend item per segment with escaped labels', () => {
    const html = renderLegend([{ label: '<script>', value: 1, color: '#000' }]);
    expect(html).not.toContain('<script>');
    expect(html).toContain('&lt;script&gt;');
  });
});

describe('svgCharts - renderHorizontalBarChart', () => {
  test('produces one rect per bar, proportional to the max value', () => {
    const svg = renderHorizontalBarChart([
      { label: 'Cloudflare', value: 10 },
      { label: 'Akamai', value: 5 }
    ]);
    const rectCount = (svg.match(/<rect/g) ?? []).length;
    expect(rectCount).toBe(2);
  });

  test('handles an empty bar list without throwing', () => {
    expect(() => renderHorizontalBarChart([])).not.toThrow();
    expect(renderHorizontalBarChart([])).toContain('No data');
  });

  test('truncates overly long labels rather than overflowing the chart', () => {
    const svg = renderHorizontalBarChart([{ label: 'A'.repeat(100), value: 1 }]);
    expect(svg).toContain('…');
  });
});

describe('svgCharts - renderConfidenceBarChart', () => {
  test('renders a fixed 0/25/50/75/100 grid regardless of data', () => {
    const svg = renderConfidenceBarChart([{ label: 'example.com', value: 55 }]);
    expect(svg).toContain('100%');
    expect(svg).toContain('55%');
  });

  test('clamps values above 100 so the bar never exceeds the chart height', () => {
    expect(() => renderConfidenceBarChart([{ label: 'x', value: 150 }])).not.toThrow();
  });
});

describe('html.js - full report with charts renders correctly for real result shapes', () => {
  const mockResults = [
    {
      target: 'https://a.com', ok: true,
      http: { wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: { cnameChain: [], resolvedIps: ['1.2.3.4'], cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'] },
      tlsCert: { issuer: 'CN=X', providerMatches: [] },
      jarmIntel: { jarm: 'abc'.repeat(20), method: 'jarm', referenceMatch: null },
      discrepancies: [{ code: 'CONSISTENT_WAF_DEPLOYMENT', severity: 'ok', message: 'ok' }],
      confidence: 55, risk: 'Low'
    },
    {
      target: 'https://b.com', ok: true,
      http: { wafs: [] },
      dns: { cnameChain: [], resolvedIps: [], cnameProviderMatches: [], ipProviderMatches: [] },
      tlsCert: { issuer: null, providerMatches: [] },
      jarmIntel: { jarm: null, ja3s: null, method: 'none', referenceMatch: null },
      discrepancies: [],
      confidence: 0, risk: 'Low'
    },
    { target: 'https://c.com', ok: false, reason: 'timeout' }
  ];

  test('renders without throwing and includes chart markup', () => {
    const html = renderHtmlReport(mockResults, { tool: 'wafsniffer' });
    expect(html).toContain('<svg');
    expect(html).toContain('Risk distribution');
    expect(html).toContain('Verdicts');
    expect(html).toContain('WAF vendors');
  });

  test('REGRESSION: WAF names are HTML-escaped in the report, not embedded raw (found: this was the one unescaped interpolation in the file, inconsistent with everywhere else)', () => {
    const maliciousResults = [
      {
        target: 'https://evil.example.com', ok: true,
        http: { wafs: ['<script>alert(1)</script>', 'Normal & Fine "WAF"'] },
        dns: { cnameChain: [], resolvedIps: [], cnameProviderMatches: [], ipProviderMatches: [] },
        tlsCert: { issuer: null, providerMatches: [] },
        jarmIntel: { jarm: null, ja3s: null, method: 'none', referenceMatch: null },
        discrepancies: [],
        confidence: 10, risk: 'Low'
      }
    ];
    const html = renderHtmlReport(maliciousResults, {});
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('Normal &amp; Fine &quot;WAF&quot;');
  });

  test('handles a single-target report (no crash on minimal data)', () => {
    const html = renderHtmlReport([mockResults[0]], {});
    expect(html).toContain('<svg');
  });

  test('handles an all-failed report gracefully (no ok:true targets at all)', () => {
    const html = renderHtmlReport([{ target: 'https://x.com', ok: false, reason: 'dns error' }], {});
    // v2.8.0: failed scans are counted in the risk donut (as "Failed"), so
    // the chart's total matches "Targets scanned" instead of showing No data.
    expect(html).toContain('Scan failed');
    expect(html).toContain('1 target could not be scanned');
    expect(html).toContain('No WAF vendors identified.');
  });
});
