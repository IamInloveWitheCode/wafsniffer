import { createDnsCache } from '../../src/intel/dnsCache.js';
import { collectMailIntel, parentMailDomain } from '../../src/intel/mailIntel.js';
import { runFullScan } from '../../src/orchestrator.js';
import { renderHtmlReport } from '../../src/output/html.js';
import { renderText, renderMailLines } from '../../src/output.js';
import { toCsv, toJson } from '../../src/exporters.js';
import { mockResolver } from './helpers/mockDns.js';
import http from 'node:http';
import { jest, beforeAll, afterAll } from '@jest/globals';
import { logger } from '../../src/logger.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(() => jest.restoreAllMocks());

describe('mailIntel - choosing the domain', () => {
  test('parent domain, but never a public suffix', () => {
    expect(parentMailDomain('www.example.com')).toBe('example.com');
    expect(parentMailDomain('example.com')).toBeNull();
    expect(parentMailDomain('www.example.co.uk')).toBe('example.co.uk');
    expect(parentMailDomain('example.co.uk')).toBeNull();
    expect(parentMailDomain('shop.example.com.cy')).toBe('example.com.cy');
    // v2.14.0: the registrable domain, not just one label up (Public Suffix List)
    expect(parentMailDomain('www.api.example.com')).toBe('example.com');
    expect(parentMailDomain('a.b.c.example.org')).toBe('example.org');
    expect(parentMailDomain('user.github.io')).toBeNull(); // private PSL entry: its own domain
    expect(parentMailDomain('blog.user.github.io')).toBe('user.github.io');
    expect(parentMailDomain('localhost')).toBeNull();
  });

  test('www host without mail records falls back to the parent once; one shared cache', async () => {
    const resolver = mockResolver({
      'www.example.com': { A: ['104.16.0.1'] },
      'example.com': { MX: [{ exchange: 'mail.example.com', priority: 10 }], TXT: ['v=spf1 mx -all'] },
      'mail.example.com': { A: ['203.0.113.10'] }
    });
    const r = await collectMailIntel('www.example.com', { dns: createDnsCache({ resolver }) });
    expect(r.domain).toBe('example.com');
    expect(r.triedDomains).toEqual(['www.example.com', 'example.com']);
    expect(r.spf.networks[0].value).toBe('203.0.113.10');
    // mail.example.com A was resolved once, shared by MX collection and SPF's "mx"
    expect(resolver.calls.filter((c) => c === 'mail.example.com A')).toHaveLength(1);
  });

  test('IP targets are not applicable', async () => {
    expect((await collectMailIntel('192.0.2.1')).status).toBe('not_applicable');
  });
});

describe('mail intel never changes WAF confidence (orchestrator)', () => {
  test('same confidence with and without --mail-intel', async () => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html', server: 'cloudflare', 'cf-ray': '8a1b2c3d4e5f6789-SJC' });
      res.end('<html>ok</html>');
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const url = `http://127.0.0.1:${server.address().port}`;
    const opts = { findAll: false, timeoutMs: 3000, delayMs: 0, baseHeaders: {}, includeDynamicIpRanges: false, jarmTimeoutMs: 1000 };
    try {
      const off = await runFullScan(url, opts);
      const on = await runFullScan(url, { ...opts, mailIntel: true });
      expect(on.confidence).toBe(off.confidence);
      expect(on.confidenceBreakdown).toEqual(off.confidenceBreakdown);
      expect(on.mailIntel.status).toBe('not_applicable'); // IP target
      expect(off.mailIntel).toBeUndefined();
      expect(on.confidenceExplanation.limitations).toContain('Mail/SPF origin hints never change this score.');
      // http://127.0.0.1:<port>: plain HTTP on a custom port -> TLS "not checked", with the reason
      const tlsEv = on.confidenceExplanation.evidence.find((e) => e.category === 'tlsCert');
      expect(tlsEv.state).toBe('not_checked');
      expect(tlsEv.detail).toMatch(/plain-HTTP target on port/);

      const httpOnly = await runFullScan(url, { ...opts, mailIntel: true, skipNetworkIntel: true });
      expect(httpOnly.mailIntel).toEqual({ status: 'not_checked', reason: 'skipped by --http-only' });
    } finally {
      await new Promise((r) => server.close(r));
    }
  }, 30000);
});

describe('mail intel reporting', () => {
  const EVIL = '<img src=x onerror=alert(1)>';
  const result = {
    target: 'https://www.example.com',
    ok: true,
    http: { wafs: ['Cloudflare (Cloudflare Inc.)'], verdict: 'detected', reasons: [] },
    dns: { cnameChain: [], resolvedIps: ['104.16.0.1'], cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'], asn: [] },
    tlsCert: { issuer: null, providerMatches: [] },
    jarmIntel: {},
    discrepancies: [{ code: 'POTENTIAL_ORIGIN_INFRASTRUCTURE', severity: 'medium', message: 'HIGH origin hint' }],
    confidence: 42,
    risk: 'Medium',
    confidenceExplanation: {
      summary: '42% — evidence from IP range / network, HTTP.',
      evidence: [
        { category: 'cname', label: 'CNAME', state: 'not_applicable', detail: 'apex', contribution: null },
        { category: 'tlsCert', label: 'TLS certificate', state: 'failed', detail: EVIL, contribution: 0 }
      ],
      limitations: ['Mail/SPF origin hints never change this score.']
    },
    mailIntel: {
      status: 'checked',
      domain: 'example.com',
      triedDomains: ['www.example.com', 'example.com'],
      mx: { status: 'found', records: [{ exchange: `mail.${EVIL}`, priority: 10, addresses: ['203.0.113.10'], addressStatus: 'resolved' }] },
      spf: { status: 'found', record: `v=spf1 include:${EVIL} -all`, networks: [{ value: '203.0.113.10', family: 4, qualifier: '+', source: 'mx:x', domain: 'example.com' }], thirdParty: [], lookupCount: 2, partial: true, allQualifier: '-', warnings: [EVIL], errors: [] }
    },
    originHints: {
      status: 'high',
      confirmedOriginExposure: false,
      candidates: [{ target: '203.0.113.10', strength: 'high', score: 3, asn: null, sources: [{ type: 'mx', host: `mail.${EVIL}`, priority: 10 }], reasons: [EVIL] }],
      excluded: [],
      thirdPartyMail: ['Google Workspace'],
      limitations: ['Hints only.']
    }
  };

  test('HTML shows MX, SPF, hint and evidence states, and escapes hostile DNS content', () => {
    const html = renderHtmlReport([result], { mail_intel: true });
    expect(html).not.toContain('<img src=x');
    expect(html).toContain('Infrastructure &amp; origin hints');
    expect(html).toContain('Confirmed origin exposure: <b>No</b>');
    expect(html).toContain('badge hint-high');
    expect(html).toContain('st-failed');
    expect(html).toContain('not applicable');
    expect(html).toContain('Mail intelligence (MX/SPF) on');
    expect(html).toContain('data-hint="yes"');
  });

  test('terminal lines say "confirmed origin exposure: NO" and are sanitised', () => {
    const lines = renderMailLines(result).join('\n');
    expect(lines).toContain('Origin hints: HIGH — 1 candidate(s); confirmed origin exposure: NO');
    expect(lines).toContain('(after trying www.example.com)');
    expect(lines).toContain('PARTIAL');
    const text = renderText([result], { useColors: false });
    expect(text).toContain('Evidence: CNAME not applicable · TLS certificate failed (unknown)');
  });

  test('CSV and JSON carry the new fields', () => {
    const row = toCsv([result]).split('\n')[1];
    expect(row).toContain('"cname=not_applicable|tlsCert=failed"');
    expect(row).toContain('"high","203.0.113.10:high"');
    const json = JSON.parse(toJson([result]));
    expect(json.results[0].originHints.confirmedOriginExposure).toBe(false);
  });

  test('results saved by older versions (no mail intel, no explanation) still render everywhere', () => {
    const old = { ...result };
    delete old.mailIntel;
    delete old.originHints;
    delete old.confidenceExplanation;
    expect(() => renderHtmlReport([old])).not.toThrow();
    expect(renderMailLines(old)).toEqual([]);
    expect(() => toCsv([old])).not.toThrow();
    expect(renderHtmlReport([old])).not.toContain('Infrastructure &amp; origin hints');
  });
});

describe('mail intel - DNS budgets (review pass)', () => {
  test('query cap: a hostile SPF record cannot cause more than the budget of queries', async () => {
    const terms = Array.from({ length: 10 }, (_, i) => `mx:d${i}.evil.example`).join(' ');
    const zone = { 'evil.example': { TXT: [`v=spf1 ${terms} -all`] } };
    for (let i = 0; i < 10; i++) zone[`d${i}.evil.example`] = { MX: Array.from({ length: 12 }, (_, j) => ({ exchange: `h${i}-${j}.evil.example`, priority: j })) };
    for (let i = 0; i < 10; i++) for (let j = 0; j < 12; j++) zone[`h${i}-${j}.evil.example`] = { A: ['198.51.100.1'] };
    const resolver = mockResolver(zone);
    const r = await collectMailIntel('evil.example', { dns: createDnsCache({ resolver, maxQueries: 40 }) });
    expect(resolver.calls.length).toBe(40);
    expect(r.budgetExhausted).toBe(true);
    expect(r.spf.partial).toBe(true);
    expect(r.spf.warnings.join(' ')).toMatch(/query budget/);
  });

  test('time budget: once exceeded, no new queries are sent', async () => {
    const resolver = mockResolver({ 'example.com': { TXT: ['v=spf1 a:x.example -all'] } });
    const dns = createDnsCache({ resolver, timeBudgetMs: -1 }); // already past the deadline
    const r = await collectMailIntel('example.com', { dns });
    expect(resolver.calls).toEqual([]);
    expect(r.mx.status).toBe('failed');
    expect(r.spf.status).toBe('failed');
  });
});
