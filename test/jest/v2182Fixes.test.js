/**
 * v2.18.2 — fixes for the fourth independent review (detection R-01..R-10 on
 * 2.18.1). Local servers only (127.0.0.1), documentation addresses and
 * example.* names.
 */
import http from 'node:http';
import { jest, beforeAll, afterAll, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, closeProxyAgents, pageSimilarity } from '../../src/detector.js';
import { WAF_SIGNATURES } from '../../src/signatures.js';
import { correlateLayers } from '../../src/orchestrator.js';
import { canRunWithoutEdge, vendorKey } from '../../src/vendors.js';
import { renderText } from '../../src/output.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});

const OPTS = { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0, signatures: WAF_SIGNATURES };
const PAGE = (title, extra = '') => `<!doctype html><html><head><title>${title}</title></head><body><h1>${title}</h1><p>Welcome.</p>${extra}</body></html>`;
const ATTACK = /'\s*or\s*'1'|<script|\.\.\/|;\s*cat\s/i;
const attacked = (req, body) => {
  try {
    return ATTACK.test(decodeURIComponent(`${req.url}\n${req.headers['user-agent'] ?? ''}\n${req.headers.referer ?? ''}\n${req.headers.cookie ?? ''}\n${req.headers['x-forwarded-for'] ?? ''}\n${body}`.replace(/\+/g, ' ')));
  } catch {
    return false;
  }
};
const send = (res, status, headers, body) => {
  res.writeHead(status, { 'content-type': 'text/html', ...headers });
  res.end(body);
};
async function scanWith(handler, opts = {}) {
  let n = 0;
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => handler(req, body, res, ++n));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    return await scanTarget(`http://127.0.0.1:${srv.address().port}`, { ...OPTS, ...opts });
  } finally {
    srv.closeAllConnections();
    await new Promise((r) => srv.close(r));
  }
}
const dns = { cnameChain: [], resolvedIps: ['192.0.2.10'], cnameProviderMatches: [], ipProviderMatches: [], asn: [], asnProviderMatches: [], ipRangesUnavailable: [] };
const tlsCert = { issuer: "C=US, O=Let's Encrypt, CN=R11", providerMatches: [], weakProviderMatches: [] };
const correlate = (httpResult, d = dns) => correlateLayers({ httpResult, dns: d, tlsCert, jarmIntel: { method: 'jarm', jarm: null, referenceMatch: null }, hostname: 'x.example' });

describe('R-01 / R-05: limiters and flaky backends are never a Generic WAF', () => {
  test.each([2, 3, 4, 5, 6])('limiter rejecting every second request after a burst of %i', async (burst) => {
    const r = await scanWith((req, b, res, n) => send(res, n > burst && n % 2 === 0 ? 403 : 200, {}, PAGE(n > burst && n % 2 === 0 ? 'Too fast' : 'Home')));
    expect(r.verdict).not.toBe('generic');
    expect(r.blockedProbes).toEqual([]);
  });

  test('random 403 from one of three backends: no Generic WAF in 15 runs', async () => {
    for (let i = 0; i < 15; i++) {
      const r = await scanWith((req, b, res) => (Math.random() < 1 / 3 ? send(res, 403, {}, PAGE('Forbidden')) : send(res, 200, {}, PAGE('Home'))));
      expect(r.verdict).not.toBe('generic');
    }
  }, 120000);

  test('a real WAF still passes the stricter re-check', async () => {
    const r = await scanWith((req, b, res) => send(res, attacked(req, b) ? 403 : 200, {}, PAGE(attacked(req, b) ? 'Forbidden' : 'Home')));
    expect(r.verdict).toBe('generic');
    expect(r.blockedProbes.length).toBe(10);
    expect(r.flakyBlocks).toBe(false);
  });
});

describe('R-02: rotating text naming a vendor is not that vendor', () => {
  const ITEMS = [
    '<p>Spotlight: our customer story with Barracuda Networks</p>',
    '<p>Spotlight: SafeLine shipping now delivers to 40 countries</p>',
    '<p>Spotlight: read the review on <a href="https://www.sophos.com/">www.sophos.com</a></p>',
    '<p>Spotlight: spring sale</p>',
    '<p>Spotlight: new office opening</p>',
    '<p>Spotlight: meet the team</p>'
  ];
  test('20 runs, never a named WAF', async () => {
    for (let i = 0; i < 20; i++) {
      const r = await scanWith((req, b, res) =>
        send(res, 200, { server: 'nginx' }, PAGE('Example News', `${ITEMS[Math.floor(Math.random() * ITEMS.length)]}<ul>${'<li>headline</li>'.repeat(1 + Math.floor(Math.random() * 4))}</ul>`))
      );
      expect(r.wafs).toEqual([]);
    }
  }, 120000);

  test('a block page replaces the page; a rotating box does not', () => {
    const page = (x) => ({ body: PAGE('Example News', x) });
    expect(pageSimilarity(page('<p>spring sale</p>'), page('<p>new office opening</p>'))).toBeGreaterThan(0.5);
    expect(pageSimilarity({ body: '<html><title>Request Rejected</title>The requested URL was rejected.</html>' }, page('<p>spring sale</p>'))).toBeLessThan(0.3);
  });
});

describe('R-03: blocks the detector rejected do not raise confidence', () => {
  test('flaky blocks -> no "Blocking observed" credit', () => {
    const out = correlate({ ok: true, verdict: 'inconclusive', wafs: [], detected: false, blockedProbes: [{ probe: 'a', status: 403 }, { probe: 'b', status: 403 }], flakyBlocks: true, activeConfirmed: [] });
    expect(out.confidence).toBeLessThan(20);
    expect(out.confidenceBreakdown.behaviour).toBe(0);
  });
});

describe('R-04 / R-07: a CDN fingerprint never becomes the WAF, and never hides evidence', () => {
  const FASTLY = { 'x-served-by': 'cache-fra-example', 'x-fastly-request-id': 'abc' };
  test('WAF behind Fastly -> Generic WAF, Fastly listed as the platform, blocking reasons kept', async () => {
    const r = await scanWith((req, b, res) => send(res, attacked(req, b) ? 403 : 200, FASTLY, PAGE(attacked(req, b) ? 'Forbidden' : 'Home')));
    expect(r.verdict).toBe('generic');
    expect(r.wafs).toEqual([]);
    expect(r.edge).toEqual(['Fastly (Fastly CDN)']);
    expect(r.reasons.some((x) => x.category === 'Generic WAF')).toBe(true);
    const out = correlate(r, { ...dns, resolvedIps: ['151.101.1.57'], ipProviderMatches: ['Fastly'] });
    const codes = out.discrepancies.map((d) => d.code);
    expect(codes).toContain('CDN_CONFIRMED');
    expect(codes).not.toContain('CONSISTENT_WAF_DEPLOYMENT');
    expect(out.discrepancies.find((d) => d.code === 'CDN_CONFIRMED').message).toMatch(/unnamed WAF behind it blocked/);
    const txt = renderText([{ target: 'https://x.example', ok: true, http: r, confidence: 60, risk: 'Low' }], { useColors: false });
    expect(txt).toMatch(/GENERIC WAF\/IPS/);
    expect(txt).toMatch(/CDN\/edge : Fastly \(Fastly CDN\) \(platform, not the WAF\)/);
  });

  test('one blocked probe behind Fastly stays inconclusive, with its reason', async () => {
    const r = await scanWith((req, b, res) => send(res, /'\s*or/i.test(decodeURIComponent(req.url)) ? 403 : 200, FASTLY, PAGE('Home')));
    expect(r.verdict).toBe('inconclusive');
    expect(r.reasons.map((x) => x.message).join(' ')).toMatch(/Only one probe was blocked/);
  });
});

describe('R-06: WAFs without an edge', () => {
  test.each(['AWS WAF (Amazon)', 'Wallarm (Wallarm Inc.)'])('%s can run without an edge', (n) => expect(canRunWithoutEdge(n)).toBe(true));
  test('SecureSphere is on-premises, not the Incapsula edge', () => expect(vendorKey('SecureSphere (Imperva Inc.)')).toBeNull());
  test('AWS WAF on Amazon addresses -> no exposure finding', () => {
    const out = correlate(
      { ok: true, verdict: 'detected', detected: true, wafs: ['AWS WAF (Amazon)'], blockedProbes: [], activeConfirmed: [] },
      { ...dns, asn: [{ ip: '192.0.2.10', asn: 16509, name: 'AMAZON-02', kind: 'cloud' }] }
    );
    expect(out.discrepancies.map((d) => d.code)).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
  });
});

describe('R-08: Cloudflare CDN vs Cloudflare WAF', () => {
  const CF = { server: 'cloudflare', 'cf-ray': '8a1b2c3d4e5f6789-FRA' };
  test('CDN headers only -> edge, and probes are sent', async () => {
    const r = await scanWith((req, b, res) => send(res, 200, CF, PAGE('Home')));
    expect(r.verdict).toBe('edge');
    expect(r.probesSent).toBe(true);
  });
  test("Cloudflare's block page on attacks -> Cloudflare WAF", async () => {
    const block = '<html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked<div id="cf-error-details"></div></body></html>';
    const r = await scanWith((req, b, res) => (attacked(req, b) ? send(res, 403, CF, block) : send(res, 200, CF, PAGE('Home'))));
    expect(r.verdict).toBe('detected');
    expect(r.wafs).toContain('Cloudflare WAF (Cloudflare Inc.)');
  });
  test('ArvanCloud and Azion headers are platforms', () => {
    for (const n of ['ArvanCloud (ArvanCloud)', 'Azion Edge Firewall (Azion)', 'Cloudflare (Cloudflare Inc.)']) {
      expect(WAF_SIGNATURES.find((s) => s.name === n).kind).toBe('edge');
    }
  });
});
