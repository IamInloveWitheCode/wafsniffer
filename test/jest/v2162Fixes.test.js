/**
 * v2.16.2 — findings of an independent review (fresh reviewer agents that
 * saw only the code). Each test failed on v2.16.1. False-positive cases
 * for real-looking sites are in the offline benchmark (bench/scenarios.js),
 * which runs in benchmark.test.js.
 */
import http from 'node:http';
import { jest, beforeAll, afterAll, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, closeProxyAgents } from '../../src/detector.js';
import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';
import { buildEvidence } from '../../src/explain.js';
import { classifyAsn } from '../../src/intel/asn.js';
import { analyzeSpf } from '../../src/intel/spf.js';
import { createDnsCache } from '../../src/intel/dnsCache.js';
import { mockResolver } from './helpers/mockDns.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});

const OPTS = { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0, signatures: [] };
const PAGE = (t) => `<!doctype html><html><head><title>${t}</title></head><body><h1>${t}</h1></body></html>`;

function serve(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => handler(req, body, res));
    });
    srv.listen(0, '127.0.0.1', () =>
      resolve({
        url: `http://127.0.0.1:${srv.address().port}`,
        close: () =>
          new Promise((r) => {
            srv.closeAllConnections();
            srv.close(r);
          })
      })
    );
  });
}

describe('D-01: a request-count ban is not called a WAF', () => {
  test('blocks followed by a blocked clean request -> inconclusive, with the reason', async () => {
    let n = 0;
    const s = await serve((req, body, res) => {
      n++;
      res.writeHead(n > 4 ? 403 : 200, { 'content-type': 'text/html' });
      res.end(PAGE(n > 4 ? 'Too many requests' : 'Home'));
    });
    try {
      const r = await scanTarget(s.url, OPTS);
      expect(r.verdict).not.toBe('generic');
      // v2.18.1 (D-14): the clean twin is asked again right after each block,
      // so a ban is caught per probe now, before the end-of-run re-check.
      expect(r.limiterBlocks.length).toBeGreaterThan(0);
      expect(r.blockedProbes).toEqual([]);
      expect(r.reasons.map((x) => x.message).join(' ')).toMatch(/was blocked too/);
    } finally {
      await s.close();
    }
  });
});

describe('D-02: a signature on a probe response is a block page only if the probe was really blocked', () => {
  test('a proxy header that appears only on POST responses is not a block page', async () => {
    const s = await serve((req, body, res) => {
      res.writeHead(200, { 'content-type': 'text/html', ...(req.method === 'POST' ? { 'x-test-proxy': '1' } : {}) });
      res.end(PAGE('Home'));
    });
    const signatures = [{ name: 'TestProxy', groups: [[{ type: 'header', name: 'x-test-proxy', regex: '1' }]] }];
    try {
      const r = await scanTarget(s.url, { ...OPTS, findAll: true, signatures });
      expect(r.activeConfirmed).toEqual([]);
    } finally {
      await s.close();
    }
  });

  test('a vendor header on a real 403 block IS a block page', async () => {
    const s = await serve((req, body, res) => {
      const attack = /'|<script|\.\.\//.test(decodeURIComponent(req.url));
      res.writeHead(attack ? 403 : 200, { 'content-type': 'text/html', ...(attack ? { 'x-test-shield': '1' } : {}) });
      res.end(PAGE(attack ? 'Blocked' : 'Home'));
    });
    const signatures = [{ name: 'TestShield', groups: [[{ type: 'header', name: 'x-test-shield', regex: '1' }]] }];
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures });
      expect(r.activeConfirmed).toEqual(['TestShield']);
    } finally {
      await s.close();
    }
  });
});

describe('D-03/D-06: page-text and status rules need an error page or a real block', () => {
  test('text-only rule: ignored on a normal 200 page, matched on a 403 page', async () => {
    const signatures = [{ name: 'TextOnly', groups: [[{ type: 'body', regex: 'Acme Shield' }]] }];
    const ok = await serve((req, body, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(PAGE('We compared Acme Shield with others'));
    });
    const blocked = await serve((req, body, res) => {
      res.writeHead(403, { 'content-type': 'text/html' });
      res.end(PAGE('Blocked by Acme Shield'));
    });
    try {
      expect((await scanTarget(ok.url, { ...OPTS, signatures })).wafs).toEqual([]);
      expect((await scanTarget(blocked.url, { ...OPTS, signatures })).wafs).toEqual(['TextOnly']);
    } finally {
      await ok.close();
      await blocked.close();
    }
  });

  test('a "server header + 403" rule does not fire on a site that always answers 403', async () => {
    const signatures = [{ name: 'StatusRule', groups: [[{ type: 'header', name: 'server', regex: 'acme' }, { type: 'status', code: 403 }]] }];
    const s = await serve((req, body, res) => {
      res.writeHead(403, { server: 'acme', 'content-type': 'text/html' });
      res.end(PAGE('Please sign in'));
    });
    try {
      expect((await scanTarget(s.url, { ...OPTS, signatures })).wafs).toEqual([]);
    } finally {
      await s.close();
    }
  });
});

describe('D-05: connections reset only on attacks', () => {
  test('-> inconclusive, not none', async () => {
    const s = await serve((req, body, res) => {
      if (/'|<script|\.\.\/|cat \//.test(decodeURIComponent(req.url) + (req.headers['user-agent'] ?? '') + body)) req.socket.destroy();
      else {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(PAGE('Home'));
      }
    });
    try {
      const r = await scanTarget(s.url, OPTS);
      expect(r.verdict).toBe('inconclusive');
    } finally {
      await s.close();
    }
  });
});

describe('D-08: a baseline timeout is retried once', () => {
  test('a slow first answer no longer fails the target', async () => {
    let n = 0;
    const s = await serve((req, body, res) => {
      if (++n === 1) return; // never answers the first request
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(PAGE('Home'));
    });
    try {
      const r = await scanTarget(s.url, { ...OPTS, timeoutMs: 800, retries: 2 });
      expect(r.ok).toBe(true);
    } finally {
      await s.close();
    }
  });

  test('a host that never answers is tried at most twice, whatever the retry count', async () => {
    let n = 0;
    const s = await serve(() => {
      n++;
    });
    try {
      const r = await scanTarget(s.url, { ...OPTS, timeoutMs: 400, retries: 5 });
      expect(r.ok).toBe(false);
      expect(n).toBe(2);
    } finally {
      await s.close();
    }
  });
});

describe('D-04: certificates and regional WAFs', () => {
  const noEdge = { cnameProviderMatches: [], ipProviderMatches: [], asnProviderMatches: [], resolvedIps: ['192.0.2.1'], asn: [] };
  const jarm = { referenceMatch: null, jarm: 'x', method: 'jarm' };

  test.each(['AWS Elastic Load Balancer (Amazon)', 'Azure Application Gateway (Microsoft)', 'Google Cloud App Armor (Google Cloud)'])(
    '%s without edge evidence is NOT a possible origin exposure',
    (waf) => {
      const flags = runDiscrepancyRules({ http: { detected: true, wafs: [waf] }, dns: noEdge, tlsCert: { providerMatches: [] }, jarmIntel: jarm });
      expect(flags.map((f) => f.code)).toEqual(['NO_EDGE_FOOTPRINT']);
    }
  );

  test('CloudFront and Azure Front Door are still real edges', () => {
    const flags = runDiscrepancyRules({ http: { detected: true, wafs: ['Cloudfront (Amazon)'] }, dns: noEdge, tlsCert: { providerMatches: [] }, jarmIntel: jarm });
    expect(flags[0].code).toBe('POTENTIAL_ORIGIN_EXPOSURE');
    // v2.18.1 (D-09): Azure's edge is known here only by CNAME name; with no
    // CNAME it can't be checked — a data gap, but still not "no footprint".
    const az = runDiscrepancyRules({ http: { detected: true, wafs: ['Azure Front Door (Microsoft)'] }, dns: noEdge, tlsCert: { providerMatches: [] }, jarmIntel: jarm });
    expect(az[0].code).toBe('EDGE_NOT_VERIFIABLE');
  });

  test('an origin-only certificate seen on the public address is reported', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: noEdge,
      tlsCert: { providerMatches: [], originCertificate: 'Cloudflare' },
      jarmIntel: jarm
    });
    const f = flags.find((x) => x.code === 'ORIGIN_CERTIFICATE_SERVED');
    expect(f.severity).toBe('medium');
    expect(f.verify.length).toBeGreaterThan(0);
  });
});

describe('D-09 / D-10: explanations match the numbers', () => {
  const base = { networkChecked: true, tlsCert: { providerMatches: [] }, tlsFailed: false, breakdown: {}, asnEnabled: false };

  test('a matched CNAME stays "matched" even if resolving its addresses failed', () => {
    const items = buildEvidence({
      ...base,
      dns: { cnameChain: ['d1.cloudfront.net'], resolvedIps: [], cnameProviderMatches: ['AWS CloudFront'], ipProviderMatches: [], error: 'Could not resolve (ETIMEOUT)' },
      dnsFailed: false,
      http: { verdict: 'none', wafs: [] },
      signals: { cnameMatch: true, httpMatchStrength: 'none' }
    });
    expect(items.find((i) => i.category === 'cname').state).toBe('matched');
    expect(items.find((i) => i.category === 'ipRange').state).toBe('failed');
  });

  test('cross-site HTTP results are "not applicable", not "no signature"', () => {
    const items = buildEvidence({
      ...base,
      dns: { cnameChain: [], resolvedIps: ['192.0.2.1'], cnameProviderMatches: [], ipProviderMatches: [] },
      dnsFailed: false,
      http: { verdict: 'detected', wafs: ['Cloudflare (Cloudflare Inc.)'], crossSiteRedirect: true, finalUrl: 'https://other.example/' },
      signals: { httpMatchStrength: 'none' }
    });
    const h = items.find((i) => i.category === 'http');
    expect(h.state).toBe('not_applicable');
    expect(h.detail).toMatch(/another site/);
  });
});

describe('D-11: SPF follows RFC 7208 more closely', () => {
  const run = (zone, errors) => analyzeSpf('example.com', createDnsCache({ resolver: mockResolver(zone, errors) }));

  test('timeouts are temporary errors, not void lookups', async () => {
    const r = await run(
      { 'example.com': { TXT: ['v=spf1 a:h1.example.com a:h2.example.com a:h3.example.com ip4:203.0.113.5 -all'] } },
      { 'h1.example.com A': 'ETIMEOUT', 'h2.example.com A': 'ETIMEOUT', 'h3.example.com A': 'ETIMEOUT' }
    );
    expect(r.networks.map((n) => n.value)).toContain('203.0.113.5');
    expect(r.warnings.join(' ')).not.toMatch(/void-lookup/);
  });

  test("a redirect= target's all is the domain's all", async () => {
    const r = await run({ 'example.com': { TXT: ['v=spf1 redirect=_spf.example.com'] }, '_spf.example.com': { TXT: ['v=spf1 ip4:203.0.113.9 -all'] } });
    expect(r.allQualifier).toBe('-');
  });

  test('exists counts toward the 10-lookup limit', async () => {
    const exists = Array.from({ length: 10 }, (_, i) => `exists:e${i}.example.com`).join(' ');
    const r = await run({ 'example.com': { TXT: [`v=spf1 ${exists} a:k.example.com -all`] }, 'k.example.com': { A: ['198.51.100.7'] } });
    expect(r.lookupCount).toBe(10);
    expect(r.networks).toEqual([]);
  });

  test('an out-of-range prefix makes the term invalid', async () => {
    const r = await run({ 'example.com': { TXT: ['v=spf1 a:k.example.com/99 -all'] }, 'k.example.com': { A: ['198.51.100.7'] } });
    expect(r.networks).toEqual([]);
    expect(r.warnings.join(' ')).toMatch(/Invalid a value/);
  });
});

describe('D-12: Linode / "Akamai Connected Cloud" is cloud hosting, not the Akamai CDN edge', () => {
  test('by number and by name', () => {
    expect(classifyAsn(63949, 'AKAMAI-LINODE-AP').kind).toBe('cloud');
    expect(classifyAsn(64512, 'Akamai Connected Cloud').kind).toBe('cloud');
    expect(classifyAsn(20940, 'AKAMAI-ASN1').kind).toBe('edge');
  });
});

describe('D-14: skipped POST probes say what the clean request got', () => {
  test('a 403 on every POST (CSRF / login) is explained as such, not as "may not accept POST"', async () => {
    const s = await serve((req, body, res) => {
      res.writeHead(req.method === 'POST' ? 403 : 200, { 'content-type': 'text/html' });
      res.end(PAGE('x'));
    });
    try {
      const r = await scanTarget(s.url, OPTS);
      const msg = r.reasons.map((x) => x.message).join(' ');
      expect(msg).toMatch(/already got 403 \(e\.g\. CSRF protection/);
      expect(msg).not.toMatch(/may not accept POST/);
    } finally {
      await s.close();
    }
  });
});
