/**
 * Regression tests for the v2.15.0 bug-hunt round. Every test here failed
 * (or could not be written) on v2.14.1.
 */
import http from 'node:http';
import net from 'node:net';
import { jest, beforeAll, afterAll, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, isTransientError, errorCode, closeProxyAgents } from '../../src/detector.js';
import { normalizeTarget, expandTargets } from '../../src/scannerPipeline.js';
import { siteOf, sameSite } from '../../src/site.js';
import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});

function startServer(handler, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, host, () => {
      const { port } = server.address();
      resolve({ port, close: () => new Promise((res) => server.close(res)) });
    });
  });
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => resolve(data));
  });
}

const BASE_OPTS = { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0 };

describe('retry on transient errors survives error wrapping (v2.14.1 regression)', () => {
  test('a code nested two causes deep is still recognised', () => {
    const inner = Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' });
    const fetchErr = new TypeError('fetch failed', { cause: inner });
    const wrapped = new Error('fetch failed — ECONNRESET: socket hang up', { cause: fetchErr });
    expect(isTransientError(wrapped)).toBe(true);
    expect(errorCode(wrapped)).toBe('ECONNRESET');
  });

  test('non-transient codes are not retried', () => {
    const wrapped = new Error('x', { cause: new TypeError('fetch failed', { cause: { code: 'ENOTFOUND' } }) });
    expect(isTransientError(wrapped)).toBe(false);
  });

  test('the baseline really is retried after a connection reset', async () => {
    let hits = 0;
    const srv = await startServer((req, res) => {
      hits++;
      if (hits === 1) {
        req.socket.destroy();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
    });
    try {
      const result = await scanTarget(`http://127.0.0.1:${srv.port}`, { ...BASE_OPTS, retries: 2, signatures: [] });
      expect(result.ok).toBe(true);
      expect(result.baselineStatus).toBe(200);
    } finally {
      await srv.close();
    }
  });
});

describe('--timeout covers the connect/TLS-handshake step', () => {
  test('a timeout longer than 10 s is not cut short by undici\'s default connect timeout', async () => {
    // Accepts TCP but never answers the TLS handshake.
    const sockets = new Set();
    const server = net.createServer((s) => sockets.add(s));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    const started = Date.now();
    try {
      const result = await scanTarget(`https://127.0.0.1:${port}`, { ...BASE_OPTS, timeoutMs: 10600, signatures: [] });
      const elapsed = Date.now() - started;
      expect(result.ok).toBe(false);
      expect(result.reason).not.toMatch(/CONNECT_TIMEOUT/);
      expect(elapsed).toBeGreaterThanOrEqual(10400);
    } finally {
      for (const s of sockets) s.destroy();
      await new Promise((r) => server.close(r));
    }
  }, 20000);
});

describe('active probes go to where the baseline ended up', () => {
  test('POST probes reach the redirect destination as POST, with their body', async () => {
    const seen = [];
    const srv = await startServer(async (req, res) => {
      const body = await readBody(req);
      seen.push({ method: req.method, url: req.url, body });
      if (req.url === '/' || req.url.startsWith('/?')) {
        res.writeHead(301, { Location: '/home' + (req.url.slice(1) || '') });
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body>home</body></html>');
    });
    try {
      const result = await scanTarget(`http://127.0.0.1:${srv.port}`, { ...BASE_OPTS, findAll: true, signatures: [] });
      expect(result.ok).toBe(true);
      expect(result.finalUrl).toBe(`http://127.0.0.1:${srv.port}/home`);
      const posts = seen.filter((r) => r.method === 'POST');
      expect(posts.length).toBeGreaterThan(0);
      for (const p of posts) {
        expect(p.url.startsWith('/home')).toBe(true);
      }
      expect(posts.some((p) => p.body.length > 0)).toBe(true);
    } finally {
      await srv.close();
    }
  });
});

describe('attack probes are never sent to another site', () => {
  test('a target that redirects to another site gets no probes there', async () => {
    const otherHits = [];
    const other = await startServer((req, res) => {
      otherHits.push(req.url);
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html>other site</html>');
    });
    const target = await startServer((req, res) => {
      res.writeHead(302, { Location: `http://localhost:${other.port}/` });
      res.end();
    });
    try {
      const result = await scanTarget(`http://127.0.0.1:${target.port}`, { ...BASE_OPTS, findAll: true, signatures: [] });
      expect(result.ok).toBe(true);
      expect(result.crossSiteRedirect).toBe(true);
      expect(otherHits).toEqual(['/']); // the baseline only
      expect(result.reasons.some((r) => /redirects to another site/.test(r.message))).toBe(true);
    } finally {
      await target.close();
      await other.close();
    }
  });

  test('a probe redirected to another site is not followed', async () => {
    const otherHits = [];
    const other = await startServer((req, res) => {
      otherHits.push(req.url);
      res.end('blocked page');
    });
    const target = await startServer((req, res) => {
      if (req.url === '/' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<html>hi</html>');
        return;
      }
      res.writeHead(302, { Location: `http://localhost:${other.port}/blocked` });
      res.end();
    });
    try {
      const result = await scanTarget(`http://127.0.0.1:${target.port}`, { ...BASE_OPTS, findAll: true, signatures: [] });
      expect(result.ok).toBe(true);
      expect(otherHits).toEqual([]);
      expect(result.reasons.some((r) => /redirected to another site/.test(r.message))).toBe(true);
    } finally {
      await target.close();
      await other.close();
    }
  });
});

describe('"blocking observed" is not claimed for signatures already on the baseline', () => {
  test('a header present on every response does not count as an active (block-page) match', async () => {
    const srv = await startServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html', 'X-Test-Edge': 'yes' });
      res.end('<html>same for everyone</html>');
    });
    const signatures = [{ name: 'TestEdge', groups: [[{ type: 'header', name: 'x-test-edge', regex: 'yes' }]] }];
    try {
      const result = await scanTarget(`http://127.0.0.1:${srv.port}`, { ...BASE_OPTS, findAll: true, signatures });
      expect(result.wafs).toEqual(['TestEdge']);
      expect(result.activeConfirmed).toEqual([]);
    } finally {
      await srv.close();
    }
  });
});

describe('cross-site results are not compared across layers', () => {
  test('no CRITICAL_ORIGIN_LEAK when the HTTP layer saw a different site', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: { cnameProviderMatches: [], ipProviderMatches: [], asn: [] },
      tlsCert: { providerMatches: [] },
      jarmIntel: { referenceMatch: null },
      httpComparable: false
    });
    expect(flags.map((f) => f.code)).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
  });
});

describe('site helper', () => {
  test.each([
    ['example.com', 'www.example.com', true],
    ['a.github.io', 'b.github.io', false],
    ['example.co.uk', 'shop.example.co.uk', true],
    ['127.0.0.1', 'localhost', false],
    ['[::1]', '::1', true]
  ])('%s vs %s -> %s', (a, b, expected) => {
    expect(sameSite(a, b)).toBe(expected);
  });
  test('IP literals are their own site', () => {
    expect(siteOf('192.0.2.1')).toBe('192.0.2.1');
  });
});

describe('target validation', () => {
  test.each([
    ['example.com', 'http://example.com'],
    ['  Example.COM  ', 'http://example.com'],
    ['https://example.com:8443/a?b=1#frag', 'https://example.com:8443/a?b=1'],
    ['2001:db8::1', 'http://[2001:db8::1]'],
    ['[2001:db8::1]:8080', 'http://[2001:db8::1]:8080'],
    ['//example.com', 'http://example.com'],
    ['HTTP://EXAMPLE.com', 'http://example.com']
  ])('%j -> %s', (input, expected) => {
    expect(normalizeTarget(input)).toBe(expected);
  });

  test.each(['ftp://example.com', 'javascript:alert(1)', 'http://', '', '   ', 'exa mple.com'])('%j is rejected', (input) => {
    expect(() => normalizeTarget(input)).toThrow();
  });

  test('credentials in the URL are rejected without echoing the password', () => {
    expect(() => normalizeTarget('http://admin:s3cret@example.com')).toThrow(/user name\/password/);
    try {
      normalizeTarget('http://admin:s3cret@example.com');
    } catch (err) {
      expect(err.message).not.toContain('s3cret');
    }
  });

  test('a CIDR block with surrounding spaces is still expanded', () => {
    expect(expandTargets([' 10.0.0.0/30 '], { permissionConfirmed: true }).length).toBeGreaterThan(0);
    expect(() => expandTargets([' 10.0.0.0/24 '], { permissionConfirmed: false })).toThrow(/authorization/);
  });
});

describe('output clean-ups found while writing the user guide', () => {
  test('a blocked probe is not listed a second time as a "response diff"', async () => {
    const srv = await startServer(async (req, res) => {
      const body = await readBody(req);
      const text = decodeURIComponent([req.url, req.headers['user-agent'], req.headers.referer, req.headers['x-forwarded-for'], req.headers.cookie, body].join('\n'));
      if (/'1'='1|<script|\.\.\/|cat \//.test(text)) {
        res.writeHead(403, { 'Content-Type': 'text/html' });
        res.end('<html><body><h1>Denied</h1></body></html>');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><p>normal page</p></body></html>');
    });
    try {
      const result = await scanTarget(`http://127.0.0.1:${srv.port}`, { ...BASE_OPTS, findAll: true, signatures: [] });
      expect(result.verdict).toBe('generic');
      expect(result.reasons.filter((r) => /changed the response/.test(r.message))).toEqual([]);
      expect(result.reasons.some((r) => /probes got block status codes/.test(r.message))).toBe(true);
    } finally {
      await srv.close();
    }
  });

  test('an IP-address target says why CNAME does not apply', async () => {
    const { buildEvidence } = await import('../../src/explain.js');
    const items = buildEvidence({
      networkChecked: true,
      dns: { cnameChain: [], resolvedIps: ['192.0.2.1'], cnameProviderMatches: [], ipProviderMatches: [], ipLiteral: true },
      dnsFailed: false,
      tlsCert: { providerMatches: [] },
      tlsFailed: false,
      http: { verdict: 'none', wafs: [] },
      signals: { cnameApplicable: false },
      breakdown: {},
      asnEnabled: false
    });
    expect(items.find((i) => i.category === 'cname').detail).toMatch(/IP address/);
  });
});
