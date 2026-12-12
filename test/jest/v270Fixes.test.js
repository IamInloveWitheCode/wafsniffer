import http from 'node:http';
import { jest, beforeAll, afterAll } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, readBodyLimited } from '../../src/detector.js';
import { parseIpv4, parseCidr } from '../../src/ipv4.js';
import { expandCidr, expandTargets, isCidr } from '../../src/scannerPipeline.js';
import { ipInCidr, matchProvidersByIp } from '../../src/intel/providerRanges.js';
import { tlsPortFor } from '../../src/orchestrator.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(() => jest.restoreAllMocks());

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => {
          server.closeAllConnections();
          server.close(r);
        })
      });
    });
  });
}

const OPTS = { findAll: true, noRedirect: false, testWaf: null, proxy: null, timeoutMs: 5000, delayMs: 0, baseHeaders: {} };

function readBody(req) {
  return new Promise((resolve) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => resolve(b));
  });
}

// --- Issue 1: POST probes compared against a GET baseline -----------------
describe('v2.7.0 #1: no GET fallback for POST/JSON probes', () => {
  let server;
  afterEach(async () => server && (await server.close()));

  test('GET-only endpoint (POST -> 405, malicious POST -> 403) is NOT reported as WAF blocking', async () => {
    server = await startServer(async (req, res) => {
      const body = await readBody(req);
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end('<html><body>home</body></html>');
      }
      // The app rejects POST in general; payload-bearing POSTs happen to get 403
      // from the framework's own CSRF check — application behaviour, not a WAF.
      res.writeHead(body.includes('probe-baseline-check') ? 405 : 403, { 'content-type': 'text/plain' });
      res.end('nope');
    });
    const r = await scanTarget(server.baseUrl, OPTS);
    expect(r.ok).toBe(true);
    expect(r.genericBlockSeen).toBe(false);
    expect(r.verdict).toBe('none');
    expect(r.inconclusiveProbes.length).toBe(3); // form POST + 2 JSON probes
    expect(r.reasons.some((x) => x.category === 'Skipped')).toBe(true); // v2.17.0: was 'Inconclusive'
  });

  test('the clean baseline is fetched BEFORE the suspicious probe of the same kind', async () => {
    const order = [];
    server = await startServer(async (req, res) => {
      const body = await readBody(req);
      if (req.method === 'POST') order.push(body.includes('probe-baseline-check') ? 'clean' : 'probe');
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html>ok</html>');
    });
    await scanTarget(server.baseUrl, OPTS);
    expect(order[0]).toBe('clean');
    expect(order.indexOf('clean')).toBeLessThan(order.indexOf('probe'));
  });
});

// --- Issue 4: response differences alone are "inconclusive" ----------------
describe('v2.7.0 #4: blocking vs inconclusive', () => {
  let server;
  afterEach(async () => server && (await server.close()));

  test('a 200 response whose content changes with the input is INCONCLUSIVE, not a generic WAF', async () => {
    server = await startServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      // A search page echoing the query: structure changes, nothing blocked.
      const q = new URL(req.url, 'http://x').searchParams.get('waf_probe');
      res.end(q && q !== 'probe-baseline-check' ? `<html><body><h1>Results</h1><ul><li>${q.length} chars</li></ul></body></html>` : '<html><body>home</body></html>');
    });
    const r = await scanTarget(server.baseUrl, OPTS);
    expect(r.genericBlockSeen).toBe(false);
    expect(r.significantDiffs.length).toBeGreaterThan(0);
    expect(r.verdict).toBe('inconclusive');
  });

  test('a real block (403 only for payloads) is still "generic"', async () => {
    server = await startServer((req, res) => {
      const bad = (req.url.includes('waf_probe') && !req.url.includes('probe-baseline-check')) /* v2.18.0: react to the payload, not to the parameter name */;
      res.writeHead(bad ? 403 : 200, { 'content-type': 'text/html' });
      res.end(bad ? 'Request blocked' : '<html><body>home</body></html>');
    });
    const r = await scanTarget(server.baseUrl, OPTS);
    expect(r.genericBlockSeen).toBe(true);
    expect(r.verdict).toBe('generic');
  });
});

// --- Response size cap ------------------------------------------------------
describe('v2.7.0: response body size limit', () => {
  test('readBodyLimited stops at the limit and reports truncation', async () => {
    const big = new Response('a'.repeat(5000));
    const r = await readBodyLimited(big, 1000);
    expect(r.text.length).toBe(1000);
    expect(r.truncated).toBe(true);
    const small = await readBodyLimited(new Response('hello'), 1000);
    expect(small).toEqual({ text: 'hello', truncated: false });
  });

  test('a multi-byte UTF-8 body under the limit decodes intact', async () => {
    const r = await readBodyLimited(new Response('ünïcødé ✓'), 1000);
    expect(r.text).toBe('ünïcødé ✓');
  });

  test('an endless streaming response does not hang or exhaust memory', async () => {
    const server = await startServer((req, res) => {
      let stop = false;
      res.writeHead(200, { 'content-type': 'text/plain' });
      const chunk = 'x'.repeat(64 * 1024);
      const pump = () => {
        while (!stop && res.write(chunk));
        if (!stop) res.once('drain', pump);
      };
      res.on('close', () => (stop = true));
      pump();
    });
    const started = Date.now();
    try {
      const r = await scanTarget(server.baseUrl, { ...OPTS, findAll: false, timeoutMs: 10000 });
      expect(r.ok).toBe(true);
      expect(Date.now() - started).toBeLessThan(10000); // capped reads, not timeouts
    } finally {
      await server.close();
    }
  }, 30000);
});

// --- Rate limiting -------------------------------------------------------------
describe('v2.7.0: repeated 429s stop active probing early', () => {
  test('stops after 3 consecutive 429 probes instead of sleeping through all of them', async () => {
    let probes = 0;
    let limited = false;
    const server = await startServer((req, res) => {
      const isProbe = (req.url.includes('waf_probe') && !req.url.includes('probe-baseline-check')) /* v2.18.0: react to the payload, not to the parameter name */;
      if (isProbe) probes++;
      // v2.18.1: a real rate limiter — once the first probe arrives, EVERY
      // request (clean twins too) gets 429. (429 only on attack-looking
      // requests is a different case, see v2181Fixes D-12.)
      if (isProbe) limited = true;
      res.writeHead(limited ? 429 : 200, limited ? { 'retry-after': '0' } : { 'content-type': 'text/html' });
      res.end('ok');
    });
    try {
      const r = await scanTarget(server.baseUrl, OPTS);
      expect(r.rateLimitedEarlyStop).toBe(true);
      expect(probes).toBe(3);
    } finally {
      await server.close();
    }
  });
});

// --- Issue 2: CIDR validation --------------------------------------------------
describe('v2.7.0 #2: strict IPv4/CIDR validation', () => {
  test('REGRESSION: 999.999.999.999/30 is rejected instead of wrapping into real addresses', () => {
    expect(isCidr('999.999.999.999/30')).toBe(true); // routed to CIDR handling...
    expect(() => expandCidr('999.999.999.999/30')).toThrow(/Invalid IPv4 address/); // ...and rejected
    expect(() => expandTargets(['999.999.999.999/30'], { permissionConfirmed: true })).toThrow();
  });

  test('other malformed CIDRs are rejected', () => {
    for (const bad of ['256.0.0.0/24', '10.0.0/24', '010.0.0.0/30', '10.0.0.0/33', '10.0.0.0/-1', '10.0.0.0/']) {
      expect(() => expandCidr(bad)).toThrow();
    }
  });

  test('valid CIDRs still expand correctly', () => {
    expect(expandCidr('192.0.2.0/30')).toEqual(['192.0.2.1', '192.0.2.2']);
    expect(expandCidr('192.0.2.7/32')).toEqual(['192.0.2.7']);
    expect(expandCidr('192.0.2.0/31')).toEqual(['192.0.2.0', '192.0.2.1']);
  });

  test('parseIpv4 / parseCidr', () => {
    expect(parseIpv4('255.255.255.255')).toBe(0xffffffff);
    expect(parseIpv4('1.2.3')).toBeNull();
    expect(parseIpv4('1..2.3')).toBeNull();
    expect(parseIpv4('01.2.3.4')).toBeNull();
    expect(parseCidr('10.0.0.0/8')).toMatchObject({ prefix: 8, network: 0x0a000000 });
    expect(parseCidr('10.0.0.0/40')).toBeNull();
  });
});

// --- Issue 5: provider range matching -------------------------------------------
describe('v2.7.0 #5: ipInCidr validates its inputs', () => {
  test('invalid prefixes and addresses never match', () => {
    expect(ipInCidr('10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(ipInCidr('10.1.2.3', '10.0.0.0/40')).toBe(false);
    expect(ipInCidr('10.1.2.3', '10.0.0.0/-8')).toBe(false);
    expect(ipInCidr('10.1.2.3', '2606:4700::/32')).toBe(false);
    expect(ipInCidr('1..2.3', '0.0.0.0/0')).toBe(false);
  });

  test('embedded Cloudflare ranges still match (compiled-range path)', async () => {
    expect(await matchProvidersByIp('104.16.0.1', { includeDynamic: false })).toContain('Cloudflare');
    expect(await matchProvidersByIp('192.0.2.1', { includeDynamic: false })).toEqual([]);
    expect(await matchProvidersByIp('not-an-ip', { includeDynamic: false })).toEqual([]);
  });
});

// --- Issue 3: TLS port follows the URL ---------------------------------------------
describe('v2.7.0 #3: TLS layer uses the URL port', () => {
  test('tlsPortFor', () => {
    expect(tlsPortFor(new URL('https://example.com:8443/x'))).toBe(8443);
    expect(tlsPortFor(new URL('https://example.com/'))).toBe(443);
    expect(tlsPortFor(new URL('https://example.com:443/'))).toBe(443);
    expect(tlsPortFor(new URL('http://example.com/'))).toBe(443);
    // v2.11.0: a plain-HTTP service on a custom port is not paired with whatever is on 443
    expect(tlsPortFor(new URL('http://example.com:8080/'))).toBeNull();
  });
});

// --- Review pass (performance / loops) -----------------------------------------
import { getTimingConfig } from '../../src/config/timing.js';
import { diffResponses } from '../../src/diff.js';

describe('v2.7.0 review: timing profiles', () => {
  test('REGRESSION: -T 0 is Paranoid, not silently Normal', () => {
    expect(getTimingConfig('0').name).toBe('Paranoid');
    expect(getTimingConfig(0).threads).toBe(1);
    expect(getTimingConfig('5').name).toBe('Insane');
    expect(getTimingConfig('9').name).toBe('Insane'); // clamped
    expect(getTimingConfig('abc').name).toBe('Normal'); // only junk falls back
  });
});

describe('v2.7.0 review: diff caching gives identical results', () => {
  test('repeated comparisons against the same baseline are stable', () => {
    const h = new Headers({ 'content-type': 'text/html' });
    const base = { status: 200, body: '<html><p>a</p></html>', headers: h };
    const same = { status: 200, body: '<html><p>b</p></html>', headers: h };
    const changed = { status: 200, body: '<html><div>a</div><div>b</div></html>', headers: h };
    const first = diffResponses(base, changed);
    expect(first.structureChanged).toBe(true);
    expect(diffResponses(base, same).structureChanged).toBe(false);
    expect(diffResponses(base, changed)).toEqual(first);
  });
});

describe('v2.7.0 review: probes dropped at the network level', () => {
  test('stops after 3 consecutive failed probes instead of waiting out every timeout', async () => {
    let probeHits = 0;
    const server = await startServer((req, res) => {
      if ((req.url.includes('waf_probe') && !req.url.includes('probe-baseline-check')) /* v2.18.0: react to the payload, not to the parameter name */) {
        probeHits++;
        req.socket.destroy(); // WAF-style connection drop
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html>ok</html>');
    });
    try {
      const r = await scanTarget(server.baseUrl, OPTS);
      expect(r.ok).toBe(true);
      expect(r.probeFailureEarlyStop).toBe(true);
      expect(probeHits).toBe(3);
      expect(r.reasons.some((x) => /connection reset\/timeout/.test(x.message))).toBe(true);
    } finally {
      await server.close();
    }
  });
});
