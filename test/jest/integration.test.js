import http from 'node:http';
import { jest, beforeAll, afterAll } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget } from '../../src/detector.js';
import { WAF_SIGNATURES } from '../../src/signatures.js';

/**
 * Spins up a local HTTP server with a configurable handler, and returns its
 * base URL + a close() function. Using a REAL server (not a mocked fetch)
 * means this exercises the actual network stack, actual header parsing,
 * actual body reading — the same code path as scanning a real WAF, just
 * against a fixture we fully control instead of the live internet. This
 * makes these tests deterministic and safe to run in CI with no network
 * access to the outside world at all.
 */

beforeAll(() => {
  // Mock logger output methods so console logs are suppressed during integration tests
  jest.spyOn(logger, 'info').mockImplementation(() => {});
  jest.spyOn(logger, 'warn').mockImplementation(() => {});
  jest.spyOn(logger, 'success').mockImplementation(() => {});
  jest.spyOn(logger, 'error').mockImplementation(() => {});
});

afterAll(() => {
  // Restore original logger implementations after tests finish
  jest.restoreAllMocks();
});

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise((res) => server.close(res))
      });
    });
  });
}

const BASE_SCAN_OPTS = {
  findAll: false,
  noRedirect: false,
  testWaf: null,
  proxy: null,
  timeoutMs: 5000,
  delayMs: 0,
  baseHeaders: {}
};

describe('integration: passive signature detection against a real local server', () => {
  let server;
  afterEach(async () => {
    if (server) await server.close();
  });

  test('detects a Cloudflare-like fixture via passive header/cookie signatures alone', async () => {
    server = await startServer((req, res) => {
      res.writeHead(200, {
        'content-type': 'text/html',
        server: 'cloudflare',
        'cf-ray': '8a1b2c3d4e5f6789-SJC',
        'set-cookie': '__cf_bm=abc123; path=/; HttpOnly'
      });
      res.end('<html><body>hello</body></html>');
    });

    const result = await scanTarget(server.baseUrl, BASE_SCAN_OPTS);
    expect(result.ok).toBe(true);
    // v2.18.2 (review R-08): Cloudflare's own headers are on every response
    // through its CDN — they name the platform ("edge"), not an active WAF.
    expect(result.wafs).toContain('Cloudflare (Cloudflare Inc.)');
    expect(result.verdict).toBe('edge');
  });

  test('reports "none" for a plain server with no WAF-identifying headers at all', async () => {
    server = await startServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>plain site, nothing special</body></html>');
    });

    const result = await scanTarget(server.baseUrl, BASE_SCAN_OPTS);
    expect(result.ok).toBe(true);
    expect(result.detected).toBe(false);
    expect(result.verdict).toBe('none');
    expect(result.wafs).toEqual([]);
  });
});

describe('integration: active probing catches a WAF invisible at the passive/baseline layer', () => {
  let server;
  afterEach(async () => {
    if (server) await server.close();
  });

  test('detects via an active probe (Sucuri-style block page) when the baseline response is clean', async () => {
    server = await startServer((req, res) => {
      const url = req.url;
      // The baseline request (no probe marker) looks completely clean.
      // Only requests carrying our probe payload trigger the "WAF" fixture.
      const looksLikeProbe = url.includes('waf_probe') || (req.headers['user-agent'] ?? '').includes("1' OR '1'='1");
      if (looksLikeProbe) {
        res.writeHead(403, { 'content-type': 'text/html' });
        // Must actually match wafw00f's real Sucuri regex, which requires
        // "Access Denied" within 6 characters of the firewall title text —
        // a vaguer, more verbose block page (my first attempt at this
        // fixture) would NOT match the real, precise pattern.
        res.end('<html><head><title>Sucuri WebSite Firewall - CloudProxy - Access Denied</title></head><body>blocked</body></html>');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>totally normal homepage</body></html>');
    });

    // findAll:true forces every probe vector to run instead of stopping at
    // the first match, and since the baseline itself is clean, this proves
    // detection genuinely came from the ACTIVE probing path, not passive.
    const result = await scanTarget(server.baseUrl, { ...BASE_SCAN_OPTS, findAll: true });
    expect(result.ok).toBe(true);
    expect(result.detected).toBe(true);
    expect(result.wafs.some((w) => w.includes('Sucuri'))).toBe(true);
  });

  test('REGRESSION: a server that behaves identically for GET and POST is NOT flagged as blocking just because the method changed', async () => {
    // This guards the "clean baseline" fix: comparing a POST/JSON probe's
    // response against a GET baseline used to produce false-positive
    // "significant diffs" purely from the method change itself. A server
    // that legitimately returns the same content regardless of method
    // should NOT show significant diffs.
    server = await startServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>same response no matter what you send me</body></html>');
    });

    const result = await scanTarget(server.baseUrl, { ...BASE_SCAN_OPTS, findAll: true });
    expect(result.ok).toBe(true);
    expect(result.detected).toBe(false);
    expect(result.significantDiffs).toEqual([]);
  });

  test('REGRESSION: a transient error on the clean-baseline fetch itself must not get cached and corrupt later diffs', async () => {
    // Execution order matters here: for a given probe, the REAL probe
    // fires FIRST, and its "clean" same-method comparison baseline is only
    // fetched AFTER (see activeDetect in detector.js) if diffing needs it.
    // This fixture makes the clean-baseline fetch specifically (identified
    // by its innocuous "probe-baseline-check" marker) return a transient
    // 500, while every REAL probe gets a perfectly normal, WAF-free 200
    // identical to the GET baseline. A buggy implementation that caches
    // ANY response (even a 500) as if it were a valid "clean" baseline
    // will misdiff the real probes' normal responses against that cached
    // error, producing false-positive significant diffs across the board.
    const KNOWN_BODY = '<html>consistent content, no WAF here</html>';
    server = await startServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        if (req.method === 'GET') {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end(KNOWN_BODY);
          return;
        }
        const isCleanFetch = body.includes('probe-baseline-check');
        if (isCleanFetch) {
          res.writeHead(500, { 'content-type': 'text/html' });
          res.end('transient error on the clean-baseline fetch itself');
        } else {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end(KNOWN_BODY);
        }
      });
    });

    const result = await scanTarget(server.baseUrl, { ...BASE_SCAN_OPTS, findAll: true });
    expect(result.ok).toBe(true);
    expect(result.significantDiffs).toEqual([]);
    expect(result.detected).toBe(false);
  });

  test('a server that DOES block POST/JSON specifically is still caught, even against the clean-baseline fix', async () => {
    server = await startServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => {
        const decoded = decodeURIComponent(body);
        if (req.method === 'POST' && decoded.includes('cat /etc/passwd')) {
          res.writeHead(403, { 'content-type': 'text/html' });
          res.end('blocked: command injection pattern detected');
          return;
        }
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<html><body>normal</body></html>');
      });
    });

    const result = await scanTarget(server.baseUrl, { ...BASE_SCAN_OPTS, findAll: true });
    expect(result.ok).toBe(true);
    // The POST-vector block (200 -> 403) is still detected and recorded...
    expect(result.blockedProbes).toEqual([{ probe: expect.stringMatching(/POST/), status: 403 }]);
    // ...but since v2.11.0 ONE blocked probe is "inconclusive", not a WAF:
    // a single 403 can come from the application itself.
    expect(result.genericBlockSeen).toBe(false);
    expect(result.verdict).toBe('inconclusive');
  });
});

describe('integration: --test <WAF> single-signature mode against a real server', () => {
  let server;
  afterEach(async () => {
    if (server) await server.close();
  });

  test('only matches the specified WAF, ignoring other real signatures present in the response', async () => {
    server = await startServer((req, res) => {
      res.writeHead(200, {
        'content-type': 'text/html',
        server: 'cloudflare', // would normally match Cloudflare
        'cf-ray': 'abc123'
      });
      res.end('<html></html>');
    });

    // Ask for a WAF that is NOT present -> should report not detected,
    // even though Cloudflare signatures are clearly in the response.
    const result = await scanTarget(server.baseUrl, { ...BASE_SCAN_OPTS, testWaf: 'Sucuri CloudProxy' });
    expect(result.ok).toBe(true);
    expect(result.detected).toBe(false);
  });

  test('rejects an unknown WAF name with a clear error rather than silently scanning everything', async () => {
    server = await startServer((req, res) => {
      res.writeHead(200, {});
      res.end('ok');
    });
    const result = await scanTarget(server.baseUrl, { ...BASE_SCAN_OPTS, testWaf: 'TotallyNotARealWAF' });
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/Unknown WAF name/);
  });
});

describe('integration: network failure handling against a real (closed) port', () => {
  test('a connection refused error is reported cleanly, not thrown', async () => {
    // Port 1 is virtually guaranteed closed/refused in any sandboxed CI runner.
    const result = await scanTarget('http://127.0.0.1:1', { ...BASE_SCAN_OPTS, timeoutMs: 2000 });
    expect(result.ok).toBe(false);
    expect(typeof result.reason).toBe('string');
  });
});

describe('integration: invalid --proxy value (regression: used to throw uncaught outside the error-handling try/catch, crashing the scan)', () => {
  test('REGRESSION: an unsupported proxy protocol is reported as a clean scan failure, not thrown', async () => {
    const result = await scanTarget('https://example.com', {
      findAll: false, noRedirect: false, testWaf: null, proxy: 'socks5://127.0.0.1:1080',
      timeoutMs: 5000, delayMs: 0, baseHeaders: {}
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/Invalid --proxy value/);
  });
});

describe('integration: sanity check against the full real signature set', () => {
  test('the WAF_SIGNATURES dataset used by scanTarget by default is the full bundled 172-entry set', async () => {
    expect(WAF_SIGNATURES.length).toBeGreaterThanOrEqual(170);
  });
});