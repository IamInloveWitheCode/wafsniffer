import http from 'node:http';
import { jest, beforeAll, afterAll } from '@jest/globals';
import { parseRetryAfterMs, scanTarget } from '../../src/detector.js';
import { logger } from '../../src/logger.js';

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
      resolve({ baseUrl: `http://127.0.0.1:${port}`, close: () => new Promise((res) => server.close(res)) });
    });
  });
}

describe('parseRetryAfterMs - direct unit tests', () => {
  function fakeHeaders(value) {
    return { get: (name) => (name.toLowerCase() === 'retry-after' ? value : null) };
  }

  test('parses delay-seconds format correctly', () => {
    expect(parseRetryAfterMs(fakeHeaders('5'))).toBe(5000);
  });

  test('returns null when the header is absent', () => {
    expect(parseRetryAfterMs(fakeHeaders(null))).toBeNull();
  });

  test('caps an absurdly large delay-seconds value at MAX_RETRY_AFTER_MS (30s)', () => {
    expect(parseRetryAfterMs(fakeHeaders('999999'))).toBe(30000);
  });

  test('parses an HTTP-date format correctly', () => {
    const future = new Date(Date.now() + 10000).toUTCString();
    const result = parseRetryAfterMs(fakeHeaders(future));
    // Allow a little slack for test execution time between Date.now() calls.
    expect(result).toBeGreaterThan(8000);
    expect(result).toBeLessThanOrEqual(10000);
  });

  test('returns null for an HTTP-date that is already in the past', () => {
    const past = new Date(Date.now() - 10000).toUTCString();
    expect(parseRetryAfterMs(fakeHeaders(past))).toBeNull();
  });

  test('returns null for garbage input rather than throwing', () => {
    expect(() => parseRetryAfterMs(fakeHeaders('not-a-valid-value-at-all'))).not.toThrow();
    expect(parseRetryAfterMs(fakeHeaders('not-a-valid-value-at-all'))).toBeNull();
  });

  test('treats "Retry-After: 0" as a valid zero-wait value, not "absent"', () => {
    expect(parseRetryAfterMs(fakeHeaders('0'))).toBe(0);
  });

  test('gracefully handles a headers object with no .get method', () => {
    expect(parseRetryAfterMs({})).toBeNull();
    expect(parseRetryAfterMs(null)).toBeNull();
    expect(parseRetryAfterMs(undefined)).toBeNull();
  });
});

describe('integration: rate-limit-adaptive backoff against a real local 429 server', () => {
  let server;
  afterEach(async () => {
    if (server) await server.close();
  });

  test('honors Retry-After on the baseline request instead of failing immediately', async () => {
    let requestCount = 0;
    server = await startServer((req, res) => {
      requestCount++;
      if (requestCount === 1) {
        // First request (the baseline) gets rate-limited with a short,
        // test-friendly Retry-After so this test doesn't take 30 seconds.
        res.writeHead(429, { 'retry-after': '1', 'content-type': 'text/html' });
        res.end('rate limited');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>ok now</body></html>');
    });

    const start = Date.now();
    const result = await scanTarget(server.baseUrl, {
      findAll: false, noRedirect: false, testWaf: null, proxy: null, timeoutMs: 5000, delayMs: 0, baseHeaders: {}
    });
    const elapsed = Date.now() - start;

    expect(result.ok).toBe(true);
    // Should have actually waited close to the requested 1000ms before
    // the retry succeeded, not returned instantly with the 429 as final.
    expect(elapsed).toBeGreaterThanOrEqual(900);
    expect(requestCount).toBeGreaterThanOrEqual(2);
  }, 10000);

  test('REGRESSION: a probe response with Retry-After: 0 does not incorrectly fall back to escalating backoff (falsy-zero bug)', async () => {
    // This guards a real bug found during development: `retryAfterMs ? X : Y`
    // treats a valid `0` the same as `null` (absent), producing a misleading
    // log message even though the parsed wait time itself was correct. The
    // observable behavior this test checks is that the scan still completes
    // quickly (no multi-second escalating backoff kicks in) when the server
    // explicitly asks for a zero-length wait.
    server = await startServer((req, res) => {
      const url = req.url;
      if (url.includes('waf_probe')) {
        res.writeHead(429, { 'retry-after': '0', 'content-type': 'text/html' });
        res.end('rate limited, but zero wait requested');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>normal</body></html>');
    });

    const start = Date.now();
    const result = await scanTarget(server.baseUrl, {
      findAll: true, noRedirect: false, testWaf: null, proxy: null, timeoutMs: 5000, delayMs: 0, baseHeaders: {}
    });
    const elapsed = Date.now() - start;

    expect(result.ok).toBe(true);
    // With a correctly-parsed zero wait, the whole multi-probe scan should
    // still finish quickly; if the falsy-zero bug caused a 1-2s escalating
    // backoff per probe instead, this would take several extra seconds.
    expect(elapsed).toBeLessThan(3000);
  }, 10000);

  test('REGRESSION: the "consecutive" 429 counter resets after a successful probe, not just when Retry-After happens to be present', async () => {
    // Sequence: baseline(200) -> probe1(429, no Retry-After) -> probe2(200) -> probe3(429, no Retry-After) -> rest(200).
    // The second 429 (probe3) should escalate as if it were the FIRST
    // consecutive occurrence (~2s wait), not the second (~4s), since a
    // successful probe broke the streak in between.
    let callCount = 0;
    server = await startServer((req, res) => {
      callCount++;
      if (callCount === 1) {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<html><body>baseline</body></html>');
        return;
      }
      const probeIndex = callCount - 2;
      const status = probeIndex === 0 || probeIndex === 2 ? 429 : 200;
      res.writeHead(status, { 'content-type': 'text/html' });
      res.end(status === 429 ? 'rate limited' : '<html><body>ok</body></html>');
    });

    const start = Date.now();
    await scanTarget(server.baseUrl, {
      findAll: true, noRedirect: false, testWaf: null, proxy: null, timeoutMs: 5000, delayMs: 0, baseHeaders: {}
    });
    const elapsed = Date.now() - start;

    // With the bug: waits would be ~2000ms (2^1) + ~4000ms (2^2) = ~6000ms.
    // With the fix: both 429s are treated as "first occurrence" (streak
    // broken by the 200 in between): ~2000ms + ~2000ms = ~4000ms.
    // Assert comfortably below the buggy total to catch a regression.
    expect(elapsed).toBeLessThan(5000);
  }, 10000);
});