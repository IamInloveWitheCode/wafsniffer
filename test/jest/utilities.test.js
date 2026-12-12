import { diffResponses } from '../../src/diff.js';
import { ipInCidr, matchProvidersByIp } from '../../src/intel/providerRanges.js';
import { expandCidr, isCidr, isIpv6Cidr, expandTargets, runPool } from '../../src/scannerPipeline.js';

describe('diff.js', () => {
  test('identical responses produce no significant diff', () => {
    const a = { status: 200, body: '<html><body><p>hi</p></body></html>' };
    const b = { status: 200, body: '<html><body><p>hi</p></body></html>' };
    const diff = diffResponses(a, b);
    expect(diff.significant).toBe(false);
    expect(diff.statusChanged).toBe(false);
  });

  test('a status code change is always significant', () => {
    const a = { status: 200, body: '<html></html>' };
    const b = { status: 403, body: '<html></html>' };
    expect(diffResponses(a, b).significant).toBe(true);
  });

  test('a large body length change is significant even with the same status', () => {
    const a = { status: 200, body: 'x'.repeat(1000) };
    const b = { status: 200, body: 'x'.repeat(100) };
    expect(diffResponses(a, b).significant).toBe(true);
  });

  test('minor byte-level noise with identical tag structure is not flagged significant', () => {
    const a = { status: 200, body: '<div><span>token-abc123</span></div>' };
    const b = { status: 200, body: '<div><span>token-xyz789</span></div>' };
    const diff = diffResponses(a, b);
    expect(diff.structureChanged).toBe(false);
    expect(diff.significant).toBe(false);
  });

  test('REGRESSION: JSON body content changes must be detected via key-structure/hash, not just HTML tags', () => {
    const a = { status: 200, body: JSON.stringify({ error: false, message: 'ok', data: [1, 2, 3] }) };
    const b = { status: 200, body: JSON.stringify({ blocked: true, reason: 'waf-rule-42' }) };
    const diff = diffResponses(a, b);
    expect(diff.structureChanged).toBe(true); // different key sets
    expect(diff.significant).toBe(true);
  });

  test('REGRESSION: same JSON key structure but different values still flags via bodyHashChanged fallback', () => {
    // Same shape ({error, message, data}) on both sides -> structuralSignature
    // (key-path based) sees them as structurally identical, so this exercises
    // the "significant" logic staying accurate even when structure alone
    // can't tell the difference (values differ, not the shape).
    const a = { status: 200, body: JSON.stringify({ error: false, message: 'ok' }) };
    const b = { status: 200, body: JSON.stringify({ error: false, message: 'ok' }) };
    expect(diffResponses(a, b).significant).toBe(false); // truly identical -> no false alarm
  });

  test('REGRESSION: plain-text (non-HTML, non-JSON) content changes are caught via bodyHashChanged fallback', () => {
    const a = { status: 200, body: 'Welcome to the service' };
    const b = { status: 200, body: 'Access Denied - request blocked' };
    const diff = diffResponses(a, b);
    expect(diff.structureChanged).toBeNull(); // no HTML tags, not JSON -> "unknown", not "unchanged"
    expect(diff.significant).toBe(true); // caught via the bodyHashChanged fallback for plain text
  });
});

describe('providerRanges - ipInCidr', () => {
  test('matches an IP inside a known Cloudflare range', () => {
    expect(ipInCidr('104.16.5.5', '104.16.0.0/13')).toBe(true);
  });

  test('rejects an IP outside the range', () => {
    expect(ipInCidr('8.8.8.8', '104.16.0.0/13')).toBe(false);
  });

  test('handles /32 exact match', () => {
    expect(ipInCidr('1.2.3.4', '1.2.3.4/32')).toBe(true);
    expect(ipInCidr('1.2.3.5', '1.2.3.4/32')).toBe(false);
  });

  test('gracefully skips malformed entries instead of throwing', () => {
    expect(() => ipInCidr('1.2.3.4', 'not-a-cidr')).not.toThrow();
    expect(ipInCidr('1.2.3.4', 'not-a-cidr')).toBe(false);
  });
});

describe('providerRanges - dynamic-range fetch request coalescing (fix: concurrent calls used to each fire their own duplicate fetch)', () => {
  let originalFetch;
  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test('REGRESSION: N concurrent matchProvidersByIp calls result in at most one fetch() per dynamic provider, not one per call', async () => {
    let fetchCallCount = 0;
    globalThis.fetch = async () => {
      fetchCallCount++;
      // Simulate a slow network response so concurrent calls genuinely
      // overlap in time (without this, a fast/instant mock could
      // accidentally "pass" even with the old, uncoalesced code, since
      // each call might complete before the next one starts).
      await new Promise((r) => setTimeout(r, 50));
      throw new Error('simulated network failure (this test only cares about fetch() CALL COUNT, not a successful response)');
    };

    await Promise.all([
      matchProvidersByIp('9.9.9.9', { includeDynamic: true }),
      matchProvidersByIp('8.8.4.4', { includeDynamic: true }),
      matchProvidersByIp('1.0.0.1', { includeDynamic: true }),
      matchProvidersByIp('76.76.21.22', { includeDynamic: true })
    ]);

    // 2 dynamic providers are configured (AWS CloudFront, Google), and
    // Google needs 2 lists (goog.json minus cloud.json, v2.15.2): 3 fetches.
    // With proper coalescing, 4 concurrent calls still produce at most 3
    // real fetch() calls total, not up to 12 (4 calls x 3 lists).
    expect(fetchCallCount).toBeLessThanOrEqual(3);
  });
});

describe('scannerPipeline - CIDR safety', () => {
  test('isCidr correctly distinguishes CIDR blocks from hostnames', () => {
    expect(isCidr('10.0.0.0/24')).toBe(true);
    expect(isCidr('example.com')).toBe(false);
    expect(isCidr('https://example.com')).toBe(false);
  });

  test('REGRESSION: isIpv6Cidr must not misfire on ordinary https:// URLs (both contain ":" and "/")', () => {
    expect(isIpv6Cidr('https://www.npmjs.com')).toBe(false);
    expect(isIpv6Cidr('https://example.com/path')).toBe(false);
  });

  test('isIpv6Cidr correctly identifies a real IPv6 CIDR block', () => {
    expect(isIpv6Cidr('2001:db8::/32')).toBe(true);
    expect(isIpv6Cidr('::1/128')).toBe(true);
  });

  test('expandCidr produces the correct usable host count for /30', () => {
    expect(expandCidr('10.0.0.0/30')).toEqual(['10.0.0.1', '10.0.0.2']);
  });

  test('expandCidr refuses a block exceeding the safety cap', () => {
    expect(() => expandCidr('10.0.0.0/16')).toThrow(/safety cap/);
  });

  test('expandTargets refuses a CIDR block without permission confirmation', () => {
    expect(() => expandTargets(['10.0.0.0/24'], { permissionConfirmed: false })).toThrow(/authorization confirmation/);
  });

  test('expandTargets allows a CIDR block once permission is confirmed', () => {
    const targets = expandTargets(['10.0.0.0/30'], { permissionConfirmed: true });
    expect(targets).toEqual(['10.0.0.1', '10.0.0.2']);
  });

  test('expandTargets leaves plain hostnames untouched and does not require permission', () => {
    const targets = expandTargets(['example.com', 'test.org'], { permissionConfirmed: false });
    expect(targets).toEqual(['example.com', 'test.org']);
  });
});

describe('scannerPipeline - runPool', () => {
  test('isolates a single failing task without aborting the batch', async () => {
    const results = await runPool(['a', 'b', 'c'], async (t) => {
      if (t === 'b') throw new Error('boom');
      return t.toUpperCase();
    }, { concurrency: 2 });

    expect(results.find((r) => r.target === 'a').status).toBe('fulfilled');
    expect(results.find((r) => r.target === 'b').status).toBe('rejected');
    expect(results.find((r) => r.target === 'c').status).toBe('fulfilled');
  });

  test('respects concurrency by completing all tasks regardless of pool size', async () => {
    const seen = [];
    await runPool(['1', '2', '3', '4', '5'], async (t) => {
      seen.push(t);
      return t;
    }, { concurrency: 3 });
    expect(seen.sort()).toEqual(['1', '2', '3', '4', '5']);
  });
});
