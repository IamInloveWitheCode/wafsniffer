import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { jest, beforeAll, afterAll } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { parseNmapArgs, runNmapScan } from '../../src/intel/nmapScanner.js';
import { findSlowPatterns, loadSignaturesWithMeta, WAF_SIGNATURES } from '../../src/signatures.js';
import { isInternalIp, hostIsInternal } from '../../src/netGuard.js';
import { parseIpv6, parseCidr6, inCidr6, embeddedIpv4 } from '../../src/ipv6.js';
import { scanTarget, setNetGuardForTests } from '../../src/detector.js';
import { renderHtmlReport } from '../../src/output/html.js';
import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(() => jest.restoreAllMocks());

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ port, url: `http://127.0.0.1:${port}`, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) });
    });
  });
}
const OPTS = { findAll: true, noRedirect: false, timeoutMs: 5000, delayMs: 0, baseHeaders: {} };

describe('#1 --nmap-args allowlist', () => {
  test('safe flags pass, in comma, space or = form', () => {
    expect(parseNmapArgs('-sV,-T4 --top-ports=100 --host-timeout 30s')).toEqual(['-sV', '-T4', '--top-ports', '100', '--host-timeout', '30s']);
    expect(parseNmapArgs(undefined)).toEqual([]);
  });
  test.each([
    ['10.0.0.0/8', /extra targets/],
    ['-iL,/tmp/hosts', /input-list/],
    ['-iR 1000', /random-target|input-list/],
    ['-oN /tmp/out', /output/],
    ['--append-output', /output/],
    ['--script=vuln', /NSE scripts/],
    ['-sC', /NSE scripts/],
    ['-A', /NSE scripts/],
    ['--datadir /etc', /not in the allowed list/],
    ['--top-ports abc', /valid value/]
  ])('refuses %s', (arg, msg) => {
    expect(() => parseNmapArgs(arg)).toThrow(msg);
  });
  test('the scanner re-validates, so library callers cannot bypass the CLI', async () => {
    await expect(runNmapScan('https://example.com', { nmapArgs: ['-iR', '5'] })).rejects.toThrow(/refused/);
  });
});

describe('#2 regex safety (ReDoS)', () => {
  test('every bundled signature pattern is fast on adversarial input', () => {
    expect(findSlowPatterns(WAF_SIGNATURES)).toEqual([]);
  });
  test('REGRESSION: the three pre-v2.11.0 quadratic patterns are detected', () => {
    const old = ['(.*)?powercdn.com(.*)?', '([0-9\\.]+?)? \\w+?\\.cloudfront\\.net \\(Cloudfront\\)', '(\\w+\\.)?airee\\.cloud'];
    const slow = findSlowPatterns([{ name: 'old', groups: [old.map((regex) => ({ type: 'header', regex }))] }]);
    expect(slow.map((x) => x.pattern).sort()).toEqual([...old].sort());
  });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sig-'));
  const write = (name, regex) => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, JSON.stringify([{ name: 'Test WAF', groups: [[{ type: 'body', regex }]] }]));
    return p;
  };
  test('a custom file with a slow regex is refused at load time', () => {
    expect(() => loadSignaturesWithMeta(write('slow.json', '(a+)+$'))).toThrow(/possible ReDoS/);
  });
  test('a custom file with an invalid regex names the signature', () => {
    expect(() => loadSignaturesWithMeta(write('bad.json', '(unclosed'))).toThrow(/Test WAF.*invalid regex/);
  });
  test('a normal custom file loads', () => {
    expect(loadSignaturesWithMeta(write('ok.json', 'blocked by test waf')).signatures).toHaveLength(1);
  });
});

describe('#3 redirect guard', () => {
  test('isInternalIp covers private, loopback, link-local/metadata, CGNAT and IPv6 ranges', () => {
    for (const ip of ['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '127.0.0.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1']) {
      expect([ip, isInternalIp(ip)]).toEqual([ip, true]);
    }
    for (const ip of ['8.8.8.8', '172.32.0.1', '104.16.0.1', '2606:4700::1111', '100.128.0.1']) {
      expect([ip, isInternalIp(ip)]).toEqual([ip, false]);
    }
  });
  test('hostIsInternal resolves names (and treats localhost as internal)', async () => {
    expect(await hostIsInternal('localhost')).toBe(true);
    expect(await hostIsInternal('[::1]')).toBe(true);
    expect(await hostIsInternal('app.example', { lookup: async () => ['93.184.216.34', '10.0.0.5'] })).toBe(true);
    expect(await hostIsInternal('app.example', { lookup: async () => ['93.184.216.34'] })).toBe(false);
  });

  test('a "public" target redirecting to an internal address is NOT followed', async () => {
    let internalHits = 0;
    const internal = await new Promise((resolve) => {
      const srv = http.createServer((req, res) => { internalHits++; res.end('metadata'); });
      srv.listen(0, '0.0.0.0', () => resolve({ port: srv.address().port, close: () => new Promise((r) => { srv.closeAllConnections(); srv.close(r); }) }));
    });
    const pub = await startServer((req, res) => { res.writeHead(302, { location: `http://metadata.test:${internal.port}/latest/meta-data/` }); res.end(); });
    // 127.0.0.1 plays the public target; metadata.test resolves to 127.0.0.2, which plays "internal".
    setNetGuardForTests({ classify: (ip) => ip === '127.0.0.2', resolve: async (h) => (h === 'metadata.test' ? ['127.0.0.2'] : ['127.0.0.1']) });
    try {
      const r = await scanTarget(pub.url, OPTS);
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/redirect guard: metadata\.test resolves to internal address 127\.0\.0\.2/);
      expect(internalHits).toBe(0);
    } finally {
      setNetGuardForTests();
      await pub.close();
      await internal.close();
    }
  });

  test('an internal target you chose yourself may redirect internally (internal pentest)', async () => {
    const b = await startServer((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<html>ok</html>'); });
    const a = await startServer((req, res) => { res.writeHead(301, { location: `http://localhost:${b.port}/` }); res.end(); });
    try {
      const r = await scanTarget(a.url, { ...OPTS, findAll: false });
      expect(r.ok).toBe(true);
    } finally {
      await a.close();
      await b.close();
    }
  });

  test('credentials are not forwarded to a different origin; POST becomes GET on 303', async () => {
    const seen = [];
    const b = await startServer((req, res) => {
      seen.push({ method: req.method, cookie: req.headers.cookie, auth: req.headers.authorization, ua: req.headers['user-agent'] });
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html>ok</html>');
    });
    const a = await startServer((req, res) => {
      res.writeHead(req.method === 'POST' ? 303 : 302, { location: `http://localhost:${b.port}/landing` });
      res.end();
    });
    try {
      await scanTarget(a.url, { ...OPTS, findAll: false, baseHeaders: { Cookie: 'session=secret', Authorization: 'Bearer t0k3n' } });
      expect(seen.length).toBeGreaterThan(0);
      for (const s of seen) {
        expect(s.cookie).toBeUndefined();
        expect(s.auth).toBeUndefined();
        expect(s.ua).toBeTruthy(); // non-credential headers are still sent
        expect(s.method).toBe('GET'); // POST probes became GET after 303
      }
    } finally {
      await a.close();
      await b.close();
    }
  });

  test('redirect loops stop after 10 hops', async () => {
    const a = await startServer((req, res) => { res.writeHead(302, { location: '/again' }); res.end(); });
    try {
      const r = await scanTarget(a.url, OPTS);
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/Too many redirects/);
    } finally {
      await a.close();
    }
  });
});

describe('#5 Generic WAF needs 2+ blocked probes; 429 is not blocking', () => {
  test('a server that 403s every attack-like probe -> generic, with the probes listed', async () => {
    const s = await startServer((req, res) => {
      const bad = (req.url.includes('waf_probe') && !req.url.includes('probe-baseline-check')) /* v2.18.0: react to the payload, not to the parameter name */;
      res.writeHead(bad ? 403 : 200, { 'content-type': 'text/html' });
      res.end(bad ? 'no' : '<html>home</html>');
    });
    try {
      const r = await scanTarget(s.url, OPTS);
      expect(r.verdict).toBe('generic');
      expect(r.blockedProbes.length).toBeGreaterThanOrEqual(2);
      expect(r.reasons.find((x) => x.category === 'Generic WAF').message).toMatch(/^\d+ probes got block status codes/);
    } finally {
      await s.close();
    }
  });
  test('429 on every probe is rate limiting, not a WAF verdict', async () => {
    const s = await startServer((req, res) => {
      const bad = (req.url.includes('waf_probe') && !req.url.includes('probe-baseline-check')) /* v2.18.0: react to the payload, not to the parameter name */;
      res.writeHead(bad ? 429 : 200, bad ? { 'retry-after': '0' } : { 'content-type': 'text/html' });
      res.end(bad ? '' : '<html>home</html>');
    });
    try {
      const r = await scanTarget(s.url, OPTS);
      expect(r.genericBlockSeen).toBe(false);
      expect(r.blockedProbes).toEqual([]);
      expect(r.verdict).not.toBe('generic');
    } finally {
      await s.close();
    }
  });
});

describe('#4 / #15 HTML report hardening', () => {
  const base = {
    target: 'https://a.example', ok: true, http: { wafs: [], verdict: 'none', reasons: [] },
    dns: { cnameChain: [], resolvedIps: ['1.2.3.4'], cnameProviderMatches: [], ipProviderMatches: [],
      asn: [{ ip: '1.2.3.4', asn: 64500, name: 'X', country: 'ZZ', kind: 'something-new' }] },
    tlsCert: { providerMatches: [] }, jarmIntel: {}, discrepancies: [], confidence: 0, risk: 'Low'
  };
  test('an ASN entry with an unknown "kind" no longer crashes the report', () => {
    const html = renderHtmlReport([base]);
    expect(html).toContain('AS64500 X (ZZ)');
    expect(html).toContain('unclassified');
  });
  test('CSP allows only the report\'s own script, by hash (no unsafe-inline scripts)', () => {
    const html = renderHtmlReport([base]);
    const csp = /Content-Security-Policy" content="([^"]+)"/.exec(html)[1];
    expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/);
    const script = /<script>([\s\S]*)<\/script>/.exec(html)[1];
    expect(csp).toContain(`script-src 'sha256-${createHash('sha256').update(script).digest('base64')}'`);
  });
});

describe('#8 (review claim checked) HIDDEN_CDN with a footprintless WAF', () => {
  test('does not fire when an appliance WAF was detected behind a CDN', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['ModSecurity (SpiderLabs)'] },
      dns: { cnameProviderMatches: ['Cloudflare'], ipProviderMatches: [] },
      tlsCert: { providerMatches: [] },
      jarmIntel: { method: 'jarm' }
    });
    expect(flags.map((f) => f.code)).toEqual(['LAYERED_PROTECTION']);
  });
});


describe('v2.14.0: redirect guard hardening', () => {
  test('REGRESSION: IPv4 inside IPv6 in every notation is decoded before classification', () => {
    const internal = ['::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:a00:1', '::ffff:a9fe:a9fe', '0:0:0:0:0:ffff:7f00:1', '::ffff:0:7f00:1',
      '64:ff9b::7f00:1', '::127.0.0.1', '2002:7f00:1::', '2002:a9fe:a9fe::1', '[::ffff:a9fe:a9fe]', '::', 'ff02::1', 'fec0::1'];
    const external = ['::ffff:808:808', '64:ff9b::808:808', '2002:808:808::', '2606:4700::1111', '2001:4860:4860::8888'];
    for (const a of internal) expect([a, isInternalIp(a)]).toEqual([a, true]);
    for (const a of external) expect([a, isInternalIp(a)]).toEqual([a, false]);
  });

  test('Node\'s URL parser turns dotted mapped addresses into hex — both are caught', () => {
    const host = new URL('http://[::ffff:169.254.169.254]/').hostname;
    expect(host).toBe('[::ffff:a9fe:a9fe]');
    expect(isInternalIp(host)).toBe(true);
  });

  test('ipv6 helpers', () => {
    expect(parseIpv6('::1')).toBe(1n);
    expect(parseIpv6('1::')).toBe(1n << 112n);
    expect(parseIpv6('fe80::1%eth0')).toBeNull();
    expect(parseIpv6('1:2:3')).toBeNull();
    expect(inCidr6(parseIpv6('2a06:98c7::1'), parseCidr6('2a06:98c0::/29'))).toBe(true);
    expect(inCidr6(parseIpv6('2a06:98c8::1'), parseCidr6('2a06:98c0::/29'))).toBe(false);
    expect(parseCidr6('::/129')).toBeNull();
    expect(embeddedIpv4(parseIpv6('2002:c000:0201::'))).toBe('192.0.2.1');
  });

  test('hostIsInternal fails closed: unresolvable or empty answers count as internal', async () => {
    expect(await hostIsInternal('x.test', { lookup: async () => { throw new Error('SERVFAIL'); } })).toBe(true);
    expect(await hostIsInternal('x.test', { lookup: async () => [] })).toBe(true);
    expect(await hostIsInternal('x.test', { lookup: async () => ['93.184.216.34'] })).toBe(false);
  });

  const listenAll = (handler) =>
    new Promise((resolve) => {
      const srv = http.createServer(handler);
      srv.listen(0, '0.0.0.0', () => resolve({ port: srv.address().port, close: () => new Promise((r) => { srv.closeAllConnections(); srv.close(r); }) }));
    });

  test('a redirect to a hex-mapped IPv6 literal is not followed', async () => {
    const pub = await startServer((req, res) => { res.writeHead(302, { location: 'http://[::ffff:169.254.169.254]/latest/meta-data/' }); res.end(); });
    setNetGuardForTests({ classify: (ip) => (ip === '127.0.0.1' ? false : isInternalIp(ip)) });
    try {
      const r = await scanTarget(pub.url, OPTS);
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/internal address \[::ffff:a9fe:a9fe\] was not followed/);
    } finally {
      setNetGuardForTests();
      await pub.close();
    }
  });

  test('DNS rebinding: a target that passes the first check but resolves internal at connect time is blocked', async () => {
    let hits = 0;
    const srv = await listenAll((req, res) => { hits++; res.end('internal'); });
    let lookups = 0;
    // First answer public (the up-front check), every later answer internal (the connection).
    setNetGuardForTests({ classify: (ip) => ip === '127.0.0.2', resolve: async () => (lookups++ === 0 ? ['198.51.100.10'] : ['127.0.0.2']) });
    try {
      const r = await scanTarget(`http://rebind.test:${srv.port}/`, { ...OPTS, findAll: false });
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/redirect guard: rebind\.test resolves to internal address 127\.0\.0\.2/);
      expect(hits).toBe(0);
      expect(lookups).toBeGreaterThanOrEqual(2); // checked again at connect time, not cached
    } finally {
      setNetGuardForTests();
      await srv.close();
    }
  });

  test('mixed answers (one public, one internal address) are blocked', async () => {
    const pub = await startServer((req, res) => { res.writeHead(302, { location: 'http://mixed.test:8081/' }); res.end(); });
    setNetGuardForTests({ classify: (ip) => ip === '10.0.0.5', resolve: async (h) => (h === 'mixed.test' ? ['198.51.100.10', '10.0.0.5'] : ['127.0.0.1']) });
    try {
      const r = await scanTarget(pub.url, OPTS);
      expect(r.reason).toMatch(/mixed\.test resolves to internal address 10\.0\.0\.5/);
    } finally {
      setNetGuardForTests();
      await pub.close();
    }
  });
});

describe('v2.14.1: HTTP layer independent of Node\'s built-in fetch', () => {
  test('scans still work when the global fetch is unusable (Node 23+/24 bundle a different undici)', async () => {
    const s = await startServer((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<html>ok</html>'); });
    const original = globalThis.fetch;
    globalThis.fetch = () => { throw new Error('global fetch must not be used by the HTTP layer'); };
    setNetGuardForTests({ classify: (ip) => (ip === '127.0.0.1' || ip === '::1' ? false : isInternalIp(ip)) }); // guarded path, real resolver
    try {
      const r = await scanTarget(`http://localhost:${s.port}/`, { ...OPTS, findAll: false });
      expect(r.ok).toBe(true);
    } finally {
      globalThis.fetch = original;
      setNetGuardForTests();
      await s.close();
    }
  });

  test('network errors show the real cause instead of a bare "fetch failed"', async () => {
    // A port that was free a moment ago: nothing listens there now.
    const tmp = await startServer(() => {});
    const closedPort = tmp.port;
    await tmp.close();
    const r = await scanTarget(`http://127.0.0.1:${closedPort}/`, { ...OPTS, findAll: false, timeoutMs: 3000 });
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/fetch failed — ECONNREFUSED/);
    // and fetch's blocked ports are named too
    const bad = await scanTarget('http://127.0.0.1:1/', { ...OPTS, findAll: false, timeoutMs: 3000 });
    expect(bad.reason).toMatch(/bad port/);
  });
});
