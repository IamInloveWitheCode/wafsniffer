/**
 * v2.18.1 — fixes for the third independent review (detection D-xx and
 * outputs/CLI/docs O-xx findings on 2.18.0). Local servers only (127.0.0.1),
 * documentation addresses and example.* names.
 */
import http from 'node:http';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { jest, beforeAll, afterAll, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, closeProxyAgents } from '../../src/detector.js';
import { WAF_SIGNATURES } from '../../src/signatures.js';
import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';
import { analyzeDns } from '../../src/intel/dns.js';
import { setDynamicRangesForTests } from '../../src/intel/providerRanges.js';
import { toExecutiveSummary } from '../../src/exporters.js';
import { renderText } from '../../src/output.js';
import { buildEvidence } from '../../src/explain.js';
import { outcomeOf } from '../../bench/run.js';

const CLI = fileURLToPath(new URL('../../src/cli.js', import.meta.url));

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});

const OPTS = { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0, signatures: WAF_SIGNATURES };
const PAGE = (title, extra = '') => `<!doctype html><html><head><title>${title}</title></head><body><h1>${title}</h1><p>Welcome.</p>${extra}</body></html>`;
const widget = () => `<ul>${'<li>post</li>'.repeat(1 + Math.floor(Math.random() * 6))}</ul>`;
const ATTACK = /'\s*or\s*'1'|<script|\.\.\/|;\s*cat\s/i;
const attacked = (req, body) => {
  try {
    return ATTACK.test(decodeURIComponent(`${req.url}\n${req.headers['user-agent'] ?? ''}\n${req.headers.referer ?? ''}\n${req.headers.cookie ?? ''}\n${req.headers['x-forwarded-for'] ?? ''}\n${body}`.replace(/\+/g, ' ')));
  } catch {
    return false;
  }
};
const hasQuote = (req) => decodeURIComponent(req.url).includes("'");
const F5 = '<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your administrator.<br><br>Your support ID is: 1234567890123456789</body></html>';

function serve(handler) {
  return new Promise((resolve) => {
    let n = 0;
    const srv = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => handler(req, body, res, ++n));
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
const send = (res, status, headers, body, reason) => {
  if (reason) res.writeHead(status, reason, { 'content-type': 'text/html', ...headers });
  else res.writeHead(status, { 'content-type': 'text/html', ...headers });
  res.end(body);
};
async function scanWith(handler, opts = {}) {
  const s = await serve(handler);
  try {
    return await scanTarget(s.url, { ...OPTS, ...opts });
  } finally {
    await s.close();
  }
}

describe('D-01: a platform header + ONE application 403 is not a named WAF', () => {
  test.each([
    ['Via: 1.1 google', { via: '1.1 google' }],
    ['Envoy', { server: 'envoy' }],
    ['LiteSpeed', { server: 'LiteSpeed' }],
    ['Varnish', { 'x-varnish': '1 2' }],
    ['OpenResty', { server: 'openresty/1.25.3.1' }]
  ])('%s', async (_name, headers) => {
    const r = await scanWith((req, b, res) => send(res, hasQuote(req) ? 403 : 200, headers, PAGE(hasQuote(req) ? 'Invalid input' : 'Home')));
    expect(['none', 'inconclusive']).toContain(r.verdict);
    expect(r.activeConfirmed).toEqual([]);
  });

  test('the same platform blocking EVERY attack is named by its own block rule, without the 90% block-page claim', async () => {
    const r = await scanWith((req, b, res) => send(res, attacked(req, b) ? 403 : 200, { server: 'openresty/1.25.3.1' }, PAGE(attacked(req, b) ? 'Forbidden' : 'Home')));
    expect(r.verdict).toBe('detected');
    expect(r.wafs).toContain('Open-Resty Lua Nginx (FLOSS)');
    expect(r.activeConfirmed).toEqual([]);
    expect(r.blockedProbes.length).toBeGreaterThanOrEqual(2);
  });
});

describe('D-02 / D-13: vendor names that are part of the site', () => {
  test('footer naming Sophos and Barracuda + one 403 -> not those vendors', async () => {
    const footer = '<footer>Reseller of <a href=https://www.sophos.com/>Sophos</a> and Barracuda Networks</footer>';
    const r = await scanWith((req, b, res) => send(res, hasQuote(req) ? 403 : 200, {}, PAGE(hasQuote(req) ? 'Invalid input' : 'Home', footer)));
    expect(r.wafs).toEqual([]);
  });

  test('404 root page mentioning "Safeline Logistics" -> not Safeline', async () => {
    const r = await scanWith((req, b, res) => send(res, 404, {}, PAGE('Not found', '<footer>Safeline Logistics Ltd</footer>')));
    expect(r.wafs).toEqual([]);
  });
});

describe('D-03: a known 200 block page is found on a page that changes every load', () => {
  test('F5 ASM 200 block page on a rotating-widget page -> detected (5 runs)', async () => {
    for (let i = 0; i < 5; i++) {
      const r = await scanWith((req, b, res) => send(res, 200, {}, attacked(req, b) ? F5 : PAGE('Home', widget())));
      expect(r.wafs).toContain('BIG-IP AppSec Manager (F5 Networks)');
    }
  });
});

describe('D-04: a CDN fingerprint no longer stops probing', () => {
  test.each([
    ['CloudFront', { server: 'CloudFront', 'x-amz-cf-id': 'abc==' }],
    ['Fastly', { 'x-served-by': 'cache-fra123-FRA' }]
  ])('%s + a WAF blocking every attack -> WAF verdict, probes sent', async (_n, headers) => {
    const r = await scanWith((req, b, res) => send(res, attacked(req, b) ? 403 : 200, headers, PAGE(attacked(req, b) ? 'Request blocked' : 'Home')));
    expect(r.probesSent).toBe(true);
    expect(r.verdict).toBe('generic'); // v2.18.2 (R-04): a Generic WAF behind the CDN, not "the CDN is the WAF"
    expect(r.wafs).toEqual([]);
    expect(r.edge.length).toBe(1);
    expect(r.blockedProbes.length).toBeGreaterThanOrEqual(5);
  });

  test('CDN only, blocking not tested -> label says so', () => {
    const txt = renderText([{ target: 'https://x.example', ok: true, http: { verdict: 'edge', wafs: ['Fastly (Fastly CDN)'], probesSent: false }, confidence: 20, risk: 'Low' }], { useColors: false });
    expect(txt).toMatch(/CDN\/EDGE IDENTIFIED \(blocking not tested\)/);
    expect(txt).toMatch(/CDN\/edge : Fastly/);
  });
});

describe('D-05 / D-06: edge vs WAF classification', () => {
  test('AWS WAF block header on a 200 response -> AWS WAF detected', async () => {
    const r = await scanWith((req, b, res) => (attacked(req, b) ? send(res, 200, { 'x-blocked-by-waf': 'Blocked_by_custom_response_for_AWSManagedRules' }, PAGE('Sorry')) : send(res, 200, {}, PAGE('Home'))));
    expect(r.verdict).toBe('detected');
    expect(r.wafs).toEqual(['AWS WAF (Amazon)']);
    expect(r.activeConfirmed).toEqual(['AWS WAF (Amazon)']);
  });

  test('xVarnish-WAF rejecting the scanner itself -> detected, not edge', async () => {
    const r = await scanWith((req, b, res) => send(res, 403, {}, PAGE('Request rejected by xVarnish-WAF')));
    expect(r.verdict).toBe('detected');
  });

  test.each([
    ['AkamaiGHost', { server: 'AkamaiGHost' }, 'edge'],
    ['Azure Front Door', { 'x-azure-ref': '0abc' }, 'edge'],
    ['Vercel', { server: 'Vercel', 'x-vercel-id': 'fra1::abc' }, 'edge'],
    ['ExpressionEngine cookie', { 'set-cookie': 'exp_last_visit=1700000000; path=/' }, 'none'],
    ['Citrix NSC_ cookie', { 'set-cookie': 'NSC_web-vserver=ffffffff09; path=/' }, 'none'],
    ['Barracuda LB cookie', { 'set-cookie': 'BNI_persistence=abc; path=/' }, 'none']
  ])('%s on an ordinary page -> %s', async (_n, headers, verdict) => {
    const r = await scanWith((req, b, res) => send(res, 200, headers, PAGE('Home')));
    expect(r.verdict).toBe(verdict);
  });
});

describe('D-07: status rules outside 403/406/419/501/999 can match', () => {
  test('DenyALL: 200 "Condition Intercepted"', async () => {
    const r = await scanWith((req, b, res) => (attacked(req, b) ? send(res, 200, {}, PAGE('Home'), 'Condition Intercepted') : send(res, 200, {}, PAGE('Home'))));
    expect(r.wafs).toEqual(['DenyALL (Rohde & Schwarz CyberSecurity)']);
  });

  test('WebKnight: 404 "Hack Not Found"', async () => {
    const r = await scanWith((req, b, res) => (attacked(req, b) ? send(res, 404, {}, '', 'Hack Not Found') : send(res, 200, {}, PAGE('Home'))));
    expect(r.wafs).toEqual(['WebKnight (AQTRONIX)']);
  });
});

describe('D-08 / D-09 / D-10 / D-11: cross-layer findings', () => {
  const noDns = { cnameChain: [], resolvedIps: ['203.0.113.40'], cnameProviderMatches: [], ipProviderMatches: [], asn: [], asnProviderMatches: [] };
  const tls = { providerMatches: [] };
  const jarm = { method: 'jarm', jarm: null };

  test('an F5 ASM block page no longer also matches Instart DX', async () => {
    const r = await scanWith((req, b, res) => send(res, 200, {}, attacked(req, b) ? F5 : PAGE('Home')));
    expect(r.wafs).toEqual(['BIG-IP AppSec Manager (F5 Networks)']);
  });

  test('DDoS-Guard on A records with ASN "other" -> data gap, not High exposure', () => {
    const flags = runDiscrepancyRules({ http: { detected: true, wafs: ['DDoS-GUARD (DDOS-GUARD CORP.)'], verdict: 'detected' }, dns: { ...noDns, asn: [{ ip: '203.0.113.40', asn: 57724, kind: 'other' }] }, tlsCert: tls, jarmIntel: jarm });
    expect(flags.map((f) => f.code)).toEqual(['EDGE_NOT_VERIFIABLE']);
  });

  test('Cloudflare (address-verifiable) on "other" ASN stays High', () => {
    const flags = runDiscrepancyRules({ http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'], verdict: 'detected' }, dns: { ...noDns, asn: [{ ip: '203.0.113.40', asn: 64500, kind: 'other' }] }, tlsCert: tls, jarmIntel: jarm });
    expect(flags[0]).toMatchObject({ code: 'POTENTIAL_ORIGIN_EXPOSURE', severity: 'high' });
  });

  test('edge verdict + matching transport -> CDN_CONFIRMED, never a WAF finding', () => {
    const flags = runDiscrepancyRules({ http: { detected: true, wafs: ['Fastly (Fastly CDN)'], verdict: 'edge' }, dns: { ...noDns, ipProviderMatches: ['Fastly'] }, tlsCert: tls, jarmIntel: jarm });
    const codes = flags.map((f) => f.code);
    expect(codes).toContain('CDN_CONFIRMED');
    expect(codes).not.toContain('CONSISTENT_WAF_DEPLOYMENT');
    expect(codes).not.toContain('NO_EDGE_FOOTPRINT');
  });

  test('IP-literal target: unavailable range lists are reported; internal literals download nothing', async () => {
    setDynamicRangesForTests({ 'AWS CloudFront': null, Google: null });
    try {
      const d = await analyzeDns('13.32.99.10', { includeDynamicIpRanges: true });
      expect(d.ipRangesUnavailable).toEqual(['AWS CloudFront', 'Google']);
      const local = await analyzeDns('10.1.2.3', { includeDynamicIpRanges: true });
      expect(local.ipRangesUnavailable).toEqual([]);
    } finally {
      setDynamicRangesForTests(null);
    }
  });

  test('O-15: localhost is loopback, not a DNS query', async () => {
    const resolver = { resolveCname: () => Promise.reject(new Error('must not be called')), resolve4: () => Promise.reject(new Error('must not be called')), resolve6: () => Promise.reject(new Error('must not be called')) };
    const d = await analyzeDns('localhost', { resolver, includeDynamicIpRanges: true });
    expect(d.resolvedIps).toEqual(['127.0.0.1']);
    expect(d.error).toBeUndefined();
  });
});

describe('D-12 / D-14 / N14: rate limits and flaky blocks', () => {
  test('429 only on attack-looking requests -> inconclusive, with that reason', async () => {
    const r = await scanWith((req, b, res) => (attacked(req, b) ? send(res, 429, {}, PAGE('Blocked')) : send(res, 200, {}, PAGE('Home'))));
    expect(r.verdict).toBe('inconclusive');
    expect(r.attack429Probes.length).toBeGreaterThan(0);
    expect(r.reasons.map((x) => x.message).join(' ')).toMatch(/429 Too Many Requests only on attack-looking requests/);
  });

  test('fixed-window limiter answering 403 -> never generic (10 runs)', async () => {
    for (let i = 0; i < 10; i++) {
      const hits = [];
      const r = await scanWith((req, b, res) => {
        const now = Date.now();
        while (hits.length && now - hits[0] > 1000) hits.shift();
        hits.push(now);
        send(res, hits.length > 3 ? 403 : 200, {}, PAGE(hits.length > 3 ? 'Slow down' : 'Home'));
      });
      expect(r.verdict).not.toBe('generic');
    }
  }, 120000);

  test('one bad backend behind a round-robin balancer (every 3rd request 403) -> not generic', async () => {
    const r = await scanWith((req, b, res, n) => send(res, n % 3 === 0 ? 403 : 200, {}, PAGE(n % 3 === 0 ? 'Forbidden' : 'Home')));
    expect(r.verdict).not.toBe('generic');
  });
});

describe('outputs', () => {
  test('O-06 / O-09: edge results counted apart; no average when nothing was scanned', () => {
    const s = toExecutiveSummary([
      { target: 'a', ok: true, http: { verdict: 'edge', wafs: ['Netlify (Netlify)'] }, confidence: 20, risk: 'Low', discrepancies: [] },
      { target: 'b', ok: true, http: { verdict: 'detected', wafs: ['Cloudflare (Cloudflare Inc.)'] }, confidence: 80, risk: 'Low', discrepancies: [] }
    ]);
    expect(s.vendor_distribution).toEqual({ 'Cloudflare (Cloudflare Inc.)': 1 });
    expect(s.edge_vendor_distribution).toEqual({ 'Netlify (Netlify)': 1 });
    expect(toExecutiveSummary([{ target: 'x', ok: false }]).average_confidence_pct).toBeNull();
  });

  test('O-07: passive HTTP evidence says blocking was not tested', () => {
    const ev = buildEvidence({ networkChecked: true, dns: { cnameChain: [], resolvedIps: [] }, tlsCert: {}, http: { wafs: [], probesSent: false }, signals: { httpMatchStrength: 'none' }, breakdown: {} });
    expect(ev.find((e) => e.category === 'http').detail).toBe('no signature on the normal page (blocking not tested)');
  });

  test('O-14: "edge:<vendor>" expectations in the real-world benchmark', () => {
    expect(outcomeOf({ truth: 'waf', expectVendor: 'Netlify', expectEdge: true }, { ok: true, verdict: 'edge', wafs: ['Netlify (Netlify)'] })).toBe('TP');
    expect(outcomeOf({ truth: 'waf', expectVendor: 'Netlify', expectEdge: true }, { ok: true, verdict: 'none', wafs: [] })).toBe('FN');
  });

  const run = (args) =>
    new Promise((resolve) => execFile(process.execPath, [CLI, ...args], { timeout: 60000 }, (e, stdout, stderr) => resolve({ code: e ? e.code : 0, out: stdout + stderr, stdout })));

  test('O-04: credentials to a public plain-http target are warned about; O-18: --list with -o is refused', async () => {
    const r = await run(['http://203.0.113.9', '--bearer', 'tok', '--i-have-permission', '--no-colors', '--http-only', '--timeout', '1']);
    expect(r.out).toMatch(/will be sent UNENCRYPTED/);
    const l = await run(['--list', '-o', '-.json']);
    expect(l.code).toBe(1);
    expect(l.out).toMatch(/can't be combined with -o/);
  }, 90000);

  test('O-17: "-o -x.txt" is a file name: logs stay on stdout', async () => {
    const s = await serve((req, b, res) => send(res, 200, {}, PAGE('Home')));
    const os = await import('node:os');
    const path = await import('node:path');
    const fs = await import('node:fs');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'o17-'));
    try {
      const r = await new Promise((resolve) =>
        execFile(process.execPath, [CLI, s.url, '--i-have-permission', '--no-colors', '--http-only', '-o', '-x.txt'], { cwd: dir, timeout: 60000 }, (e, stdout) => resolve({ stdout }))
      );
      expect(r.stdout).toMatch(/Results written to -x\.txt/);
      expect(fs.existsSync(path.join(dir, '-x.txt'))).toBe(true);
    } finally {
      await s.close();
    }
  }, 70000);
});
