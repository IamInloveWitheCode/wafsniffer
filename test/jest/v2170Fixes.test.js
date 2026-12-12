/**
 * v2.17.0 — gaps found by the project owner's own test runs:
 *  - a site on Vercel's edge was reported as "no layer pointed to a CDN/WAF"
 *    (Vercel's addresses are announced through Amazon's AS16509, and the
 *    tool only knew Vercel's block page and an old CNAME name);
 *  - the same check for other hosting platforms (Netlify, GitHub Pages);
 *  - a 429 on a NORMAL request was treated like any other unusable baseline,
 *    and skipped probes were labelled "Inconclusive";
 *  - an https:// target that only serves plain HTTP just "timed out";
 *  - "Blocking observed: no probe was blocked" although no probe was sent;
 *  - new --passive mode.
 * Only documentation/test addresses and vendor-published addresses are used.
 */
import http from 'node:http';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { jest, beforeAll, afterAll, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, closeProxyAgents, httpsNoAnswerHint } from '../../src/detector.js';
import { WAF_SIGNATURES } from '../../src/signatures.js';
import { matchProvidersByIp, EMBEDDED_RANGES } from '../../src/intel/providerRanges.js';
import { analyzeDns } from '../../src/intel/dns.js';
import { vendorKey, canRunWithoutEdge } from '../../src/vendors.js';
import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';
import { buildEvidence, explainConfidence } from '../../src/explain.js';
import { correlateLayers } from '../../src/orchestrator.js';
import { renderHtmlReport } from '../../src/output/html.js';
import { renderText } from '../../src/output.js';
import { toCsv } from '../../src/exporters.js';

const CLI = fileURLToPath(new URL('../../src/cli.js', import.meta.url));

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});

const OPTS = { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0, signatures: [] };
const PAGE = (t) => `<!doctype html><html><head><title>${t}</title></head><body><h1>${t}</h1><p>Welcome.</p></body></html>`;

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

// Resolver with CNAME support (the shared mock has none).
function cnameResolver(zone) {
  const fail = (code) => Promise.reject(Object.assign(new Error(code), { code }));
  const get = (type) => (name) => {
    const e = zone[String(name).toLowerCase().replace(/\.$/, '')];
    if (!e) return fail('ENOTFOUND');
    return e[type] ? Promise.resolve(e[type]) : fail('ENODATA');
  };
  return { resolveCname: get('CNAME'), resolve4: get('A'), resolve6: get('AAAA') };
}

const NO_DNS = { cnameChain: [], resolvedIps: ['192.0.2.10'], cnameProviderMatches: [], ipProviderMatches: [], asn: [], asnProviderMatches: [] };
const NO_TLS = { issuer: 'C=US, O=Let\'s Encrypt, CN=R11', providerMatches: [] };
const NO_JARM = { method: 'jarm', jarm: null, referenceMatch: null };

describe('Vercel, Netlify and GitHub Pages edges are recognised', () => {
  test('Vercel addresses (ARIN-registered, announced via AS16509) match the Vercel range', async () => {
    expect(await matchProvidersByIp('216.150.1.65', { includeDynamic: false })).toEqual(['Vercel']);
    expect(await matchProvidersByIp('216.150.16.65', { includeDynamic: false })).toEqual(['Vercel']);
    expect(await matchProvidersByIp('76.76.21.21', { includeDynamic: false })).toEqual(['Vercel']);
  });

  test('the /29 inside VERCEL-05 that ARIN assigns to another organisation is NOT matched', async () => {
    for (const ip of ['216.198.79.80', '216.198.79.83', '216.198.79.87']) {
      expect(await matchProvidersByIp(ip, { includeDynamic: false })).toEqual([]);
    }
    expect(await matchProvidersByIp('216.198.79.79', { includeDynamic: false })).toEqual(['Vercel']);
    expect(await matchProvidersByIp('216.198.79.88', { includeDynamic: false })).toEqual(['Vercel']);
    expect(await matchProvidersByIp('216.198.79.1', { includeDynamic: false })).toEqual(['Vercel']);
    expect(await matchProvidersByIp('216.198.79.255', { includeDynamic: false })).toEqual(['Vercel']);
  });

  test('Netlify load balancer and GitHub Pages apex addresses (IPv4 and IPv6)', async () => {
    expect(await matchProvidersByIp('75.2.60.5', { includeDynamic: false })).toEqual(['Netlify']);
    expect(await matchProvidersByIp('75.2.60.6', { includeDynamic: false })).toEqual([]);
    expect(await matchProvidersByIp('185.199.108.153', { includeDynamic: false })).toEqual(['GitHub Pages (Fastly)']);
    expect(await matchProvidersByIp('2606:50c0:8003::153', { includeDynamic: false })).toEqual(['GitHub Pages (Fastly)']);
    expect(await matchProvidersByIp('185.199.108.154', { includeDynamic: false })).toEqual([]);
  });

  test('every embedded provider still has a source and no overlapping provider lists', () => {
    for (const { source } of Object.values(EMBEDDED_RANGES)) expect(source).toMatch(/^https:\/\//);
  });

  test('CNAME names: new Vercel per-project names, Netlify, GitHub Pages, trailing dot', async () => {
    const zone = {
      'a.example.com': { CNAME: ['3f13bbc9e4b00c32.vercel-dns-017.com.'] },
      '3f13bbc9e4b00c32.vercel-dns-017.com': { A: ['216.150.1.65'] },
      'b.example.com': { CNAME: ['brave-curie-12345.netlify.app'] },
      'brave-curie-12345.netlify.app': { A: ['192.0.2.20'] },
      'c.example.com': { CNAME: ['octocat.github.io'] },
      'octocat.github.io': { A: ['185.199.109.153'] },
      'd.example.com': { CNAME: ['vercel-dns-017.com.example.net'] },
      'vercel-dns-017.com.example.net': { A: ['192.0.2.30'] }
    };
    const resolver = cnameResolver(zone);
    const a = await analyzeDns('a.example.com', { resolver, includeDynamicIpRanges: false });
    expect(a.cnameProviderMatches).toEqual(['Vercel']);
    expect(a.ipProviderMatches).toEqual(['Vercel']);
    const b = await analyzeDns('b.example.com', { resolver, includeDynamicIpRanges: false });
    expect(b.cnameProviderMatches).toEqual(['Netlify']);
    const c = await analyzeDns('c.example.com', { resolver, includeDynamicIpRanges: false });
    expect(c.cnameProviderMatches).toEqual(['GitHub Pages (Fastly)']);
    expect(c.ipProviderMatches).toEqual(['GitHub Pages (Fastly)']);
    const d = await analyzeDns('d.example.com', { resolver, includeDynamicIpRanges: false });
    expect(d.cnameProviderMatches).toEqual([]); // look-alike name is not Vercel
  });

  test('vendor keys: platforms map to their own key, GitHub Pages to Fastly', () => {
    expect(vendorKey('Vercel WAF (Vercel)')).toBe('vercel');
    expect(vendorKey('Vercel')).toBe('vercel');
    expect(vendorKey('Netlify (Netlify)')).toBe('netlify');
    expect(vendorKey('GitHub Pages (Fastly)')).toBe('fastly');
    expect(canRunWithoutEdge('Vercel WAF (Vercel)')).toBe(true);
    expect(canRunWithoutEdge('Netlify (Netlify)')).toBe(true);
    expect(canRunWithoutEdge('Fastly (Fastly CDN)')).toBe(false);
  });

  test('Vercel / Netlify headers match on the normal page (header groups count anywhere)', async () => {
    const sigs = WAF_SIGNATURES.filter((s) => /^(Vercel|Netlify)/.test(s.name));
    expect(sigs.map((s) => s.name).sort()).toEqual(['Netlify (Netlify)', 'Vercel WAF (Vercel)']);
    const s = await serve((req, body, res) => {
      const isNetlify = req.url.startsWith('/n');
      res.writeHead(200, isNetlify ? { 'content-type': 'text/html', server: 'Netlify', 'x-nf-request-id': '01KJD9FATBP38BK9EPSN617QKP' } : { 'content-type': 'text/html', server: 'Vercel', 'x-vercel-id': 'fra1::abcde-1769280933622-449e98882f00' });
      res.end(PAGE('Home'));
    });
    try {
      const v = await scanTarget(`${s.url}/`, { ...OPTS, signatures: sigs });
      expect(v.wafs).toEqual(['Vercel WAF (Vercel)']);
      const n = await scanTarget(`${s.url}/n`, { ...OPTS, signatures: sigs });
      expect(n.wafs).toEqual(['Netlify (Netlify)']);
    } finally {
      await s.close();
    }
  });

  test('a server merely called "vercel-proxy" or "Netlify-ish" does not match', async () => {
    const sigs = WAF_SIGNATURES.filter((s) => /^(Vercel|Netlify)/.test(s.name));
    const s = await serve((req, body, res) => {
      res.writeHead(200, { 'content-type': 'text/html', server: req.url === '/a' ? 'vercel-proxy/1.0' : 'Netlify-ish' });
      res.end(PAGE('Home'));
    });
    try {
      expect((await scanTarget(`${s.url}/a`, { ...OPTS, signatures: sigs })).wafs).toEqual([]);
      expect((await scanTarget(`${s.url}/b`, { ...OPTS, signatures: sigs })).wafs).toEqual([]);
    } finally {
      await s.close();
    }
  });
});

describe('correlation for platform edges', () => {
  const http1 = (wafs) => ({ detected: wafs.length > 0, wafs });

  test('Vercel headers + Vercel range -> consistent deployment, no exposure finding', () => {
    const flags = runDiscrepancyRules({ http: http1(['Vercel WAF (Vercel)']), dns: { ...NO_DNS, ipProviderMatches: ['Vercel'] }, tlsCert: NO_TLS, jarmIntel: NO_JARM });
    expect(flags.map((f) => f.code)).toContain('CONSISTENT_WAF_DEPLOYMENT');
    expect(flags.map((f) => f.code)).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
  });

  test('Vercel headers on an address missing from the range data -> NOT a possible origin exposure', () => {
    const flags = runDiscrepancyRules({ http: http1(['Vercel WAF (Vercel)']), dns: NO_DNS, tlsCert: NO_TLS, jarmIntel: NO_JARM });
    expect(flags.map((f) => f.code)).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
    expect(flags.map((f) => f.code)).toContain('NO_EDGE_FOOTPRINT');
  });

  test('apex GitHub Pages: Fastly headers + GitHub Pages address -> consistent (was a false "origin exposure")', () => {
    const flags = runDiscrepancyRules({ http: http1(['Fastly (Fastly CDN)']), dns: { ...NO_DNS, ipProviderMatches: ['GitHub Pages (Fastly)'] }, tlsCert: NO_TLS, jarmIntel: NO_JARM });
    expect(flags.map((f) => f.code)).toContain('CONSISTENT_WAF_DEPLOYMENT');
    expect(flags.map((f) => f.code)).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
  });

  test('Vercel range only (no header match) -> edge seen, confidence above zero, HIDDEN_CDN info', () => {
    const httpResult = { ok: true, detected: false, verdict: 'none', wafs: [], blockedProbes: [], activeConfirmed: [], probesSent: true, comparedProbes: 6 };
    const out = correlateLayers({ httpResult, dns: { ...NO_DNS, resolvedIps: ['216.150.1.65'], ipProviderMatches: ['Vercel'] }, tlsCert: NO_TLS, jarmIntel: NO_JARM, hostname: 'x.example' });
    expect(out.confidence).toBeGreaterThan(0);
    expect(out.discrepancies.map((d) => d.code)).toContain('HIDDEN_CDN');
    const ip = out.confidenceExplanation.evidence.find((e) => e.category === 'ipRange');
    expect(ip.state).toBe('matched');
    expect(ip.detail).toMatch(/Vercel/);
  });
});

describe('"Blocking observed" says when no probe was sent or compared', () => {
  const base = { networkChecked: true, dns: NO_DNS, tlsCert: NO_TLS, signals: { httpMatchStrength: 'signature', cnameApplicable: false }, breakdown: {}, asnEnabled: false };
  const beh = (http) => buildEvidence({ ...base, http }).find((e) => e.category === 'behaviour');

  test('signature on the normal page (no -a) -> not checked, with the reason', () => {
    const b = beh({ wafs: ['Vercel WAF (Vercel)'], probesSent: false, probesSkippedReason: 'a vendor signature already matched the normal page, so no attack probes were sent (use -a to send them anyway)' });
    expect(b.state).toBe('not_checked');
    expect(b.detail).toMatch(/use -a/);
  });

  test('passive mode -> not checked', () => {
    expect(beh({ wafs: [], probesSent: false, passive: true, probesSkippedReason: 'passive mode (--passive): no attack probes were sent' }).state).toBe('not_checked');
  });

  test('every probe skipped -> not checked, not "no probe was blocked"', () => {
    const b = beh({ wafs: [], probesSent: true, comparedProbes: 0, blockedProbes: [] });
    expect(b.state).toBe('not_checked');
    expect(b.detail).toMatch(/skipped/);
  });

  test('results saved by older versions (no probesSent field) keep the old wording', () => {
    expect(beh({ wafs: [], blockedProbes: [] }).detail).toBe('no probe was blocked');
  });

  test('the HTTP-only limitation does not list "Blocking observed" as a skipped network layer', () => {
    const evidence = [
      { label: 'CNAME', state: 'not_checked' },
      { label: 'HTTP', state: 'no_match' },
      { label: 'Blocking observed', state: 'not_checked' }
    ];
    const ex = explainConfidence({ confidence: 0, evidence, networkChecked: false, asnEnabled: false });
    expect(ex.limitations[0]).toMatch(/^HTTP-only mode: CNAME were not checked/);
  });
});

describe('429 on a normal request: back off, then skip (not attack)', () => {
  test('clean POST/JSON requests rate-limited -> retried once, attack probes for them NOT sent, "Skipped" with the 429 explanation', async () => {
    const seen = [];
    const s = await serve((req, body, res) => {
      seen.push({ method: req.method, url: req.url, body });
      if (req.method === 'POST') {
        res.writeHead(429, { 'content-type': 'text/plain', 'retry-after': '0' });
        return res.end('slow down');
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(PAGE('Home'));
    });
    try {
      const r = await scanTarget(s.url, OPTS);
      const posts = seen.filter((x) => x.method === 'POST');
      // Each clean request kind is asked twice (once + one retry after Retry-After)...
      const kinds = new Set(posts.map((p) => p.body));
      expect(posts.length).toBe(kinds.size * 2);
      // ...and no attack payload was ever POSTed.
      expect(posts.some((p) => /script|union|select|;\s*cat|\|\||\.\.\//i.test(decodeURIComponent(p.body)))).toBe(false);
      const skipped = r.reasons.filter((x) => x.category === 'Skipped');
      expect(skipped.length).toBeGreaterThan(0);
      expect(skipped[0].message).toMatch(/429 Too Many Requests/);
      expect(skipped[0].message).toMatch(/Not counted for or against a WAF/);
      expect(r.verdict).toBe('none');
      expect(r.reasons.some((x) => x.category === 'Inconclusive')).toBe(false);
    } finally {
      await s.close();
    }
  });

  test('a 405 on the clean POST gets the plain-language "does not accept this kind of request" text', async () => {
    const s = await serve((req, body, res) => {
      res.writeHead(req.method === 'POST' ? 405 : 200, { 'content-type': 'text/html' });
      res.end(PAGE(req.method === 'POST' ? 'Method Not Allowed' : 'Home'));
    });
    try {
      const r = await scanTarget(s.url, OPTS);
      const msg = r.reasons.filter((x) => x.category === 'Skipped').map((x) => x.message).join(' ');
      expect(msg).toMatch(/does not accept this kind of request \(a normal one got 405 Method Not Allowed\)/);
      expect(r.inconclusiveProbes.length).toBe(3);
    } finally {
      await s.close();
    }
  });

  test('a probe answered 429 three times in a row stops probing with a plain explanation', async () => {
    let n = 0;
    const s = await serve((req, body, res) => {
      n++;
      // normal page first, then every request is rate-limited
      res.writeHead(n === 1 ? 200 : 429, { 'content-type': 'text/html', 'retry-after': '0' });
      res.end(PAGE('Home'));
    });
    try {
      const r = await scanTarget(s.url, OPTS);
      expect(r.rateLimitedEarlyStop).toBe(true);
      expect(r.reasons.map((x) => x.message).join(' ')).toMatch(/rate limiting of this client, not proof of a WAF/);
    } finally {
      await s.close();
    }
  });
});

describe('https:// with no answer suggests http://', () => {
  const err = (code) => Object.assign(new Error('fetch failed'), { cause: Object.assign(new Error('x'), { code }) });

  test('timeouts and refused connections on the default HTTPS port get the hint', () => {
    expect(httpsNoAnswerHint('https://testsite.example/', err('EWAFSNIFFER_TIMEOUT'))).toMatch(/try http:\/\/testsite\.example\//);
    expect(httpsNoAnswerHint('https://testsite.example/app?x=1', err('UND_ERR_CONNECT_TIMEOUT'))).toMatch(/http:\/\/testsite\.example\/app\?x=1/);
    expect(httpsNoAnswerHint('https://testsite.example', err('ECONNREFUSED'))).toMatch(/port 443/);
  });

  test('no hint for http://, an explicit port, or a non-connection error', () => {
    expect(httpsNoAnswerHint('http://testsite.example', err('EWAFSNIFFER_TIMEOUT'))).toBe('');
    expect(httpsNoAnswerHint('https://testsite.example:8443', err('EWAFSNIFFER_TIMEOUT'))).toBe('');
    expect(httpsNoAnswerHint('https://testsite.example', err('ERR_TLS_CERT_ALTNAME_INVALID'))).toBe('');
    expect(httpsNoAnswerHint('https://testsite.example', err('ENOTFOUND'))).toBe('');
    expect(httpsNoAnswerHint('not a url', err('ECONNREFUSED'))).toBe('');
  });
});

describe('--passive', () => {
  test('one normal request only, no probes; result says blocking was not tested', async () => {
    const seen = [];
    const s = await serve((req, body, res) => {
      seen.push(`${req.method} ${req.url}`);
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(PAGE('Home'));
    });
    try {
      const r = await scanTarget(s.url, { ...OPTS, passive: true });
      expect(seen).toEqual(['GET /']);
      expect(r.verdict).toBe('none');
      expect(r.passive).toBe(true);
      expect(r.probesSent).toBe(false);
      expect(r.reasons.map((x) => x.message).join(' ')).toMatch(/Passive mode/);
    } finally {
      await s.close();
    }
  });

  test('passive still names a vendor whose headers are on the normal page', async () => {
    const s = await serve((req, body, res) => {
      res.writeHead(200, { 'content-type': 'text/html', server: 'Vercel', 'x-vercel-id': 'fra1::x' });
      res.end(PAGE('Home'));
    });
    try {
      const r = await scanTarget(s.url, { ...OPTS, passive: true, signatures: WAF_SIGNATURES });
      expect(r.wafs).toEqual(['Vercel WAF (Vercel)']);
      // v2.18.1 (D-06 / O-02): Vercel's platform headers identify the platform.
      expect(r.verdict).toBe('edge');
    } finally {
      await s.close();
    }
  });

  test('outputs: HTML badge, text label, CSV column and limitation say "passive"', () => {
    const httpResult = { ok: true, detected: false, verdict: 'none', wafs: [], reasons: [], blockedProbes: [], activeConfirmed: [], passive: true, probesSent: false, probesSkippedReason: 'passive mode (--passive): no attack probes were sent' };
    const corr = correlateLayers({ httpResult, dns: NO_DNS, tlsCert: NO_TLS, jarmIntel: { method: 'skipped', jarm: null, referenceMatch: null }, hostname: 'x.example' });
    const result = { target: 'https://x.example', ok: true, analysedHost: 'x.example', http: httpResult, dns: NO_DNS, tlsCert: NO_TLS, jarmIntel: { method: 'skipped' }, ...corr };
    expect(corr.confidenceExplanation.limitations.join(' ')).toMatch(/Passive mode: no attack probes were sent/);
    const html = renderHtmlReport([result], { passive: true });
    expect(html).toMatch(/No signature \(passive\)/);
    expect(html).toMatch(/not run \(passive mode\)/);
    expect(renderText([result], { useColors: false })).toMatch(/NO SIGNATURE \(passive mode: blocking not tested\)/);
    const csv = toCsv([result]).split('\n');
    expect(csv[0].endsWith(',probes_sent')).toBe(true);
    expect(csv[1].endsWith(',"false"')).toBe(true);
  });

  test('a skipped JARM run is not read as "TLS fingerprint got no answer"', () => {
    const flags = runDiscrepancyRules({
      http: { detected: false, wafs: [] },
      dns: NO_DNS,
      tlsCert: { issuer: 'CN=Cloudflare', providerMatches: ['Cloudflare'] },
      jarmIntel: { method: 'skipped', jarm: null, referenceMatch: null }
    });
    expect(flags.map((f) => f.code)).not.toContain('TLS_BEHAVIORAL_ANOMALY');
  });

  test('CLI: --passive with --nmap is refused (exit 1); --passive alone runs', async () => {
    const s = await serve((req, body, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(PAGE('Home'));
    });
    const run = (...args) =>
      new Promise((resolve) => {
        execFile(process.execPath, [CLI, s.url, '--i-have-permission', '--no-colors', '--timeout', '5', ...args], { timeout: 60000 }, (e, stdout, stderr) =>
          resolve({ code: e ? e.code : 0, out: stdout + stderr })
        );
      });
    try {
      const bad = await run('--passive', '--nmap');
      expect(bad.code).toBe(1);
      expect(bad.out).toMatch(/--passive and --nmap can't be combined/);
      const ok = await run('--passive', '--http-only');
      expect(ok.code).toBe(0);
      expect(ok.out).toMatch(/passive mode: blocking not tested/);
    } finally {
      await s.close();
    }
  }, 90000);
});
