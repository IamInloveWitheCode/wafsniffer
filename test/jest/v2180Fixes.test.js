/**
 * v2.18.0 — fixes for the second independent three-reviewer audit
 * (detection D-xx, security S-xx, outputs/CLI/docs O-xx).
 * Only local servers (127.0.0.1), documentation addresses and example.* names.
 */
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { jest, beforeAll, afterAll, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, closeProxyAgents, httpsNoAnswerHint } from '../../src/detector.js';
import { WAF_SIGNATURES, nestedRepetition, patternInputs, loadSignatures } from '../../src/signatures.js';
import { MULTI_VECTOR_PROBES } from '../../src/probes.js';
import { classifyIssuer, issuerOrganisation } from '../../src/intel/tlsCert.js';
import { correlateLayers, runFullScan } from '../../src/orchestrator.js';
import { buildEvidence } from '../../src/explain.js';
import { matchMailProvider } from '../../src/intel/mailProviders.js';
import { analyzeDns } from '../../src/intel/dns.js';
import { jsonNestingExceeds, diffResponses } from '../../src/diff.js';
import { expandTargets, normalizeTarget } from '../../src/scannerPipeline.js';
import { renderText } from '../../src/output.js';
import { renderHtmlReport } from '../../src/output/html.js';
import { validateOutputPath } from '../../src/cli.js';
import { runCorrelation } from '../../bench/run.js';

const CLI = fileURLToPath(new URL('../../src/cli.js', import.meta.url));
const SAMPLE_SCRIPT = fileURLToPath(new URL('../../scripts/make-sample-report.js', import.meta.url));

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});

const OPTS = { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0 };
const PAGE = (title, extra = '') => `<!doctype html><html><head><title>${title}</title></head><body><h1>${title}</h1><p>Welcome.</p>${extra}</body></html>`;
const ATTACK = /'\s*or\s*'1'|<script|\.\.\/|;\s*cat\s/i;
const decoded = (req, body) => {
  try {
    return decodeURIComponent(`${req.url}\n${req.headers['user-agent'] ?? ''}\n${req.headers.referer ?? ''}\n${req.headers.cookie ?? ''}\n${req.headers['x-forwarded-for'] ?? ''}\n${body}`.replace(/\+/g, ' '));
  } catch {
    return '';
  }
};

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
        count: () => n,
        close: () =>
          new Promise((r) => {
            srv.closeAllConnections();
            srv.close(r);
          })
      })
    );
  });
}
const send = (res, status, headers, body) => {
  res.writeHead(status, { 'content-type': 'text/html', ...headers });
  res.end(body);
};
const runCli = (args, env = {}) =>
  new Promise((resolve) => {
    execFile(process.execPath, [CLI, ...args], { timeout: 60000, env: { ...process.env, ...env } }, (e, stdout, stderr) =>
      resolve({ code: e ? e.code : 0, stdout, stderr, out: stdout + stderr })
    );
  });

// ---------------------------------------------------------------- detection

describe('D-01: vendor text that is on the normal page too is not a block page', () => {
  test('dynamic page mentioning "Barracuda Networks" -> not detected, no "blocking observed"', async () => {
    const s = await serve((req, body, res) =>
      send(res, 200, {}, PAGE('News', `<p>Partners: Barracuda Networks.</p><ul>${'<li>x</li>'.repeat(1 + Math.floor(Math.random() * 6))}</ul>`))
    );
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures: WAF_SIGNATURES });
      expect(r.wafs).toEqual([]);
      expect(r.activeConfirmed).toEqual([]);
      expect(['none', 'inconclusive']).toContain(r.verdict);
    } finally {
      await s.close();
    }
  });

  test('search page echoing input with an "<!-- event id:" comment -> not Safeline', async () => {
    const s = await serve((req, body, res) => {
      const q = new URL(req.url, 'http://x').searchParams.get('waf_probe');
      send(res, 200, {}, PAGE('Search', `<!-- event id: 42 -->${q ? `<p>Results for ${q.replace(/[<>&'"]/g, '')}</p><ol><li>a</li><li>b</li></ol>` : ''}`));
    });
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures: WAF_SIGNATURES });
      expect(r.wafs).toEqual([]);
    } finally {
      await s.close();
    }
  });

  test('a real block page whose vendor text is NEW on the blocked response still counts', async () => {
    const sig = [{ name: 'ExampleShield', groups: [[{ type: 'body', regex: 'Blocked by ExampleShield' }]] }];
    const s = await serve((req, body, res) => (ATTACK.test(decoded(req, body)) ? send(res, 403, {}, PAGE('Blocked by ExampleShield')) : send(res, 200, {}, PAGE('Home'))));
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures: sig });
      expect(r.wafs).toEqual(['ExampleShield']);
      expect(r.activeConfirmed).toEqual(['ExampleShield']);
    } finally {
      await s.close();
    }
  });
});

describe('D-02: GET probes are compared with a clean twin in the same place', () => {
  test('every probe has a clean twin; the three query probes share one', () => {
    expect(MULTI_VECTOR_PROBES.every((p) => typeof p.cleanApply === 'function' && p.cleanKey)).toBe(true);
    expect(new Set(MULTI_VECTOR_PROBES.filter((p) => p.vector === 'query').map((p) => p.cleanKey)).size).toBe(1);
    const twin = MULTI_VECTOR_PROBES[0].cleanApply('http://x/', { headers: {} });
    expect(twin.url).toBe('http://x/?waf_probe=probe-baseline-check');
  });

  test('app answering 403 to ANY query parameter and any foreign Referer -> not a WAF', async () => {
    const s = await serve((req, body, res) => (req.url.includes('?') || req.headers.referer ? send(res, 403, {}, PAGE('Forbidden')) : send(res, 200, {}, PAGE('Home'))));
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures: [] });
      expect(r.verdict).toBe('none');
      expect(r.blockedProbes).toEqual([]);
      expect(r.reasons.filter((x) => x.category === 'Skipped').map((x) => x.message).join(' ')).toMatch(/already got 403/);
    } finally {
      await s.close();
    }
  });

  test('a WAF that reacts to the PAYLOAD in those places is still "generic"', async () => {
    const s = await serve((req, body, res) => (ATTACK.test(decoded(req, body)) ? send(res, 403, {}, PAGE('Denied')) : send(res, 200, {}, PAGE('Home'))));
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures: [] });
      expect(r.verdict).toBe('generic');
      expect(r.blockedProbes.length).toBeGreaterThanOrEqual(5);
    } finally {
      await s.close();
    }
  });
});

describe('D-03: certificate issuers', () => {
  test('exact issuer organisation, not any text containing the vendor name', () => {
    expect(issuerOrganisation('C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3')).toBe('Cloudflare, Inc.');
    expect(classifyIssuer('O=Fastly Fan Club Dev, CN=localhost').providerMatches).toEqual([]);
    expect(classifyIssuer('C=US, O=Example, CN=Akamai lookalike CA').providerMatches).toEqual([]);
    expect(classifyIssuer('C=US, O=Akamai Technologies, Inc., CN=Akamai RSA CA').providerMatches).toEqual(['Akamai']);
  });

  test('a certificate that does not validate is never edge evidence', () => {
    const r = classifyIssuer('C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3', { trusted: false });
    expect(r.providerMatches).toEqual([]);
    expect(r.untrusted).toBe(true);
    const tlsCert = { issuer: 'C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3', ...r };
    const ev = buildEvidence({ networkChecked: true, dns: { cnameChain: [], resolvedIps: ['192.0.2.1'], cnameProviderMatches: [], ipProviderMatches: [] }, tlsCert, http: { wafs: [] }, signals: { httpMatchStrength: 'none', cnameApplicable: false }, breakdown: {} });
    expect(ev.find((e) => e.category === 'tlsCert').detail).toMatch(/does not validate/);
  });
});

describe('D-04 / D-05 / D-08 / cross-layer cases', () => {
  test('every benchmark cross-layer case passes', () => {
    const failed = runCorrelation().filter((c) => !c.pass);
    expect(failed).toEqual([]);
  });

  test('IP evidence says "failed" (partly checked) when a provider list could not be downloaded', () => {
    const httpResult = { ok: true, detected: true, verdict: 'edge', wafs: ['Cloudfront (Amazon)'], reasons: [], blockedProbes: [], activeConfirmed: [] };
    const out = correlateLayers({
      httpResult,
      dns: { cnameChain: [], resolvedIps: ['203.0.113.9'], cnameProviderMatches: [], ipProviderMatches: [], asn: [], asnProviderMatches: [], ipRangesUnavailable: ['AWS CloudFront'] },
      tlsCert: { issuer: null, providerMatches: [] },
      jarmIntel: { method: 'jarm', jarm: null },
      hostname: 'x.example'
    });
    const ip = out.confidenceExplanation.evidence.find((e) => e.category === 'ipRange');
    expect(ip.state).toBe('failed');
    expect(ip.detail).toMatch(/could not be downloaded/);
    expect(out.discrepancies.map((d) => d.code)).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
  });

  test('loopback targets never trigger the AWS/Google downloads (O-05)', async () => {
    const resolver = { resolveCname: () => Promise.reject(Object.assign(new Error('x'), { code: 'ENODATA' })), resolve4: async () => ['127.0.0.1'], resolve6: () => Promise.reject(Object.assign(new Error('x'), { code: 'ENODATA' })) };
    const spy = jest.spyOn(globalThis, 'fetch');
    try {
      const d = await analyzeDns('local.example', { resolver, includeDynamicIpRanges: true });
      expect(d.ipRangesUnavailable).toEqual([]);
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  test('D-08: a hosting/CDN fingerprint alone is "edge", with blocking it is a Generic WAF behind it', async () => {
    const netlify = WAF_SIGNATURES.filter((x) => x.name === 'Netlify (Netlify)');
    expect(netlify[0].kind).toBe('edge');
    const plain = await serve((req, body, res) => send(res, 200, { server: 'Netlify' }, PAGE('Home')));
    try {
      const r = await scanTarget(plain.url, { ...OPTS, signatures: netlify });
      expect(r.verdict).toBe('edge');
      expect(renderText([{ target: plain.url, ok: true, http: r, confidence: 10, risk: 'Low' }], { useColors: false })).toMatch(/CDN\/EDGE IDENTIFIED \(no WAF blocking seen\)/);
    } finally {
      await plain.close();
    }
    const blocking = await serve((req, body, res) => (ATTACK.test(decoded(req, body)) ? send(res, 403, { server: 'Netlify' }, PAGE('Denied')) : send(res, 200, { server: 'Netlify' }, PAGE('Home'))));
    try {
      const r = await scanTarget(blocking.url, { ...OPTS, findAll: true, signatures: netlify });
      // v2.18.2 (R-04): blocking behind Netlify is a Generic WAF, with Netlify as the platform.
      expect(r.verdict).toBe('generic');
      expect(r.edge).toEqual(['Netlify (Netlify)']);
    } finally {
      await blocking.close();
    }
  });

  test('custom signature "kind" is validated', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sig-'));
    const f = path.join(dir, 'k.json');
    fs.writeFileSync(f, JSON.stringify([{ name: 'X', kind: 'cdn', groups: [[{ type: 'header', name: 'x', regex: '^a$' }]] }]));
    expect(() => loadSignatures(f)).toThrow(/"kind" must be "waf" or "edge"/);
  });
});

describe('D-06 / D-07 / D-09 / D-11 / S-04: rate limits, resets, passive, noise', () => {
  test('a probe answered 429 is not "changed" and does not make the verdict inconclusive', async () => {
    const s = await serve((req, body, res, n) => (n > 6 ? send(res, 429, { 'retry-after': '0' }, PAGE('Slow down')) : send(res, 200, {}, PAGE('Home'))));
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures: [] });
      expect(r.significantDiffs).toEqual([]);
      expect(r.verdict).toBe('none');
    } finally {
      await s.close();
    }
  });

  test('the normal page answering 429 -> no attack probes at all (S-04)', async () => {
    const s = await serve((req, body, res) => send(res, 429, {}, PAGE('Too Many Requests')));
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures: [] });
      expect(r.probesSent).toBe(false);
      expect(r.probesSkippedReason).toMatch(/429/);
      expect(s.count()).toBe(1);
    } finally {
      await s.close();
    }
  });

  test('--passive sends exactly one request even when it gets 429 (D-09 / S-03)', async () => {
    const s = await serve((req, body, res) => send(res, 429, { 'retry-after': '0' }, PAGE('Too Many Requests')));
    try {
      await scanTarget(s.url, { ...OPTS, retries: 3, passive: true, signatures: [] });
      expect(s.count()).toBe(1);
    } finally {
      await s.close();
    }
  });

  test('D-07: probes sent but reset -> "connections failed", not "skipped"', () => {
    const ev = buildEvidence({ networkChecked: false, dns: {}, tlsCert: {}, http: { wafs: [], probesSent: true, comparedProbes: 0, probeFailureEarlyStop: true, blockedProbes: [] }, signals: { httpMatchStrength: 'diffOnly' }, breakdown: {} });
    const beh = ev.find((e) => e.category === 'behaviour');
    expect(beh.state).toBe('not_checked');
    expect(beh.detail).toMatch(/connections failed/);
  });

  test('D-11: a page that alternates between two layouts is noise, not "inconclusive"', async () => {
    const s = await serve((req, body, res, n) => send(res, 200, {}, PAGE('Home', n % 2 ? '<ul><li>a</li></ul>' : '<div><p>x</p><p>y</p><p>z</p><p>w</p></div><table><tr><td>1</td></tr></table>')));
    try {
      const r = await scanTarget(s.url, { ...OPTS, signatures: [] });
      expect(r.verdict).toBe('none');
    } finally {
      await s.close();
    }
  });
});

describe('D-12 / D-13', () => {
  test('EC2 host names are not Amazon SES; SES host names are', () => {
    expect(matchMailProvider('ec2-203-0-113-5.compute-1.amazonaws.com')).toBeNull();
    expect(matchMailProvider('inbound-smtp.us-east-1.amazonaws.com')).toBe('Amazon SES');
    expect(matchMailProvider('amazonses.com')).toBe('Amazon SES');
  });

  test('only apex-loadbalancer.netlify.com, not every netlify.com name', async () => {
    const zone = { 'a.example.com': { CNAME: ['status.netlify.com'] }, 'status.netlify.com': { A: ['192.0.2.1'] }, 'b.example.com': { CNAME: ['apex-loadbalancer.netlify.com'] }, 'apex-loadbalancer.netlify.com': { A: ['75.2.60.5'] } };
    const fail = (code) => Promise.reject(Object.assign(new Error(code), { code }));
    const get = (t) => (n) => (zone[n]?.[t] ? Promise.resolve(zone[n][t]) : fail(zone[n] ? 'ENODATA' : 'ENOTFOUND'));
    const resolver = { resolveCname: get('CNAME'), resolve4: get('A'), resolve6: get('AAAA') };
    expect((await analyzeDns('a.example.com', { resolver, includeDynamicIpRanges: false })).cnameProviderMatches).toEqual([]);
    expect((await analyzeDns('b.example.com', { resolver, includeDynamicIpRanges: false })).cnameProviderMatches).toEqual(['Netlify']);
  });
});

// ----------------------------------------------------------------- security

describe('S-01: nested repetition is refused in custom signature files', () => {
  test('the reviewer\'s bypass pattern and classic shapes are flagged; bundled patterns are not', () => {
    for (const p of ['^(kv|k|v)+z', '(a+)+$', '(x|xy)*z', '(?:\\w+\\s?){2,}', '(a{2,})+']) expect(nestedRepetition(p)).not.toBeNull();
    for (const p of ['^Vercel$', '(\\d{2})+x', 'foo(bar)?', '(a|b)?c', '[(+)]+x']) expect(nestedRepetition(p)).toBeNull();
    const bundled = WAF_SIGNATURES.flatMap((s) => s.groups.flat().flatMap((c) => [c.regex, c.name].filter((x) => typeof x === 'string' && nestedRepetition(x))));
    expect(bundled).toEqual([]);
  });

  test('timing inputs include multi-character units from alternations', () => {
    expect(patternInputs('^(kv|k|v)+z').some((s) => s.startsWith('kvkv'))).toBe(true);
  });

  test('loading such a file fails fast with a clear message', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sig-'));
    const f = path.join(dir, 'redos.json');
    fs.writeFileSync(f, JSON.stringify([{ name: 'X', groups: [[{ type: 'header', name: 'x', regex: '^(kv|k|v)+z' }]] }]));
    const t = Date.now();
    expect(() => loadSignatures(f)).toThrow(/nested repetition \(possible ReDoS/);
    expect(Date.now() - t).toBeLessThan(2000);
  });
});

describe('S-02 / S-05 / S-06 / S-07', () => {
  test('S-02: terminal control sequences in a signature file are not printed raw by --list', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sig-'));
    const f = path.join(dir, 'esc.json');
    fs.writeFileSync(f, JSON.stringify({ _meta: { count: 1, version: 'v1\u001b]0;pwned\u0007' }, signatures: [{ name: 'Evil\u001b[2J', groups: [[{ type: 'header', name: 'x', regex: '^a$' }]] }] }));
    const r = await runCli(['--list', '--signatures', f, '--no-colors']);
    expect(r.out.includes(String.fromCharCode(27))).toBe(false);
    expect(r.out).toMatch(/Evil/);
  }, 70000);

  test('S-05: no http:// hint when a later redirect hop failed; credential note when relevant', () => {
    const err = Object.assign(new Error('fetch failed'), { cause: { code: 'EWAFSNIFFER_TIMEOUT' } });
    expect(httpsNoAnswerHint('https://site.example', err, { hops: 1 })).toBe('');
    expect(httpsNoAnswerHint('https://site.example', err, { hops: 0 })).toMatch(/try http:\/\/site\.example\//);
    expect(httpsNoAnswerHint('https://site.example', err, { hops: 0, credentials: true })).toMatch(/sent unencrypted/);
  });

  test('S-06: deeply nested or huge JSON is not parsed', () => {
    const deep = '['.repeat(200000) + ']'.repeat(200000);
    expect(jsonNestingExceeds(deep, 64)).toBe(true);
    expect(jsonNestingExceeds('{"a":"[[[[[[[[[[[["}', 3)).toBe(false); // brackets inside strings don't count
    const t = Date.now();
    const d = diffResponses({ status: 200, body: deep, headers: new Headers({ 'content-type': 'application/json' }) }, { status: 200, body: '{"a":1}', headers: new Headers({ 'content-type': 'application/json' }) });
    expect(d.significant).toBe(true);
    expect(Date.now() - t).toBeLessThan(1000);
  });

  test('S-07: CIDR blocks can be checked without being expanded', () => {
    expect(expandTargets(['192.0.2.0/24'], { checkOnly: true })).toEqual([]);
    expect(() => expandTargets(['10.0.0.0/8'], { checkOnly: true })).toThrow(/safety cap/);
  });
});

// --------------------------------------------------------- outputs and CLI

describe('O-01 / O-02 / O-03: --http-only and --fail-on', () => {
  let s;
  beforeAll(async () => {
    s = await serve((req, body, res) => send(res, 200, {}, PAGE('Home')));
  });
  afterAll(() => s.close());

  test('--http-only: risk "Not assessed", JARM "not_checked", HTML says so', async () => {
    const r = await runFullScan(s.url, { ...OPTS, signatures: [], skipNetworkIntel: true });
    expect(r.risk).toBe('Not assessed');
    expect(r.jarmIntel.method).toBe('not_checked');
    const html = renderHtmlReport([r], { http_only: true });
    expect(html).toMatch(/not checked \(--http-only\)/);
    expect(html).toMatch(/risk not assessed/);
    expect(html).not.toMatch(/<span class="muted">no response<\/span>/);
  });

  test('--fail-on low and --fail-on with --http-only are refused before scanning', async () => {
    const low = await runCli([s.url, '--i-have-permission', '--no-colors', '--fail-on', 'low']);
    expect(low.code).toBe(1);
    expect(low.out).toMatch(/--fail-on low would fail on every reachable site/);
    const ho = await runCli([s.url, '--i-have-permission', '--no-colors', '--http-only', '--fail-on', 'medium']);
    expect(ho.code).toBe(1);
    expect(ho.out).toMatch(/can't be used with --http-only/);
    expect(ho.out).not.toMatch(/Scanning http/);
  }, 90000);
});

describe('O-04 / O-09 / O-10 / O-11 / O-12 / O-17 / O-18 / O-19', () => {
  let s;
  beforeAll(async () => {
    s = await serve((req, body, res) => send(res, 200, {}, PAGE('Home')));
  });
  afterAll(() => s.close());

  test('O-04: quoted targets (cmd.exe) are refused with a clear message', () => {
    expect(() => normalizeTarget("'https://example.com'")).toThrow(/wrapped in quotes/);
    expect(() => normalizeTarget('"http://example.com"')).toThrow(/wrapped in quotes/);
    expect(() => normalizeTarget('bad!host.example')).toThrow(/not a valid host name/);
    expect(normalizeTarget('under_score.example')).toBe('http://under_score.example');
  });

  test('O-09: "-o -.json" writes only JSON to stdout; logs and banner go to stderr', async () => {
    const r = await runCli([s.url, '--i-have-permission', '--no-colors', '--http-only', '-o', '-.json']);
    expect(r.code).toBe(0);
    expect(r.stdout.startsWith('{')).toBe(true); // nothing but the report on stdout
    const parsed = JSON.parse(r.stdout);
    expect(parsed.results[0].target).toBe(s.url);
    expect(r.stderr).toMatch(/Scanning/);
  }, 70000);

  test('O-10: unsupported output extensions are refused', () => {
    expect(validateOutputPath('report.pdf')).toMatch(/unsupported file type/);
    expect(validateOutputPath('REPORT.HTML')).toBeNull();
    expect(validateOutputPath('-.csv')).toBeNull();
  });

  test('O-11: --ports without --nmap is refused', async () => {
    const r = await runCli([s.url, '--i-have-permission', '--no-colors', '--ports', '1-99999']);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/only apply to the port scan/);
  }, 70000);

  test('O-12: the text report prints the limitations', () => {
    const txt = renderText([{ target: 'http://x.example', ok: true, http: { wafs: [], verdict: 'none' }, confidence: 0, risk: 'Low', confidenceExplanation: { summary: 's', evidence: [], limitations: ['Network ownership (ASN) was not checked; enable --asn or --asn-db.'] } }], { useColors: false });
    expect(txt).toMatch(/Limit {2}: Network ownership/);
  });

  test('O-17 / O-18: NO_COLOR is honoured; a non-terminal run says why no question was asked', async () => {
    const r = await runCli([s.url, '--http-only'], { NO_COLOR: '1' });
    expect(r.code).toBe(1);
    expect(r.out.includes(String.fromCharCode(27) + "[")).toBe(false);
    expect(r.out).toMatch(/input is not a terminal/);
  }, 70000);

  test('O-19: the sample-report script explains itself instead of overwriting files', async () => {
    const r = await new Promise((resolve) => execFile(process.execPath, [SAMPLE_SCRIPT, '--help'], (e, out) => resolve({ code: e ? e.code : 0, out })));
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/Takes no options; it overwrites both files/);
  });
});
