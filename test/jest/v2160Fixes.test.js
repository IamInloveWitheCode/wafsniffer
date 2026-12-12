/**
 * v2.16.0 — hardening round (issues raised in an external review, verified
 * against the code). Every test here failed on v2.15.2.
 */
import http from 'node:http';
import { jest, beforeAll, afterAll, afterEach, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { scanTarget, classifyTarget, setNetGuardForTests, closeProxyAgents } from '../../src/detector.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});
afterEach(() => setNetGuardForTests());

const OPTS = { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0, signatures: [] };

function listen(host = '0.0.0.0') {
  let hits = 0;
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      hits++;
      res.end('reached');
    });
    srv.listen(0, host, () =>
      resolve({
        port: srv.address().port,
        hits: () => hits,
        close: () =>
          new Promise((r) => {
            srv.closeAllConnections();
            srv.close(r);
          })
      })
    );
  });
}

const PRIVATE = '127.0.0.2'; // stands in for "an address inside your network"
const classify = (ip) => ip === PRIVATE;

describe('initial-target DNS guard (Issue 1)', () => {
  test('a host name with mixed public/private answers is refused, and nothing is sent', async () => {
    const srv = await listen();
    setNetGuardForTests({ classify, resolve: async () => ['198.51.100.10', PRIVATE] });
    try {
      const r = await scanTarget(`http://mixed-start.test:${srv.port}/`, OPTS);
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/both public and private addresses/);
      expect(r.reason).toMatch(/--allow-internal/);
      expect(srv.hits()).toBe(0);
    } finally {
      await srv.close();
    }
  });

  test('a host name resolving only to private addresses is refused without --allow-internal', async () => {
    setNetGuardForTests({ classify, resolve: async () => [PRIVATE] });
    const mode = await classifyTarget('intranet.test');
    expect(mode.refused).toMatch(/private address\(es\) only/);
  });

  test('--allow-internal lets you scan your own internal host names', async () => {
    setNetGuardForTests({ classify, resolve: async () => [PRIVATE] });
    expect(await classifyTarget('intranet.test', { allowInternal: true })).toEqual({ guarded: false, mixed: false });
    setNetGuardForTests({ classify, resolve: async () => ['198.51.100.10', PRIVATE] });
    // Allowed, but flagged as mixed so the scan warns about it.
    expect(await classifyTarget('mixed.test', { allowInternal: true })).toEqual({ guarded: false, mixed: true });
  });

  test('a failed first lookup keeps the guard ON (it used to switch it off)', async () => {
    const srv = await listen();
    let lookups = 0;
    // First lookup fails; at connect time the name resolves to a private address.
    setNetGuardForTests({
      classify,
      resolve: async () => {
        if (lookups++ === 0) throw Object.assign(new Error('SERVFAIL'), { code: 'ESERVFAIL' });
        return [PRIVATE];
      }
    });
    try {
      const r = await scanTarget(`http://flaky-dns.test:${srv.port}/`, OPTS);
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/resolves to internal address 127\.0\.0\.2/);
      expect(srv.hits()).toBe(0);
      expect(lookups).toBeGreaterThanOrEqual(2);
    } finally {
      await srv.close();
    }
  });

  test('an empty DNS answer keeps the guard on', async () => {
    setNetGuardForTests({ classify, resolve: async () => [] });
    expect(await classifyTarget('empty.test')).toEqual({ guarded: true });
  });

  test('IP addresses you type yourself, and localhost, are unchanged', async () => {
    setNetGuardForTests({ classify });
    expect(await classifyTarget(PRIVATE)).toEqual({ guarded: false });
    expect(await classifyTarget('198.51.100.10')).toEqual({ guarded: true });
    expect(await classifyTarget('localhost')).toEqual({ guarded: false });
    expect(await classifyTarget('app.localhost')).toEqual({ guarded: false });
  });

  test('--allow-internal does NOT let a public target redirect into your network', async () => {
    const inside = await listen();
    const pub = await new Promise((resolve) => {
      const srv = http.createServer((req, res) => {
        res.writeHead(302, { location: `http://${PRIVATE}:${inside.port}/` });
        res.end();
      });
      srv.listen(0, '127.0.0.1', () => resolve({ port: srv.address().port, close: () => new Promise((r) => srv.close(r)) }));
    });
    // 127.0.0.1 plays the public target here; 127.0.0.2 the internal host.
    setNetGuardForTests({ classify });
    try {
      const r = await scanTarget(`http://127.0.0.1:${pub.port}/`, { ...OPTS, allowInternal: true });
      expect(r.ok).toBe(false);
      expect(r.reason).toMatch(/was not followed/);
      expect(inside.hits()).toBe(0);
    } finally {
      await pub.close();
      await inside.close();
    }
  });
});

describe('HTTP-only explanation matches the score (Issue 2)', () => {
  test('a 90% HTTP-only result no longer claims "at most 10%"', async () => {
    const { runFullScan } = await import('../../src/orchestrator.js');
    const srv = http.createServer((req, res) => {
      if (/waf_probe|%3C|<|'|\.\.|cat/i.test(decodeURIComponent(req.url)) || /'|<|\.\./.test(`${req.headers['user-agent']}${req.headers.referer}${req.headers['x-forwarded-for']}${req.headers.cookie}`)) {
        res.writeHead(403, { 'x-example-shield': '1' });
        res.end('blocked by ExampleShield');
        return;
      }
      req.resume();
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<html>ok</html>');
      });
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const signatures = [{ name: 'ExampleShield', groups: [[{ type: 'header', name: 'x-example-shield', regex: '1' }]] }];
    try {
      const r = await runFullScan(`http://127.0.0.1:${srv.address().port}`, { ...OPTS, signatures, skipNetworkIntel: true });
      expect(r.confidence).toBe(90);
      const text = [r.confidenceExplanation.summary, ...r.confidenceExplanation.limitations].join(' ');
      expect(text).not.toMatch(/at most 10%/);
      expect(text).toMatch(/HTTP evidence only/);
    } finally {
      await new Promise((r2) => srv.close(r2));
    }
  });
});

describe('origin exposure is graded, never Critical without verification (Issue 3)', () => {
  const base = {
    http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
    tlsCert: { providerMatches: [], issuer: null },
    jarmIntel: { referenceMatch: null, jarm: 'x', method: 'jarm' }
  };
  const noEdge = { cnameProviderMatches: [], ipProviderMatches: [], asnProviderMatches: [] };

  test('no ASN data: Medium, says it is unverified and suggests --asn', async () => {
    const { runDiscrepancyRules } = await import('../../src/discrepancyEngine.js');
    const [f] = runDiscrepancyRules({ ...base, dns: { ...noEdge, asn: [] } });
    expect(f).toMatchObject({ code: 'POTENTIAL_ORIGIN_EXPOSURE', severity: 'medium' });
    expect(f.verify.join(' ')).toMatch(/--asn/);
    expect(f.message).toMatch(/Not verified/);
  });

  test('mixed network owners (one hosting, one cloud): Medium, not High', async () => {
    const { runDiscrepancyRules } = await import('../../src/discrepancyEngine.js');
    const asn = [
      { ip: '192.0.2.1', asn: 64500, name: 'HOSTING', kind: 'other' },
      { ip: '192.0.2.2', asn: 16509, name: 'AMAZON-02', kind: 'cloud' }
    ];
    const [f] = runDiscrepancyRules({ ...base, dns: { ...noEdge, asn } });
    expect(f.severity).toBe('medium');
  });

  test('the risk can never reach Critical from this finding', async () => {
    const { runDiscrepancyRules } = await import('../../src/discrepancyEngine.js');
    const { scoreTarget } = await import('../../src/scorer.js');
    const asn = [{ ip: '192.0.2.1', asn: 64500, name: 'HOSTING', kind: 'other' }];
    const flags = runDiscrepancyRules({ ...base, dns: { ...noEdge, resolvedIps: ['192.0.2.1'], asn } });
    const { risk } = scoreTarget({ signals: { httpMatchStrength: 'signature' }, discrepancyFlags: flags });
    expect(risk).toBe('High');
  });
});

describe('every finding explains alternatives and what to check (evidence quality)', () => {
  test('all codes the engine can produce have guidance', async () => {
    const fs = await import('node:fs');
    const { FINDING_GUIDANCE } = await import('../../src/discrepancyEngine.js');
    const src = fs.readFileSync(new URL('../../src/discrepancyEngine.js', import.meta.url), 'utf8') + fs.readFileSync(new URL('../../src/orchestrator.js', import.meta.url), 'utf8');
    const codes = [...src.matchAll(/code: '([A-Z_]+)'/g)].map((m) => m[1]);
    expect(codes.length).toBeGreaterThan(8);
    for (const code of codes) {
      expect(FINDING_GUIDANCE[code]?.basis).toBeTruthy();
      expect(FINDING_GUIDANCE[code]?.verify?.length).toBeGreaterThan(0);
    }
  });

  test('guidance is shown in the terminal for medium+ findings and escaped in HTML', async () => {
    const { renderText } = await import('../../src/output.js');
    const { renderHtmlReport } = await import('../../src/output/html.js');
    const r = {
      target: 'https://a.example',
      ok: true,
      http: { verdict: 'detected', wafs: ['X'], reasons: [] },
      confidence: 50,
      risk: 'Medium',
      discrepancies: [{ code: 'TEST', severity: 'medium', message: 'm', basis: 'b', alternatives: ['<script>alt</script>'], verify: ['check it'] }]
    };
    const text = renderText([r], { useColors: false });
    expect(text).toMatch(/Could also be: <script>alt<\/script>/);
    expect(text).toMatch(/Check {7}: check it/);
    const html = renderHtmlReport([r]);
    expect(html).toContain('&lt;script&gt;alt&lt;/script&gt;');
    expect(html).not.toContain('<script>alt</script>');
  });
});

describe('origin hints keep incomplete evidence visible (smaller points)', () => {
  const base = { siteDomain: 'example.com', behindEdge: true, edgeProviders: ['Cloudflare'] };
  const enrich = async () => ({ rangeProviders: [], asn: null, asnChecked: true });
  const spfAbsent = { status: 'absent', networks: [], thirdParty: [], partial: false };

  test('failed MX lookup + absent SPF -> "incomplete", not "none"', async () => {
    const { computeOriginHints } = await import('../../src/intel/originHints.js');
    const r = await computeOriginHints({ ...base, mx: { status: 'failed', records: [] }, spf: spfAbsent, enrich });
    expect(r.status).toBe('incomplete');
    expect(r.complete).toBe(false);
    expect(r.limitations.join(' ')).toMatch(/the MX lookup failed/);
  });

  test('partly evaluated SPF with no candidates -> "incomplete"', async () => {
    const { computeOriginHints } = await import('../../src/intel/originHints.js');
    const r = await computeOriginHints({
      ...base,
      mx: { status: 'absent', records: [] },
      spf: { status: 'found', networks: [], thirdParty: [], partial: true },
      enrich
    });
    expect(r.status).toBe('incomplete');
    expect(r.limitations.join(' ')).toMatch(/only partly evaluated/);
  });

  test('an unresolvable self-hosted MX host makes it incomplete; a third-party one does not', async () => {
    const { computeOriginHints } = await import('../../src/intel/originHints.js');
    const own = await computeOriginHints({
      ...base,
      mx: { status: 'found', records: [{ exchange: 'mail.example.com', priority: 10, addresses: [], addressStatus: 'failed' }] },
      spf: spfAbsent,
      enrich
    });
    expect(own.status).toBe('incomplete');
    const thirdParty = await computeOriginHints({
      ...base,
      mx: { status: 'found', records: [{ exchange: 'aspmx.l.google.com', priority: 1, addresses: [], addressStatus: 'failed' }] },
      spf: spfAbsent,
      enrich
    });
    expect(thirdParty.status).toBe('none');
  });

  test('everything checked and nothing found -> "none" (complete)', async () => {
    const { computeOriginHints } = await import('../../src/intel/originHints.js');
    const r = await computeOriginHints({ ...base, mx: { status: 'absent', records: [] }, spf: spfAbsent, enrich });
    expect(r.status).toBe('none');
    expect(r.complete).toBe(true);
  });
});

describe('v2.16.1 re-evaluation fixes', () => {
  test('High needs ASN data for EVERY IPv4 address (a failed lookup keeps it Medium)', async () => {
    const { runDiscrepancyRules } = await import('../../src/discrepancyEngine.js');
    const base = {
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      tlsCert: { providerMatches: [], issuer: null },
      jarmIntel: { referenceMatch: null, jarm: 'x', method: 'jarm' }
    };
    const dns = {
      cnameProviderMatches: [],
      ipProviderMatches: [],
      asnProviderMatches: [],
      resolvedIps: ['192.0.2.1', '192.0.2.2'],
      asn: [{ ip: '192.0.2.1', asn: 64500, name: 'HOSTING', kind: 'other' }] // 192.0.2.2: lookup failed
    };
    expect(runDiscrepancyRules({ ...base, dns })[0].severity).toBe('medium');
    const full = { ...dns, asn: [...dns.asn, { ip: '192.0.2.2', asn: 64500, name: 'HOSTING', kind: 'other' }] };
    expect(runDiscrepancyRules({ ...base, dns: full })[0].severity).toBe('high');
  });

  test('TLS certificate check uses the guard resolver for public targets', async () => {
    const { inspectCertificate } = await import('../../src/intel/tlsCert.js');
    const { guardedLookup } = await import('../../src/detector.js');
    setNetGuardForTests({ classify, resolve: async () => [PRIVATE] });
    const r = await inspectCertificate('rebind-tls.test', 443, 3000, { lookup: guardedLookup });
    expect(r.error).toMatch(/resolves to internal address 127\.0\.0\.2/);
  });

  test('JARM/JA3S raw sockets use the guard resolver for public targets', async () => {
    const net = await import('node:net');
    let connections = 0;
    const srv = net.createServer((s) => {
      connections++;
      s.destroy();
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const { runTlsFingerprint } = await import('../../src/intel/jarmIntel.js');
    const { guardedLookup } = await import('../../src/detector.js');
    setNetGuardForTests({ classify: (ip) => ip === '127.0.0.1', resolve: async () => ['127.0.0.1'] });
    try {
      const r = await runTlsFingerprint('rebind-jarm.test', srv.address().port, { timeoutMs: 1000, lookup: guardedLookup });
      expect(r.method).toBe('none');
      expect(connections).toBe(0);
    } finally {
      await new Promise((r) => srv.close(r));
    }
  });

  test('nmap: pinned address is scanned instead of the name; IPv6 gets -6 and no brackets', async () => {
    const { runNmapScan } = await import('../../src/intel/nmapScanner.js');
    const calls = [];
    const execFile = async (cmd, args) => {
      calls.push(args);
      return { stdout: '<?xml version="1.0"?><nmaprun version="7.94"></nmaprun>', stderr: '' };
    };
    await runNmapScan('http://[2001:db8::1]:8080/', { ports: '80', execFile });
    await runNmapScan('http://www.example.test/', { ports: '80', execFile, pinnedAddress: '198.51.100.7' });
    expect(calls[0]).toEqual(['-p', '80', '-6', '-oX', '-', '2001:db8::1']);
    expect(calls[1]).toEqual(['-p', '80', '-oX', '-', '198.51.100.7']);
  });

  test('npm run bench works when started from another folder (entry-point check)', async () => {
    const { execFile } = await import('node:child_process');
    const path = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
    const out = await new Promise((resolve) => {
      execFile(process.execPath, [path.join(root, 'bench', 'run.js')], { cwd: path.join(root, 'docs'), timeout: 60000 }, (err, stdout) => resolve(stdout));
    });
    expect(out).toMatch(/Offline benchmark \(headline: all cases/);
  }, 70000);
});

test('printing opens every collapsible section, including finding guidance (v2.16.1)', async () => {
  const { renderHtmlReport } = await import('../../src/output/html.js');
  const html = renderHtmlReport([{ target: 'https://a.example', ok: true, http: { verdict: 'none', wafs: [], reasons: [] }, confidence: 0, risk: 'Low', discrepancies: [] }]);
  expect(html).toMatch(/var everything=document\.querySelectorAll\('details'\);\s*window\.addEventListener\('beforeprint',function\(\)\{before=\[\];everything\.forEach/);
});
