/**
 * v2.17.1 — report wording found in the owner's own test reports:
 *  1. the passive-mode limitation said '"No WAF found" here only means…'
 *     even on reports that HAD found a provider;
 *  2. a plain-HTTP target's JARM row said "no response" although JARM was
 *     never tried (there is no TLS to fingerprint);
 *  3. "what to check" advice suggested -a -v without saying it sends
 *     attack-looking requests (only for sites you may test).
 * Synthetic data only (documentation addresses, example.* names).
 */
import http from 'node:http';
import { jest, beforeAll, afterAll, describe, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { closeProxyAgents, scanTarget } from '../../src/detector.js';
import { explainConfidence } from '../../src/explain.js';
import { correlateLayers, runFullScan } from '../../src/orchestrator.js';
import { runDiscrepancyRules, FINDING_GUIDANCE } from '../../src/discrepancyEngine.js';
import { renderHtmlReport } from '../../src/output/html.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});

const NO_TLS = { issuer: 'C=US, O=Let\'s Encrypt, CN=R11', providerMatches: [] };

describe('1. passive limitation matches the verdict', () => {
  const ev = (states) => Object.entries(states).map(([label, state]) => ({ label, state }));

  test('provider found -> names the evidence, never says "No WAF found"', () => {
    const { limitations } = explainConfidence({
      confidence: 42,
      evidence: ev({ CNAME: 'not_applicable', 'IP range / network': 'matched', HTTP: 'matched', 'Blocking observed': 'not_checked' }),
      networkChecked: true,
      asnEnabled: true,
      passive: true
    });
    const line = limitations.find((l) => l.startsWith('Passive mode'));
    expect(line).toBe('Passive mode: no attack probes were sent. The provider was identified from IP range / network, HTTP; whether it actually blocks attacks was not tested.');
    expect(limitations.join(' ')).not.toMatch(/No WAF found/);
  });

  test('nothing found -> "No signature" wording (same words as the verdict badge)', () => {
    const { limitations } = explainConfidence({
      confidence: 0,
      evidence: ev({ CNAME: 'no_match', HTTP: 'no_match', 'Blocking observed': 'not_checked' }),
      networkChecked: true,
      asnEnabled: true,
      passive: true
    });
    const line = limitations.find((l) => l.startsWith('Passive mode'));
    expect(line).toMatch(/"No signature" only means/);
    expect(line).not.toMatch(/No WAF found/);
  });

  test('a full Vercel passive result renders the "identified from" line in HTML', () => {
    const httpResult = { ok: true, detected: true, verdict: 'detected', wafs: ['Vercel WAF (Vercel)'], reasons: [], blockedProbes: [], activeConfirmed: [], passive: true, probesSent: false, probesSkippedReason: 'passive mode (--passive): no attack probes were sent' };
    const dns = { cnameChain: [], resolvedIps: ['216.150.1.65'], cnameProviderMatches: [], ipProviderMatches: ['Vercel'], asn: [], asnProviderMatches: [] };
    const jarmIntel = { method: 'skipped', jarm: null, referenceMatch: null };
    const corr = correlateLayers({ httpResult, dns, tlsCert: NO_TLS, jarmIntel, hostname: 'x.example' });
    const html = renderHtmlReport([{ target: 'https://x.example', ok: true, analysedHost: 'x.example', http: httpResult, dns, tlsCert: NO_TLS, jarmIntel, ...corr }]);
    expect(html).toMatch(/The provider was identified from IP range \/ network, HTTP/);
    expect(html).not.toMatch(/No WAF found&quot; here/);
  });
});

describe('2. JARM row on a plain-HTTP target', () => {
  let srv;
  let url;
  beforeAll(
    () =>
      new Promise((resolve) => {
        srv = http.createServer((req, res) => {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end('<!doctype html><html><head><title>Home</title></head><body><h1>Home</h1></body></html>');
        });
        srv.listen(0, '127.0.0.1', () => {
          url = `http://127.0.0.1:${srv.address().port}`;
          resolve();
        });
      })
  );
  afterAll(
    () =>
      new Promise((resolve) => {
        srv.closeAllConnections();
        srv.close(resolve);
      })
  );

  test('full scan of http:// marks JARM as not applicable (no_tls), and the report says why', async () => {
    const r = await runFullScan(url, { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0, signatures: [], includeDynamicIpRanges: false, passive: true });
    expect(r.jarmIntel.method).toBe('no_tls');
    const html = renderHtmlReport([r]);
    expect(html).toMatch(/not run \(plain HTTP, no TLS\)/);
    expect(html).not.toMatch(/<span class="muted">no response<\/span>/);
  });

  test('no_tls never triggers the "TLS fingerprint got no answer" finding', () => {
    const flags = runDiscrepancyRules({
      http: { detected: false, wafs: [] },
      dns: { cnameChain: [], resolvedIps: ['192.0.2.1'], cnameProviderMatches: [], ipProviderMatches: [] },
      tlsCert: { issuer: 'CN=Cloudflare', providerMatches: ['Cloudflare'] },
      jarmIntel: { method: 'no_tls', jarm: null, referenceMatch: null }
    });
    expect(flags.map((f) => f.code)).not.toContain('TLS_BEHAVIORAL_ANOMALY');
  });

  test('a real "no response" (JARM tried, nothing came back) keeps its wording', () => {
    const httpResult = { ok: true, detected: false, verdict: 'none', wafs: [], reasons: [], blockedProbes: [], activeConfirmed: [] };
    const dns = { cnameChain: [], resolvedIps: ['192.0.2.1'], cnameProviderMatches: [], ipProviderMatches: [], asn: [], asnProviderMatches: [] };
    const jarmIntel = { method: 'none', jarm: null, referenceMatch: null };
    const corr = correlateLayers({ httpResult, dns, tlsCert: NO_TLS, jarmIntel, hostname: 'x.example' });
    const html = renderHtmlReport([{ target: 'https://x.example', ok: true, analysedHost: 'x.example', http: httpResult, dns, tlsCert: NO_TLS, jarmIntel, ...corr }]);
    expect(html).toMatch(/<span class="muted">no response<\/span>/);
  });
});

describe('3. advice to send probes says "only where allowed"', () => {
  test('every finding guidance that mentions -a also says it is only for sites you may test', () => {
    for (const [code, g] of Object.entries(FINDING_GUIDANCE)) {
      for (const line of g.verify ?? []) {
        if (/(^|\s)-a\b/.test(line)) expect(`${code}: ${line}`).toMatch(/only on a site you are allowed to test/);
      }
    }
  });

  test('the "signature matched, probes not sent" reason says the same', async () => {
    const srv = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html', server: 'Vercel' });
      res.end('<!doctype html><html><body>Home</body></html>');
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    try {
      const sig = [{ name: 'Vercel WAF (Vercel)', groups: [[{ type: 'header', name: 'server', regex: '^Vercel$' }]] }];
      const r = await scanTarget(`http://127.0.0.1:${srv.address().port}`, { findAll: false, noRedirect: false, timeoutMs: 5000, delayMs: 0, retries: 0, signatures: sig });
      expect(r.probesSkippedReason).toMatch(/-a sends them anyway — only on a site you are allowed to test/);
    } finally {
      srv.closeAllConnections();
      await new Promise((r) => srv.close(r));
    }
  });
});
