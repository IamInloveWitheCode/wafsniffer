import http from 'node:http';
import { jest, beforeAll, afterAll } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { behaviourScore, computeConfidence } from '../../src/scorer.js';
import { runFullScan } from '../../src/orchestrator.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'error']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(() => jest.restoreAllMocks());

const sum = (b) => Object.values(b).reduce((a, v) => a + (v ?? 0), 0);

describe('observed blocking (v2.13.0)', () => {
  test('behaviourScore levels', () => {
    expect(behaviourScore({ blockedProbeCount: 0 })).toBe(0);
    expect(behaviourScore({ blockedProbeCount: 1 })).toBe(0); // one block is inconclusive
    expect(behaviourScore({ blockedProbeCount: 2 })).toBeCloseTo(0.55);
    expect(behaviourScore({ blockedProbeCount: 3 })).toBeCloseTo(0.65);
    expect(behaviourScore({ blockedProbeCount: 9 })).toBeCloseTo(0.85);
    expect(behaviourScore({ blockedProbeCount: 0, activeSignature: true })).toBe(0.9);
  });

  test('on-server WAF: 3 blocked probes, no CDN -> 65% (was 8%), breakdown adds up', () => {
    const r = computeConfidence({ cnameMatch: false, cnameApplicable: false, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'blocking', blockedProbeCount: 3 });
    expect(r.confidence).toBe(65);
    expect(Math.round(sum(r.breakdown) * 100)).toBe(65);
    expect(r.breakdown.http).toBeCloseTo(0.0833, 3);
    expect(r.breakdown.behaviour).toBeCloseTo(0.5667, 3);
  });

  test('the stronger line wins; they are not added', () => {
    const full = computeConfidence({ cnameMatch: true, tlsCertMatch: true, ipRangeMatch: true, httpMatchStrength: 'signature', activeSignature: true });
    expect(full.confidence).toBe(100);
    expect(full.breakdown.behaviour).toBe(0);
    const edgeOnly = computeConfidence({ cnameMatch: true, tlsCertMatch: false, ipRangeMatch: true, httpMatchStrength: 'none', blockedProbeCount: 2 });
    expect(edgeOnly.confidence).toBe(55); // edge 55 vs blocking 55
  });

  test('a passive header claim alone stays low (origin-leak case is unchanged)', () => {
    const r = computeConfidence({ cnameMatch: false, cnameApplicable: false, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'signature' });
    expect(r.confidence).toBe(17);
    expect(r.breakdown.behaviour).toBe(0);
  });

  test('end to end: a server blocking attack probes gets a high score and a plain explanation', async () => {
    const server = http.createServer((req, res) => {
      const bad = (req.url.includes('waf_probe') && !req.url.includes('probe-baseline-check')) /* v2.18.0: react to the payload, not to the parameter name */;
      res.writeHead(bad ? 403 : 200, { 'content-type': 'text/html' });
      res.end(bad ? 'Forbidden' : '<html><body>home</body></html>');
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
      const r = await runFullScan(`http://127.0.0.1:${server.address().port}`, {
        findAll: true, timeoutMs: 3000, delayMs: 0, baseHeaders: {}, includeDynamicIpRanges: false, jarmTimeoutMs: 1000
      });
      expect(r.http.verdict).toBe('generic');
      expect(r.confidence).toBeGreaterThanOrEqual(55);
      expect(r.risk).toBe('Low'); // risk is independent of confidence
      const beh = r.confidenceExplanation.evidence.find((e) => e.category === 'behaviour');
      expect(beh.state).toBe('matched');
      expect(beh.detail).toMatch(/different attack probes blocked \(403\) while normal requests passed/);
      expect(r.confidenceExplanation.summary).toMatch(/on-server or hosting-provider WAF/);
    } finally {
      await new Promise((r) => server.close(r));
    }
  }, 30000);
});
