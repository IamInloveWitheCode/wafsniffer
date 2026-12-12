/**
 * The offline benchmark doubles as a regression test: any false positive, or
 * a missed WAF that is not a documented limitation, fails the suite.
 */
import { jest, beforeAll, afterAll, test, expect } from '@jest/globals';
import { logger } from '../../src/logger.js';
import { closeProxyAgents } from '../../src/detector.js';
import { runOffline, metrics, outcomeOf } from '../../bench/run.js';

beforeAll(() => {
  for (const m of ['info', 'warn', 'success', 'verbose']) jest.spyOn(logger, m).mockImplementation(() => {});
});
afterAll(async () => {
  jest.restoreAllMocks();
  await closeProxyAgents();
});

test('offline benchmark: no false positives, no unexpected misses', async () => {
  const rows = await runOffline();
  const m = metrics(rows);
  expect(m.FP).toBe(0);
  expect(m.ERR).toBe(0);
  const unexpectedMisses = rows.filter((r) => r.outcome === 'FN' && !r.knownLimitation);
  expect(unexpectedMisses.map((r) => r.id)).toEqual([]);
  expect(rows.length).toBeGreaterThanOrEqual(30);
  // v2.18.2 (review R-10): random scenarios are run several times.
  expect(rows.find((r) => r.id === 'flaky-backend').runs).toBeGreaterThanOrEqual(10);
}, 600000);

test('outcome rules: a named vendor must match when one is expected', () => {
  expect(outcomeOf({ truth: 'waf', expectVendor: 'Acme' }, { ok: true, verdict: 'generic', wafs: [] })).toBe('FN');
  expect(outcomeOf({ truth: 'waf', expectVendor: 'Acme' }, { ok: true, verdict: 'detected', wafs: ['Acme WAF'] })).toBe('TP');
  expect(outcomeOf({ truth: 'none' }, { ok: true, verdict: 'inconclusive', wafs: [] })).toBe('TN');
  expect(outcomeOf({ truth: 'none' }, { ok: true, verdict: 'generic', wafs: [] })).toBe('FP');
  // v2.18.2 (R-10): a WAF credited to the CDN in front of it is a miss.
  expect(outcomeOf({ truth: 'waf' }, { ok: true, verdict: 'detected', wafs: ['Fastly (Fastly CDN)'], edge: ['Fastly (Fastly CDN)'] })).toBe('FN');
  expect(outcomeOf({ truth: 'waf', expectVerdict: 'generic' }, { ok: true, verdict: 'detected', wafs: ['Fastly (Fastly CDN)'] })).toBe('FN');
  expect(metrics([{ outcome: 'TP' }, { outcome: 'FP' }]).precision).toBe(50);
  // An unreachable target is neither right nor wrong.
  expect(outcomeOf({ truth: 'none' }, { ok: false })).toBe('ERR');
  const m = metrics([{ outcome: 'TN' }, { outcome: 'ERR' }]);
  expect(m.accuracy).toBe(100);
  expect(m.scored).toBe(1);
});
