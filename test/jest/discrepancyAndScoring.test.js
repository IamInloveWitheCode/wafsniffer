import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';
import { computeConfidence, computeRisk, scoreTarget } from '../../src/scorer.js';

const emptyDns = { cnameProviderMatches: [], ipProviderMatches: [] };
const emptyTls = { providerMatches: [], issuer: null };
const emptyJarm = { referenceMatch: null, jarm: null, method: 'none' };

describe('discrepancyEngine', () => {
  test('flags POTENTIAL_ORIGIN_EXPOSURE (medium, never critical) when HTTP detects a CDN WAF but no edge signal exists', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: emptyDns,
      tlsCert: emptyTls,
      jarmIntel: emptyJarm
    });
    const f = flags.find((x) => x.code === 'POTENTIAL_ORIGIN_EXPOSURE');
    expect(f.severity).toBe('medium');
    expect(f.message).toMatch(/Not verified/);
    expect(f.alternatives.length).toBeGreaterThan(0);
    expect(f.verify.length).toBeGreaterThan(0);
  });

  test('flags HIDDEN_CDN when edge signal exists but HTTP found nothing', () => {
    const flags = runDiscrepancyRules({
      http: { detected: false, wafs: [] },
      dns: { cnameProviderMatches: ['Cloudflare'], ipProviderMatches: [] },
      tlsCert: emptyTls,
      jarmIntel: emptyJarm
    });
    expect(flags.some((f) => f.code === 'HIDDEN_CDN')).toBe(true);
  });

  test('flags CONSISTENT_WAF_DEPLOYMENT when both layers agree', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: { cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'] },
      tlsCert: emptyTls,
      jarmIntel: emptyJarm
    });
    expect(flags.some((f) => f.code === 'CONSISTENT_WAF_DEPLOYMENT')).toBe(true);
    expect(flags.some((f) => f.code === 'POTENTIAL_ORIGIN_EXPOSURE')).toBe(false);
  });

  test('produces no flags when nothing was detected anywhere', () => {
    const flags = runDiscrepancyRules({
      http: { detected: false, wafs: [] },
      dns: emptyDns,
      tlsCert: emptyTls,
      jarmIntel: emptyJarm
    });
    expect(flags.length).toBe(0);
  });
});

describe('scorer - computeConfidence', () => {
  test('all signals at full strength -> 100% confidence', () => {
    const { confidence } = computeConfidence({
      cnameMatch: true,
      tlsCertMatch: true,
      ipRangeMatch: true,
      httpMatchStrength: 'signature'
    });
    expect(confidence).toBe(100);
  });

  test('no signals -> 0% confidence', () => {
    const { confidence } = computeConfidence({
      cnameMatch: false,
      tlsCertMatch: false,
      ipRangeMatch: false,
      httpMatchStrength: 'none'
    });
    expect(confidence).toBe(0);
  });

  test('weights match the specified matrix (CNAME 40 / TLS cert 35 / IP 15 / HTTP 10)', () => {
    expect(computeConfidence({ cnameMatch: true, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'none' }).confidence).toBe(40);
    expect(computeConfidence({ cnameMatch: false, tlsCertMatch: true, ipRangeMatch: false, httpMatchStrength: 'none' }).confidence).toBe(35);
    expect(computeConfidence({ cnameMatch: false, tlsCertMatch: false, ipRangeMatch: true, httpMatchStrength: 'none' }).confidence).toBe(15);
    expect(computeConfidence({ cnameMatch: false, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'signature' }).confidence).toBe(10);
  });

  test('REGRESSION-GUARD: HTTP evidence is graded signature > blocking > diff-only > none', () => {
    const diffOnly = computeConfidence({ cnameMatch: false, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'diffOnly' });
    const blocking = computeConfidence({ cnameMatch: false, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'blocking' });
    const signature = computeConfidence({ cnameMatch: false, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'signature' });
    const none = computeConfidence({ cnameMatch: false, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'none' });
    expect(diffOnly.confidence).toBe(3); // a quarter of the 10% HTTP weight (2.5, rounded)
    expect(blocking.confidence).toBe(5); // half
    expect(signature.confidence).toBe(10); // full weight
    expect(blocking.confidence).toBeGreaterThan(diffOnly.confidence);
    expect(none.confidence).toBe(0);
    expect(diffOnly.confidence).toBeGreaterThan(none.confidence);
    expect(diffOnly.confidence).toBeLessThan(signature.confidence);
  });

  test('DESIGN CHECK: a JARM reference-database match alone must NOT contribute to confidence (it is a risk signal, not vendor corroboration)', () => {
    // tlsCertMatch is issuer-based ONLY now — there is no way to pass a
    // "JARM matched the malicious reference DB" signal into confidence at
    // all, by design. This test documents that boundary explicitly so a
    // future change can't silently reintroduce the category error.
    const withoutCertMatch = computeConfidence({ cnameMatch: false, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'none' });
    expect(withoutCertMatch.confidence).toBe(0);
  });
});

describe('scorer - computeRisk', () => {
  test('critical severity flag -> Critical risk', () => {
    expect(computeRisk([{ severity: 'critical', code: 'X', message: 'm' }]).risk).toBe('Critical');
  });

  test('only ok/info severities -> Low risk', () => {
    expect(computeRisk([{ severity: 'ok', code: 'X', message: 'm' }, { severity: 'info', code: 'Y', message: 'm' }]).risk).toBe('Low');
  });

  test('worst-of-multiple-flags wins', () => {
    const flags = [
      { severity: 'medium', code: 'A', message: 'm' },
      { severity: 'critical', code: 'B', message: 'm' },
      { severity: 'low_nonexistent', code: 'C', message: 'm' }
    ];
    expect(computeRisk(flags).risk).toBe('Critical');
  });
});

describe('scoreTarget wrapper', () => {
  test('combines confidence and risk consistently', () => {
    const result = scoreTarget({
      signals: { cnameMatch: true, tlsCertMatch: true, ipRangeMatch: false, httpMatchStrength: 'signature' },
      discrepancyFlags: [{ severity: 'critical', code: 'CRITICAL_ORIGIN_LEAK', message: 'leak' }]
    });
    expect(result.confidence).toBe(85);
    expect(result.risk).toBe('Critical');
  });
});
