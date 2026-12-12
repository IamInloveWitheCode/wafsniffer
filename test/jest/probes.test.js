import { MULTI_VECTOR_PROBES } from '../../src/probes.js';

describe('probes.js - clean-baseline cache key integrity (regression)', () => {
  test('every probe with a cleanApply has a cleanKey', () => {
    for (const probe of MULTI_VECTOR_PROBES) {
      if (probe.cleanApply) {
        expect(typeof probe.cleanKey).toBe('string');
        expect(probe.cleanKey.length).toBeGreaterThan(0);
      }
    }
  });

  test('REGRESSION: two probes must not share a cleanKey unless their clean payload bodies are byte-identical', () => {
    // This is the exact bug found in manual testing: two JSON probes shared
    // cleanKey 'json-post' but sent different clean payload shapes
    // ({comment: ...} vs {id: ...}), causing detector.js to cache and reuse
    // ONE probe's clean baseline for the OTHER's comparison — a shape
    // mismatch that produced a false-positive "blocking behavior" diff
    // unrelated to the actual malicious payload.
    const byKey = new Map();
    for (const probe of MULTI_VECTOR_PROBES) {
      if (!probe.cleanApply) continue;
      const { init } = probe.cleanApply('https://example.com', { headers: {} });
      const existing = byKey.get(probe.cleanKey);
      if (existing !== undefined) {
        expect(init.body).toBe(existing);
      } else {
        byKey.set(probe.cleanKey, init.body);
      }
    }
  });

  test('each JSON probe clean payload is valid JSON with a benign, non-attack value', () => {
    const jsonProbes = MULTI_VECTOR_PROBES.filter((p) => p.vector === 'json');
    for (const probe of jsonProbes) {
      const { init } = probe.cleanApply('https://example.com', { headers: {} });
      const parsed = JSON.parse(init.body);
      const values = Object.values(parsed);
      expect(values.every((v) => !/[<>'";]/.test(v))).toBe(true);
    }
  });
});
