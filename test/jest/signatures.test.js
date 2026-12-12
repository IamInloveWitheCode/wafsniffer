import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { WAF_SIGNATURES, SIGNATURE_META, listAllWafNames, findSignatureByName, loadSignatures, loadSignaturesWithMeta } from '../../src/signatures.js';

describe('signature dataset loading', () => {
  test('loads the full externalized dataset', () => {
    expect(Array.isArray(WAF_SIGNATURES)).toBe(true);
    expect(WAF_SIGNATURES.length).toBeGreaterThanOrEqual(170);
  });

  test('every entry has a name and at least one AND-group', () => {
    for (const entry of WAF_SIGNATURES) {
      expect(typeof entry.name).toBe('string');
      expect(entry.name.length).toBeGreaterThan(0);
      expect(Array.isArray(entry.groups)).toBe(true);
      expect(entry.groups.length).toBeGreaterThan(0);
      for (const group of entry.groups) {
        expect(group.length).toBeGreaterThan(0);
      }
    }
  });

  test('every condition has a recognized type', () => {
    const validTypes = new Set(['header', 'cookie', 'body', 'reason', 'status', 'blocked']);
    for (const entry of WAF_SIGNATURES) {
      for (const group of entry.groups) {
        for (const cond of group) {
          expect(validTypes.has(cond.type)).toBe(true);
        }
      }
    }
  });

  test('no duplicate WAF names in the dataset', () => {
    const names = WAF_SIGNATURES.map((w) => w.name);
    expect(new Set(names).size).toBe(names.length);
  });
});

describe('listAllWafNames / findSignatureByName', () => {
  test('listAllWafNames returns names in dataset order', () => {
    const names = listAllWafNames();
    expect(names[0]).toBe(WAF_SIGNATURES[0].name);
    expect(names.length).toBe(WAF_SIGNATURES.length);
  });

  test('findSignatureByName matches case- and punctuation-insensitively', () => {
    expect(findSignatureByName('cloudflare')?.name).toMatch(/Cloudflare/);
    expect(findSignatureByName('CLOUD-FLARE')?.name).toMatch(/Cloudflare/);
  });

  test('findSignatureByName returns undefined for a clearly bogus name', () => {
    expect(findSignatureByName('TotallyNotARealWAFXYZ123')).toBeUndefined();
  });
});

describe('loadSignatures error handling (regression guard)', () => {
  test('throws a clear error for a nonexistent file', () => {
    expect(() => loadSignatures(path.join(os.tmpdir(), 'nonexistent-signatures-file-xyz.json'))).toThrow(/Could not read signature file/);
  });
});

describe('_meta block (fix: was parsed then completely discarded, never surfaced anywhere)', () => {
  test('REGRESSION: SIGNATURE_META is populated from the bundled dataset, not null/discarded', () => {
    expect(SIGNATURE_META).not.toBeNull();
    expect(typeof SIGNATURE_META.version).toBe('string');
    expect(typeof SIGNATURE_META.source).toBe('string');
    expect(SIGNATURE_META.count).toBe(WAF_SIGNATURES.length);
  });

  test('loadSignaturesWithMeta returns both signatures and meta together', () => {
    const { signatures, meta } = loadSignaturesWithMeta();
    expect(signatures.length).toBe(WAF_SIGNATURES.length);
    expect(meta).toEqual(SIGNATURE_META);
  });

  test('loadSignatures (legacy API) still returns a plain array, unaffected by the refactor', () => {
    const result = loadSignatures();
    expect(Array.isArray(result)).toBe(true);
    expect(result.length).toBe(WAF_SIGNATURES.length);
  });

  test('a dataset with no _meta block at all (plain array format) still loads correctly, with meta: null', () => {
    const filePath = path.join(os.tmpdir(), 'plain-array-signatures.json');
    try {
      fs.writeFileSync(filePath, JSON.stringify(WAF_SIGNATURES.slice(0, 2)));
      const { signatures, meta } = loadSignaturesWithMeta(filePath);
      expect(signatures.length).toBe(2);
      expect(meta).toBeNull();
    } finally {
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    }
  });
});

describe('_meta.count validation (fix: was a completely unenforced invariant)', () => {
  test('REGRESSION: a drifted _meta.count (not matching the actual array length) is rejected with a clear error', () => {
    const filePath = path.join(os.tmpdir(), 'drifted-count-signatures.json');
    try {
      fs.writeFileSync(
        filePath,
        JSON.stringify({ _meta: { version: '1.0.0', count: 999 }, signatures: WAF_SIGNATURES.slice(0, 5) })
      );
      expect(() => loadSignaturesWithMeta(filePath)).toThrow(/has drifted.*_meta\.count says 999.*actually contains 5/s);
    } finally {
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    }
  });

  test('a _meta block with a correct, matching count loads without error', () => {
    const filePath = path.join(os.tmpdir(), 'correct-count-signatures.json');
    try {
      const subset = WAF_SIGNATURES.slice(0, 3);
      fs.writeFileSync(filePath, JSON.stringify({ _meta: { version: '1.0.0', count: 3 }, signatures: subset }));
      expect(() => loadSignaturesWithMeta(filePath)).not.toThrow();
    } finally {
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    }
  });

  test('a _meta block with no "count" field at all is not validated (nothing to check)', () => {
    const filePath = path.join(os.tmpdir(), 'no-count-signatures.json');
    try {
      fs.writeFileSync(filePath, JSON.stringify({ _meta: { version: '1.0.0' }, signatures: WAF_SIGNATURES.slice(0, 3) }));
      expect(() => loadSignaturesWithMeta(filePath)).not.toThrow();
    } finally {
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    }
  });
});