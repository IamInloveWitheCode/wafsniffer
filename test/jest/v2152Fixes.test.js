/**
 * v2.15.2: mistakes found while documenting each layer for the user guide.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test, expect } from '@jest/globals';
import { loadSignatures } from '../../src/signatures.js';
import { analyzeDns } from '../../src/intel/dns.js';
import { toCsv, toExecutiveSummary } from '../../src/exporters.js';

function writeSigFile(signatures) {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'wafsniffer-sig-')), 'sigs.json');
  fs.writeFileSync(file, JSON.stringify({ signatures }));
  return file;
}

describe('custom signature files are checked for mistakes', () => {
  test.each([
    ['a header rule without "regex"', { type: 'header', name: 'server' }, /needs "regex"/],
    ['a header rule without "name"', { type: 'header', regex: 'x' }, /needs "name"/],
    ['a misspelled type', { type: 'headers', name: 'server', regex: 'x' }, /unknown condition type "headers"/],
    ['a status code written as text', { type: 'status', code: '403' }, /must be a number/],
    ['a status rule without "code"', { type: 'status' }, /needs "code"/],
    ['a body rule without "regex"', { type: 'body' }, /needs "regex"/]
  ])('%s is refused', (_label, cond, message) => {
    const file = writeSigFile([{ name: 'Bad', groups: [[cond]] }]);
    expect(() => loadSignatures(file)).toThrow(message);
  });

  test('valid conditions of every type still load (including WebKnight-style status 999)', () => {
    const file = writeSigFile([
      {
        name: 'Good',
        groups: [
          [{ type: 'header', name: 'server', regex: 'x' }],
          [{ type: 'cookie', regex: 'x' }],
          [{ type: 'body', regex: 'x' }],
          [{ type: 'reason', regex: 'x' }],
          [{ type: 'status', code: 999 }]
        ]
      }
    ]);
    expect(loadSignatures(file)).toHaveLength(1);
  });
});

describe('CNAMEs that do not put a CDN/WAF in front of the site', () => {
  function resolverFor(chain) {
    const err = (code) => Object.assign(new Error(code), { code });
    return {
      resolveCname: async (name) => {
        const i = chain.indexOf(name);
        if (i >= 0 && i < chain.length - 1) return [chain[i + 1]];
        throw err('ENODATA');
      },
      resolve4: async () => ['192.0.2.20'],
      resolve6: async () => {
        throw err('ENODATA');
      }
    };
  }

  test.each([
    ['Azure Traffic Manager (DNS routing only)', 'myapp.trafficmanager.net'],
    ['a Google Cloud VM host name', '20.2.0.192.bc.googleusercontent.com']
  ])('%s is not counted as an edge', async (_label, cname) => {
    const r = await analyzeDns('www.example.com', { resolver: resolverFor(['www.example.com', cname]), includeDynamicIpRanges: false });
    expect(r.cnameChain).toContain(cname);
    expect(r.cnameProviderMatches).toEqual([]);
  });

  test('a real CDN CNAME still matches', async () => {
    const r = await analyzeDns('www.example.com', { resolver: resolverFor(['www.example.com', 'example.azureedge.net']), includeDynamicIpRanges: false });
    expect(r.cnameProviderMatches).toEqual(['Azure']);
  });
});

describe('reports tell "Generic WAF" apart from "no WAF"', () => {
  const generic = { target: 'http://a.example', ok: true, http: { verdict: 'generic', wafs: [] }, confidence: 65, risk: 'Low' };
  const none = { target: 'http://b.example', ok: true, http: { verdict: 'none', wafs: [] }, confidence: 0, risk: 'Low' };
  const failed = { target: 'http://c.example', ok: false, reason: 'down' };

  test('CSV has a verdict column', () => {
    const [header, ...rows] = toCsv([generic, none, failed]).split('\n');
    const col = header.split(',').indexOf('verdict');
    expect(col).toBeGreaterThan(0);
    expect(rows.map((r) => r.split(',')[col])).toEqual(['"generic"', '"none"', '"failed"']);
  });

  test('the summary counts a Generic WAF as a WAF, not as "no WAF"', () => {
    const s = toExecutiveSummary([generic, none]);
    expect(s.generic_waf_detected).toBe(1);
    expect(s.no_waf_detected).toBe(1);
  });
});

describe('Google IP ranges exclude Google Cloud customer ranges', () => {
  test('a Google Cloud customer IP is not a "Google" edge; a Google-services IP is', async () => {
    const { matchProvidersByIp, setDynamicRangesForTests } = await import('../../src/intel/providerRanges.js');
    setDynamicRangesForTests({
      'AWS CloudFront': { cidrs: [], cidrs6: [] },
      Google: {
        cidrs: ['198.51.100.0/24'],
        cidrs6: ['2001:db8::/32'],
        exclude: { cidrs: ['198.51.100.128/25'], cidrs6: ['2001:db8:1::/48'] }
      }
    });
    try {
      expect(await matchProvidersByIp('198.51.100.10')).toEqual(['Google']);
      expect(await matchProvidersByIp('198.51.100.200')).toEqual([]);
      expect(await matchProvidersByIp('2001:db8:2::1')).toEqual(['Google']);
      expect(await matchProvidersByIp('2001:db8:1::1')).toEqual([]);
    } finally {
      setDynamicRangesForTests(null);
    }
  });
});
