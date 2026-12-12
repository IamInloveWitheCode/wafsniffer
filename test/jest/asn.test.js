import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import {
  classifyAsn,
  parseCymruOrigin,
  parseCymruAsName,
  createCymruLookup,
  loadAsnDatabase,
  lookupAsns,
  formatAsn
} from '../../src/intel/asn.js';

describe('asn - classification', () => {
  test('dedicated CDN/WAF networks are edge', () => {
    expect(classifyAsn(13335, 'CLOUDFLARENET')).toEqual({ kind: 'edge', provider: 'Cloudflare' });
    expect(classifyAsn(20940, 'AKAMAI-ASN1')).toEqual({ kind: 'edge', provider: 'Akamai' });
    expect(classifyAsn(19551, 'INCAPSULA')).toEqual({ kind: 'edge', provider: 'Imperva Incapsula' });
    expect(classifyAsn(999999, 'AKAMAI-NEW-AS')).toEqual({ kind: 'edge', provider: 'Akamai' }); // by name
  });
  test('Amazon/Google/Microsoft are "cloud" (ambiguous), never edge evidence', () => {
    expect(classifyAsn(16509, 'AMAZON-02').kind).toBe('cloud');
    expect(classifyAsn(15169, 'GOOGLE').kind).toBe('cloud');
    expect(classifyAsn(8075, 'MICROSOFT-CORP-MSN-AS-BLOCK').kind).toBe('cloud');
  });
  test('hosting providers are other', () => {
    expect(classifyAsn(24940, 'HETZNER-AS')).toEqual({ kind: 'other', provider: null });
  });
});

describe('asn - Team Cymru parsing (formats from team-cymru.com/ip-asn-mapping)', () => {
  test('origin answer', () => {
    expect(parseCymruOrigin('23028 | 216.90.108.0/24 | US | arin | 1998-09-25')).toEqual({
      asn: 23028,
      prefix: '216.90.108.0/24',
      country: 'US'
    });
    expect(parseCymruOrigin('13335 209242 | 104.16.0.0/13 | US | arin | 2014-03-28').asn).toBe(13335);
    expect(parseCymruOrigin('garbage')).toBeNull();
  });
  test('AS name answer', () => {
    expect(parseCymruAsName('23028 | US | arin | 2002-01-04 | TEAM-CYMRU - Team Cymru Inc., US')).toBe(
      'TEAM-CYMRU - Team Cymru Inc., US'
    );
  });

  test('lookup queries the reversed /24 once per prefix and caches AS names', async () => {
    const queries = [];
    const resolver = {
      resolveTxt: async (name) => {
        queries.push(name);
        if (name === '0.16.16.104.origin.asn.cymru.com') return [['13335 | 104.16.0.0/13 | US | arin | 2014-03-28']];
        if (name === 'AS13335.asn.cymru.com') return [['13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US']];
        const e = new Error('not found');
        e.code = 'ENOTFOUND';
        throw e;
      }
    };
    const lookup = createCymruLookup({ resolver });
    const a = await lookup('104.16.16.1');
    const b = await lookup('104.16.16.200'); // same /24 -> cached
    expect(a).toEqual({ asn: 13335, name: 'CLOUDFLARENET, US', country: 'US', prefix: '104.16.0.0/13', source: 'team-cymru' });
    expect(b.asn).toBe(13335);
    expect(queries).toEqual(['0.16.16.104.origin.asn.cymru.com', 'AS13335.asn.cymru.com']);
    expect(await lookup('192.0.2.1')).toBeNull(); // NXDOMAIN -> null, not a throw
    expect(await lookup('not-an-ip')).toBeNull();
  });
});

describe('asn - offline iptoasn database', () => {
  const tsv = [
    '1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET',
    '1.0.1.0\t1.0.3.255\t0\tNone\tNot routed',
    '5.9.0.0\t5.9.255.255\t24940\tDE\tHETZNER-AS',
    '104.16.0.0\t104.23.255.255\t13335\tUS\tCLOUDFLARENET',
    '2001:db8::\t2001:db8::ffff\t64496\tZZ\tIPv6 row ignored'
  ].join('\n');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asn-'));
  const plain = path.join(dir, 'ip2asn-v4.tsv');
  const gz = path.join(dir, 'ip2asn-v4.tsv.gz');
  fs.writeFileSync(plain, tsv);
  fs.writeFileSync(gz, zlib.gzipSync(tsv));

  test('looks up ranges with binary search (plain and gzipped)', () => {
    for (const file of [plain, gz]) {
      const db = loadAsnDatabase(file);
      expect(db.size).toBe(3);
      expect(db.lookup('104.18.32.47')).toMatchObject({ asn: 13335, name: 'CLOUDFLARENET', country: 'US' });
      expect(db.lookup('5.9.10.20')).toMatchObject({ asn: 24940, country: 'DE' });
      expect(db.lookup('1.0.2.1')).toBeNull(); // "Not routed"
      expect(db.lookup('9.9.9.9')).toBeNull(); // gap
      expect(db.lookup('1.0.0.0')).toMatchObject({ asn: 13335 }); // range edge
    }
  });

  test('rejects a file in the wrong format with a clear error', () => {
    const bad = path.join(dir, 'bad.tsv');
    fs.writeFileSync(bad, 'hello,world\n');
    expect(() => loadAsnDatabase(bad)).toThrow(/ip2asn-v4\.tsv/);
  });

  test('lookupAsns classifies and lists edge providers once', async () => {
    const db = loadAsnDatabase(plain);
    const r = await lookupAsns(['104.16.0.1', '104.16.0.2', '5.9.1.1', '203.0.113.9'], db.lookup);
    expect(r.entries.map((e) => e.kind)).toEqual(['edge', 'edge', 'other']);
    expect(r.edgeProviders).toEqual(['Cloudflare']);
    expect(formatAsn(r.entries[2])).toBe('AS24940 HETZNER-AS (DE)');
  });

  test('a throwing lookup never breaks enrichment', async () => {
    const r = await lookupAsns(['1.2.3.4'], () => {
      throw new Error('boom');
    });
    expect(r).toEqual({ entries: [], edgeProviders: [] });
  });
});

// --- Integration with the correlation engine, scorer and report ---------------
import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';
import { renderHtmlReport } from '../../src/output/html.js';
import { toCsv } from '../../src/exporters.js';
import { renderText } from '../../src/output.js';

const emptyTls = { providerMatches: [], issuer: null };
const jarmOk = { referenceMatch: null, jarm: 'x', method: 'jarm' };

describe('asn - correlation engine', () => {
  test('an edge-network ASN corroborates the HTTP vendor (e.g. Akamai, which has no published IP ranges)', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Kona SiteDefender (Akamai)'] },
      dns: { cnameProviderMatches: [], ipProviderMatches: [], asnProviderMatches: ['Akamai'], asn: [] },
      tlsCert: emptyTls,
      jarmIntel: jarmOk
    });
    expect(flags.map((f) => f.code)).toEqual(['CONSISTENT_WAF_DEPLOYMENT']);
  });

  test('origin leak names the network that actually owns the IP', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: {
        cnameProviderMatches: [],
        ipProviderMatches: [],
        asnProviderMatches: [],
        resolvedIps: ['5.9.1.1'],
        asn: [{ ip: '5.9.1.1', asn: 24940, name: 'HETZNER-AS', country: 'DE', kind: 'other', provider: null }]
      },
      tlsCert: emptyTls,
      jarmIntel: jarmOk
    });
    expect(flags[0].code).toBe('POTENTIAL_ORIGIN_EXPOSURE');
    // ASN positively shows a hosting network: the strongest case, High (never Critical).
    expect(flags[0].severity).toBe('high');
    expect(flags[0].message).toContain('AS24940 HETZNER-AS (DE) — not a dedicated CDN/WAF edge network');
  });

  test('a cloud ASN (Amazon) is NOT treated as edge evidence', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudfront (Amazon)'] },
      dns: {
        cnameProviderMatches: [],
        ipProviderMatches: [],
        asnProviderMatches: [],
        asn: [{ ip: '3.3.3.3', asn: 16509, name: 'AMAZON-02', country: 'US', kind: 'cloud', provider: 'Amazon' }]
      },
      tlsCert: emptyTls,
      jarmIntel: jarmOk
    });
    expect(flags[0].code).toBe('POTENTIAL_ORIGIN_EXPOSURE'); // an EC2 origin looks exactly like this
    expect(flags[0].severity).toBe('medium'); // ...but so can CloudFront: ambiguous, so not High
  });
});

describe('asn - outputs', () => {
  const EVIL = '<img src=x onerror=alert(1)>';
  const result = {
    target: 'https://a.example.com',
    ok: true,
    http: { wafs: [], verdict: 'none', reasons: [] },
    dns: {
      cnameChain: [],
      resolvedIps: ['104.16.0.1', '5.9.1.1'],
      cnameProviderMatches: [],
      ipProviderMatches: [],
      asnProviderMatches: ['Cloudflare'],
      asn: [
        { ip: '104.16.0.1', asn: 13335, name: 'CLOUDFLARENET', country: 'US', kind: 'edge', provider: 'Cloudflare' },
        { ip: '5.9.1.1', asn: 24940, name: EVIL, country: 'DE', kind: 'other', provider: null }
      ]
    },
    tlsCert: emptyTls,
    jarmIntel: jarmOk,
    discrepancies: [],
    confidence: 15,
    risk: 'Low'
  };

  test('HTML shows the networks, escapes AS names, and labels the source', () => {
    const html = renderHtmlReport([result], { asn_source: 'offline iptoasn database' });
    expect(html).toContain('AS13335 CLOUDFLARENET (US)');
    expect(html).toContain('CDN/WAF edge');
    expect(html).toContain('not a CDN/WAF network');
    expect(html).toContain('ASN: Cloudflare');
    expect(html).toContain('ASN source: offline iptoasn database');
    expect(html).not.toContain('<img src=x');
  });

  test('CSV and text output include the ASN', () => {
    const row = toCsv([result]).split('\n')[1];
    expect(row).toContain('"AS13335 CLOUDFLARENET|AS24940 ');
    expect(row).toMatch(/,"Cloudflare",/); // asn_edge_providers column
    const text = renderText([result], { useColors: false });
    expect(text).toContain('ASN    : AS13335 CLOUDFLARENET (US) [CDN/WAF edge]');
  });
});

import { analyzeDns } from '../../src/intel/dns.js';

describe('dns - IP-literal targets (CIDR scans)', () => {
  test('REGRESSION: an IP target is used directly, so IP-range matching runs', async () => {
    const r = await analyzeDns('104.16.0.1', { includeDynamicIpRanges: false });
    expect(r.resolvedIps).toEqual(['104.16.0.1']);
    expect(r.ipProviderMatches).toContain('Cloudflare');
    expect(r.error).toBeUndefined();
  });
});
