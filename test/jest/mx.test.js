import { createDnsCache, classifyDnsError } from '../../src/intel/dnsCache.js';
import { collectMx, MAX_MX_HOSTS } from '../../src/intel/mx.js';
import { mockResolver } from './helpers/mockDns.js';

const mx = (zone, errors) => {
  const resolver = mockResolver(zone, errors);
  return { resolver, dns: createDnsCache({ resolver }) };
};

describe('dnsCache', () => {
  test('absent vs failed are kept apart', () => {
    expect(classifyDnsError({ code: 'ENODATA' })).toBe('absent');
    expect(classifyDnsError({ code: 'ENOTFOUND' })).toBe('absent');
    expect(classifyDnsError({ code: 'ETIMEOUT' })).toBe('failed');
    expect(classifyDnsError({ code: 'ESERVFAIL' })).toBe('failed');
  });

  test('each name/type is queried once, failures included', async () => {
    const { resolver, dns } = mx({ 'a.example': { A: ['192.0.2.1'] } }, { 'slow.example A': 'ETIMEOUT' });
    await Promise.all([dns.a('a.example'), dns.a('A.EXAMPLE.'.replace(/\.$/, '')), dns.a('slow.example'), dns.a('slow.example')]);
    expect(resolver.calls).toEqual(['a.example A', 'slow.example A']);
    expect(dns.queryCount).toBe(2);
    expect(await dns.a('slow.example')).toEqual({ ok: false, state: 'failed', code: 'ETIMEOUT' });
  });
});

describe('mx - collection', () => {
  test('multiple MX records sorted by priority, resolved to v4 + v6, deduplicated', async () => {
    const { dns } = mx({
      'example.com': {
        MX: [
          { exchange: 'mx2.example.com', priority: 20 },
          { exchange: 'MX1.example.com.', priority: 10 },
          { exchange: 'mx1.example.com', priority: 30 } // duplicate host, worse priority
        ]
      },
      'mx1.example.com': { A: ['203.0.113.10', '203.0.113.10'], AAAA: ['2001:db8::10'] },
      'mx2.example.com': { A: ['203.0.113.20'] }
    });
    const r = await collectMx('example.com', dns);
    expect(r.status).toBe('found');
    expect(r.records).toEqual([
      { exchange: 'mx1.example.com', priority: 10, addresses: ['203.0.113.10', '2001:db8::10'], addressStatus: 'resolved', v4Status: 'resolved', v6Status: 'resolved' },
      { exchange: 'mx2.example.com', priority: 20, addresses: ['203.0.113.20'], addressStatus: 'resolved', v4Status: 'resolved', v6Status: 'absent' }
    ]);
  });

  test('null MX (RFC 7505) is its own status', async () => {
    const { dns } = mx({ 'example.com': { MX: [{ exchange: '', priority: 0 }] } });
    expect((await collectMx('example.com', dns)).status).toBe('null_mx');
    const { dns: dns2 } = mx({ 'example.com': { MX: [{ exchange: '.', priority: 0 }] } });
    expect((await collectMx('example.com', dns2)).status).toBe('null_mx');
  });

  test('no MX records / NXDOMAIN -> absent; timeout -> failed (never confused)', async () => {
    expect((await collectMx('example.com', mx({ 'example.com': { A: ['192.0.2.1'] } }).dns)).status).toBe('absent');
    expect((await collectMx('nope.example', mx({}).dns)).status).toBe('absent');
    const failed = await collectMx('example.com', mx({}, { 'example.com MX': 'ETIMEOUT' }).dns);
    expect(failed.status).toBe('failed');
    expect(failed.errors[0]).toMatch(/ETIMEOUT/);
  });

  test('an MX host that does not resolve is reported per host, not as a scan failure', async () => {
    const { dns } = mx(
      { 'example.com': { MX: [{ exchange: 'gone.example.com', priority: 10 }, { exchange: 'slow.example.com', priority: 20 }] } },
      { 'slow.example.com A': 'ETIMEOUT', 'slow.example.com AAAA': 'ETIMEOUT' }
    );
    const r = await collectMx('example.com', dns);
    expect(r.status).toBe('found');
    expect(r.records.map((x) => x.addressStatus)).toEqual(['absent', 'failed']);
  });

  test(`at most ${MAX_MX_HOSTS} MX hosts are resolved`, async () => {
    const zone = { 'example.com': { MX: Array.from({ length: 25 }, (_, i) => ({ exchange: `mx${i}.example.com`, priority: i })) } };
    const { resolver, dns } = mx(zone);
    const r = await collectMx('example.com', dns);
    expect(r.truncated).toBe(true);
    expect(r.records).toHaveLength(MAX_MX_HOSTS);
    expect(resolver.calls.length).toBe(1 + MAX_MX_HOSTS * 2);
  });

  test('malformed answers are tolerated', async () => {
    const { dns } = mx({ 'example.com': { MX: [null, 'junk', { exchange: 'ok.example.com' }] } });
    const r = await collectMx('example.com', dns);
    expect(r.status).toBe('found');
    expect(r.records[0]).toMatchObject({ exchange: 'ok.example.com', priority: null });
  });
});

describe('mx - partial resolution (v2.14.0)', () => {
  test('A succeeds but AAAA fails: "partial", not "resolved", with a note', async () => {
    const { dns } = mx(
      { 'example.com': { MX: [{ exchange: 'mail.example.com', priority: 10 }] }, 'mail.example.com': { A: ['203.0.113.10'] } },
      { 'mail.example.com AAAA': 'ESERVFAIL' }
    );
    const r = await collectMx('example.com', dns);
    expect(r.records[0]).toMatchObject({ addresses: ['203.0.113.10'], addressStatus: 'partial', v4Status: 'resolved', v6Status: 'failed' });
    expect(r.errors[0]).toMatch(/IPv6 \(AAAA\) lookup failed — address list may be incomplete/);
  });
});

