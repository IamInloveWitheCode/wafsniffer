import { createDnsCache } from '../../src/intel/dnsCache.js';
import { analyzeSpf, parseSpfRecord, MAX_DNS_LOOKUPS } from '../../src/intel/spf.js';
import { matchMailProvider } from '../../src/intel/mailProviders.js';
import { mockResolver } from './helpers/mockDns.js';

function run(zone, errors, opts) {
  const resolver = mockResolver(zone, errors);
  const dns = createDnsCache({ resolver });
  return analyzeSpf('example.com', dns, opts).then((r) => ({ r, resolver, dns }));
}
const values = (r) => r.networks.map((n) => n.value);

describe('spf - parsing', () => {
  test('qualifiers, mechanisms, modifiers and unknown terms', () => {
    const p = parseSpfRecord('v=spf1 ip4:192.0.2.0/24 -ip4:192.0.2.9 ~include:x.example a mx/24 ip6:2001:db8::/32 ?all redirect=y.example foo:bar');
    expect(p.mechanisms).toEqual([
      { qualifier: '+', type: 'ip4', value: '192.0.2.0/24' },
      { qualifier: '-', type: 'ip4', value: '192.0.2.9' },
      { qualifier: '~', type: 'include', value: 'x.example' },
      { qualifier: '+', type: 'a', value: null },
      { qualifier: '+', type: 'mx', value: '/24' },
      { qualifier: '+', type: 'ip6', value: '2001:db8::/32' },
      { qualifier: '?', type: 'all', value: null }
    ]);
    expect(p.modifiers).toEqual({ redirect: 'y.example' });
    expect(p.unknown).toEqual(['foo:bar']);
  });
});

describe('spf - discovery', () => {
  test('missing SPF is "absent"; TXT failure is "failed" (not the same thing)', async () => {
    expect((await run({ 'example.com': { TXT: ['google-site-verification=abc'] } })).r.status).toBe('absent');
    expect((await run({})).r.status).toBe('absent');
    const f = (await run({}, { 'example.com TXT': 'ETIMEOUT' })).r;
    expect(f.status).toBe('failed');
    expect(f.errors[0]).toMatch(/ETIMEOUT/);
  });

  test('multiple SPF records -> "multiple" with a warning, first one analysed', async () => {
    const { r } = await run({ 'example.com': { TXT: ['v=spf1 ip4:192.0.2.1 -all', 'v=spf1 ip4:192.0.2.2 -all'] } });
    expect(r.status).toBe('multiple');
    expect(values(r)).toEqual(['192.0.2.1']);
    expect(r.warnings.join(' ')).toMatch(/more than one SPF record/);
  });

  test('TXT chunks are joined before parsing', async () => {
    const { r } = await run({ 'example.com': { TXT: [['v=spf1 ip4:192.0.2.1', ' -all']] } });
    expect(values(r)).toEqual(['192.0.2.1']);
    expect(r.allQualifier).toBe('-');
  });
});

describe('spf - mechanisms', () => {
  test('ip4/ip6, a, mx (with CIDR), include and redirect are resolved; qualifiers preserved', async () => {
    const { r } = await run({
      'example.com': { TXT: ['v=spf1 ip4:198.51.100.0/28 -ip4:198.51.100.99 ip6:2001:db8::1 a mx/29 include:_spf.example.com ~all'], A: ['104.16.0.1'], MX: [{ exchange: 'mail.example.com', priority: 10 }] },
      'mail.example.com': { A: ['203.0.113.10'] },
      '_spf.example.com': { TXT: ['v=spf1 ip4:203.0.113.50 a:relay.example.com -all'] },
      'relay.example.com': { A: ['203.0.113.60'] }
    });
    expect(r.status).toBe('found');
    expect(r.partial).toBe(false);
    expect(r.allQualifier).toBe('~'); // top-level only
    expect(r.networks).toEqual([
      { value: '198.51.100.0/28', family: 4, qualifier: '+', source: 'ip4', domain: 'example.com' },
      { value: '198.51.100.99', family: 4, qualifier: '-', source: 'ip4', domain: 'example.com' },
      { value: '2001:db8::1', family: 6, qualifier: '+', source: 'ip6', domain: 'example.com' },
      { value: '104.16.0.1', family: 4, qualifier: '+', source: 'a:example.com', domain: 'example.com' },
      { value: '203.0.113.10/29', family: 4, qualifier: '+', source: 'mx:mail.example.com', domain: 'example.com' },
      { value: '203.0.113.50', family: 4, qualifier: '+', source: 'ip4', domain: '_spf.example.com' },
      { value: '203.0.113.60', family: 4, qualifier: '+', source: 'a:relay.example.com', domain: '_spf.example.com' }
    ]);
    expect(r.lookupCount).toBe(4); // a, mx, include, a:relay
  });

  test('redirect= is followed only when there is no "all"', async () => {
    const zone = {
      'example.com': { TXT: ['v=spf1 redirect=_spf.example.net'] },
      '_spf.example.net': { TXT: ['v=spf1 ip4:192.0.2.77 -all'] }
    };
    expect(values((await run(zone)).r)).toEqual(['192.0.2.77']);
    zone['example.com'].TXT = ['v=spf1 -all redirect=_spf.example.net'];
    expect(values((await run(zone)).r)).toEqual([]);
  });

  test('known mail providers are labelled, not expanded (no lookups spent)', async () => {
    const { r, resolver } = await run({
      'example.com': { TXT: ['v=spf1 include:_spf.google.com include:spf.protection.outlook.com include:sendgrid.net -all'] }
    });
    expect(r.thirdParty.map((t) => t.provider)).toEqual(['Google Workspace', 'Microsoft 365', 'SendGrid']);
    expect(r.networks).toEqual([]);
    expect(r.lookupCount).toBe(0);
    expect(resolver.calls).toEqual(['example.com TXT']);
  });

  test('exists, ptr and macros are recorded but not evaluated, and the result is partial', async () => {
    const { r, resolver } = await run({
      'example.com': { TXT: ['v=spf1 exists:%{i}._spf.example.com ptr include:%{d}.example.net ip4:192.0.2.1 -all'] }
    });
    expect(r.partial).toBe(true);
    expect(r.mechanisms.map((m) => m.type)).toEqual(['exists', 'ptr', 'include', 'ip4', 'all']);
    expect(values(r)).toEqual(['192.0.2.1']);
    expect(resolver.calls).toEqual(['example.com TXT']); // nothing evaluated via DNS
  });

  test('invalid ip4/ip6 values are warnings, not networks', async () => {
    const { r } = await run({ 'example.com': { TXT: ['v=spf1 ip4:999.1.1.1 ip4:10.0.0.0/40 ip6:zzzz -all'] } });
    expect(r.networks).toEqual([]);
    expect(r.warnings.filter((w) => /Invalid ip[46]/.test(w))).toHaveLength(3);
  });
});

describe('spf - bounds', () => {
  test('include loops are detected and stopped', async () => {
    const { r } = await run({
      'example.com': { TXT: ['v=spf1 include:a.example.org -all'] },
      'a.example.org': { TXT: ['v=spf1 include:b.example.org'] },
      'b.example.org': { TXT: ['v=spf1 include:a.example.org include:example.com ip4:192.0.2.5'] }
    });
    expect(values(r)).toEqual(['192.0.2.5']);
    expect(r.warnings.filter((w) => w.startsWith('Loop'))).toHaveLength(2);
  });

  test(`no more than ${MAX_DNS_LOOKUPS} DNS-querying terms are evaluated; the rest is marked partial`, async () => {
    const zone = { 'example.com': { TXT: [`v=spf1 ${Array.from({ length: 15 }, (_, i) => `a:h${i}.example.com`).join(' ')} -all`] } };
    for (let i = 0; i < 15; i++) zone[`h${i}.example.com`] = { A: [`192.0.2.${i + 1}`] };
    const { r } = await run(zone);
    expect(r.lookupCount).toBe(MAX_DNS_LOOKUPS);
    expect(r.networks).toHaveLength(MAX_DNS_LOOKUPS);
    expect(r.partial).toBe(true);
    expect(r.warnings.join(' ')).toMatch(/lookup limit/);
  });

  test('more than 2 void lookups stops evaluation', async () => {
    const { r } = await run({ 'example.com': { TXT: ['v=spf1 a:x1.example a:x2.example a:x3.example a:x4.example ip4:192.0.2.1 -all'] } });
    expect(r.lookupCount).toBe(3);
    expect(r.partial).toBe(true);
    expect(values(r)).toEqual([]); // stopped before the ip4 term
  });

  test('a deep include chain is cut off without exhausting anything else', async () => {
    const zone = { 'example.com': { TXT: ['v=spf1 include:d0.example -all'] } };
    for (let i = 0; i < 20; i++) zone[`d${i}.example`] = { TXT: [`v=spf1 include:d${i + 1}.example ip4:192.0.2.${i + 1}`] };
    const { r } = await run(zone);
    expect(r.partial).toBe(true);
    expect(r.lookupCount).toBeLessThanOrEqual(MAX_DNS_LOOKUPS);
  });

  test('a DNS failure inside an include is reported and the rest continues', async () => {
    const { r } = await run(
      { 'example.com': { TXT: ['v=spf1 include:broken.example ip4:192.0.2.1 -all'] } },
      { 'broken.example TXT': 'ESERVFAIL' }
    );
    expect(r.status).toBe('found');
    expect(r.partial).toBe(true);
    expect(r.errors[0]).toMatch(/broken\.example/);
    expect(values(r)).toEqual(['192.0.2.1']);
  });
});

describe('mail providers', () => {
  test('matches MX hosts and SPF include domains by suffix only', () => {
    expect(matchMailProvider('aspmx.l.google.com.')).toBe('Google Workspace');
    expect(matchMailProvider('example-com.mail.protection.outlook.com')).toBe('Microsoft 365');
    expect(matchMailProvider('mxa-001.pphosted.com')).toBe('Proofpoint');
    expect(matchMailProvider('route1.mx.cloudflare.net')).toBe('Cloudflare Email Routing');
    expect(matchMailProvider('mail.example.com')).toBeNull();
    expect(matchMailProvider('notgoogle.com')).toBeNull(); // suffix, not substring
  });
});
