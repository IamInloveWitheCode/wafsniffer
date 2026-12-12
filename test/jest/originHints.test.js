import { computeOriginHints, MAX_CANDIDATES } from '../../src/intel/originHints.js';
import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';
import { computeRisk } from '../../src/scorer.js';
import { buildEvidence, explainConfidence } from '../../src/explain.js';

const HOSTING = { asn: 64500, name: 'EXAMPLE-HOSTING-AS', country: 'DE', kind: 'other', provider: null };
const CLOUD = { asn: 16509, name: 'AMAZON-02', country: 'US', kind: 'cloud', provider: 'Amazon' };

/** enrich() stand-in: IP -> { rangeProviders, asn, asnChecked } */
function enricher(map = {}, { asnChecked = true } = {}) {
  return async (ip) => ({ rangeProviders: map[ip]?.ranges ?? [], asn: asnChecked ? map[ip]?.asn ?? null : null, asnChecked });
}
const mxOf = (...records) => ({ status: 'found', records });
const spfOf = (networks = [], thirdParty = [], extra = {}) => ({ status: 'found', networks, thirdParty, partial: false, ...extra });
const base = { siteDomain: 'example.com', behindEdge: true, edgeProviders: ['Cloudflare'] };

describe('originHints - the plan\'s scenarios', () => {
  test('MX on Microsoft 365 + SPF including Google: third-party mail, no hint', async () => {
    const r = await computeOriginHints({
      ...base,
      mx: mxOf({ exchange: 'example-com.mail.protection.outlook.com', priority: 0, addresses: ['52.101.1.1'] }),
      spf: spfOf([], [{ provider: 'Google Workspace', via: 'include:_spf.google.com', qualifier: '+' }]),
      enrich: enricher()
    });
    expect(r.status).toBe('none');
    expect(r.thirdPartyMail).toEqual(['Microsoft 365', 'Google Workspace']);
    expect(r.candidates).toEqual([]);
    expect(r.confirmedOriginExposure).toBe(false);
  });

  test('self-hosted mail.example.com on a hosting network behind a CDN site: MODERATE — mail alone never reaches high (v2.14.0)', async () => {
    const r = await computeOriginHints({
      ...base,
      mx: mxOf({ exchange: 'mail.example.com', priority: 10, addresses: ['203.0.113.10'] }),
      spf: spfOf([{ value: '203.0.113.10', family: 4, qualifier: '+', source: 'mx:mail.example.com', domain: 'example.com' }]),
      enrich: enricher({ '203.0.113.10': { asn: HOSTING } })
    });
    expect(r.status).toBe('moderate');
    expect(r.candidates[0].points).toBe(3);
    expect(r.confirmedOriginExposure).toBe(false);
    expect(r.limitations.join(' ')).toMatch(/Mail evidence alone is capped at moderate/);
    expect(r.candidates).toHaveLength(1); // MX + SPF = one candidate, two sources
    expect(r.candidates[0].sources.map((s) => s.type)).toEqual(['mx', 'spf']);
    expect(r.candidates[0].reasons.join(' ')).toMatch(/hosting\/ISP network/);
  });

  test('a mail host inside a CDN edge network is excluded', async () => {
    const r = await computeOriginHints({
      ...base,
      mx: mxOf({ exchange: 'mail.example.com', priority: 10, addresses: ['104.16.0.9'] }),
      spf: spfOf(),
      enrich: enricher({ '104.16.0.9': { ranges: ['Cloudflare'] } })
    });
    expect(r.status).toBe('none');
    expect(r.excluded[0]).toMatchObject({ target: '104.16.0.9', reason: 'inside Cloudflare edge network' });
  });

  test('a cloud-owned (ambiguous) host gets no ownership point', async () => {
    const r = await computeOriginHints({
      ...base,
      mx: mxOf({ exchange: 'smtp.vendor.example.net', priority: 10, addresses: ['3.3.3.3'] }),
      spf: spfOf(),
      enrich: enricher({ '3.3.3.3': { asn: CLOUD } })
    });
    expect(r.status).toBe('low');
    expect(r.candidates[0].reasons.join(' ')).toMatch(/cloud — could be anything/);
  });

  test('site NOT behind a CDN: not applicable (its IP already is the origin)', async () => {
    const r = await computeOriginHints({
      ...base,
      behindEdge: false,
      mx: mxOf({ exchange: 'mail.example.com', priority: 10, addresses: ['203.0.113.10'] }),
      spf: spfOf(),
      enrich: enricher()
    });
    expect(r.status).toBe('not_applicable');
  });

  test('both lookups failed: unknown, not "none"', async () => {
    const r = await computeOriginHints({ ...base, mx: { status: 'failed', records: [] }, spf: { status: 'failed', networks: [], thirdParty: [] }, enrich: enricher() });
    expect(r.status).toBe('unknown');
  });

  test('no MX and no SPF: none (checked, nothing there)', async () => {
    const r = await computeOriginHints({ ...base, mx: { status: 'absent', records: [] }, spf: { status: 'absent', networks: [], thirdParty: [] }, enrich: enricher() });
    expect(r.status).toBe('none');
  });
});

describe('originHints - SPF handling', () => {
  test('only "+" senders count; broad ranges skipped; small ranges capped at low', async () => {
    const r = await computeOriginHints({
      ...base,
      mx: { status: 'absent', records: [] },
      spf: spfOf([
        { value: '198.51.100.0/16', family: 4, qualifier: '+', source: 'ip4', domain: 'example.com' },
        { value: '198.51.100.0/28', family: 4, qualifier: '+', source: 'ip4', domain: 'example.com' },
        { value: '192.0.2.66', family: 4, qualifier: '-', source: 'ip4', domain: 'example.com' },
        { value: '192.0.2.77', family: 4, qualifier: '~', source: 'ip4', domain: 'example.com' }
      ]),
      enrich: enricher({ '198.51.100.0': { asn: HOSTING } })
    });
    expect(r.candidates.map((c) => c.target)).toEqual(['198.51.100.0/28']);
    expect(r.candidates[0].strength).toBe('low');
    expect(r.limitations.join(' ')).toMatch(/1 SPF range/);
  });

  test('a host named under the site domain via SPF a: gets the naming point', async () => {
    const r = await computeOriginHints({
      ...base,
      mx: { status: 'absent', records: [] },
      spf: spfOf([{ value: '203.0.113.60', family: 4, qualifier: '+', source: 'a:relay.example.com', domain: 'example.com' }]),
      enrich: enricher({}, { asnChecked: false })
    });
    expect(r.status).toBe('low'); // 2 points = low since v2.14.0
    expect(r.candidates[0].points).toBe(2);
    expect(r.limitations.join(' ')).toMatch(/ASN\) of IPv4 candidates was not checked/);
  });

  test('IPv6 hosts are kept, with the owner marked as not checked', async () => {
    const r = await computeOriginHints({
      ...base,
      mx: mxOf({ exchange: 'mail.example.com', priority: 10, addresses: ['2001:db8::25'] }),
      spf: spfOf(),
      enrich: enricher()
    });
    expect(r.candidates[0].target).toBe('2001:db8::25');
    expect(r.candidates[0].strength).toBe('low'); // named under the domain, but IPv6 is capped
    expect(r.candidates[0].reasons.join(' ')).toMatch(/IPv6: checked against CDN ranges.*capped at low/);
    expect(r.limitations.join(' ')).toMatch(/--asn\/--asn-db don't change this/);
  });

  test(`no more than ${MAX_CANDIDATES} hosts are enriched`, async () => {
    let calls = 0;
    const networks = Array.from({ length: 50 }, (_, i) => ({ value: `192.0.2.${i + 1}`, family: 4, qualifier: '+', source: 'ip4', domain: 'example.com' }));
    const r = await computeOriginHints({ ...base, mx: { status: 'absent', records: [] }, spf: spfOf(networks), enrich: async () => (calls++, { rangeProviders: [], asn: null, asnChecked: true }) });
    expect(calls).toBe(MAX_CANDIDATES);
    expect(r.limitations.join(' ')).toMatch(/first 30 of 50/);
  });
});

describe('originHints - findings and risk', () => {
  const findings = (originHints) =>
    runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: { cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'] },
      tlsCert: { providerMatches: [] },
      jarmIntel: { method: 'jarm' },
      originHints
    });
  const hint = (status) => ({
    status,
    candidates: [{ target: '203.0.113.10', sources: [{ type: 'mx', host: 'mail.example.com', priority: 10 }], asn: HOSTING }]
  });

  test('MODERATE (strongest mail-only) hint -> medium finding (risk Medium), never critical', () => {
    const flags = findings(hint('moderate'));
    const f = flags.find((x) => x.code === 'POTENTIAL_ORIGIN_INFRASTRUCTURE');
    expect(f.severity).toBe('medium');
    expect(f.message).toMatch(/NOT confirmed/);
    expect(f.message).toContain('MX mail.example.com (priority 10), AS64500 EXAMPLE-HOSTING-AS (DE)');
    expect(computeRisk(flags).risk).toBe('Medium');
    expect(flags.some((x) => x.severity === 'critical')).toBe(false);
  });

  test('low hints are informational; none/not_applicable add nothing', () => {
    expect(findings(hint('low')).find((x) => x.code === 'POTENTIAL_ORIGIN_INFRASTRUCTURE').severity).toBe('info');
    expect(findings({ status: 'none', candidates: [] }).some((x) => x.code === 'POTENTIAL_ORIGIN_INFRASTRUCTURE')).toBe(false);
    expect(findings({ status: 'not_applicable', candidates: [] }).some((x) => x.code === 'POTENTIAL_ORIGIN_INFRASTRUCTURE')).toBe(false);
  });
});

describe('explain - evidence states', () => {
  const okDns = { cnameChain: [], resolvedIps: ['104.16.0.1'], cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'], asn: [] };
  const signals = { cnameMatch: false, cnameApplicable: false, tlsCertMatch: false, ipRangeMatch: true, httpMatchStrength: 'signature' };
  const breakdown = { cname: null, tlsCert: 0, ipRange: 0.25, http: 0.1667 };
  const ev = (over) => buildEvidence({ networkChecked: true, dns: okDns, dnsFailed: false, tlsCert: { issuer: 'O=Google Trust Services', providerMatches: [], weakProviderMatches: ['Google Trust Services'] }, tlsFailed: false, http: { wafs: ['Cloudflare (Cloudflare Inc.)'] }, signals, breakdown, asnEnabled: false, ...over });
  const state = (items, cat) => items.find((i) => i.category === cat).state;

  test('a failed TLS check is "failed", a generic CA is "no_match" — no longer identical', () => {
    expect(state(ev({ tlsCert: { error: 'connect ECONNREFUSED', issuer: null, providerMatches: [] } }), 'tlsCert')).toBe('failed');
    const generic = ev().find((i) => i.category === 'tlsCert');
    expect(generic.state).toBe('no_match');
    expect(generic.detail).toMatch(/proves no CDN edge — not counted/);
  });

  test('apex host: CNAME not applicable; matched IP range; HTTP signature', () => {
    const items = ev();
    expect(state(items, 'cname')).toBe('not_applicable');
    expect(state(items, 'ipRange')).toBe('matched');
    expect(state(items, 'http')).toBe('matched');
  });

  test('DNS failure is "failed" for CNAME and IP range, not "no match"', () => {
    const items = ev({ dns: { cnameChain: [], resolvedIps: [], cnameProviderMatches: [], ipProviderMatches: [], error: 'ETIMEOUT' }, signals: { ...signals, ipRangeMatch: false, cnameApplicable: true } });
    expect(state(items, 'cname')).toBe('failed');
    expect(state(items, 'ipRange')).toBe('failed');
  });

  test('--http-only: network layers are "not checked" and the summary says so', () => {
    const items = ev({ networkChecked: false });
    expect(['cname', 'tlsCert', 'ipRange'].map((c) => state(items, c))).toEqual(['not_checked', 'not_checked', 'not_checked']);
    const x = explainConfidence({ confidence: 10, evidence: items, networkChecked: false, asnEnabled: false, mailIntel: false });
    expect(x.limitations[0]).toMatch(/HTTP-only mode/);
  });

  test('summary names the evidence and flags unknowns; mail note appears with --mail-intel', () => {
    const items = ev({ tlsCert: { error: 'timeout', issuer: null, providerMatches: [] } });
    const x = explainConfidence({ confidence: 42, evidence: items, networkChecked: true, asnEnabled: false, mailIntel: true });
    expect(x.summary).toBe('42% — evidence from IP range / network, HTTP. TLS certificate could not be checked (failed), so the real value may be higher.');
    expect(x.limitations).toContain('Mail/SPF origin hints never change this score.');
  });
});

describe('originHints - IPv6 candidates (v2.14.0)', () => {
  test('an IPv6 mail host inside a CDN range is excluded, not a candidate', async () => {
    const r = await computeOriginHints({
      ...base,
      mx: mxOf({ exchange: 'mail.example.com', priority: 10, addresses: ['2606:4700::6810:1'] }),
      spf: spfOf(),
      enrich: async (ip) => ({ rangeProviders: ip.startsWith('2606:4700') ? ['Cloudflare'] : [], asn: null, asnChecked: false })
    });
    expect(r.candidates).toEqual([]);
    expect(r.excluded[0]).toMatchObject({ target: '2606:4700::6810:1', reason: 'inside Cloudflare edge network' });
  });
});

