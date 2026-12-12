import { vendorKey } from '../../src/vendors.js';
import { classifyIssuer } from '../../src/intel/tlsCert.js';
import { runDiscrepancyRules } from '../../src/discrepancyEngine.js';
import { computeConfidence } from '../../src/scorer.js';

const emptyDns = { cnameProviderMatches: [], ipProviderMatches: [] };
const emptyTls = { providerMatches: [], issuer: null };
const jarmOk = { referenceMatch: null, jarm: 'x', method: 'jarm' };
const codes = (flags) => flags.map((f) => f.code);

describe('vendors - vendorKey', () => {
  test('maps every layer\'s wording onto one key', () => {
    expect(vendorKey('Cloudflare (Cloudflare Inc.)')).toBe('cloudflare');
    expect(vendorKey('Cloudflare')).toBe('cloudflare');
    expect(vendorKey('Kona SiteDefender (Akamai)')).toBe('akamai');
    expect(vendorKey('Cloudfront (Amazon)')).toBe('aws');
    expect(vendorKey('AWS CloudFront / ACM')).toBe('aws');
    expect(vendorKey('Incapsula (Imperva Inc.)')).toBe('imperva');
    expect(vendorKey('Imperva Incapsula')).toBe('imperva');
    expect(vendorKey('Azure Front Door (Microsoft)')).toBe('azure');
  });
  test('appliances and plugins have no edge footprint', () => {
    expect(vendorKey('ModSecurity (SpiderLabs)')).toBeNull();
    expect(vendorKey('BIG-IP AppSec Manager (F5 Networks)')).toBeNull();
    expect(vendorKey('Wordfence (Defiant)')).toBeNull();
    expect(vendorKey('ASP.NET Generic (Microsoft)')).toBeNull();
  });
});

describe('tlsCert - classifyIssuer', () => {
  test('Cloudflare\'s own CA is a strong match', () => {
    expect(classifyIssuer('C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3')).toEqual({
      providerMatches: ['Cloudflare'],
      weakProviderMatches: []
    });
  });
  test('Google Trust Services is a generic public CA (weak, not counted)', () => {
    expect(classifyIssuer('C=US, O=Google Trust Services, CN=WE1')).toEqual({
      providerMatches: [],
      weakProviderMatches: ['Google Trust Services']
    });
  });
  test('Let\'s Encrypt matches nothing', () => {
    expect(classifyIssuer("C=US, O=Let's Encrypt, CN=R11")).toEqual({ providerMatches: [], weakProviderMatches: [] });
  });
  test('Azure and Amazon (ACM) issuers are context only, never edge evidence (v2.16.2)', () => {
    // Issued to every App Service / ALB / API Gateway, so they prove no CDN edge.
    const azure = classifyIssuer('C=US, O=Microsoft Corporation, CN=Microsoft Azure RSA TLS Issuing CA 03');
    expect(azure.providerMatches).toEqual([]);
    expect(azure.weakProviderMatches).toEqual(['Microsoft Azure', 'Microsoft Corporation']);
    const acm = classifyIssuer('C=US, O=Amazon, CN=Amazon RSA 2048 M02');
    expect(acm.providerMatches).toEqual([]);
    expect(acm.weakProviderMatches).toEqual(['AWS (ACM)']);
  });

  test('a strong match suppresses a weak one for the same issuer', () => {
    const r = classifyIssuer('C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3, OU=Google Trust Services');
    expect(r.providerMatches).toEqual(['Cloudflare']);
    expect(r.weakProviderMatches).toEqual([]);
  });

  test('a Cloudflare ORIGIN CA certificate is not edge evidence; it marks a direct origin connection', () => {
    const r = classifyIssuer('O=CloudFlare, Inc., OU=CloudFlare Origin SSL Certificate Authority, L=San Francisco, ST=California, C=US, CN=CloudFlare Origin SSL Certificate Authority');
    expect(r.providerMatches).toEqual([]);
    expect(r.originCertificate).toBe('Cloudflare');
  });
});

describe('discrepancyEngine - vendor agreement', () => {
  test('VENDOR_MISMATCH (not CONSISTENT) when HTTP and transport name different vendors', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: { cnameProviderMatches: ['Akamai'], ipProviderMatches: [] },
      tlsCert: emptyTls,
      jarmIntel: jarmOk
    });
    expect(codes(flags)).toContain('VENDOR_MISMATCH');
    expect(codes(flags)).not.toContain('CONSISTENT_WAF_DEPLOYMENT');
    expect(codes(flags)).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
  });

  test('CONSISTENT when at least one detected WAF matches the transport vendor (e.g. Cloudflare in front of AWS ELB)', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)', 'AWS Elastic Load Balancer (Amazon)'] },
      dns: { cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'] },
      tlsCert: emptyTls,
      jarmIntel: jarmOk
    });
    expect(codes(flags)).toEqual(['CONSISTENT_WAF_DEPLOYMENT']);
  });

  test('REGRESSION (Cloudflare-fronted site with a Google-issued cert): a Google Trust Services cert does not corroborate anything', () => {
    // The scan pipeline only passes STRONG issuer matches as providerMatches;
    // GTS lands in weakProviderMatches and is ignored by the engine.
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: { cnameProviderMatches: [], ipProviderMatches: ['Cloudflare'] },
      tlsCert: { providerMatches: [], weakProviderMatches: ['Google Trust Services'], issuer: 'O=Google Trust Services' },
      jarmIntel: jarmOk
    });
    expect(codes(flags)).toEqual(['CONSISTENT_WAF_DEPLOYMENT']);
    expect(flags[0].message).not.toMatch(/Google/);
  });
});

describe('discrepancyEngine - origin leak only for vendors with a visible edge', () => {
  test('appliance WAF with no edge signal -> NO_EDGE_FOOTPRINT (info), not POTENTIAL_ORIGIN_EXPOSURE', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['ModSecurity (SpiderLabs)'] },
      dns: emptyDns,
      tlsCert: emptyTls,
      jarmIntel: jarmOk
    });
    expect(codes(flags)).toEqual(['NO_EDGE_FOOTPRINT']);
    expect(flags[0].severity).toBe('info');
  });

  test('appliance WAF behind a CDN -> LAYERED_PROTECTION (info)', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['BIG-IP AppSec Manager (F5 Networks)'] },
      dns: { cnameProviderMatches: ['Akamai'], ipProviderMatches: [] },
      tlsCert: emptyTls,
      jarmIntel: jarmOk
    });
    expect(codes(flags)).toEqual(['LAYERED_PROTECTION']);
  });

  test('cloud WAF with no edge signal is still flagged (POTENTIAL_ORIGIN_EXPOSURE)', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Incapsula (Imperva Inc.)'] },
      dns: emptyDns,
      tlsCert: emptyTls,
      jarmIntel: jarmOk
    });
    expect(codes(flags)).toEqual(['POTENTIAL_ORIGIN_EXPOSURE']);
  });
});

describe('discrepancyEngine - --http-only', () => {
  test('no origin-leak claim when DNS/TLS were never checked', () => {
    const flags = runDiscrepancyRules({
      http: { detected: true, wafs: ['Cloudflare (Cloudflare Inc.)'] },
      dns: emptyDns,
      tlsCert: emptyTls,
      jarmIntel: { referenceMatch: null, jarm: null, method: 'none' },
      transportChecked: false
    });
    expect(flags).toEqual([]);
  });
});

describe('scorer - CNAME not applicable', () => {
  test('apex/A-record host is rescaled instead of capped at 60%', () => {
    const all = { cnameMatch: false, tlsCertMatch: true, ipRangeMatch: true, httpMatchStrength: 'signature' };
    expect(computeConfidence({ ...all, cnameApplicable: true }).confidence).toBe(60);
    expect(computeConfidence({ ...all, cnameApplicable: false }).confidence).toBe(100);
  });

  test('Cloudflare-fronted-site result (IP range + header, no CNAME, generic CA) scores 42%, not 60%', () => {
    const { confidence, breakdown } = computeConfidence({
      cnameMatch: false,
      cnameApplicable: false,
      tlsCertMatch: false,
      ipRangeMatch: true,
      httpMatchStrength: 'signature'
    });
    expect(confidence).toBe(42); // (15 + 10) / 60
    expect(breakdown.cname).toBeNull();
  });

  test('defaults to applicable, so existing behaviour is unchanged', () => {
    expect(computeConfidence({ cnameMatch: true, tlsCertMatch: false, ipRangeMatch: false, httpMatchStrength: 'none' }).confidence).toBe(40);
  });
});
