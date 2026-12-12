/**
 * v2.15.0: the network layers must analyse the host the HTTP layer actually
 * talked to. Before, "example.com" -> 301 -> "www.example.com" (the CDN host)
 * had DNS/TLS checked on the apex and produced a false CRITICAL_ORIGIN_LEAK.
 */
import { jest, describe, test, expect, beforeEach } from '@jest/globals';

const dnsCalls = [];
const tlsCalls = [];
let httpResult;

jest.unstable_mockModule('../../src/detector.js', () => ({
  scanTarget: async () => httpResult,
  guardedLookup: () => {},
  resolvePinned: async () => '192.0.2.10'
}));
jest.unstable_mockModule('../../src/intel/dns.js', () => ({
  analyzeDns: async (host) => {
    dnsCalls.push(host);
    const edge = host.startsWith('www.');
    return {
      cnameChain: edge ? ['www.example.com.cdn.cloudflare.net'] : [],
      resolvedIps: ['192.0.2.10'],
      cnameProviderMatches: edge ? ['Cloudflare'] : [],
      ipProviderMatches: [],
      asn: [],
      asnProviderMatches: []
    };
  }
}));
jest.unstable_mockModule('../../src/intel/tlsCert.js', () => ({
  inspectCertificate: async (host, port) => {
    tlsCalls.push(`${host}:${port}`);
    return { issuer: null, subject: null, subjectAltNames: [], cipher: null, protocol: null, providerMatches: [] };
  },
  classifyIssuer: () => ({ strong: [], weak: [] })
}));
jest.unstable_mockModule('../../src/intel/jarmIntel.js', () => ({
  runTlsFingerprint: async () => ({ method: 'none', jarm: null, ja3s: null, referenceMatch: null, timedOut: false })
}));

const { runFullScan } = await import('../../src/orchestrator.js');

const CF = 'Cloudflare (Cloudflare Inc.)';
function http(finalUrl, crossSiteRedirect = false) {
  return {
    url: 'http://example.com',
    ok: true,
    detected: true,
    verdict: 'detected',
    wafs: [CF],
    reasons: [],
    blockedProbes: [],
    activeConfirmed: [],
    finalUrl,
    crossSiteRedirect
  };
}

beforeEach(() => {
  dnsCalls.length = 0;
  tlsCalls.length = 0;
});

describe('network layers follow a same-site redirect', () => {
  test('apex -> www: DNS/TLS run on www, and no false origin-leak flag', async () => {
    httpResult = http('https://www.example.com/');
    const r = await runFullScan('http://example.com', { includeDynamicIpRanges: false });
    expect(dnsCalls).toEqual(['www.example.com']);
    expect(tlsCalls).toEqual(['www.example.com:443']);
    expect(r.analysedHost).toBe('www.example.com');
    expect(r.discrepancies.map((d) => d.code)).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
    expect(r.discrepancies.map((d) => d.code)).toContain('CONSISTENT_WAF_DEPLOYMENT');
  });

  test('cross-site redirect: layers stay on the target and are not compared', async () => {
    httpResult = http('https://other-site.example.net/', true);
    const r = await runFullScan('http://example.com', { includeDynamicIpRanges: false });
    expect(dnsCalls).toEqual(['example.com']);
    const codes = r.discrepancies.map((d) => d.code);
    expect(codes).toContain('CROSS_SITE_REDIRECT');
    expect(codes).not.toContain('POTENTIAL_ORIGIN_EXPOSURE');
    expect(r.confidenceBreakdown).toBeDefined();
  });
});
