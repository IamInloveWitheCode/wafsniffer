#!/usr/bin/env node
/**
 * Regenerates docs/sample-report.html (and docs/sample-report.json).
 *
 *   node scripts/make-sample-report.js
 *
 * Every target is FICTIONAL: example.com/.net/.org names, documentation IP
 * ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) for servers and
 * private-use ASNs (64496-64511); the CDN cases use public CDN edge
 * addresses so the provider matches look real. Only the layer results are invented; findings,
 * confidence, risk and explanations come from the tool's real correlation
 * code (correlateLayers), and the page from the real report renderer — so
 * the sample can't drift from what a scan actually produces.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { correlateLayers } from '../src/orchestrator.js';
import { renderHtmlReport } from '../src/output/html.js';
import { toJson } from '../src/exporters.js';
import { computeOriginHints } from '../src/intel/originHints.js';
import { analyzeSpf } from '../src/intel/spf.js';
import { collectMx } from '../src/intel/mx.js';

// v2.18.0 (external review O-19): it overwrites the shipped sample files, so
// --help (or any argument) explains that instead of running.
if (process.argv.length > 2) {
  console.log('Usage: node scripts/make-sample-report.js\n\nRegenerates docs/sample-report.html and docs/sample-report.json from fictional targets.\nTakes no options; it overwrites both files.');
  process.exit(process.argv.slice(2).some((a) => a === '--help' || a === '-h') ? 0 : 1);
}
import { createDnsCache } from '../src/intel/dnsCache.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// ---- small builders --------------------------------------------------------
const dns = (o = {}) => ({ cnameChain: [], resolvedIps: [], cnameProviderMatches: [], ipProviderMatches: [], asn: [], asnProviderMatches: [], ...o });
const tls = (issuer, subject, o = {}) => ({
  issuer,
  subject,
  subjectAltNames: [subject.replace(/^CN=/, '')],
  cipher: 'TLS_AES_256_GCM_SHA384',
  protocol: 'TLSv1.3',
  providerMatches: [],
  weakProviderMatches: [],
  ...o
});
const jarm = (hash) => ({ method: hash ? 'jarm' : 'none', jarm: hash, ja3s: null, referenceMatch: null, timedOut: false });
const asn = (ip, n, name, kind, provider = null) => ({ ip, asn: n, name, country: 'US', prefix: `${ip.split('.').slice(0, 3).join('.')}.0/24`, source: 'sample', kind, provider });
function http(o = {}) {
  return {
    url: o.url,
    ok: true,
    detected: (o.wafs ?? []).length > 0,
    verdict: o.verdict ?? ((o.wafs ?? []).length ? 'detected' : 'none'),
    wafs: o.wafs ?? [],
    reasons: o.reasons ?? [],
    baselineStatus: 200,
    blockedProbes: o.blockedProbes ?? [],
    activeConfirmed: o.activeConfirmed ?? [],
    significantDiffs: o.significantDiffs ?? [],
    inconclusiveProbes: [],
    finalUrl: o.url,
    crossSiteRedirect: false,
    clientBlocked: false
  };
}

// A mail setup for one target, analysed by the real MX/SPF code against a
// fake DNS zone.
async function mailFor(domain, zone, edgeProviders) {
  const err = (code) => Object.assign(new Error(code), { code });
  const lookup = (type) => async (name) => {
    const e = zone[String(name).toLowerCase()];
    if (!e) throw err('ENOTFOUND');
    if (!e[type]) throw err('ENODATA');
    return type === 'TXT' ? e.TXT.map((t) => [t]) : e[type];
  };
  const resolver = { resolveMx: lookup('MX'), resolve4: lookup('A'), resolve6: lookup('AAAA'), resolveTxt: lookup('TXT') };
  const cache = createDnsCache({ resolver });
  const [mx, spf] = await Promise.all([collectMx(domain, cache), analyzeSpf(domain, cache)]);
  const mailIntel = { status: 'checked', domain, mx, spf, triedDomains: [domain], dnsQueries: cache.queryCount, budgetExhausted: false };
  const originHints = await computeOriginHints({
    siteDomain: domain,
    behindEdge: true,
    edgeProviders,
    mx,
    spf,
    enrich: async () => ({ rangeProviders: [], asn: asn('203.0.113.25', 64502, 'EXAMPLE-VPS-HOSTING', 'other'), asnChecked: true })
  });
  return { mailIntel, originHints };
}

// ---- the fictional targets ---------------------------------------------------
const targets = [
  {
    url: 'https://shop.example.com',
    http: http({ url: 'https://shop.example.com', wafs: ['Cloudflare (Cloudflare Inc.)'], reasons: [{ category: 'Cloudflare (Cloudflare Inc.)', message: 'Matched header "cf-ray" (value: "8a1b2c3d4e5f6789-FRA")' }] }),
    dns: dns({ cnameChain: ['shop.example.com.cdn.cloudflare.net'], resolvedIps: ['104.16.123.96'], cnameProviderMatches: ['Cloudflare'], ipProviderMatches: ['Cloudflare'], asn: [asn('104.16.123.96', 13335, 'CLOUDFLARENET', 'edge', 'Cloudflare')], asnProviderMatches: ['Cloudflare'] }),
    tlsCert: tls('C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3', 'CN=shop.example.com', { providerMatches: ['Cloudflare'] }),
    jarmIntel: jarm('27d3ed3ed0003ed1dc42d43d00041d6183ff1bfae51ebd88d70384363d525c'),
    asnEnabled: true
  },
  {
    url: 'https://api.example.com',
    http: http({ url: 'https://api.example.com', wafs: ['Incapsula (Imperva Inc.)'], reasons: [{ category: 'Incapsula (Imperva Inc.)', message: 'Matched tracking cookie signature matching "^incap_ses.*?="' }] }),
    dns: dns({ resolvedIps: ['198.51.100.24'], asn: [asn('198.51.100.24', 64500, 'EXAMPLE-HOSTING-AS', 'other')] }),
    tlsCert: tls("C=US, O=Let's Encrypt, CN=R11", 'CN=api.example.com', { weakProviderMatches: [] }),
    jarmIntel: jarm('3fd3fd0003fd3fd21c3fd3fd3fd3fd2b66a312d81ed1efa0f55830f7490cb2'),
    asnEnabled: true
  },
  {
    url: 'https://origin.example.org',
    http: http({ url: 'https://origin.example.org', wafs: ['Cloudflare (Cloudflare Inc.)'], reasons: [{ category: 'Cloudflare (Cloudflare Inc.)', message: 'Matched header "server" (value: "cloudflare")' }] }),
    dns: dns({ resolvedIps: ['203.0.113.60'] }),
    tlsCert: tls('O=CloudFlare, Inc., OU=CloudFlare Origin SSL Certificate Authority, CN=CloudFlare Origin SSL Certificate Authority', 'CN=origin.example.org', { weakProviderMatches: ['Cloudflare Origin CA'], originCertificate: 'Cloudflare' }),
    jarmIntel: jarm('29d29d00029d29d00042d43d00041d5de67cc9954cc85372523050f20b5007')
  },
  {
    url: 'https://cdn.example.net',
    http: http({ url: 'https://cdn.example.net', wafs: ['Cloudfront (Amazon)'], reasons: [{ category: 'Cloudfront (Amazon)', message: 'Matched header "x-amz-cf-id" (value: "Zx9…")' }] }),
    dns: dns({ cnameChain: ['d1a2b3c4e5f6.cloudfront.net'], resolvedIps: ['13.224.10.15'], cnameProviderMatches: ['AWS CloudFront'], ipProviderMatches: ['AWS CloudFront'], asn: [asn('13.224.10.15', 16509, 'AMAZON-02', 'cloud', 'Amazon')] }),
    tlsCert: tls('C=US, O=Amazon, CN=Amazon RSA 2048 M02', 'CN=cdn.example.net', { weakProviderMatches: ['AWS (ACM)'] }),
    jarmIntel: jarm('27d40d40d29d40d1dc42d43d00041d4689ee210389f4f6b4b5b1b93f92252d'),
    asnEnabled: true
  },
  {
    url: 'https://app.example.org',
    http: http({ url: 'https://app.example.org', wafs: ['AWS Elastic Load Balancer (Amazon)'], activeConfirmed: ['AWS Elastic Load Balancer (Amazon)'], blockedProbes: [{ probe: 'SQLi-like (query string)', status: 403 }], reasons: [{ category: 'AWS Elastic Load Balancer (Amazon)', message: '[Active Probe: SQLi-like (query string)]' }, { category: 'AWS Elastic Load Balancer (Amazon)', message: 'Matched header "X-Blocked-By-WAF" (value: "Blocked_by_custom_response_for_AWSManagedRules")' }] }),
    dns: dns({ cnameChain: ['app-lb-1234.us-east-1.elb.example'], resolvedIps: ['198.51.100.90'], asn: [asn('198.51.100.90', 64501, 'EXAMPLE-CLOUD', 'cloud', 'Amazon')] }),
    tlsCert: tls('C=US, O=Amazon, CN=Amazon RSA 2048 M03', 'CN=app.example.org', { weakProviderMatches: ['AWS (ACM)'] }),
    jarmIntel: jarm('2ad2ad16d2ad2ad00042d42d00042ddb04deffa1705e2edc44cae1ed24a4da'),
    asnEnabled: true
  },
  {
    url: 'https://portal.example.org:8443',
    http: http({ url: 'https://portal.example.org:8443', wafs: ['BIG-IP AppSec Manager (F5 Networks)'], activeConfirmed: ['BIG-IP AppSec Manager (F5 Networks)'], reasons: [{ category: 'BIG-IP AppSec Manager (F5 Networks)', message: '[Active Probe: XSS-like (query string)]' }, { category: 'BIG-IP AppSec Manager (F5 Networks)', message: 'Matched body signature pattern "the requested url was rejected"' }] }),
    dns: dns({ resolvedIps: ['203.0.113.40'] }),
    tlsCert: tls('C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1', 'CN=portal.example.org'),
    jarmIntel: jarm('07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1')
  },
  {
    url: 'https://legacy.example.com',
    http: http({ url: 'https://legacy.example.com', wafs: ['Cloudflare (Cloudflare Inc.)'], reasons: [{ category: 'Cloudflare (Cloudflare Inc.)', message: 'Matched header "cf-ray" (value: "7f00aa11bb22cc33-AMS")' }] }),
    dns: dns({ cnameChain: ['legacy.example.com.global.prod.fastly.net'], resolvedIps: ['151.101.1.57'], cnameProviderMatches: ['Fastly'], ipProviderMatches: ['Fastly'] }),
    tlsCert: tls('C=BE, O=GlobalSign nv-sa, CN=GlobalSign Atlas R3 DV TLS CA 2024 Q4', 'CN=legacy.example.com'),
    jarmIntel: jarm('29d29d15d29d29d21c29d29d29d29dfb2c4d7c4bed3f5fd5e6b4a1ed0bce2d'),
    mail: {
      domain: 'example.com',
      zone: {
        'example.com': { MX: [{ exchange: 'mail.example.com', priority: 10 }], TXT: ['v=spf1 mx include:_spf.google.com -all'] },
        'mail.example.com': { A: ['203.0.113.25'] },
        '_spf.google.com': { TXT: ['v=spf1 ip4:192.0.2.0/24 -all'] }
      }
    }
  },
  {
    url: 'https://intranet.example.com',
    http: http({ url: 'https://intranet.example.com', verdict: 'generic', blockedProbes: [{ probe: 'SQLi-like (query string)', status: 403 }, { probe: 'XSS-like (query string)', status: 403 }, { probe: 'SQLi-like (User-Agent)', status: 403 }, { probe: 'SQLi-like (Cookie)', status: 403 }], reasons: [{ category: 'Generic WAF', message: '4 probes got block status codes that a clean request of the same kind did not: SQLi-like (query string) → 403, XSS-like (query string) → 403, SQLi-like (User-Agent) → 403, SQLi-like (Cookie) → 403' }] }),
    dns: dns({ resolvedIps: ['198.51.100.7'], asn: [asn('198.51.100.7', 64503, 'EXAMPLE-CORP-NET', 'other')] }),
    tlsCert: tls('C=US, O=Example Corp, CN=Example Corp Issuing CA', 'CN=intranet.example.com'),
    jarmIntel: jarm('2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb'),
    asnEnabled: true
  },
  {
    url: 'https://search.example.com',
    http: http({ url: 'https://search.example.com', verdict: 'inconclusive', significantDiffs: [{ probe: 'XSS-like (query string)' }], reasons: [{ category: 'Inconclusive', message: 'Probe "XSS-like (query string)" changed the response compared with a clean request of the same kind' }] }),
    dns: dns({ resolvedIps: ['192.0.2.80'] }),
    tlsCert: tls("C=US, O=Let's Encrypt, CN=R10", 'CN=search.example.com'),
    jarmIntel: jarm('2ad2ad16d2ad2ad22c42d42d00042d58c7162162b6a603d3d90a2b76865b53')
  },
  {
    url: 'https://static.example.net',
    http: http({ url: 'https://static.example.net' }),
    dns: dns({ cnameChain: ['static.example.net.global.prod.fastly.net'], resolvedIps: ['151.101.65.57'], cnameProviderMatches: ['Fastly'], ipProviderMatches: ['Fastly'] }),
    tlsCert: tls('C=BE, O=GlobalSign nv-sa, CN=GlobalSign Atlas R3 DV TLS CA 2024 Q4', 'CN=static.example.net'),
    jarmIntel: jarm('29d29d15d29d29d21c29d29d29d29dfb2c4d7c4bed3f5fd5e6b4a1ed0bce2d')
  },
  {
    // v2.18.1 (external review O-22): a CDN/edge-only result. Fastly's
    // headers and IP range agree; probes were sent and none was blocked.
    url: 'https://docs.example.net',
    http: http({
      url: 'https://docs.example.net',
      wafs: ['Fastly (Fastly CDN)'],
      verdict: 'edge',
      reasons: [{ category: 'Fastly (Fastly CDN)', message: 'Matched header "x-fastly-request-id" (value: "4f1c0e2a9b")' }]
    }),
    dns: dns({ cnameChain: ['docs.example.net.global.prod.fastly.net'], resolvedIps: ['151.101.1.57'], cnameProviderMatches: ['Fastly'], ipProviderMatches: ['Fastly'] }),
    tlsCert: tls('C=BE, O=GlobalSign nv-sa, CN=GlobalSign Atlas R3 DV TLS CA 2024 Q4', 'CN=docs.example.net'),
    jarmIntel: jarm('29d29d15d29d29d21c29d29d29d29dfb2c4d7c4bed3f5fd5e6b4a1ed0bce2d')
  }
];

const results = [];
for (const t of targets) {
  let mail = {};
  if (t.mail) {
    const edges = [...new Set([...t.dns.cnameProviderMatches, ...t.dns.ipProviderMatches])];
    mail = await mailFor(t.mail.domain, t.mail.zone, edges);
  }
  const host = new URL(t.url).hostname;
  const c = correlateLayers({
    httpResult: t.http,
    dns: t.dns,
    tlsCert: t.tlsCert,
    jarmIntel: t.jarmIntel,
    originHints: mail.originHints ?? null,
    hostname: host,
    asnEnabled: Boolean(t.asnEnabled),
    mailIntel: Boolean(t.mail)
  });
  results.push({
    target: t.url,
    ok: true,
    analysedHost: host,
    http: t.http,
    dns: t.dns,
    tlsCert: t.tlsCert,
    jarmIntel: t.jarmIntel,
    tlsPort: Number(new URL(t.url).port) || 443,
    nmapScan: null,
    ...c,
    ...(mail.mailIntel ? { mailIntel: mail.mailIntel, originHints: mail.originHints } : {})
  });
}
results.push({ target: 'https://old.example.com', ok: false, reason: 'Could not reach target (fetch failed — ENOTFOUND: getaddrinfo ENOTFOUND old.example.com)' });

const meta = { tool: 'wafsniffer', threads: 5, http_only: false, asn_source: 'offline iptoasn database', mail_intel: true, sample: 'fictional targets — see scripts/make-sample-report.js' };
fs.writeFileSync(path.join(root, 'docs', 'sample-report.html'), renderHtmlReport(results, meta));
fs.writeFileSync(path.join(root, 'docs', 'sample-report.json'), toJson(results, meta) + '\n');
for (const r of results) {
  console.log(`${r.target.padEnd(34)} ${r.ok ? `${String(r.confidence).padStart(3)}% ${r.risk.padEnd(6)} ${(r.discrepancies ?? []).map((d) => d.code).join(', ')}` : 'failed'}`);
}
